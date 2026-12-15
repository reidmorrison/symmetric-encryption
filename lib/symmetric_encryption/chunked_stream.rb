require "openssl"

module SymmetricEncryption
  # Encrypts and decrypts a stream one chunk at a time with an authenticated cipher, so that a
  # file can be authenticated as it is read instead of only once all of it has been read.
  #
  # An authenticated cipher applied to a whole stream produces a single auth tag, which only
  # exists once everything has been encrypted and can only be checked once everything has been
  # decrypted. A reader would therefore have to hand out data long before it could know whether
  # that data had been tampered with. Splitting the stream into chunks, each with its own auth
  # tag, means every chunk is verified before any of it is returned.
  #
  # On disk a chunk is its encrypted data followed by its auth tag. Nothing else. Everything the
  # reader needs in order to decrypt a chunk is derived rather than stored, because a value that
  # is stored is a value an attacker can change:
  #
  # * The nonce is `prefix || chunk number || last chunk`, where the 7 byte prefix is generated
  #   once per stream and held in the stream's header. Deriving it from the chunk's position is
  #   what stops chunks being reordered, duplicated or dropped: a chunk moved to another position
  #   is decrypted with a different nonce, and fails its auth tag check.
  # * Including whether the chunk is the last one is what stops the stream being truncated.
  #   Without it, cutting the end off a file would leave every remaining chunk verifying
  #   perfectly. With it, the chunk that ends up last was encrypted as a middle chunk, and fails.
  # * The chunk's length is the chunk size for every chunk except the last, which is shorter.
  #
  # Every chunk is also authenticated against the bytes of the stream's header, which binds the
  # chunks to the header they were written with, and so to its version, flags, chunk size and
  # encrypted key. Chunks cannot be moved from one stream to another.
  #
  # Not used for a value that fits in a single chunk. `Writer` only switches to a chunked stream
  # once there is more data than one chunk holds, and puts the auth tag in the header otherwise.
  class ChunkedStream
    # The number of bytes of the nonce that are generated once per stream, leaving 4 bytes for the
    # chunk number and 1 byte for whether the chunk is the last one.
    NONCE_PREFIX_SIZE = 7

    # The number of chunks a single stream can hold, limited by the 4 byte chunk number.
    MAX_CHUNKS = 2**32

    attr_reader :chunk_size

    # Returns [String] a new random nonce prefix, to be held in the header of a chunked stream.
    def self.generate_nonce_prefix
      ::OpenSSL::Random.random_bytes(NONCE_PREFIX_SIZE)
    end

    # Parameters:
    #   cipher_name [String]
    #     The authenticated cipher to use, for example `aes-256-gcm`.
    #
    #   key [String]
    #     The key for this stream. Generated per stream by `Writer`, and held in the stream's
    #     header encrypted with the global cipher.
    #
    #   nonce_prefix [String]
    #     The random prefix that the nonce of every chunk in this stream is derived from.
    #
    #   header_bytes [String]
    #     The bytes of the stream's header, which every chunk is authenticated against.
    #
    #   chunk_size [Integer]
    #     The number of plain text bytes in each chunk, except the last.
    def initialize(cipher_name:, key:, nonce_prefix:, header_bytes:, chunk_size: Header::DEFAULT_CHUNK_SIZE)
      unless ::OpenSSL::Cipher.new(cipher_name).authenticated?
        raise(ArgumentError, "#{cipher_name} is not an authenticated cipher, so its chunks cannot be authenticated")
      end

      if nonce_prefix.to_s.b.length != NONCE_PREFIX_SIZE
        raise(ArgumentError, "The nonce prefix must be exactly #{NONCE_PREFIX_SIZE} bytes")
      end

      @cipher_name   = cipher_name
      @key           = key
      @nonce_prefix  = nonce_prefix.b
      @header_bytes  = header_bytes.b
      @chunk_size    = chunk_size
    end

    # Returns [Integer] the number of bytes a chunk holding `chunk_size` plain text bytes occupies.
    def frame_size
      @frame_size ||= chunk_size + Header::AUTH_TAG_SIZE
    end

    # Returns [Integer] the number of bytes the stream's header occupies, and therefore the
    # position of its first chunk. Every chunk after it is `frame_size` bytes further on, which
    # is what makes it possible to seek to a chunk instead of reading up to it.
    def header_size
      @header_size ||= header_bytes.bytesize
    end

    # Returns [String] the encrypted chunk, its auth tag appended.
    #
    # Parameters:
    #   number [Integer] which chunk this is, counting from zero.
    #   data [String] the plain text, `chunk_size` bytes unless this is the last chunk.
    #   last [true|false] whether this is the last chunk in the stream.
    def encrypt(number, data, last:)
      openssl_cipher = cipher_for(number, last: last, direction: :encrypt)

      # JRuby's OpenSSL refuses to be given nothing to encrypt, unlike MRI's. `final` still produces
      # the auth tag.
      encrypted = data.empty? ? "".b : openssl_cipher.update(data)
      encrypted << openssl_cipher.final
      encrypted << openssl_cipher.auth_tag(Header::AUTH_TAG_SIZE)
    end

    # Returns [String] the decrypted chunk.
    #
    # Raises SymmetricEncryption::DecryptionError when the chunk has been changed, moved to another
    # position in the stream, moved to another stream, or when the stream has been truncated so
    # that a chunk that was not the last one now is.
    #
    # Parameters:
    #   number [Integer] which chunk this is, counting from zero.
    #   frame [String] the encrypted chunk with its auth tag appended.
    #   last [true|false] whether this is the last chunk in the stream.
    def decrypt(number, frame, last:)
      if frame.bytesize < Header::AUTH_TAG_SIZE
        raise(
          SymmetricEncryption::DecryptionError,
          "Chunk #{number} is #{frame.bytesize} bytes, too short to hold its #{Header::AUTH_TAG_SIZE} byte auth tag. " \
          "The stream has been truncated."
        )
      end

      data           = frame.byteslice(0, frame.bytesize - Header::AUTH_TAG_SIZE)
      openssl_cipher = cipher_for(number, last: last, direction: :decrypt)
      openssl_cipher.auth_tag = frame.byteslice(frame.bytesize - Header::AUTH_TAG_SIZE, Header::AUTH_TAG_SIZE)

      SymmetricEncryption::DecryptionError.translate do
        # A frame cut down to its auth tag leaves nothing to decrypt, which JRuby's OpenSSL refuses
        # to be given. `final` then fails the auth tag check, as it does on MRI.
        decrypted = data.empty? ? "".b : openssl_cipher.update(data)
        decrypted << openssl_cipher.final
      end
    end

    # Returns [String] a description of this stream that leaves out the key every chunk is
    # encrypted with.
    def inspect
      "#<#{self.class}:0x#{__id__.to_s(16)} @cipher_name=#{cipher_name.inspect} @key=\"[FILTERED]\" " \
        "@chunk_size=#{chunk_size.inspect}>"
    end

    # Reads a chunked stream from an IO stream, one chunk at a time.
    #
    # Holds the read ahead buffer and the number of the next chunk. `Reader` keeps one of these
    # rather than the three separate pieces of state, so that reading an unauthenticated stream,
    # which has none of them, is not slowed down by the extra instance variables that would
    # otherwise be on every reader.
    class Buffer
      def initialize(stream, ios, buffer_size:)
        @stream        = stream
        @ios           = ios
        @buffer_size   = [buffer_size, stream.frame_size].max
        @buffer        = "".b
        @chunk_number  = 0
        # Whether the chunk encrypted as the last one has been verified. Until it has, running out
        # of data means the stream was cut short rather than that it has ended.
        @last_verified = false
      end

      # Adds bytes that have already been read out of the stream, after the header.
      def <<(bytes)
        @buffer << bytes if bytes
        self
      end

      # Returns [true|false] whether the stream has been read to its end: every byte read so far
      # has been decrypted, and the last of them was the chunk encrypted as the last one. A stream
      # cut short never reaches its end, so that reading on reaches the check that reports it.
      def ended?
        @buffer.empty? && @last_verified
      end

      # Returns [String] the next decrypted chunk, or nil once the stream is exhausted.
      #
      # Whether a chunk is the last one is part of what it is authenticated against, so this
      # always reads one byte further than the chunk it is about to decrypt.
      #
      # Raises SymmetricEncryption::DecryptionError when the data runs out before the chunk that was
      # encrypted as the last one has been verified, such as a stream cut down to its header.
      def next_chunk
        frame_size = @stream.frame_size
        @buffer << @ios.read(@buffer_size, @read_buffer ||= "".b).to_s while (@buffer.bytesize <= frame_size) && !@ios.eof?
        return verify_ended! if @buffer.empty?

        last   = @buffer.bytesize <= frame_size
        length = last ? @buffer.bytesize : frame_size

        frame = @buffer.slice!(0, length)
        begin
          decrypted = @stream.decrypt(@chunk_number, frame, last: last)
        rescue StandardError
          # Put back, so that a caller who rescues a chunk that fails its check and reads on gets
          # the same failure again, rather than whatever follows it, or the end of the stream.
          # Removed before it is verified rather than after, since copying it out first would copy
          # every chunk of the stream twice.
          #
          # Deliberately not put back when something other than a StandardError stops it, such as
          # a timeout, Ctrl-C or `Thread#raise`. `Reader` moves its `pos` only once a read or seek
          # has finished, so after an interrupt reading on from a chunk that was put back would
          # return data from the wrong offset without an error. With the chunk gone, reading on
          # fails instead, since the next chunk fails its check or the stream reads as cut short,
          # and the stream has to be opened again.
          @buffer.prepend(frame)
          raise
        end
        @chunk_number += 1
        @last_verified = last
        decrypted
      end

      # Positions the stream so that the next chunk read is the one holding `offset`.
      #
      # Returns [Integer] how far into that chunk the offset is, since a chunk is the smallest
      # amount that can be decrypted and the bytes before the offset have to be dropped.
      #
      # Every chunk is decrypted on its own, against a nonce derived from its position rather
      # than against the chunks before it, so the chunk holding an offset can be read without
      # reading anything else. That is only true of a chunked stream: an unchunked one is a
      # single cipher text that has to be decrypted from the beginning.
      #
      # An offset at or beyond the end leaves nothing to read, so the last chunk is verified here
      # instead: otherwise a stream cut short would read as having ended early. That happens before
      # anything changes, so that a stream which fails the check is left where it was.
      #
      # Once the size has been confirmed, the end is where it was confirmed to be, rather than where
      # the size of the encrypted stream says it is now: a stream cut short since then would
      # otherwise end early without its new last chunk being verified.
      def seek(offset)
        chunk_number, within = offset.divmod(@stream.chunk_size)
        at_end               = @plain_text_size ? offset >= @plain_text_size : chunk_number >= frame_count
        if at_end
          plain_text_size
          chunk_number = @confirmed_frame_count
          within       = 0
        end

        @ios.seek(@stream.header_size + (chunk_number * @stream.frame_size))
        @buffer.clear
        @chunk_number  = chunk_number
        @last_verified = at_end
        within
      end

      # Returns [true|false] whether the stream can be positioned at any chunk, which takes `seek`,
      # and `size` and `pos` to find its last chunk and come back from it.
      def seekable?
        @ios.respond_to?(:seek) && @ios.respond_to?(:size) && @ios.respond_to?(:pos)
      end

      # Returns [Integer] the number of plain text bytes in the stream, decrypting only its last
      # chunk.
      #
      # Every chunk holds `chunk_size` plain text bytes except the last, so the size follows from
      # the size of the encrypted stream. That size is not authenticated, so the last chunk is
      # decrypted as the last one to confirm it: a stream cut short at a chunk boundary leaves a
      # chunk that was encrypted as a middle chunk at the end, which fails its auth tag check.
      #
      # Remembered once confirmed, along with the number of chunks it was confirmed for, so that
      # seeking to the end after asking for the size does not decrypt the last chunk a second time.
      def plain_text_size
        return @plain_text_size if @plain_text_size

        count                  = frame_count
        @plain_text_size       = ((count - 1) * @stream.chunk_size) + last_chunk(count).bytesize
        @confirmed_frame_count = count
        @plain_text_size
      end

      private

      # Returns [Integer] how many chunks the encrypted stream holds, going by its size alone.
      def frame_count
        data = @ios.size - @stream.header_size
        data.positive? ? ((data + @stream.frame_size - 1) / @stream.frame_size) : 0
      end

      # Returns [String] the last of `count` chunks, decrypted and verified as the last one.
      #
      # Leaves the stream where it was.
      def last_chunk(count)
        raise(SymmetricEncryption::DecryptionError, "The chunked stream holds no chunks. It has been truncated.") if count.zero?

        position = @ios.pos
        @ios.seek(@stream.header_size + ((count - 1) * @stream.frame_size))
        @stream.decrypt(count - 1, @ios.read.to_s, last: true)
      ensure
        @ios.seek(position) if position
      end

      # Returns nil when the stream has ended, which is only once its last chunk has been verified.
      def verify_ended!
        return if @last_verified

        raise(
          SymmetricEncryption::DecryptionError,
          "The chunked stream ends before its last chunk. It has been truncated."
        )
      end
    end

    private

    attr_reader :cipher_name, :key, :nonce_prefix, :header_bytes

    # Returns [OpenSSL::Cipher] ready to encrypt or decrypt the chunk numbered `number`.
    #
    # A new cipher for every chunk, so that a stream can be read or written by more than one
    # thread, and so that seeking to a chunk needs no state from the chunks before it.
    #
    # Raises IOError when writing past the most chunks a stream can hold, as writing past the
    # largest file a file system can hold does, and SymmetricEncryption::DecryptionError when
    # reading a stream that claims to hold more.
    def cipher_for(number, last:, direction:)
      if number >= MAX_CHUNKS
        raise(
          direction == :encrypt ? IOError : SymmetricEncryption::DecryptionError,
          "A chunked stream holds at most #{MAX_CHUNKS} chunks of #{chunk_size} bytes"
        )
      end

      openssl_cipher = ::OpenSSL::Cipher.new(cipher_name)
      openssl_cipher.public_send(direction)
      openssl_cipher.key = key
      openssl_cipher.iv  = nonce_for(number, last: last)
      # Binds the chunk to the header of the stream it belongs to.
      openssl_cipher.auth_data = header_bytes
      openssl_cipher
    end

    # Returns [String] the 12 byte nonce for the chunk numbered `number`.
    def nonce_for(number, last:)
      "#{nonce_prefix}#{[number].pack('N')}#{last ? 1.chr : 0.chr}".b
    end
  end
end
