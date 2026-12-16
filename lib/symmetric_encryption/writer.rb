require "openssl"

module SymmetricEncryption
  # Write to encrypted files and other IO streams.
  #
  # Features:
  # * Encryption on the fly whilst writing files.
  # * Large file support by only buffering small amounts of data in memory.
  # * Underlying buffering to ensure that encrypted data fits
  #   into the Symmetric Encryption Cipher block size.
  #   Only the last block in the file will be padded if it is less than the block size.
  class Writer
    # Target file name extensions that hold already compressed data, so that compressing them
    # again only costs time. `xls\w` covers the modern Excel formats, which are zip containers.
    # The original `.xls` is deliberately not included, it is not compressed.
    ALREADY_COMPRESSED = /\.(zip|gz|gzip|xls\w)\z/i

    # The stream that `.open` yields when it compresses: a Zlib::GzipWriter whose `#flush` neither
    # raises nor damages the output, and returns the stream, as `IO#flush` returns the `IO`, where
    # Zlib::GzipWriter#flush returns nil on JRuby. A flush with nothing written since the last one
    # does nothing, where MRI raises Zlib::BufError, which zlib documents as not fatal, and which
    # would abandon the stream when it escaped the block. A flush before anything is written leaves
    # the output readable, where on MRI it writes the flush marker ahead of the gzip header, which
    # nothing can then read.
    class GzipWriter < ::Zlib::GzipWriter
      # Takes several objects, as IO#write and MRI's Zlib::GzipWriter#write do, where JRuby's takes
      # exactly one. Returns the number of bytes written.
      def write(*objects)
        return super if objects.size == 1

        # Nothing to write is written as an empty string, since JRuby's write takes exactly one
        # object. Once the stream is closed that raises on MRI, and returns zero on JRuby, as each
        # platform's IO#write of nothing does.
        objects.empty? ? super("") : objects.sum { |object| super(object) }
      end

      def flush(flush = ::Zlib::SYNC_FLUSH)
        # Writing nothing makes MRI write the gzip header, and leaves pos at zero.
        write("") if pos.zero?
        super
        self
      rescue ::Zlib::BufError
        self
      end
    end
    private_constant :GzipWriter

    # Open a file for writing, or use the supplied IO Stream.
    #
    # Parameters:
    #   file_name_or_stream: [String|IO]
    #     The file_name to open if a string, otherwise the stream to use.
    #     The file or stream will be closed on completion, unless `close_stream` is false.
    #
    #   compress: [true|false]
    #     Uses Zlib to compress the data before it is encrypted and
    #     written to the file/stream.
    #     Default: true, unless the file_name extension indicates it is already compressed.
    #     See `ALREADY_COMPRESSED`.
    #
    #   close_stream: [true|false]
    #     Whether to close the stream once the block is done with it, or once what is returned is
    #     closed. Passed on to `.new`. Pass false to leave a stream that belongs to the caller open,
    #     for the caller to close: the encrypted stream is still finished, or abandoned, as
    #     described below, and a `close` on what the block is given, or on what is returned,
    #     finishes it and leaves the stream open too. Only for a stream that was passed in: a file
    #     this method opens is always closed, so a file name raises ArgumentError.
    #     Default: true
    #
    #   Every other keyword argument is passed on to `.new`.
    #
    # Note: Compression occurs before encryption
    #
    # When the block raises, or its thread is killed, the stream is abandoned rather than finished,
    # see `#abandon`, so that what was written before then does not read back as the whole of it. A
    # `break` or `return` out of the block finishes the stream, as the end of the block does. So
    # does the end of a block that only started once its thread was being killed, such as one
    # called from an `ensure`, since the kill does not cut that block short.
    #
    # Without a block, closing what is returned finishes the stream, after a failure too. When
    # compressing that is a Zlib::GzipWriter, which has no `abandon`, so use the block form wherever
    # a failure part way through must not leave a file that reads as complete. Call `close` on it,
    # not `finish`, which leaves the writer beneath it holding the end of the encrypted stream.
    #
    # When the writer cannot be created, for example because `version:` names a cipher that is not
    # configured, a file this method opened is closed again before the exception is raised. It has
    # already been emptied by then, as `File.open` empties any file it opens for writing. A stream
    # that was passed in is left open, since no writer has taken it over from the caller.
    #
    # # Example: Encrypt and write data to a file
    # SymmetricEncryption::Writer.open('test_file.enc') do |file|
    #   file.write "Hello World\n"
    #   file.write 'Keep this secret'
    # end
    #
    # # Example: Compress, Encrypt and write data to a file
    # SymmetricEncryption::Writer.open('encrypted_compressed.enc', compress: true) do |file|
    #   file.write "Hello World\n"
    #   file.write "Compress this\n"
    #   file.write "Keep this safe and secure\n"
    # end
    #
    # # Example: Writing to a CSV file
    #  require 'csv'
    #  SymmetricEncryption::Writer.open('csv.enc') do |file|
    #    # Must supply :row_sep for CSV otherwise it will attempt to read from and then rewind the file
    #    csv = CSV.new(file, row_sep: "\n")
    #    csv << [1,2,3,4,5]
    #  end
    def self.open(file_name_or_stream, compress: nil, close_stream: true, **args, &block)
      verify_close_stream!(file_name_or_stream, close_stream)

      if file_name_or_stream.is_a?(String)
        # Test the extension before the name is replaced by the open file below.
        compress = !file_name_or_stream.match?(ALREADY_COMPRESSED) if compress.nil?
        # Not the block form: once the writer below exists, closing it closes this file too.
        file_name_or_stream = opened = ::File.open(file_name_or_stream, "wb") # rubocop:disable Style/FileOpen
      elsif compress.nil?
        compress = true
      end

      begin
        writer = new(file_name_or_stream, compress: compress, close_stream: close_stream, **args)
      rescue Exception # rubocop:disable Lint/RescueException
        # Whatever was raised, no writer took the file over, so nothing else is left to close it.
        opened&.close
        raise
      end

      file = compress ? GzipWriter.new(writer) : writer
      return file unless block

      yield_stream(file, writer, &block)
    end

    # Write the contents of a string in memory to an encrypted file / stream.
    #
    # Notes:
    # * Do not use this method for writing large files.
    def self.write(file_name_or_stream, data, **args)
      Writer.open(file_name_or_stream, **args) { |f| f.write(data) }
    end

    # Encrypt an entire file.
    #
    # Returns [Integer] the number of unencrypted bytes read from the source. The target file is
    # larger by the header, and by whatever the encryption adds, or smaller when compressed.
    #
    # Params:
    #   source: [String|IO]
    #     Source file_name or IOStream
    #
    #   target: [String|IO]
    #     Target file_name or IOStream
    #
    #   compress: [true|false]
    #     Whether to compress the target file prior to encryption.
    #     Default: true, unless `target` is a file name whose extension indicates that it is
    #     already compressed. See `.open`.
    #
    #   Every other keyword argument, such as `close_stream:`, is passed on to `.open`.
    #
    # Notes:
    # * The file contents are streamed so that the entire file is _not_ loaded into memory.
    def self.encrypt(source:, target:, **args)
      Writer.open(target, **args) { |output_file| IO.copy_stream(source, output_file) }
    end

    # Raises ArgumentError when `close_stream: false` cannot be honoured: for a file name, since
    # `.open` opened that file and nothing else could close it.
    def self.verify_close_stream!(file_name_or_stream, close_stream)
      return if close_stream || !file_name_or_stream.is_a?(String)

      raise(ArgumentError, "close_stream: false only applies to a stream that was passed in. .open always closes " \
                           "a file it opened from a file name.")
    end
    private_class_method :verify_close_stream!

    # Yields `file` to the block given to `.open`, and then finishes the stream, see
    # `.finish_stream`, or abandons it, see `.abandon_stream`. Returns the result of the block.
    #
    # `file` is the writer itself, or the Zlib::GzipWriter wrapped around it. Whether the stream
    # beneath the writer is closed is up to the writer, see the `close_stream` of `.new`.
    def self.yield_stream(file, writer)
      # A kill cuts short only the code that was running when it arrived: a block that starts
      # while its thread is already being killed, from an `ensure` for example, runs to its end.
      aborting = Thread.current.status == "aborting"
      begin
        yield(file)
      rescue Exception # rubocop:disable Lint/RescueException
        # Only an exception, or the kill below, abandons the stream. A `break` or `return` out of
        # the block is the caller finishing early, so the ensure below finishes the stream as usual.
        abandoned = true
        abandon_stream(file, writer)
        raise
      ensure
        unless abandoned
          # Killing a thread raises nothing in it, but runs this ensure while its status is
          # "aborting", on MRI and JRuby alike.
          if !aborting && Thread.current.status == "aborting"
            abandon_stream(file, writer)
          else
            finish_stream(file, writer)
          end
        end
      end
    end
    private_class_method :yield_stream

    # Finishes the stream once the block given to `.open` is done with it, and closes the stream
    # beneath it, unless the writer was given `close_stream: false`. Leaves alone a writer that the
    # block closed itself.
    def self.finish_stream(file, writer)
      # Writes zlib's trailer, and leaves the writer beneath it to be closed below.
      file.finish unless file.equal?(writer) || file.closed?
      # Also when the block finished the Zlib::GzipWriter itself, which leaves the writer beneath it
      # open, holding the final block, or under an authenticated cipher, the last chunk.
      writer.close unless writer.closed?
    end
    private_class_method :finish_stream

    # Abandons the writer, see `#abandon`, once the block given to `.open` has raised, or its thread
    # is being killed. Closes the stream beneath it, unless the writer was given `close_stream: false`.
    #
    # Raises nothing of its own: the exception from the block says what went wrong, and a failure
    # while cleaning up after it, such as a stream that then fails to close, would only hide it.
    #
    # `file` is the writer itself, or the Zlib::GzipWriter wrapped around it. Closing that only frees
    # zlib's memory: the data it still holds back, and its trailer, are refused by the abandoned
    # writer, which raises IOError, and closing the abandoned writer does nothing, so the stream
    # beneath it stays as `#abandon` left it. The writer counts as abandoned even when closing its
    # stream failed, so the GzipWriter is closed either way.
    def self.abandon_stream(file, writer)
      begin
        writer.abandon
      rescue StandardError
        # A stream that failed to close, see above.
      end
      return if file.equal?(writer)

      begin
        file.close
      rescue IOError
        # The refused trailer, see above.
      end
    end
    private_class_method :abandon_stream

    # Encrypt data before writing to the supplied stream.
    #
    # Parameters:
    #   ios: [IO]
    #     The stream to write the encrypted data to.
    #
    #   version: [Integer]
    #     Which configured cipher encrypts the stream, or encrypts its random key when
    #     `random_key` is true. Written into the header, so nothing has to be supplied when
    #     reading the stream back.
    #     Default: the primary cipher.
    #
    #   cipher_name: [String]
    #     Encrypt this stream with a different cipher to the configured one, for example
    #     `aes-256-gcm` for a file when the configured cipher is `aes-256-cbc`. The name is
    #     written into the header. Only permitted when `random_iv` is true, since the iv of the
    #     configured cipher is not necessarily a valid iv for this one. When the configured cipher
    #     is authenticated, only that cipher's own name is permitted, since its data must always be
    #     encrypted with that cipher. See `Cipher#permitted_cipher_name`.
    #     Default: the cipher_name of the cipher named by `version`.
    #
    #   header: [true|false]
    #     Whether to write the header. Forced on when it is needed to read the stream back: when
    #     `random_key`, `random_iv` or `compress` is true, or with an authenticated cipher.
    #     Default: true
    #
    #   random_key: [true|false]
    #     Generate a key for this stream alone, and write it into the header encrypted with the
    #     cipher named by `version`. Requires `random_iv`.
    #     Mandatory for an authenticated cipher, since part of the nonce of each chunk is derived
    #     from its position, and streams sharing a key would repeat nonces.
    #     Default: true
    #
    #   random_iv: [true|false]
    #     Generate an iv for this stream alone and write it into the header.
    #     Mandatory for an authenticated cipher, which must never re-use an iv.
    #     Default: true
    #
    #   compress: [true|false]
    #     Recorded in the header, so that `Reader.open` decompresses the stream. The compression
    #     itself is applied by `.open`, which wraps this writer in a Zlib::GzipWriter.
    #     Default: false
    #
    #   chunk_size: [Integer]
    #     The number of plain text bytes in each chunk of a chunked stream, see
    #     `SymmetricEncryption::ChunkedStream`. Only an authenticated cipher writes chunks, so any
    #     other cipher ignores it. Every cipher refuses a size that a header cannot record, see
    #     `Header.verify_chunk_size!`, so that a size that cannot be used fails now rather than
    #     once the cipher is changed to an authenticated one.
    #     Default: nil : Header::DEFAULT_CHUNK_SIZE
    #
    #   close_stream: [true|false]
    #     Whether `#close` and `#abandon` close `ios` when not told otherwise. Pass false for a
    #     stream that belongs to the caller, so that a `close` from code that knows this writer only
    #     as a stream, such as the Zlib::GzipWriter that `.open` wraps around it, finishes the
    #     encrypted stream and leaves `ios` open. `close(true)` still closes it.
    #     Default: true
    #
    # Marginally over the complexity limit: the branches validate the combinations of
    # random_key, random_iv and cipher_name against each other before any data is written.
    # rubocop:disable Metrics/CyclomaticComplexity
    def initialize(ios, version: nil, cipher_name: nil, header: true, random_key: true, random_iv: true,
                   compress: false, chunk_size: nil, close_stream: true)
      # rubocop:enable Metrics/CyclomaticComplexity
      # Compress is only used at this point for setting the flag in the header
      @ios          = ios
      @close_stream = close_stream
      raise(ArgumentError, "When :random_key is true, :random_iv must also be true") if random_key && !random_iv
      if cipher_name && !random_key && !random_iv
        raise(ArgumentError, "Cannot supply a :cipher_name unless both :random_key and :random_iv are true")
      end

      # Checked now, whatever the cipher. An authenticated cipher only makes the header that records
      # it once the data outgrows the first chunk, by which time the caller has handed over data
      # that cannot be written as asked. Any other cipher would otherwise accept the size until the
      # day it is replaced by an authenticated one.
      Header.verify_chunk_size!(chunk_size) unless chunk_size.nil?

      # Cipher to encrypt the random_key, or the entire file.
      # Raises SymmetricEncryption::UnknownVersionError when there is no cipher with this version.
      cipher = SymmetricEncryption.cipher(version)

      @size          = 0
      @closed        = false
      # Raises ArgumentError for a cipher name that data under this version may not be encrypted with.
      cipher.permitted_cipher_name(cipher_name)
      @authenticated = ::OpenSSL::Cipher.new(cipher_name || cipher.cipher_name).authenticated?
      if @authenticated
        initialize_authenticated(
          cipher, cipher_name: cipher_name, compress: compress, random_key: random_key,
                  random_iv: random_iv, chunk_size: chunk_size
        )
        return
      end

      # Force header if compressed or using random iv, key
      if (header == true) || compress || random_key || random_iv
        header = Header.new(version: cipher.version, compress: compress, cipher_name: cipher_name)
      end

      @stream_cipher = ::OpenSSL::Cipher.new(cipher_name || cipher.cipher_name)
      @stream_cipher.encrypt

      if random_key
        header.key = @stream_cipher.key = @stream_cipher.random_key
      else
        @stream_cipher.key = cipher.send(:key)
      end

      if random_iv
        header.iv = @stream_cipher.iv = @stream_cipher.random_iv
      elsif cipher.iv
        @stream_cipher.iv = cipher.iv
      end

      @ios.write(header.to_s) if header
    end

    # Close the IO Stream.
    #
    # Notes:
    # * Flushes any unwritten data.
    # * Once an EncryptionWriter has been closed a new instance must be
    #   created before writing again.
    # * Closes the passed in io stream or file, unless `close_child_stream` is false. It defaults to
    #   the `close_stream` given to `.new`, true unless told otherwise.
    # * `close` must be called _before_ the supplied stream is closed.
    #
    # It is recommended to call SymmetricEncryption::Writer.open with a block rather than
    # creating an instance of SymmetricEncryption::Writer directly, to ensure that the encrypted
    # stream is closed before the stream itself is closed.
    #
    # After a failure part way through, call `abandon` instead.
    #
    # Positional to match IO#close. Changing it to a keyword would break existing callers.
    def close(close_child_stream = @close_stream)
      return if closed?

      if @authenticated
        close_authenticated
      elsif size.positive?
        final = @stream_cipher.final
        @ios.write(final) unless final.empty?
      end
      @ios.close if close_child_stream
      @closed = true
    end

    # Stop writing without finishing the stream, and close the stream it was writing to, unless
    # `close_stream` is false, which leaves a stream that belongs to the caller open. It defaults to
    # the `close_stream` given to `.new`, true unless told otherwise.
    #
    # Use this instead of `close` when something has gone wrong part way through. `close` finishes
    # the stream, and under an authenticated cipher, such as `aes-256-gcm`, finishing it is what
    # marks the data as complete: whatever part of it had been written would then read back as the
    # whole of it.
    #
    # Nothing more is written, and data still held back for a chunk or a cipher block is dropped:
    # * A chunked stream is left without its last chunk, so reading it fails as truncated.
    # * Data that fitted in a single chunk is not written at all, since its header and auth tag are
    #   only written once the stream is finished. A file is left empty.
    # * An unauthenticated cipher, such as `aes-256-cbc`, has no way to record that its stream ended
    #   early. The stream is only left without its final block, so reading it back either fails, or
    #   returns less than was written.
    #
    # `.open` calls this when its block raises, or its thread is killed. Writing afterwards raises
    # IOError, as after `close`.
    #
    # A keyword, unlike the positional flag of `close`, which matches IO#close.
    def abandon(close_stream: @close_stream)
      return if closed?

      # Before closing the stream, so that the writer counts as closed even when that raises.
      @closed = true
      @ios.close if close_stream
    end

    # Write to the IO Stream as encrypted data.
    #
    # Takes several objects, as IO#write does, and writes each in turn, converted with `to_s`. As for
    # a single object, nil and false write nothing.
    #
    # Returns [Integer] the number of bytes written, or nil for a single nil, which writes nothing.
    # Raises IOError once the writer is closed, as IO#write does.
    def write(*objects)
      return write_object(objects.first) if objects.size == 1

      raise(IOError, "closed stream") if closed?

      objects.sum { |object| write_object(object).to_i }
    end

    # Write to the IO Stream as encrypted data.
    #
    # Returns [SymmetricEncryption::Writer] self
    #
    # Example:
    #   file << "Hello.\n" << 'This is Jack'
    def <<(data)
      write(data)
      self
    end

    # Writes one object, see `#write`.
    if defined?(JRuby)
      def write_object(data)
        raise(IOError, "closed stream") if closed?
        return unless data
        return authenticated_write(data) if @authenticated

        bytes = data.to_s
        # JRuby's OpenSSL refuses to be given nothing to encrypt.
        return 0 if bytes.empty?

        @size += bytes.bytesize
        partial = @stream_cipher.update(bytes)
        @ios.write(partial) unless partial.empty?
        bytes.bytesize
      end
    else
      def write_object(data)
        raise(IOError, "closed stream") if closed?
        return unless data
        return authenticated_write(data) if @authenticated

        bytes = data.to_s
        @size += bytes.bytesize
        partial = @stream_cipher.update(bytes, @cipher_buffer ||= "".b)
        @ios.write(partial) unless partial.empty?
        bytes.bytesize
      end
    end
    private :write_object

    # Flush the output stream.
    # Does not flush internal buffers since encryption requires all data to
    # be written following the encryption block size.
    #  Needed by XLS gem.
    #
    # Returns [SymmetricEncryption::Writer] self, as IO#flush returns the IO, never the stream beneath
    # it, which anything written to would reach unencrypted. Skips a stream beneath it that has no
    # `#flush`, such as one that writes a zip file.
    def flush
      tap { @ios.flush if @ios.respond_to?(:flush) }
    end

    # Returns [true|false] whether this stream is closed.
    def closed?
      @closed || (@ios.respond_to?(:closed?) && @ios.closed?)
    end

    # Returns [Integer] the number of unencrypted and uncompressed bytes
    # written to the file so far.
    attr_reader :size

    # Returns [String] a description of this writer that leaves out the data it holds until it has
    # been encrypted, and the key that encrypts the stream.
    def inspect
      "#<#{self.class}:0x#{__id__.to_s(16)} @size=#{size.inspect} @closed=#{closed?}>"
    end

    private

    # Prepares to write with an authenticated cipher, such as `aes-256-gcm`.
    #
    # Nothing is written yet, not even the header. Where the auth tag goes depends on how much
    # data there turns out to be, and that is not known until either the stream ends or it
    # overflows the first chunk:
    #
    # * Up to one chunk of data is written as a single encrypted value, with its auth tag in the
    #   header, exactly as `Cipher#encrypt` writes one. No chunk overhead at all.
    # * More than that is written as a chunked stream, and the header says so. See
    #   `SymmetricEncryption::ChunkedStream`.
    def initialize_authenticated(cipher, cipher_name:, compress:, random_key:, random_iv:, chunk_size:)
      unless random_key && random_iv
        raise(
          ArgumentError,
          "An authenticated cipher needs a new key and iv for every stream, so neither :random_key nor :random_iv " \
          "can be false. Only part of the nonce of each chunk is random, see SymmetricEncryption::ChunkedStream, " \
          "so streams sharing one key would soon repeat one, and a repeated nonce exposes the data and makes the " \
          "auth tag forgeable."
        )
      end

      @cipher = cipher
      @stream_cipher_name = cipher_name || cipher.cipher_name
      @compress          = compress
      # Already verified by `initialize` when it was supplied.
      @chunk_size        = chunk_size || Header::DEFAULT_CHUNK_SIZE
      @stream_key        = ::OpenSSL::Cipher.new(@stream_cipher_name).random_key
      @buffer            = "".b
      @chunk_number      = 0
      @chunked_stream    = nil
    end

    # Buffers the data, and starts a chunked stream once there is more of it than one chunk holds.
    def authenticated_write(data)
      bytes = data.to_s
      @size += bytes.bytesize
      @buffer << bytes.b

      # Only once there is more than a chunk of data is it known that the chunk being written is
      # not the last one, which is part of what each chunk is authenticated against.
      write_chunk(last: false) while @buffer.bytesize > @chunk_size

      bytes.bytesize
    end

    # Writes out whatever is left, in whichever of the two formats fits.
    def close_authenticated
      return close_unchunked if @chunked_stream.nil?

      write_chunk(last: true)
    end

    # Writes the stream as a single encrypted value with its auth tag in the header, for data that
    # fits in one chunk.
    def close_unchunked
      header = Header.new(
        version:       @cipher.version,
        compress:      @compress,
        cipher_name:   @stream_cipher_name == @cipher.cipher_name ? nil : @stream_cipher_name,
        key:           @stream_key,
        authenticated: true
      )

      openssl_cipher = ::OpenSSL::Cipher.new(@stream_cipher_name)
      openssl_cipher.encrypt
      openssl_cipher.key = @stream_key
      header.iv          = openssl_cipher.iv = openssl_cipher.random_iv
      # `auth_data` is memoized for an authenticated header, so these are the same bytes that
      # `to_s` writes out below, including the encrypted key.
      openssl_cipher.auth_data = header.auth_data

      # Nothing to encrypt for an empty stream, which JRuby's OpenSSL refuses to be given, unlike
      # MRI's. `final` still produces the auth tag, which covers the header.
      encrypted = @buffer.empty? ? "".b : openssl_cipher.update(@buffer)
      encrypted << openssl_cipher.final
      header.auth_tag = openssl_cipher.auth_tag(Header::AUTH_TAG_SIZE)

      @ios.write(header.to_s)
      @ios.write(encrypted) unless encrypted.empty?
    end

    # Writes one chunk, starting the chunked stream if this is the first.
    def write_chunk(last:)
      start_chunked_stream if @chunked_stream.nil?

      data = last ? @buffer : @buffer.byteslice(0, @chunk_size)
      @ios.write(@chunked_stream.encrypt(@chunk_number, data, last: last))
      @chunk_number += 1
      @buffer = last ? "".b : @buffer.byteslice(@chunk_size..) || "".b
    end

    # Writes the header of a chunked stream, and prepares to encrypt its chunks.
    def start_chunked_stream
      nonce_prefix = ChunkedStream.generate_nonce_prefix
      header       = Header.new(
        version:     @cipher.version,
        compress:    @compress,
        cipher_name: @stream_cipher_name == @cipher.cipher_name ? nil : @stream_cipher_name,
        key:         @stream_key,
        iv:          nonce_prefix,
        chunk_size:  @chunk_size
      )

      # Serialized exactly once. A header holding a key is not deterministic, the key is encrypted
      # again with a new random iv on every call, and every chunk is authenticated against the
      # bytes that were actually written.
      header_bytes = header.to_s
      @ios.write(header_bytes)

      @chunked_stream = ChunkedStream.new(
        cipher_name:  @stream_cipher_name,
        key:          @stream_key,
        nonce_prefix: nonce_prefix,
        header_bytes: header_bytes,
        chunk_size:   @chunk_size
      )
    end
  end
end
