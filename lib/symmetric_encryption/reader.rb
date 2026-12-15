require "openssl"

module SymmetricEncryption
  # Read from encrypted files and other IO streams
  #
  # Features:
  # * Decryption on the fly whilst reading files
  # * Large file support by only buffering small amounts of data in memory
  class Reader
    # Open a file for reading, or use the supplied IO Stream
    #
    # Parameters:
    #   file_name_or_stream:
    #     The file_name to open if a string, otherwise the stream to use
    #     The file or stream will be closed on completion, use .initialize to
    #     avoid having the stream closed automatically
    #
    #   buffer_size:
    #     Amount of data to read at a time.
    #     Minimum Value 128
    #     Default: 16384
    #
    #   version:
    #     Which cipher version decrypts the stream, for a stream that has no header.
    #     Ignored when the stream has a header, which names its own version.
    #     Default: the primary cipher.
    #
    # Notes:
    # * Decryption occurs before decompression.
    # * A compressed stream is decompressed automatically. `.open` says so in its header, so
    #   nothing has to be supplied here.
    #
    # # Example: Read and decrypt a line at a time from a file
    # SymmetricEncryption::Reader.open('test_file') do |file|
    #   file.each_line {|line| p line }
    # end
    #
    # # Example: Read and decrypt entire file in memory
    # # Not recommended for large files
    # SymmetricEncryption::Reader.open('test_file') {|f| f.read }
    #
    # # Example: Reading a limited number of bytes at a time from the file
    # SymmetricEncryption::Reader.open('test_file') do |file|
    #   file.read(1)
    #   file.read(5)
    #   file.read
    # end
    #
    # # Example: Read and decrypt 5 bytes at a time until the end of file is reached
    # SymmetricEncryption::Reader.open('test_file') do |file|
    #   while !file.eof? do
    #     file.read(5)
    #   end
    # end
    #
    # # Example: Read, decrypt and decompress data in a file
    # # The stream says in its header that it is compressed, so nothing has to be supplied here.
    # SymmetricEncryption::Reader.open('encrypted_compressed.enc') do |file|
    #   file.each_line {|line| p line }
    # end
    #
    # # Example: Reading from a CSV file
    #
    # require 'csv'
    # begin
    #   csv = CSV.new(SymmetricEncryption::Reader.open('csv_encrypted'))
    #   csv.each {|row| p row}
    # ensure
    #   csv.close if csv
    # end
    #
    # When the stream cannot be opened, for example because its header names a key that is not
    # configured, a file this method opened is closed again before the exception is raised. A
    # stream that was passed in is left open, since it was never handed back to the caller or to
    # the block.
    def self.open(file_name_or_stream, buffer_size: 16_384, **args, &block)
      if file_name_or_stream.is_a?(String)
        # Not the block form: once the reader below exists, closing it closes this file too.
        opened = ::File.open(file_name_or_stream, "rb") # rubocop:disable Style/FileOpen
      end

      begin
        reader = new(opened || file_name_or_stream, buffer_size: buffer_size, **args)
        # Reads the gzip header, which is where a damaged compressed stream is usually noticed.
        file   = !reader.eof? && reader.compressed? ? DecryptionError.translate { Zlib::GzipReader.new(reader) } : reader
      rescue Exception # rubocop:disable Lint/RescueException
        # Whatever was raised, the reader was never handed out, so nothing else is left to close the file.
        opened&.close
        raise
      end
      return file unless block

      begin
        block.call(file)
      ensure
        begin
          # Under MRI, closing a compressed stream whose reads used up its data, without going past
          # the end, checks its CRC, and raises before closing the reader, which is closed here.
          DecryptionError.translate { file.close } unless file.closed?
        ensure
          reader.close
        end
      end
    end

    # Read the entire contents of a file or stream into memory.
    #
    # Notes:
    # * Do not use this method for reading large files.
    #
    # Raises SymmetricEncryption::DecryptionError for a compressed stream that cannot be
    # decompressed, as for one that cannot be decrypted. `.open` raises it only from opening and
    # closing the stream, since the reads in between are the caller's.
    def self.read(file_name_or_stream, **args)
      Reader.open(file_name_or_stream, **args) { |file| DecryptionError.translate { file.read } }
    end

    # Decrypt an entire file.
    #
    # Returns [Integer] the number of unencrypted bytes written to the target file.
    #
    # Params:
    #   source: [String|IO]
    #     Source file_name or IOStream
    #
    #   target: [String|IO]
    #     Target file_name or IOStream
    #
    # Notes:
    # * The file contents are streamed so that the entire file is _not_ loaded into memory.
    #
    # Raises SymmetricEncryption::DecryptionError for a compressed stream that cannot be
    # decompressed, as for one that cannot be decrypted.
    def self.decrypt(source:, target:, **args)
      Reader.open(source, **args) { |input_file| IO.copy_stream(CopySource.new(input_file), target) }
    end

    # The decrypted stream as `.decrypt` hands it to IO.copy_stream, raising
    # SymmetricEncryption::DecryptionError in place of the Zlib::Error of a compressed stream that
    # cannot be decompressed.
    class CopySource
      def initialize(file)
        @file = file
      end

      # IO.copy_stream reads into `outbuf`, which JRuby's Zlib::GzipReader#read does not accept.
      def read(length = nil, outbuf = nil)
        data = DecryptionError.translate { @file.read(length) }
        return data if data.nil? || outbuf.nil?

        outbuf.replace(data)
      end
    end
    private_constant :CopySource

    # Returns [true|false] whether the file or stream contains any data
    # excluding the header should it have one
    def self.empty?(file_name_or_stream)
      Reader.open(file_name_or_stream, &:eof?)
    end

    # Returns [true|false] whether the file starts with the encryption header.
    #
    # Reads only the start of the file and decrypts nothing, so that it answers for any file: one
    # that is not encrypted while the default cipher is an authenticated one, which cannot read a
    # stream without a header, and an encrypted one whose key is not configured here.
    def self.header_present?(file_name)
      ::File.open(file_name, "rb") { |file| Header.present?(file.read(Header::MAGIC_HEADER_SIZE)) }
    end

    # After opening a file Returns [true|false] whether the file being
    # read has an encryption header
    def header_present?
      @header_present
    end

    # Decrypt data before reading from the supplied stream
    def initialize(ios, buffer_size: 4096, version: nil)
      @ios            = ios
      @buffer_size    = buffer_size
      @version        = version
      @header_present = false
      @closed         = false
      @read_buffer    = "".b

      raise(ArgumentError, "Buffer size cannot be smaller than 128") unless @buffer_size >= 128

      read_header
    end

    # Returns whether the stream being read is compressed
    #
    # Should be called before any reads are performed to determine if the file or
    # stream is compressed.
    #
    # Returns true when the header is present in the stream and it is compressed
    # Returns false when the header is present in the stream and it is not compressed
    # Returns nil when the header is not present in the stream
    #
    # Note: An instance created with `.new` does not decompress the data automatically.
    #       Use `SymmetricEncryption::Reader.open`, which wraps the reader in a Zlib::GzipReader
    #       when the header says the stream is compressed.
    def compressed?
      @compressed
    end

    # Returns the Cipher encryption version used to encrypt this file
    # Returns nil when the header was not present in the stream and no :version
    #         option was supplied
    #
    # Note: When no header is present, the version is set to the one supplied
    #       in the options
    attr_reader :version

    # Close the IO Stream
    #
    # Note: Also closes the passed in io stream or file, unless `close_child_stream` is false.
    #
    # It is recommended to call SymmetricEncryption::Reader.open with a block rather than
    # creating an instance of SymmetricEncryption::Reader directly, to ensure that the encrypted
    # stream is closed before the stream itself is closed.
    # Positional to match IO#close. Changing it to a keyword would break existing callers.
    def close(close_child_stream = true) # rubocop:disable Style/OptionalBooleanParameter
      return if closed?

      @ios.close if close_child_stream
      @closed = true
    end

    # Returns [true|false] whether this stream is closed.
    #
    # Note: Must be public. `.open` asks it, or the Zlib::GzipReader wrapped around it, whether
    #       the block has already closed the stream before closing it.
    def closed?
      @closed || (@ios.respond_to?(:closed?) && @ios.closed?)
    end

    # Returns [String] a description of this reader that leaves out the data it has decrypted but
    # not yet handed out, and the key that decrypts the stream.
    def inspect
      "#<#{self.class}:0x#{__id__.to_s(16)} @version=#{version.inspect} @pos=#{pos.inspect} @closed=#{closed?}>"
    end

    # Flush the read stream
    #  Needed by XLS gem
    #
    # Returns [SymmetricEncryption::Reader] self, as IO#flush returns the IO, never the stream beneath
    # it, which would read the encrypted data, and move it on without this reader knowing. Skips a
    # stream beneath it that has no `#flush`.
    def flush
      tap { @ios.flush if @ios.respond_to?(:flush) }
    end

    # Returns [Integer] the size of the underlying encrypted stream, header included.
    # This is not the number of decrypted bytes it yields.
    #  Needed by XLS gem
    def size
      @ios.size
    end

    # Read from the stream and return the decrypted data
    # See IO#read
    #
    # Reads at most length bytes from the I/O stream, or to the end of file if
    # length is omitted or is nil. length must be a non-negative integer or nil.
    #
    # At end of file, it returns nil if no more data is available, or the last
    # remaining bytes
    def read(length = nil, outbuf = nil)
      data             = outbuf.nil? ? +"" : outbuf.clear
      remaining_length = length

      until remaining_length&.zero? || eof?
        read_block(remaining_length) if @read_buffer.empty?

        if remaining_length && remaining_length < @read_buffer.length
          data << @read_buffer.slice!(0, remaining_length)
        else
          data << @read_buffer
          @read_buffer.clear
        end

        remaining_length = length - data.length if length
      end

      @pos += data.length
      data unless data.empty? && length&.positive?
    end

    # Reads a single decrypted line from the file up to and including the optional sep_string.
    # Raises EOFError on eof
    # The stream must be opened for reading or an IOError will be raised.
    def readline(sep_string = "\n")
      gets(sep_string) || raise(EOFError, "End of file reached when trying to read a line")
    end

    # Reads a single decrypted line from the file up to and including sep_string.
    # A sep_string of nil reads the entire contents of the file, up to `length` if supplied.
    # Returns nil on eof
    # The stream must be opened for reading or an IOError will be raised.
    #
    # Note: Unlike IO#gets, sep_string is required. `#each_line` supplies the usual default.
    def gets(sep_string, length = nil)
      return read(length) if sep_string.nil?

      # Read more data until we get the sep_string
      while (index = @read_buffer.index(sep_string)).nil? && more_to_decrypt?
        break if length && @read_buffer.length >= length

        read_block
      end
      index ||= -1
      data = @read_buffer.slice!(0..index)
      @pos += data.length
      return nil if data.empty? && eof?

      data
    end

    # ios.each(sep_string="\n") {|line| block } => ios
    # ios.each_line(sep_string="\n") {|line| block } => ios
    # Executes the block for every line in ios, where lines are separated by sep_string.
    # ios must be opened for reading or an IOError will be raised.
    def each_line(sep_string = "\n")
      yield gets(sep_string) until eof?
      self
    end

    alias each each_line

    # Returns whether the end of file has been reached for this stream
    #
    # A chunked stream reads ahead, so it can still hold a chunk that has not been decrypted yet
    # once the underlying stream has been read to its end, and it has not ended until the chunk
    # encrypted as the last one has been verified. That is checked last, behind `@ios.eof?`, so
    # that reading an unauthenticated stream never evaluates it.
    def eof?
      @read_buffer.empty? && @ios.eof? && (@chunk_buffer.nil? || @chunk_buffer.ended?)
    end

    # Return the number of bytes read so far from the input stream
    attr_reader :pos

    # Rewind back to the beginning of the file
    def rewind
      @read_buffer.clear
      @ios.rewind
      read_header
    end

    # Seeks to a given offset (Integer) in the stream according to the value of whence:
    #  IO::SEEK_CUR  | Seeks to _amount_ plus current position
    #  --------------+----------------------------------------------------
    #  IO::SEEK_END  | Seeks to _amount_ plus end of stream (you probably
    #                | want a negative value for _amount_)
    #  --------------+----------------------------------------------------
    #  IO::SEEK_SET  | Seeks to the absolute location given by _amount_
    #
    # A stream encrypted with an authenticated cipher, such as `aes-256-gcm`, is written as
    # chunks that are each encrypted on their own, so seeking within one decrypts only the chunk
    # that was asked for, however far into the stream it is.
    #
    # Every other stream is a single cipher text that can only be decrypted from its beginning,
    # so seeking backwards re-reads the stream up to the point asked for, and IO::SEEK_END reads
    # the whole stream to find out how long it is and then re-reads up to the point asked for.
    def seek(amount, whence = IO::SEEK_SET)
      case whence
      when IO::SEEK_SET
        seek_to(amount)
      when IO::SEEK_CUR
        amount.negative? ? seek_to(@pos + amount) : skip(amount)
      when IO::SEEK_END
        seek_to(stream_size + amount)
      else
        raise(ArgumentError, "unknown whence:#{whence} supplied to seek()")
      end
      0
    end

    private

    # Positions the stream at an absolute offset from its beginning.
    def seek_to(offset)
      offset = 0 if offset.negative?
      unless random_access?
        rewind
        return skip(offset)
      end

      # Moves the chunk buffer first, which raises when the stream's last chunk fails its check,
      # so that a seek to or past the end of a stream cut short leaves what has already been
      # decrypted in place. A seek part way into a chunk that fails its own check raises from
      # `read_block` after the chunk buffer has moved, with `pos` unchanged: reading on then
      # fails again on that chunk, rather than going on from `pos`.
      within = @chunk_buffer.seek(offset)
      @read_buffer.clear
      # A chunk is the smallest amount that can be decrypted, so landing part way into one means
      # decrypting it and dropping the bytes before the offset.
      unless within.zero?
        read_block
        @read_buffer.slice!(0, within)
      end
      @pos = offset
    end

    # Moves forward by reading and discarding, the only way to move through a stream that has to
    # be decrypted in order.
    def skip(length)
      read(length) if length.positive?
    end

    # Returns [Integer] the number of unencrypted bytes in the stream.
    #
    # A chunked stream knows this from the size of the encrypted stream. Any other stream has to
    # be decrypted in full to find out, and is left at its end for the caller to rewind.
    def stream_size
      return @chunk_buffer.plain_text_size if random_access?

      rewind
      size = 0
      until eof?
        read_block
        size += @read_buffer.size
        @read_buffer.clear
      end
      size
    end

    # Returns [true|false] whether the stream can be positioned without decrypting everything up
    # to that point. See `#seek`.
    def random_access?
      !@chunk_buffer.nil? && @chunk_buffer.seekable?
    end

    # Returns [true|false] whether there is more encrypted data still to be decrypted.
    #
    # Not the same as `!eof?`, which is also false while the read buffer still holds decrypted
    # data. A chunked stream reads ahead, so the underlying stream reaches its end while a chunk
    # that has not been decrypted yet is still held, and a chunked stream cut short has more to
    # decrypt until reading on reports it.
    def more_to_decrypt?
      !@ios.eof? || !(@chunk_buffer.nil? || @chunk_buffer.ended?)
    end

    # Read the header from the file if present
    def read_header
      @pos          = 0
      @chunk_buffer = nil

      # Read first block and check for the header
      buf = @ios.read(@buffer_size, @output_buffer ||= "".b)

      # Use cipher specified in header, or global cipher if it has no header
      iv, key, cipher_name, cipher = nil
      header                       = Header.new
      if header.parse!(buf)
        @header_present = true
        @compressed     = header.compressed?
        @version        = header.version
        cipher          = header.cipher
        # The cipher that the version selects decides whether a cipher named in the header may be
        # used, so that a rewritten header cannot switch off the auth tag check.
        cipher_name     = cipher.data_cipher_name(header)
        key             = header.key
        iv              = header.iv
      else
        @header_present = false
        @compressed     = nil
        cipher          = SymmetricEncryption.cipher(@version)
        cipher_name     = cipher.cipher_name
      end

      @stream_cipher = ::OpenSSL::Cipher.new(cipher_name)
      # Everything handed to OpenSSL from here on came from the stream, including the key and the
      # iv when its header holds them.
      SymmetricEncryption::DecryptionError.translate do
        next read_authenticated_header(header, cipher, cipher_name, key, buf) if @stream_cipher.authenticated?

        @stream_cipher.decrypt
        @stream_cipher.key = key || cipher.send(:key)
        @stream_cipher.iv  = iv || cipher.iv
        decrypt(buf)
      end
    end

    # Prepares to read a stream that was encrypted with an authenticated cipher, in whichever of
    # the two forms `Writer` chose for it. See `Writer#initialize_authenticated`.
    def read_authenticated_header(header, cipher, cipher_name, key, buf)
      unless header.authenticated? || header.chunked?
        raise(DecryptionError, "Cipher #{cipher_name.inspect} is an authenticated cipher, but the stream has no auth " \
                               "tag. It is empty, not encrypted or changed, or an unauthenticated cipher wrote it " \
                               "without a header, and `version:` has to name it.")
      end

      return read_single_authenticated(header, cipher_name, key, cipher, buf) unless header.chunked?

      stream = ChunkedStream.new(
        cipher_name:  cipher_name,
        key:          key || cipher.send(:key),
        # The header of a chunked stream holds the prefix that every chunk's nonce is derived
        # from, rather than an iv used directly.
        nonce_prefix: header.iv,
        header_bytes: header.header_bytes,
        chunk_size:   header.chunk_size
      )
      @chunk_buffer = ChunkedStream::Buffer.new(stream, @ios, buffer_size: @buffer_size) << buf
      read_block
    end

    # Reads a stream small enough that `Writer` put its auth tag in the header rather than
    # chunking it. The whole stream has to be held before any of it can be verified, which is
    # exactly why anything larger is chunked, so the size is capped.
    def read_single_authenticated(header, cipher_name, key, cipher, buf)
      encrypted = "".b << buf.to_s
      limit = 2**Header::MAX_CHUNK_SIZE_EXPONENT
      encrypted << @ios.read(@buffer_size, @output_buffer ||= "".b).to_s while encrypted.bytesize <= limit && !@ios.eof?

      if encrypted.bytesize > limit
        raise(DecryptionError, "This stream holds its auth tag in its header, so all of it has to be read before any " \
                               "of it can be verified, and it is larger than the #{limit} byte limit for that. A " \
                               "stream this size is written as a chunked stream, which is verified as it is read.")
      end

      openssl_cipher = ::OpenSSL::Cipher.new(cipher_name)
      openssl_cipher.decrypt
      openssl_cipher.key = key || cipher.send(:key)
      openssl_cipher.iv  = header.iv
      openssl_cipher.auth_tag  = header.auth_tag
      openssl_cipher.auth_data = header.auth_data

      # Held back until the auth tag has been verified by `final`, so that a caller who rescues the
      # error and reads on is never handed data that failed its check.
      decrypted = encrypted.empty? ? "".b : openssl_cipher.update(encrypted)
      decrypted << openssl_cipher.final
      @read_buffer << decrypted
    end

    # Read a block of data and append the decrypted data in the read buffer
    def read_block(length = nil)
      if @chunk_buffer
        chunk = @chunk_buffer.next_chunk
        @read_buffer << chunk if chunk
        return
      end

      buf = @ios.read(length || @buffer_size, @output_buffer ||= "".b)
      SymmetricEncryption::DecryptionError.translate { decrypt(buf) }
    end

    # Decrypts the given chunk of data and returns the result
    if defined?(JRuby)
      def decrypt(buf)
        return if buf.nil? || buf.empty?

        @read_buffer << @stream_cipher.update(buf)
        @read_buffer << @stream_cipher.final if @ios.eof?
      end
    else
      def decrypt(buf)
        return if buf.nil? || buf.empty?

        @read_buffer << @stream_cipher.update(buf, @cipher_buffer ||= "".b)
        @read_buffer << @stream_cipher.final if @ios.eof?
      end
    end
  end
end
