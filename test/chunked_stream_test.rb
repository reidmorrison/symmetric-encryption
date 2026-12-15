require_relative "test_helper"
require "delegate"
require "securerandom"

# Counts the encrypted bytes read out of a stream, so that seeking can be shown to read the chunk
# that was asked for rather than everything before it.
class CountingIO < SimpleDelegator
  attr_reader :bytes_read

  def initialize(ios)
    super
    @bytes_read = 0
  end

  def read(*)
    result = __getobj__.read(*)
    @bytes_read += result.bytesize if result
    result
  end
end

# Like a File, but without `pos`.
class PositionlessIO < SimpleDelegator
  def respond_to_missing?(name, include_private = false)
    name != :pos && super
  end

  def method_missing(name, ...)
    raise(NoMethodError, "undefined method '#{name}' for #{self.class}") if name == :pos

    super
  end
end

# A stream encrypted with an authenticated cipher is split into chunks, each with its own auth
# tag, so that it can be verified as it is read rather than only once all of it has been read.
class ChunkedStreamTest < Minitest::Test
  describe SymmetricEncryption::ChunkedStream do
    # Small, so that the tests cross chunk boundaries without moving megabytes around.
    let :the_chunk_size do
      1024
    end

    let :the_cipher do
      SymmetricEncryption::Cipher.new(
        key: "12345678901234567890123456789012", cipher_name: "aes-256-gcm", version: 3
      )
    end

    let :the_file_name do
      "._chunked_test"
    end

    # More than one chunk, so that the stream is chunked rather than written as a single value.
    let :the_data do
      OpenSSL::Random.random_bytes((the_chunk_size * 3) + 500)
    end

    before do
      @original_cipher            = SymmetricEncryption.cipher
      @original_secondary_ciphers = SymmetricEncryption.secondary_ciphers
      SymmetricEncryption.cipher            = the_cipher
      SymmetricEncryption.secondary_ciphers = []
    end

    after do
      SymmetricEncryption.cipher            = @original_cipher
      SymmetricEncryption.secondary_ciphers = @original_secondary_ciphers
      FileUtils.rm_f(the_file_name)
    end

    def write(data, **args)
      SymmetricEncryption::Writer.open(the_file_name, compress: false, chunk_size: 1024, **args) do |file|
        file.write(data)
      end
    end

    def parsed_header
      header = SymmetricEncryption::Header.new
      header.parse(File.binread(the_file_name))
      header
    end

    describe "choosing a format" do
      # Everything up to one chunk is written as a single encrypted value with its auth tag in
      # the header, which costs nothing per chunk.
      [0, 1, 1023, 1024].each do |size|
        it "puts the auth tag in the header for #{size} bytes" do
          write("a" * size)

          refute_predicate parsed_header, :chunked?
          assert_predicate parsed_header, :authenticated?
        end
      end

      [1025, 2048, 5000].each do |size|
        it "chunks #{size} bytes" do
          write("a" * size)

          assert_predicate parsed_header, :chunked?
          refute_predicate parsed_header, :authenticated?
          assert_equal 1024, parsed_header.chunk_size
        end
      end
    end

    describe "round trip" do
      [0, 1, 1023, 1024, 1025, 2048, 2049, 5127].each do |size|
        it "reads back #{size} bytes" do
          data = size.zero? ? "" : OpenSSL::Random.random_bytes(size)
          write(data)

          assert_equal data, SymmetricEncryption::Reader.open(the_file_name, &:read).to_s
        end
      end

      it "round trips compressed data" do
        text = "The quick brown fox. " * 5000
        SymmetricEncryption::Writer.open(the_file_name, compress: true, chunk_size: 1024) do |file|
          file.write(text)
        end

        assert_equal text, SymmetricEncryption::Reader.open(the_file_name, &:read)
      end

      it "round trips data written in many small pieces" do
        pieces = Array.new(500) { |i| "piece #{i}," }
        SymmetricEncryption::Writer.open(the_file_name, chunk_size: 1024) do |file|
          pieces.each { |piece| file.write(piece) }
        end

        assert_equal pieces.join, SymmetricEncryption::Reader.open(the_file_name, &:read)
      end
    end

    # A chunk is held in memory and handed out in pieces, so that the caller can ask for whatever
    # number of bytes it likes without the chunk being decrypted more than once.
    describe "reading part of a chunk" do
      [1, 7, 100, 1024, 2048].each do |length|
        it "reads #{length} bytes at a time" do
          write(the_data)

          buffer = "".b
          SymmetricEncryption::Reader.open(the_file_name) do |file|
            buffer << file.read(length) until file.eof?
          end

          assert_equal the_data, buffer
        end
      end

      it "reads lines that span chunks" do
        lines = Array.new(2000) { |i| "line #{i} #{'x' * 40}\n" }.join
        write(lines)

        read = []
        SymmetricEncryption::Reader.open(the_file_name) { |file| file.each_line { |line| read << line } }

        assert_equal lines, read.join
        assert_equal 2000, read.size
      end

      it "rewinds" do
        write(the_data)

        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.read(10)
          file.rewind

          assert_equal the_data, file.read
        end
      end
    end

    # Every chunk is encrypted on its own, against a nonce derived from where it sits in the
    # stream, so the chunk holding an offset can be decrypted without decrypting the chunks
    # before it. A stream that is not chunked has to be decrypted from its beginning.
    describe "seeking" do
      before do
        write(the_data)
      end

      # Offsets on a chunk boundary, part way into a chunk, and at either end of the stream.
      # Literals rather than `the_chunk_size`, which a `let` does not make available out here.
      [0, 1, 1023, 1024, 1029, 3000].each do |offset|
        it "seeks to #{offset}" do
          SymmetricEncryption::Reader.open(the_file_name) do |file|
            file.seek(offset)

            assert_equal offset, file.pos
            assert_equal the_data.byteslice(offset..), file.read
          end
        end
      end

      it "seeks backwards" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.read(3000)
          file.seek(10)

          assert_equal the_data.byteslice(10..), file.read
        end
      end

      it "seeks more than once" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.seek(2000)

          assert_equal the_data.byteslice(2000, 50), file.read(50)

          file.seek(10)

          assert_equal the_data.byteslice(10, 50), file.read(50)
        end
      end

      it "seeks relative to the current position" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.read(100)
          file.seek(1500, IO::SEEK_CUR)

          assert_equal the_data.byteslice(1600..), file.read
        end
      end

      it "seeks backwards relative to the current position" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.read(2000)
          file.seek(-1500, IO::SEEK_CUR)

          assert_equal the_data.byteslice(500..), file.read
        end
      end

      it "seeks relative to the end" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.seek(-10, IO::SEEK_END)

          assert_equal the_data.byteslice(-10..), file.read
        end
      end

      # The idiom for asking how much data a stream holds.
      it "reports the size of the decrypted stream" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.seek(0, IO::SEEK_END)

          assert_equal the_data.bytesize, file.pos
          assert_predicate file, :eof?
        end
      end

      it "seeks past the end" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.seek(the_data.bytesize + 5000)

          assert_predicate file, :eof?
          assert_nil file.read(10)
        end
      end

      # Cutting the stream at a chunk boundary leaves a shorter stream whose size, derived from
      # the size of the file, would look genuine. Its last chunk was encrypted as a middle chunk.
      describe "truncated at a chunk boundary" do
        before do
          buffer = File.binread(the_file_name)
          File.binwrite(the_file_name, buffer.byteslice(0, parsed_header.header_bytes.bytesize + (2 * (the_chunk_size + 16))))
        end

        it "refuses to report its size" do
          assert_raises(OpenSSL::Cipher::CipherError) do
            SymmetricEncryption::Reader.open(the_file_name) { |file| file.seek(0, IO::SEEK_END) }
          end
        end

        it "refuses to seek past its end" do
          assert_raises(OpenSSL::Cipher::CipherError) do
            SymmetricEncryption::Reader.open(the_file_name) { |file| file.seek(the_data.bytesize) }
          end
        end

        # A caller who rescues the failure and reads on must not be told the stream has ended.
        it "fails again when read on after a chunk fails its check" do
          SymmetricEncryption::Reader.open(the_file_name) do |file|
            assert_raises(OpenSSL::Cipher::CipherError) { file.read }
            refute_predicate file, :eof?
            assert_raises(OpenSSL::Cipher::CipherError) { file.read }
          end
        end

        it "stays where it was when a seek fails" do
          SymmetricEncryption::Reader.open(the_file_name) do |file|
            assert_equal the_data.byteslice(0, 10), file.read(10)
            assert_raises(OpenSSL::Cipher::CipherError) { file.seek(the_data.bytesize) }
            assert_equal 10, file.pos
            assert_equal the_data.byteslice(10, 10), file.read(10)
          end
        end
      end

      # `$stdin` redirected from a file can seek, but is an IO rather than a File, and has no
      # `size` to find the last chunk with, so it seeks by reading from the beginning instead.
      it "seeks in a stream that cannot report its size" do
        File.open(the_file_name, "rb") do |file|
          io = IO.new(file.fileno, "rb", autoclose: false)

          refute_respond_to io, :size

          SymmetricEncryption::Reader.open(io) do |reader|
            reader.seek(2000)

            assert_equal the_data.byteslice(2000, 50), reader.read(50)

            reader.seek(-10, IO::SEEK_END)

            assert_equal the_data.byteslice(-10..), reader.read
          end
        end
      end

      it "seeks in a stream that cannot report its position" do
        File.open(the_file_name, "rb") do |file|
          SymmetricEncryption::Reader.open(PositionlessIO.new(file)) do |reader|
            reader.seek(-10, IO::SEEK_END)

            assert_equal the_data.byteslice(-10..), reader.read
          end
        end
      end

      # The size of the encrypted stream is not covered by any auth tag, so a stream cut short
      # after its size was confirmed must not end early without its new last chunk being verified.
      it "still detects a stream truncated after its size was confirmed" do
        File.open(the_file_name, "rb") do |file|
          SymmetricEncryption::Reader.open(file) do |reader|
            reader.seek(0, IO::SEEK_END)
            File.truncate(the_file_name, parsed_header.header_bytes.bytesize + (2 * (the_chunk_size + 16)))
            # A chunk boundary, so that nothing is decrypted until the read.
            reader.seek(2048)

            assert_raises(SymmetricEncryption::CipherError) { reader.read(10) }
          end
        end
      end

      # Opening the stream decrypts its first chunk. Finding the size decrypts the last chunk, and
      # landing at the end needs nothing more, whether or not the last chunk is a full one.
      [3 * 1024, (3 * 1024) + 500].each do |size|
        it "decrypts the last chunk once to seek to the end of #{size} bytes" do
          write(the_data.byteslice(0, size))
          decrypted = decrypted_chunks do
            SymmetricEncryption::Reader.open(the_file_name) do |file|
              file.seek(0, IO::SEEK_END)

              assert_equal size, file.pos
            end
          end

          assert_equal [0, (size - 1) / the_chunk_size], decrypted
        end
      end

      # Returns [Array<Integer>] the number of each chunk decrypted while the block runs.
      def decrypted_chunks(&)
        decrypted = []
        original  = SymmetricEncryption::ChunkedStream.instance_method(:decrypt)
        counter   = lambda do |chunk_number, *args, **kwargs|
          decrypted << chunk_number
          original.bind_call(self, chunk_number, *args, **kwargs)
        end
        SymmetricEncryption::ChunkedStream.stub_any_instance(:decrypt, counter, &)
        decrypted
      end

      it "rejects an unknown whence" do
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          assert_raises(ArgumentError) { file.seek(0, 99) }
        end
      end

      # The size of the encrypted stream is what a chunked stream derives its own size from, and
      # unlike everything else it is not covered by an auth tag. Nothing is trusted to it though:
      # a truncated stream leaves a chunk that was written as a middle chunk at the end.
      it "still detects a truncated stream" do
        buffer = File.binread(the_file_name)
        File.binwrite(the_file_name, buffer.byteslice(0, buffer.bytesize - (the_chunk_size + 16)))

        assert_raises(OpenSSL::Cipher::CipherError, SymmetricEncryption::CipherError) do
          SymmetricEncryption::Reader.open(the_file_name) do |file|
            file.seek(-10, IO::SEEK_END)
            file.read
          end
        end
      end

      it "reads the chunk that was asked for rather than everything before it" do
        # SecureRandom, since JRuby's OpenSSL::Random hands out at most 32 KB at a time.
        large = SecureRandom.random_bytes(the_chunk_size * 1000)
        write(large)
        counting = CountingIO.new(File.open(the_file_name, "rb"))

        SymmetricEncryption::Reader.open(counting) do |file|
          file.seek(-10, IO::SEEK_END)

          assert_equal large.byteslice(-10..), file.read
        end

        assert_operator File.size(the_file_name), :>, 1_000_000
        assert_operator counting.bytes_read, :<, 64 * 1024
      end
    end

    describe "detecting changes" do
      def refutes_reading(file_name = the_file_name)
        assert_raises(SymmetricEncryption::CipherError, OpenSSL::Cipher::CipherError) do
          SymmetricEncryption::Reader.open(file_name, &:read)
        end
      end

      it "detects a changed byte" do
        write(the_data)
        buffer = File.binread(the_file_name)
        buffer.setbyte(buffer.bytesize - 30, buffer.getbyte(buffer.bytesize - 30) ^ 0xFF)
        File.binwrite(the_file_name, buffer)

        refutes_reading
      end

      # Whether a chunk is the last one is part of what it is authenticated against, so the chunk
      # left at the end of a truncated stream fails: it was encrypted as a middle chunk.
      it "detects a truncated stream" do
        write(the_data)
        buffer = File.binread(the_file_name)
        File.binwrite(the_file_name, buffer.byteslice(0, buffer.bytesize - (the_chunk_size + 16)))

        refutes_reading
      end

      it "detects a stream truncated part way through an auth tag" do
        write(the_data)
        buffer = File.binread(the_file_name)
        File.binwrite(the_file_name, buffer.byteslice(0, buffer.bytesize - 4))

        refutes_reading
      end

      # Every chunk removed leaves no chunk at all to fail its check, so running out of data before
      # the last chunk has been verified has to be what fails.
      it "detects a stream truncated to its header" do
        write(the_data)
        File.binwrite(the_file_name, File.binread(the_file_name).byteslice(0, parsed_header.header_bytes.bytesize))

        refutes_reading
        assert_raises(SymmetricEncryption::CipherError) { SymmetricEncryption::Reader.empty?(the_file_name) }
      end

      it "detects a changed header" do
        write(the_data)
        buffer = File.binread(the_file_name)
        # Turn on the compressed flag, which lives in the header that every chunk covers.
        buffer.setbyte(5, buffer.getbyte(5) | 0b1000_0000)
        File.binwrite(the_file_name, buffer)

        refutes_reading
      end
    end

    # The chunk primitive on its own, where a chunk can be moved somewhere it never belonged.
    describe "#decrypt" do
      let :the_stream do
        SymmetricEncryption::ChunkedStream.new(
          cipher_name:  "aes-256-gcm",
          key:          "12345678901234567890123456789012",
          nonce_prefix: "1234567",
          header_bytes: "the header",
          chunk_size:   the_chunk_size
        )
      end

      let :the_first_chunk do
        the_stream.encrypt(0, "chunk zero", last: false)
      end

      it "round trips" do
        assert_equal "chunk zero", the_stream.decrypt(0, the_first_chunk, last: false)
      end

      # Something JRuby's OpenSSL refuses to be given, unlike MRI's.
      it "round trips an empty chunk" do
        assert_equal "", the_stream.decrypt(0, the_stream.encrypt(0, "", last: true), last: true)
      end

      it "adds only the auth tag to each chunk" do
        assert_equal SymmetricEncryption::Header::AUTH_TAG_SIZE, the_first_chunk.bytesize - "chunk zero".bytesize
      end

      it "detects a chunk that has been moved" do
        assert_raises OpenSSL::Cipher::CipherError do
          the_stream.decrypt(1, the_first_chunk, last: false)
        end
      end

      it "detects a chunk that is claimed to be the last" do
        assert_raises OpenSSL::Cipher::CipherError do
          the_stream.decrypt(0, the_first_chunk, last: true)
        end
      end

      it "detects a chunk from another stream" do
        other = SymmetricEncryption::ChunkedStream.new(
          cipher_name:  "aes-256-gcm",
          key:          "12345678901234567890123456789012",
          nonce_prefix: "7654321",
          header_bytes: "the header",
          chunk_size:   the_chunk_size
        )

        assert_raises OpenSSL::Cipher::CipherError do
          other.decrypt(0, the_first_chunk, last: false)
        end
      end

      # Which leaves nothing to decrypt, something JRuby's OpenSSL refuses to be given, unlike MRI's.
      it "detects a chunk cut down to its auth tag" do
        auth_tag = the_first_chunk.byteslice(-SymmetricEncryption::Header::AUTH_TAG_SIZE..)

        assert_raises OpenSSL::Cipher::CipherError do
          the_stream.decrypt(0, auth_tag, last: false)
        end
      end

      it "detects a chunk too short to hold an auth tag" do
        error = assert_raises SymmetricEncryption::CipherError do
          the_stream.decrypt(0, "short", last: true)
        end

        assert_includes error.message, "truncated"
      end

      it "refuses an unauthenticated cipher" do
        assert_raises ArgumentError do
          SymmetricEncryption::ChunkedStream.new(
            cipher_name:  "aes-256-cbc",
            key:          "12345678901234567890123456789012",
            nonce_prefix: "1234567",
            header_bytes: "the header"
          )
        end
      end

      it "refuses a nonce prefix of the wrong length" do
        assert_raises ArgumentError do
          SymmetricEncryption::ChunkedStream.new(
            cipher_name:  "aes-256-gcm",
            key:          "12345678901234567890123456789012",
            nonce_prefix: "too short",
            header_bytes: "the header"
          )
        end
      end
    end

    # Each holds a key, or data that is not encrypted yet, that a log line or a console session must
    # not show.
    describe "#inspect" do
      it "leaves the key out of a chunked stream" do
        stream = SymmetricEncryption::ChunkedStream.new(
          cipher_name: "aes-256-gcm", key: "1234567890ABCDEF1234567890ABCDEF", nonce_prefix: "1234567",
          header_bytes: "header", chunk_size: 1024
        )

        refute_includes stream.inspect, "1234567890ABCDEF1234567890ABCDEF"
        assert_includes stream.inspect, "[FILTERED]"
      end

      it "leaves the data and the key out of a writer" do
        File.open(the_file_name, "wb") do |file|
          writer = SymmetricEncryption::Writer.new(file, chunk_size: 1024)
          writer.write(the_data.byteslice(0, 100))

          refute_includes writer.inspect, the_data.byteslice(0, 100).inspect[1..20]
          refute_includes writer.inspect, writer.instance_variable_get(:@stream_key).inspect[1..20]
          writer.close
        end
      end

      it "leaves the data out of a reader" do
        write(the_data)
        SymmetricEncryption::Reader.open(the_file_name) do |file|
          file.read(10)

          refute_includes file.inspect, the_data.byteslice(10, 100).inspect[1..20]
          refute_includes file.inspect, "@read_buffer"
        end
      end
    end

    describe "chunk size" do
      it "is rejected when it is not a power of two" do
        assert_raises SymmetricEncryption::CipherError do
          SymmetricEncryption::Header.new(version: the_cipher.version, chunk_size: 5000)
        end
      end

      it "is rejected when it is too small" do
        assert_raises SymmetricEncryption::CipherError do
          SymmetricEncryption::Header.new(version: the_cipher.version, chunk_size: 512)
        end
      end

      it "is rejected when it is too large" do
        assert_raises SymmetricEncryption::CipherError do
          SymmetricEncryption::Header.new(version: the_cipher.version, chunk_size: 32 * 1024 * 1024)
        end
      end

      it "is rejected when it is not a positive whole number" do
        [nil, 0, -1024, 4096.0, "4096"].each do |chunk_size|
          assert_raises SymmetricEncryption::CipherError do
            SymmetricEncryption::Header.verify_chunk_size!(chunk_size)
          end
        end
      end

      # Not once the data outgrows the first chunk, when the header that records it is made, and
      # not only when there is that much data.
      it "is rejected by the writer before anything is written" do
        output = StringIO.new
        error  = assert_raises SymmetricEncryption::CipherError do
          SymmetricEncryption::Writer.new(output, chunk_size: 1000)
        end

        assert_includes error.message, "Chunk size 1000 is not supported"
        assert_empty output.string
      end

      # So that a caller can pass along a chunk size it was not given, rather than leave it out.
      it "is the default when the writer is given nil" do
        # SecureRandom, since JRuby's OpenSSL::Random hands out at most 32 KB at a time.
        data   = SecureRandom.random_bytes(SymmetricEncryption::Header::DEFAULT_CHUNK_SIZE + 1)
        output = StringIO.new
        SymmetricEncryption::Writer.open(output, chunk_size: nil, compress: false) { |file| file.write(data) }
        header = SymmetricEncryption::Header.new
        header.parse(output.string)

        assert_equal SymmetricEncryption::Header::DEFAULT_CHUNK_SIZE, header.chunk_size
        assert_equal data, SymmetricEncryption::Reader.read(StringIO.new(output.string)).b
      end

      it "round trips through the header" do
        header = SymmetricEncryption::Header.new(version: the_cipher.version, iv: "1234567", chunk_size: 4096)

        parsed = SymmetricEncryption::Header.new
        parsed.parse(header.to_s)

        assert_predicate parsed, :chunked?
        assert_equal 4096, parsed.chunk_size
      end
    end

    # An authenticated stream needs a new nonce for every stream, and a fixed one cannot provide
    # it. Silently ignoring the request would leave the caller expecting something else.
    it "refuses to write a stream without a random iv" do
      assert_raises ArgumentError do
        SymmetricEncryption::Writer.open(the_file_name, random_key: false, random_iv: false) do |file|
          file.write("Hello World")
        end
      end
    end

    # A stream small enough to hold its auth tag in its header is decrypted whole, and none of it
    # may be handed out before that tag has been verified, even to a caller that rescues the error.
    it "hands out nothing from a stream that fails its check" do
      io = StringIO.new
      SymmetricEncryption::Writer.open(io, compress: false) { |file| file.write("transfer $100 to alice") }
      encrypted = io.string.dup
      reader    = SymmetricEncryption::Reader.new(StringIO.new(encrypted))
      encrypted.setbyte(encrypted.bytesize - 3, encrypted.getbyte(encrypted.bytesize - 3) ^ 1)

      assert_raises(OpenSSL::Cipher::CipherError) { reader.rewind }
      assert_empty reader.read.to_s
    end

    # Every chunk's nonce holds only a 7 byte random prefix, which streams sharing one key would
    # soon repeat, so every stream needs a key of its own.
    it "refuses to write a stream without a random key" do
      error = assert_raises ArgumentError do
        SymmetricEncryption::Writer.open(the_file_name, random_key: false, random_iv: true) do |file|
          file.write("Hello World")
        end
      end

      assert_includes error.message, ":random_key"
    end
  end
end
