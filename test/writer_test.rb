require_relative "test_helper"
require "securerandom"
require "stringio"

# Unit Test for Symmetric::EncryptedStream
#
class WriterTest < Minitest::Test
  # Accepts `capacity` bytes, then fails every write the way a full disk does, counting each
  # attempt to write after the first failure.
  class FullStream
    attr_reader :writes_after_full

    def initialize(capacity)
      @capacity          = capacity
      @written           = 0
      @full              = false
      @writes_after_full = 0
      @closed            = false
    end

    def write(data)
      @writes_after_full += 1 if @full
      @full ||= @written + data.bytesize > @capacity
      raise(Errno::ENOSPC) if @full

      @written += data.bytesize
      data.bytesize
    end

    def close
      @closed = true
    end

    def closed?
      @closed
    end
  end

  # A stream that fails to close, as an upload can when the far end has gone away.
  class UnclosableStream < StringIO
    def close
      raise(Errno::EIO)
    end
  end

  describe SymmetricEncryption::Writer do
    before do
      @data = [
        "Hello World\n",
        "Keep this secret\n",
        "And keep going even further and further..."
      ]
      @data_str = @data.inject(+"") { |sum, str| sum << str }
      @data_len = @data_str.length
      @file_name = "._test"
      @source_file_name = "._source_test"
    end

    after do
      FileUtils.rm_f(@file_name)
      FileUtils.rm_f(@source_file_name)
    end

    [true, false, nil].each do |compress|
      describe "compress: #{compress.inspect}" do
        describe ".open" do
          it "encrypt to stream" do
            written_len = 0
            stream      = StringIO.new
            SymmetricEncryption::Writer.open(stream, compress: compress) do |file|
              written_len = @data.inject(0) { |sum, str| sum + file.write(str) }
            end
            size = stream.string.size

            # Always larger than the plaintext: the header carries the key and iv, and with
            # small files the compressed file is larger too.
            assert_operator size, :>=, @data_len
            assert_equal @data_len, written_len
          end

          it "encrypt to file" do
            written_len = SymmetricEncryption::Writer.open(@file_name, compress: compress) do |file|
              @data.inject(0) { |sum, str| sum + file.write(str) }
            end

            assert_equal @data_len, written_len
            size = File.size(@file_name)

            # Always larger than the plaintext: the header carries the key and iv, and with
            # small files the compressed file is larger too.
            assert_operator size, :>=, @data_len

            assert_equal @data_str, SymmetricEncryption::Reader.read(@file_name)
          end
        end

        describe ".encrypt" do
          it "stream" do
            target_stream = StringIO.new
            source_stream = StringIO.new(@data_str)
            source_bytes  = SymmetricEncryption::Writer.encrypt(source: source_stream, target: target_stream, compress: compress)

            assert_equal @data_len, source_bytes
            assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(target_stream.string))
          end

          it "leaves the target stream open with close_stream: false" do
            target_stream = StringIO.new(+"".b)
            SymmetricEncryption::Writer.encrypt(
              source: StringIO.new(@data_str), target: target_stream, compress: compress, close_stream: false
            )

            refute_predicate target_stream, :closed?
            assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(target_stream.string))
          end

          it "file" do
            File.binwrite(@source_file_name, @data_str)
            source_bytes = SymmetricEncryption::Writer.encrypt(source: @source_file_name, target: @file_name, compress: compress)

            assert_equal @data_len, source_bytes
            assert_equal @data_str, SymmetricEncryption::Reader.read(@file_name)
          end
        end
      end
    end

    describe "default compression" do
      def compressed?(file_name)
        header = SymmetricEncryption::Header.new
        header.parse!(File.binread(file_name))
        header.compressed?
      end

      %w[._test.enc ._test.csv ._test.xls].each do |file_name|
        it "compresses #{file_name}" do
          @file_name = file_name
          SymmetricEncryption::Writer.write(@file_name, @data_str)

          assert compressed?(@file_name)
        end
      end

      %w[._test.zip ._test.gz ._test.gzip ._test.xlsx].each do |file_name|
        it "does not compress #{file_name}, it is already compressed" do
          @file_name = file_name
          SymmetricEncryption::Writer.write(@file_name, @data_str)

          refute compressed?(@file_name)
        end
      end

      it "compresses a stream, since it has no file name to go by" do
        stream = StringIO.new
        SymmetricEncryption::Writer.write(stream, @data_str)
        header = SymmetricEncryption::Header.new
        header.parse!(stream.string.dup)

        assert_predicate header, :compressed?
      end

      it "honors an explicit compress: false for an extension that would be compressed" do
        @file_name = "._test.enc"
        SymmetricEncryption::Writer.write(@file_name, @data_str, compress: false)

        refute compressed?(@file_name)
      end

      it "honors an explicit compress: true for an already compressed extension" do
        @file_name = "._test.gz"
        SymmetricEncryption::Writer.write(@file_name, @data_str, compress: true)

        assert compressed?(@file_name)
      end
    end

    describe ".open when the writer cannot be created" do
      {
        "a version that is not configured" => [{version: 99}, SymmetricEncryption::UnknownVersionError],
        "a chunk size that cannot be used" => [{chunk_size: 1000}, ArgumentError],
        "a misspelt keyword"               => [{randm_iv: false}, ArgumentError]
      }.each_pair do |reason, (args, error_class)|
        it "closes the file it opened, given #{reason}" do
          File.binwrite(@file_name, "existing contents")
          opened = files_opened_by do
            assert_raises(error_class) do
              SymmetricEncryption::Writer.open(@file_name, **args) { |file| file.write(@data_str) }
            end
          end

          assert_equal 1, opened.size
          assert_predicate opened.first, :closed?
          # Emptied all the same, as File.open empties any file it opens for writing.
          assert_equal 0, File.size(@file_name)
        end
      end

      it "closes the file it opened without a block" do
        opened = files_opened_by do
          assert_raises(SymmetricEncryption::UnknownVersionError) { SymmetricEncryption::Writer.open(@file_name, version: 99) }
        end

        assert_predicate opened.first, :closed?
      end

      it "leaves a stream that was passed in open, since it is still the caller's" do
        stream = StringIO.new
        assert_raises(SymmetricEncryption::UnknownVersionError) do
          SymmetricEncryption::Writer.open(stream, version: 99) { |file| file.write(@data_str) }
        end

        refute_predicate stream, :closed?
      end
    end

    describe ".open when the block raises" do
      # Larger than a chunk, and random so that compressing it cannot make it fit in one.
      let(:the_large_data) { SecureRandom.random_bytes(100_000) }
      let(:the_gcm_args) { {cipher_name: "aes-256-gcm", chunk_size: 1024} }

      [true, false].each do |compress|
        describe "compress: #{compress}" do
          it "raises the exception from the block" do
            error = assert_raises(RuntimeError) do
              SymmetricEncryption::Writer.open(@file_name, compress: compress, **the_gcm_args) do |file|
                file.write(the_large_data)
                raise "from the block"
              end
            end

            assert_equal "from the block", error.message
          end

          it "raises the exception from the block when the stream then fails to close" do
            given = nil
            error = assert_raises(RuntimeError) do
              SymmetricEncryption::Writer.open(UnclosableStream.new, compress: compress, **the_gcm_args) do |file|
                given = file
                file.write(@data_str)
                raise "from the block"
              end
            end

            assert_equal "from the block", error.message
            # Neither takes any more data: the writer is closed, and the GzipWriter has ended its zlib stream.
            assert_raises(IOError, Zlib::GzipFile::Error) { given.write("more") }
          end

          it "leaves a chunked stream without its last chunk, so that it reads as truncated" do
            assert_raises(RuntimeError) do
              SymmetricEncryption::Writer.open(@file_name, compress: compress, **the_gcm_args) do |file|
                file.write(the_large_data)
                raise "from the block"
              end
            end

            assert_operator File.size(@file_name), :>, 1024
            assert_raises(SymmetricEncryption::DecryptionError) do
              SymmetricEncryption::Reader.read(@file_name)
            end
          end

          it "writes nothing at all when the data fits in one chunk, which is only written once finished" do
            assert_raises(RuntimeError) do
              SymmetricEncryption::Writer.open(@file_name, compress: compress, **the_gcm_args) do |file|
                file.write(@data_str)
                raise "from the block"
              end
            end

            assert_equal 0, File.size(@file_name)
          end

          it "closes the file it opened" do
            opened = files_opened_by do
              assert_raises(RuntimeError) do
                SymmetricEncryption::Writer.open(@file_name, compress: compress) do |file|
                  file.write(@data_str)
                  raise "from the block"
                end
              end
            end

            assert_predicate opened.first, :closed?
          end

          {"the configured aes-128-cbc" => {}, "aes-256-gcm" => {cipher_name: "aes-256-gcm", chunk_size: 1024}}.each_pair do |name, args|
            describe name do
              it "writes nothing more, and closes the stream" do
                stream  = StringIO.new
                written = nil
                assert_raises(RuntimeError) do
                  SymmetricEncryption::Writer.open(stream, compress: compress, **args) do |file|
                    file.write(the_large_data)
                    written = stream.string.bytesize
                    raise "from the block"
                  end
                end

                assert_equal written, stream.string.bytesize
                assert_predicate stream, :closed?
              end

              # A full disk, for example. Finishing the stream would only write again.
              it "writes nothing more after a write fails, and raises that failure" do
                stream = FullStream.new(2_000)
                assert_raises(Errno::ENOSPC) do
                  SymmetricEncryption::Writer.open(stream, compress: compress, **args) do |file|
                    file.write(the_large_data)

                    flunk("The stream accepted more than its capacity")
                  end
                end

                assert_equal 0, stream.writes_after_full
                assert_predicate stream, :closed?
              end
            end
          end
        end
      end
    end

    describe ".open when the block ends early" do
      let(:the_gcm_args) { {cipher_name: "aes-256-gcm", chunk_size: 1024} }

      def write_and_return(file_name, data, **args)
        SymmetricEncryption::Writer.open(file_name, **args) do |file|
          file.write(data)
          return :returned
        end
      end

      it "finishes the stream after a break" do
        SymmetricEncryption::Writer.open(@file_name, **the_gcm_args) do |file|
          file.write(@data_str)
          break
        end

        assert_equal @data_str, SymmetricEncryption::Reader.read(@file_name)
      end

      it "finishes the stream after a return from the method the block is in" do
        assert_equal :returned, write_and_return(@file_name, @data_str, **the_gcm_args)
        assert_equal @data_str, SymmetricEncryption::Reader.read(@file_name)
      end
    end

    describe ".open when its thread is killed" do
      # Larger than a chunk, and random so that compressing it cannot make it fit in one.
      let(:the_large_data) { SecureRandom.random_bytes(100_000) }
      let(:the_gcm_args) { {cipher_name: "aes-256-gcm", chunk_size: 1024} }

      # Kills the thread that is writing the data to the target, part way through the block.
      def write_until_killed(target, data, **args)
        written = Queue.new
        thread  = Thread.new do
          SymmetricEncryption::Writer.open(target, **args) do |file|
            file.write(data)
            written.push(true)
            sleep
          end
        end
        written.pop
        thread.kill
        thread.join
      end

      [true, false].each do |compress|
        describe "compress: #{compress}" do
          it "leaves a chunked stream without its last chunk, so that it reads as truncated" do
            write_until_killed(@file_name, the_large_data, compress: compress, **the_gcm_args)

            assert_operator File.size(@file_name), :>, 1024
            assert_raises(SymmetricEncryption::DecryptionError) { SymmetricEncryption::Reader.read(@file_name) }
          end

          it "writes nothing at all when the data fits in one chunk, which is only written once finished" do
            write_until_killed(@file_name, @data_str, compress: compress, **the_gcm_args)

            assert_equal 0, File.size(@file_name)
          end

          it "closes the stream" do
            stream = StringIO.new
            write_until_killed(stream, @data_str, compress: compress)

            assert_predicate stream, :closed?
          end

          it "leaves the stream open with close_stream: false" do
            stream = StringIO.new
            write_until_killed(stream, @data_str, compress: compress, close_stream: false, **the_gcm_args)

            refute_predicate stream, :closed?
            assert_equal "", stream.string
          end
        end
      end

      it "finishes the stream when the block only started once the thread was being killed" do
        started = Queue.new
        thread  = Thread.new do
          started.push(true)
          sleep
        ensure
          SymmetricEncryption::Writer.open(@file_name, **the_gcm_args) { |file| file.write(@data_str) }
        end
        started.pop
        thread.kill
        thread.join

        assert_equal @data_str, SymmetricEncryption::Reader.read(@file_name)
      end
    end

    describe ".open with close_stream: false" do
      # Larger than a chunk, and random so that compressing it cannot make it fit in one.
      let(:the_large_data) { SecureRandom.random_bytes(100_000) }

      [true, false].each do |compress|
        {"the configured aes-128-cbc" => {}, "aes-256-gcm" => {cipher_name: "aes-256-gcm", chunk_size: 1024}}.each_pair do |name, args|
          describe "compress: #{compress}, #{name}" do
            it "finishes the stream, and leaves it open" do
              stream = StringIO.new(+"".b)
              result = SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false, **args) do |file|
                file.write(the_large_data)
                :written
              end

              assert_equal :written, result
              refute_predicate stream, :closed?
              assert_equal the_large_data, SymmetricEncryption::Reader.read(StringIO.new(stream.string)).b
            end

            it "finishes the stream after a break, and leaves it open" do
              stream = StringIO.new(+"".b)
              SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false, **args) do |file|
                file.write(@data_str)
                break
              end

              refute_predicate stream, :closed?
              assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(stream.string))
            end

            it "writes nothing more when the block raises, and leaves the stream open" do
              stream  = StringIO.new(+"".b)
              written = nil
              error   = assert_raises(RuntimeError) do
                SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false, **args) do |file|
                  file.write(the_large_data)
                  written = stream.string.bytesize
                  raise "from the block"
                end
              end

              assert_equal "from the block", error.message
              assert_equal written, stream.string.bytesize
              refute_predicate stream, :closed?
            end

            it "finishes the stream when the block closes what it was given, and leaves it open" do
              stream = StringIO.new(+"".b)
              SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false, **args) do |file|
                file.write(the_large_data)
                file.close
              end

              refute_predicate stream, :closed?
              assert_equal the_large_data, SymmetricEncryption::Reader.read(StringIO.new(stream.string)).b
            end

            it "returns, without a block, what finishes the stream once closed, and leaves it open" do
              stream = StringIO.new(+"".b)
              file   = SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false, **args)
              file.write(the_large_data)
              file.close

              refute_predicate stream, :closed?
              assert_equal the_large_data, SymmetricEncryption::Reader.read(StringIO.new(stream.string)).b
            end
          end
        end

        # Such as the stream that IOStreams uploads to S3 through.
        it "never closes a stream that has no close, even when the block closes what it was given, compress: #{compress}" do
          written = +"".b
          stream  = Object.new
          stream.define_singleton_method(:write) do |data|
            written << data
            data.bytesize
          end
          SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false) do |file|
            file.write(@data_str)
            file.close
          end

          assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(written))
        end
      end

      it "raises for a file name, since .open always closes a file it opened" do
        error = assert_raises(ArgumentError) do
          SymmetricEncryption::Writer.open(@file_name, close_stream: false) { |file| file.write(@data_str) }
        end
        assert_includes error.message, "only applies to a stream that was passed in"
        refute_path_exists @file_name
      end
    end

    describe ".new with close_stream: false" do
      let(:stream) { StringIO.new(+"".b) }
      let(:writer) { SymmetricEncryption::Writer.new(stream, close_stream: false) }

      it "finishes the stream on close, and leaves it open" do
        writer.write(@data_str)
        writer.close

        refute_predicate stream, :closed?
        assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      it "closes the stream on close(true)" do
        writer.write(@data_str)
        writer.close(true)

        assert_predicate stream, :closed?
        assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      it "leaves the stream open on abandon" do
        writer.write(@data_str)
        writer.abandon

        refute_predicate stream, :closed?
      end

      it "closes the stream on abandon(close_stream: true)" do
        writer.write(@data_str)
        writer.abandon(close_stream: true)

        assert_predicate stream, :closed?
      end
    end

    describe ".new" do
      it "closes the stream on close" do
        stream = StringIO.new(+"".b)
        writer = SymmetricEncryption::Writer.new(stream)
        writer.write(@data_str)
        writer.close

        assert_predicate stream, :closed?
      end
    end

    # Zlib::GzipWriter#finish leaves the writer beneath it open, which still holds the final block, or
    # under an authenticated cipher, the last chunk, all of the data when it fits in one.
    describe ".open when the block finishes its Zlib::GzipWriter" do
      [true, false].each do |close_stream|
        {"the configured aes-128-cbc" => {}, "aes-256-gcm" => {cipher_name: "aes-256-gcm"}}.each_pair do |name, args|
          describe "close_stream: #{close_stream}, #{name}" do
            it "finishes the writer beneath it" do
              stream = StringIO.new(+"".b)
              SymmetricEncryption::Writer.open(stream, close_stream: close_stream, **args) do |file|
                file.write(@data_str)
                file.finish
              end

              assert_equal close_stream, stream.closed?
              assert_equal @data_str, SymmetricEncryption::Reader.read(StringIO.new(stream.string))
            end

            it "writes nothing more when the block then raises" do
              stream  = StringIO.new(+"".b)
              written = nil
              error   = assert_raises(RuntimeError) do
                SymmetricEncryption::Writer.open(stream, close_stream: close_stream, **args) do |file|
                  file.write(@data_str)
                  file.finish
                  written = stream.string.bytesize
                  raise "from the block"
                end
              end

              assert_equal "from the block", error.message
              assert_equal written, stream.string.bytesize
              assert_equal close_stream, stream.closed?
            end
          end
        end
      end

      it "finishes the writer beneath a file it opened from a file name" do
        SymmetricEncryption::Writer.open(@file_name) do |file|
          file.write(@data_str)
          file.finish
        end

        assert_equal @data_str, SymmetricEncryption::Reader.read(@file_name)
      end
    end

    describe "#initialize" do
      it "requires a random iv when using a random key" do
        error = assert_raises(ArgumentError) do
          SymmetricEncryption::Writer.new(StringIO.new, random_key: true, random_iv: false)
        end
        assert_includes error.message, ":random_iv must also be true"
      end

      it "only allows a cipher_name with a random key and iv" do
        error = assert_raises(ArgumentError) do
          SymmetricEncryption::Writer.new(StringIO.new, cipher_name: "aes-256-cbc", random_key: false, random_iv: false)
        end
        assert_includes error.message, "Cannot supply a :cipher_name"
      end

      it "raises when the version is not configured" do
        error = assert_raises(SymmetricEncryption::UnknownVersionError) do
          SymmetricEncryption::Writer.new(StringIO.new, version: 99)
        end
        assert_includes error.message, "not found"
      end

      # So that the size does not start failing once the cipher is changed to an authenticated one.
      it "refuses a chunk size that cannot be used, although this cipher writes no chunks" do
        refute_predicate SymmetricEncryption.cipher, :authenticated?

        output = StringIO.new
        error  = assert_raises(ArgumentError) do
          SymmetricEncryption::Writer.new(output, chunk_size: 1000)
        end

        assert_includes error.message, "Chunk size 1000 is not supported"
        assert_empty output.string
      end

      it "ignores a chunk size that can be used, since this cipher writes no chunks" do
        refute_predicate SymmetricEncryption.cipher, :authenticated?

        data   = "A" * 5_000
        output = StringIO.new
        SymmetricEncryption::Writer.open(output, chunk_size: 1024, compress: false) { |file| file.write(data) }
        header = SymmetricEncryption::Header.new
        header.parse(output.string)

        refute_predicate header, :chunked?
        assert_equal data, SymmetricEncryption::Reader.read(StringIO.new(output.string))
      end
    end

    describe "#<<" do
      it "appends and returns self" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)

        assert_equal writer, writer << "Hello " << "World"
        writer.close(false)

        assert_equal "Hello World", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end
    end

    describe "#write" do
      it "returns the number of bytes written" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)

        assert_equal 11, writer.write("Hello World")
        writer.close(false)
      end

      it "ignores nil" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)

        assert_nil writer.write(nil)
        assert_equal 0, writer.size
        writer.close(false)
      end

      # As IO#write does, and as the reader returns them.
      {"the configured aes-128-cbc" => {}, "aes-256-gcm" => {cipher_name: "aes-256-gcm"}}.each_pair do |name, args|
        it "counts bytes rather than characters under #{name}" do
          stream = StringIO.new
          writer = SymmetricEncryption::Writer.new(stream, **args)

          assert_equal 6, writer.write("h\u00e9llo")
          assert_equal 6, writer.size
          writer.close(false)
        end
      end

      # JRuby's OpenSSL refuses to be given nothing to encrypt, unlike MRI's.
      it "accepts an empty string" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)

        assert_equal 0, writer.write("")
        writer.write("Hello World")
        writer.write("")
        writer.close(false)

        assert_equal "Hello World", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      it "converts non string values" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)
        writer.write(21)
        writer.close(false)

        assert_equal "21", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      # As IO#write does.
      describe "with several objects" do
        {"the configured aes-128-cbc" => {}, "aes-256-gcm" => {cipher_name: "aes-256-gcm", chunk_size: 1024}}.each_pair do |name, args|
          it "writes each in turn, and returns the total number of bytes, under #{name}" do
            stream = StringIO.new(+"".b)
            writer = SymmetricEncryption::Writer.new(stream, **args)

            assert_equal 7, writer.write("0,", "Jill\n")
            assert_equal 3, writer.write("a", nil, 1, :b)
            writer.close(false)

            assert_equal "0,Jill\na1b", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
          end
        end

        it "writes nothing, and returns zero, without any" do
          writer = SymmetricEncryption::Writer.new(StringIO.new(+"".b))

          assert_equal 0, writer.write
          assert_equal 0, writer.size
          writer.close(false)
        end

        it "raises IOError once closed, with any number of them" do
          writer = SymmetricEncryption::Writer.new(StringIO.new(+"".b))
          writer.close(false)

          assert_raises(IOError) { writer.write }
          assert_raises(IOError) { writer.write("0,", "Jill\n") }
        end

        # JRuby's Zlib::GzipWriter#write takes exactly one object, unlike MRI's.
        [true, false].each do |compress|
          it "writes each in turn through .open, with compress: #{compress}" do
            stream = StringIO.new(+"".b)
            SymmetricEncryption::Writer.open(stream, compress: compress, close_stream: false) do |file|
              assert_equal 7, file.write("0,", "Jill\n")
              assert_equal 0, file.write
              assert_equal 14, file.write("1,Jack\n", "2,Joan\n")
            end

            assert_equal "0,Jill\n1,Jack\n2,Joan\n", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
          end
        end

        # MRI's Zlib::GzipWriter#puts writes each line and its newline in one call to #write.
        it "takes puts with several lines through .open when compressing" do
          stream = StringIO.new(+"".b)
          SymmetricEncryption::Writer.open(stream, close_stream: false) { |file| file.puts("0,Jill", "1,Jack") }

          assert_equal "0,Jill\n1,Jack\n", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
        end
      end

      # Rather than appending to a stream that has already been finished.
      it "raises IOError once closed, as IO#write does" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)
        writer.write(@data_str)
        writer.close(false)
        finished = stream.string.dup

        assert_raises(IOError) { writer.write(@data_str) }
        assert_equal finished, stream.string
      end
    end

    describe "#abandon" do
      it "writes nothing more, and closes the stream" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)
        writer.write(@data_str)
        written = stream.string.dup

        writer.abandon

        assert_equal written, stream.string
        assert_predicate stream, :closed?
        assert_predicate writer, :closed?
      end

      it "refuses writes afterwards" do
        writer = SymmetricEncryption::Writer.new(StringIO.new)
        writer.abandon

        assert_raises(IOError) { writer.write(@data_str) }
      end

      it "writes nothing more, and leaves the stream open, with close_stream: false" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)
        writer.write(@data_str)
        written = stream.string.dup

        writer.abandon(close_stream: false)

        assert_equal written, stream.string
        refute_predicate stream, :closed?
        assert_predicate writer, :closed?
        assert_raises(IOError) { writer.write(@data_str) }
      end

      it "does nothing once the writer is closed" do
        stream = StringIO.new
        writer = SymmetricEncryption::Writer.new(stream)
        writer.write(@data_str)
        writer.close(false)
        finished = stream.string.dup

        writer.abandon

        assert_equal finished, stream.string
        refute_predicate stream, :closed?
      end
    end

    describe "#flush" do
      it "flushes the stream beneath it" do
        stream  = StringIO.new
        flushed = 0
        stream.define_singleton_method(:flush) do
          flushed += 1
          self
        end
        writer = SymmetricEncryption::Writer.new(stream)

        writer.flush

        assert_equal 1, flushed
        writer.close(false)
      end

      # Anything written to the stream beneath it would reach the output unencrypted.
      it "returns the writer, as IO#flush returns the IO, never the stream beneath it" do
        writer = SymmetricEncryption::Writer.new(StringIO.new)

        assert_same writer, writer.flush
        writer.close(false)
      end

      it "skips a stream beneath it that has no flush" do
        stream = Object.new
        stream.define_singleton_method(:write, &:bytesize)
        writer = SymmetricEncryption::Writer.new(stream)

        assert_same writer, writer.flush
      end

      it "returns the stream that .open yields when compressing, which is a Zlib::GzipWriter" do
        stream = StringIO.new(+"".b)
        SymmetricEncryption::Writer.open(stream, close_stream: false) do |file|
          assert_kind_of Zlib::GzipWriter, file
          assert_same file, file.flush
        end
      end

      # MRI's Zlib::GzipWriter raises Zlib::BufError for it, which would abandon the stream.
      it "flushes twice in a row with nothing written between, when compressing" do
        stream = StringIO.new(+"".b)
        SymmetricEncryption::Writer.open(stream, close_stream: false) do |file|
          file.write("0,Jill\n")
          file.flush
          file.flush
          file.write("1,Jack\n")
        end

        assert_equal "0,Jill\n1,Jack\n", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      # MRI's Zlib::GzipWriter writes the flush marker ahead of the gzip header, which nothing can read.
      it "flushes before anything is written, when compressing" do
        stream = StringIO.new(+"".b)
        SymmetricEncryption::Writer.open(stream, close_stream: false) do |file|
          file.flush
          file.flush
          file.write("0,Jill\n")
        end

        assert_equal "0,Jill\n", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      it "flushes when nothing is ever written, when compressing" do
        stream = StringIO.new(+"".b)
        SymmetricEncryption::Writer.open(stream, close_stream: false, &:flush)

        assert_equal "", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end

      it "returns the writer that .open yields without compressing" do
        stream = StringIO.new(+"".b)
        SymmetricEncryption::Writer.open(stream, compress: false, close_stream: false) do |file|
          file.write("0,Jill\n")

          assert_same file, file.flush
          file.flush.write("1,Jack\n")
        end

        assert_equal "0,Jill\n1,Jack\n", SymmetricEncryption::Reader.read(StringIO.new(stream.string))
      end
    end

    describe "#closed?" do
      it "is closed after close" do
        writer = SymmetricEncryption::Writer.new(StringIO.new)

        refute_predicate writer, :closed?

        writer.close(false)

        assert_predicate writer, :closed?
      end

      it "close is idempotent" do
        writer = SymmetricEncryption::Writer.new(StringIO.new)
        writer.write("Hello World")
        writer.close(false)

        writer.close(false)

        assert_predicate writer, :closed?
      end
    end
  end
end
