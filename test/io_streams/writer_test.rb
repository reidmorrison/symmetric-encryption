require_relative "helper"
return unless IOStreamsTestHelper.available?

class IOStreamsWriterTest < Minitest::Test
  describe SymmetricEncryption::IOStreams::Writer do
    include IOStreamsTestHelper

    let(:writer) { SymmetricEncryption::IOStreams::Writer }

    # Larger than a chunk, and random so that compressing it cannot make it fit in one, and more than
    # zlib holds back before it writes.
    let(:the_large_data) { SecureRandom.random_bytes(100_000) }

    it "takes the options that IOStreams v3.0 took, and chunk_size" do
      assert_equal %i[compress version cipher_name header random_key random_iv chunk_size], writer.option_names
    end

    it "is an IOStreams writer" do
      assert_operator writer, :<, ::IOStreams::Writer
    end

    describe ".stream" do
      it "writes what the reader reads" do
        assert_equal plain, decrypt(encrypt(plain))
      end

      it "returns the result of the block" do
        assert_equal :done, writer.stream(StringIO.new(+"".b)) { :done }
      end

      it "never closes the output stream" do
        output = StringIO.new(+"".b)
        writer.stream(output) { |io| io.write(plain) }

        refute_predicate output, :closed?
      end

      [true, false].each do |compress|
        it "yields a stream that flushes twice in a row and returns itself, with compress: #{compress}" do
          output = StringIO.new(+"".b)
          writer.stream(output, compress: compress) do |io|
            io.write("id,")

            assert_same io, io.flush
            assert_same io, io.flush
            io.write("name\n")
          end

          assert_equal "id,name\n", decrypt(output.string)
        end

        it "finishes when the block closes what it was given, and leaves the output open, with compress: #{compress}" do
          output = StringIO.new(+"".b)
          writer.stream(output, compress: compress) do |io|
            io.write("id,name\n")
            io.close
          end

          refute_predicate output, :closed?
          assert_equal "id,name\n", decrypt(output.string)
        end

        # Such as the stream that IOStreams uploads to S3 through.
        it "never closes an output stream that has no close, with compress: #{compress}" do
          written = +"".b
          output  = Object.new
          output.define_singleton_method(:write) do |data|
            written << data
            data.bytesize
          end
          writer.stream(output, compress: compress) do |io|
            io.write("id,name\n")
            io.close
          end

          assert_equal "id,name\n", decrypt(written)
        end

        # JRuby's Zlib::GzipWriter#write takes exactly one object, unlike IO#write and MRI's.
        it "yields a stream that writes several objects at once, with compress: #{compress}" do
          output  = StringIO.new(+"".b)
          written = writer.stream(output, compress: compress) { |io| io.write("id,", "name\n") }

          assert_equal 8, written
          assert_equal "id,name\n", decrypt(output.string)
        end

        it "yields a stream that flushes before anything is written, with compress: #{compress}" do
          output = StringIO.new(+"".b)
          writer.stream(output, compress: compress) do |io|
            io.flush
            io.write("id,name\n")
          end

          assert_equal "id,name\n", decrypt(output.string)
        end

        it "yields a stream that takes #write and #<<, with compress: #{compress}" do
          output = StringIO.new(+"".b)
          writer.stream(output, compress: compress) do |io|
            io.write("id,")
            io << "name\n"
          end

          assert_equal "id,name\n", decrypt(output.string)
        end
      end

      describe "options" do
        it "compresses by default, as IOStreams v3.0 did" do
          header = header_of(encrypt(plain))

          assert_predicate header, :compressed?
          assert_operator encrypt(plain).bytesize, :<, plain.bytesize / 2
        end

        it "writes with compress: false" do
          encrypted = encrypt(plain, compress: false)

          refute_predicate header_of(encrypted), :compressed?
          assert_equal plain, decrypt(encrypted)
        end

        it "writes with the cipher of the version" do
          encrypted = encrypt(plain, version: 6)

          assert_equal 6, header_of(encrypted).version
          assert_equal plain, decrypt(encrypted)
        end

        it "writes with a cipher_name" do
          encrypted = encrypt(plain, cipher_name: "aes-256-cbc")

          assert_equal "aes-256-cbc", header_of(encrypted).cipher_name
          assert_equal plain, decrypt(encrypted)
        end

        it "writes with the cipher's own key and a random iv" do
          encrypted = encrypt(plain, random_key: false)
          header    = header_of(encrypted)

          assert_nil header.key
          refute_nil header.iv
          assert_equal plain, decrypt(encrypted)
        end

        it "writes with the cipher's own key and iv, without a header" do
          encrypted = encrypt(plain, compress: false, header: false, random_key: false, random_iv: false)

          refute SymmetricEncryption::Header.present?(encrypted)
          assert_equal plain, decrypt(encrypted)
        end

        it "writes chunks of the chunk_size under an authenticated cipher" do
          encrypted = encrypt(the_large_data, cipher_name: "aes-256-gcm", chunk_size: 1024, compress: false)
          header    = header_of(encrypted)

          assert_predicate header, :chunked?
          assert_equal 1024, header.chunk_size
          assert_equal the_large_data, decrypt(encrypted).b
        end
      end

      describe "when the block leaves early" do
        it "finishes the stream after a break" do
          output = StringIO.new(+"".b)
          writer.stream(output) do |io|
            io.write(plain)
            break
          end

          assert_equal plain, decrypt(output.string)
        end

        [true, false].each do |compress|
          describe "compress: #{compress}" do
            it "writes nothing more when the block raises, and the exception is not tagged" do
              output  = StringIO.new(+"".b)
              written = nil
              error   = assert_raises(SymmetricEncryption::DecryptionError) do
                writer.stream(output, compress: compress, cipher_name: "aes-256-gcm", chunk_size: 1024) do |io|
                  io.write(the_large_data)
                  written = output.string.bytesize
                  SymmetricEncryption.decrypt("not encrypted")
                end
              end

              refute_kind_of ::IOStreams::Errors::StreamError, error
              refute_equal 0, written
              assert_equal written, output.string.bytesize
              refute_predicate output, :closed?
              assert_raises(SymmetricEncryption::DecryptionError) { decrypt(output.string) }
            end

            it "writes nothing more when its thread is killed" do
              output  = StringIO.new(+"".b)
              written = Queue.new
              thread  = Thread.new do
                writer.stream(output, compress: compress, cipher_name: "aes-256-gcm", chunk_size: 1024) do |io|
                  io.write(the_large_data)
                  written << output.string.bytesize
                  sleep
                end
              end
              size = written.pop
              thread.kill.join

              refute_equal 0, size
              assert_equal size, output.string.bytesize
              refute_predicate output, :closed?
              assert_raises(SymmetricEncryption::DecryptionError) { decrypt(output.string) }
            end
          end
        end
      end
    end

    describe ".check" do
      it "accepts the options of the configured cipher" do
        assert_nil writer.check
        assert_nil writer.check(compress: false, header: false, random_key: false, random_iv: false)
        assert_nil writer.check(cipher_name: "aes-256-gcm", chunk_size: 1024)
      end

      it "raises UnknownVersionError for a version that is not configured" do
        assert_raises(SymmetricEncryption::UnknownVersionError) { writer.check(version: 99) }
      end

      it "raises ConfigError when no cipher is configured" do
        primary                    = SymmetricEncryption.cipher
        SymmetricEncryption.cipher = nil

        assert_raises(SymmetricEncryption::ConfigError) { writer.check }
      ensure
        SymmetricEncryption.cipher = primary
      end

      it "raises ArgumentError for options that cannot be combined" do
        assert_raises(ArgumentError) { writer.check(random_iv: false) }
        assert_raises(ArgumentError) { writer.check(cipher_name: "aes-256-cbc", random_key: false, random_iv: false) }
      end

      it "raises ArgumentError for a chunk size that cannot be used" do
        error = assert_raises(ArgumentError) { writer.check(cipher_name: "aes-256-gcm", chunk_size: 1000) }
        assert_includes error.message, "Chunk size 1000 is not supported"
      end
    end
  end
end
