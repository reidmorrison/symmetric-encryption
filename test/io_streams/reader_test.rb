require_relative "helper"
return unless IOStreamsTestHelper.available?

class IOStreamsReaderTest < Minitest::Test
  describe SymmetricEncryption::IOStreams::Reader do
    include IOStreamsTestHelper

    let(:reader) { SymmetricEncryption::IOStreams::Reader }

    let :the_gcm_cipher do
      SymmetricEncryption::Cipher.new(cipher_name: "aes-256-gcm", key: "C" * 32, iv: "D" * 12, version: 9)
    end

    it "takes the options that IOStreams v3.0 took" do
      assert_equal %i[buffer_size version], reader.option_names
    end

    it "is an IOStreams reader" do
      assert_operator reader, :<, ::IOStreams::Reader
    end

    describe "reading the files that IOStreams v3.0 wrote with symmetric-encryption v4.6" do
      %w[
        default uncompressed random_iv_only cipher_key_and_iv no_header compressed_cipher_key cipher_name
        secondary_version
      ].each do |name|
        it "reads #{name}.csv.enc" do
          File.open(fixture_path("#{name}.csv.enc"), "rb") do |file|
            assert_equal plain, reader.stream(file, &:read)
          end
        end
      end

      it "reads empty.csv.enc, which encrypts no data, as no data" do
        assert_equal "", decrypt(fixture("empty.csv.enc"))
      end

      it "reads with a small buffer" do
        assert_equal plain, decrypt(fixture("default.csv.enc"), buffer_size: 128)
      end

      it "reads data without a header with the cipher of the version" do
        encrypted = encrypt(plain, version: 6, header: false, random_key: false, random_iv: false, compress: false)

        assert_equal plain, decrypt(encrypted, version: 6)
      end
    end

    describe ".stream" do
      it "returns the result of the block" do
        assert_equal :done, reader.stream(StringIO.new(fixture("default.csv.enc"))) { :done }
      end

      it "yields a stream that reads a block at a time, and a line at a time" do
        lines = reader.stream(StringIO.new(fixture("default.csv.enc"))) do |io|
          [io.read(3), io.gets, io.eof?]
        end

        assert_equal ["id,", "name,amount\n", false], lines
      end

      [true, false].each do |compress|
        describe "compress: #{compress}" do
          let(:encrypted) { encrypt("José\n", compress: compress) }

          it "never closes the input stream" do
            input = StringIO.new(encrypted)
            reader.stream(input, &:read)

            refute_predicate input, :closed?
          end

          it "never closes the input stream when the block raises" do
            input = StringIO.new(encrypted)
            assert_raises(RuntimeError) { reader.stream(input) { raise "from the block" } }

            refute_predicate input, :closed?
          end

          it "returns bytes, with or without a length, whatever the default external encoding" do
            original                  = Encoding.default_external
            Encoding.default_external = "Windows-1252"
            start, rest               = reader.stream(StringIO.new(encrypted)) { |io| [io.read(3), io.read] }

            assert_equal "Jos".b, start
            assert_equal Encoding::BINARY, start.encoding
            assert_equal "\xC3\xA9\n".b, rest
            assert_equal Encoding::BINARY, rest.encoding
          ensure
            Encoding.default_external = original
          end
        end
      end
    end

    describe "the kind of failure" do
      it "is MissingKey for data whose header names a version that is not configured" do
        encrypted = SymmetricEncryption.with_cipher(the_gcm_cipher) { encrypt(plain) }

        error = assert_raises(SymmetricEncryption::UnknownVersionError) { decrypt(encrypted) }
        assert_kind_of ::IOStreams::Errors::MissingKey, error
      end

      it "is MissingKey for data without a header, read with a version that is not configured" do
        encrypted = encrypt(plain, compress: false, header: false, random_key: false, random_iv: false)

        error = assert_raises(SymmetricEncryption::UnknownVersionError) { decrypt(encrypted, version: 99) }
        assert_kind_of ::IOStreams::Errors::MissingKey, error
      end

      it "is MissingKey when no cipher is configured" do
        encrypted = fixture("default.csv.enc")
        primary   = SymmetricEncryption.cipher
        begin
          SymmetricEncryption.cipher = nil
          error = assert_raises(SymmetricEncryption::ConfigError) { decrypt(encrypted) }
        ensure
          SymmetricEncryption.cipher = primary
        end

        assert_kind_of ::IOStreams::Errors::MissingKey, error
      end

      it "is Corrupt for data that is not encrypted" do
        error = assert_raises(SymmetricEncryption::DecryptionError) { decrypt(plain) }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
      end

      it "is Corrupt for data that was cut short" do
        encrypted = fixture("uncompressed.csv.enc")

        error = assert_raises(SymmetricEncryption::DecryptionError) { decrypt(encrypted[0...-7]) }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
      end

      it "is Corrupt for compressed data that was damaged, which aes-128-cbc does not notice" do
        encrypted                         = fixture("default.csv.enc").b
        encrypted[encrypted.bytesize / 2] = (encrypted.getbyte(encrypted.bytesize / 2) ^ 0xFF).chr

        error = assert_raises(StandardError) { decrypt(encrypted) }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
        assert_kind_of ::Zlib::Error, error
      end

      it "is Corrupt for an authenticated stream that was damaged" do
        encrypted                         = encrypt(plain, cipher_name: "aes-256-gcm", chunk_size: 1024).b
        encrypted[encrypted.bytesize / 2] = (encrypted.getbyte(encrypted.bytesize / 2) ^ 0xFF).chr

        error = assert_raises(SymmetricEncryption::DecryptionError) { decrypt(encrypted) }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
      end

      it "is Corrupt for an authenticated stream that lost its last chunks" do
        encrypted = encrypt(plain, cipher_name: "aes-256-gcm", chunk_size: 1024, compress: false)

        error = assert_raises(SymmetricEncryption::DecryptionError) { decrypt(encrypted[0, encrypted.bytesize / 2]) }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
      end

      describe "for empty data, which the writer never writes" do
        it "is Corrupt" do
          error = assert_raises(::IOStreams::Errors::StreamFailure) { decrypt("") }
          assert_kind_of ::IOStreams::Errors::Corrupt, error
          assert_equal "The encrypted data is empty", error.message
        end

        it "is Corrupt when the primary cipher is authenticated, which reads it as not encrypted" do
          error = SymmetricEncryption.with_cipher(the_gcm_cipher) do
            assert_raises(::IOStreams::Errors::StreamFailure) { decrypt("") }
          end

          assert_kind_of ::IOStreams::Errors::Corrupt, error
          assert_equal "The encrypted data is empty", error.message
        end

        it "is Corrupt when no cipher is configured" do
          primary = SymmetricEncryption.cipher
          begin
            SymmetricEncryption.cipher = nil
            error = assert_raises(::IOStreams::Errors::StreamFailure) { decrypt("") }
          ensure
            SymmetricEncryption.cipher = primary
          end

          assert_kind_of ::IOStreams::Errors::Corrupt, error
        end

        it "is Corrupt for a version that is not configured" do
          error = assert_raises(::IOStreams::Errors::StreamFailure) { decrypt("", version: 99) }
          assert_kind_of ::IOStreams::Errors::Corrupt, error
        end

        it "never calls the block" do
          called = false
          assert_raises(::IOStreams::Errors::StreamFailure) { reader.stream(StringIO.new("")) { called = true } }

          refute called
        end
      end

      it "never closes the input stream" do
        input = StringIO.new(plain)
        assert_raises(SymmetricEncryption::DecryptionError) { reader.stream(input, &:read) }

        refute_predicate input, :closed?
      end

      describe "of an exception that the block raises" do
        it "is none, even when it is an exception that the gem raises for this stream" do
          error = assert_raises(SymmetricEncryption::DecryptionError) do
            reader.stream(StringIO.new(fixture("default.csv.enc"))) { SymmetricEncryption.decrypt("not encrypted") }
          end
          refute_kind_of ::IOStreams::Errors::StreamError, error
        end

        it "is none for an exception of Zlib" do
          error = assert_raises(::Zlib::GzipFile::Error) do
            reader.stream(StringIO.new(fixture("default.csv.enc"))) { Zlib.gunzip("not gzip") }
          end
          refute_kind_of ::IOStreams::Errors::StreamError, error
        end
      end
    end
  end
end
