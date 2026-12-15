require_relative "helper"
require "open3"
return unless IOStreamsTestHelper.available?

class IOStreamsFormatTest < Minitest::Test
  describe SymmetricEncryption::IOStreams::Format do
    include IOStreamsTestHelper

    let(:format) { SymmetricEncryption::IOStreams::Format }

    it "answers everything that IOStreams asks of a registered format" do
      assert_empty ::IOStreams::StreamFormat.missing_methods(format)
    end

    it "reads with the reader and writes with the writer" do
      assert_equal SymmetricEncryption::IOStreams::Reader, format.reader_class
      assert_equal SymmetricEncryption::IOStreams::Writer, format.writer_class
    end

    it "is encrypted, and leaves whether it is compressed to its header" do
      assert_predicate format, :encrypted?
      refute_predicate format, :compressed?
    end

    it "takes the options of the writer when reading, since a path shares them, and ignores them" do
      assert_nil format.validate_options(:reader, {compress: false, chunk_size: 1024}, name: :enc)
    end

    it "raises for an option that neither takes" do
      error = assert_raises(ArgumentError) { format.validate_options(:writer, {compresss: false}, name: :enc) }
      assert_includes error.message, ":compresss"
    end

    # IOStreams v3.1 reads and writes .enc through this format. Registering it here does the same
    # with IOStreams v3.0, which registers a copy of its own.
    describe "as the format of a .enc path" do
      before do
        @previous = ::IOStreams.extension(:enc)
        ::IOStreams.register_extension(:enc, format)
        @dir = Dir.mktmpdir("symmetric_encryption_io_streams")
      end

      after do
        ::IOStreams.register_extension(:enc, @previous)
        FileUtils.remove_entry(@dir)
      end

      let(:file_name) { File.join(@dir, "customers.csv.enc") }

      %w[default uncompressed no_header compressed_cipher_key secondary_version].each do |name|
        it "reads #{name}.csv.enc, as IOStreams v3.0 wrote it" do
          assert_equal plain, ::IOStreams.path(fixture_path("#{name}.csv.enc")).read
        end
      end

      it "writes what it reads" do
        ::IOStreams.path(file_name).write(plain)

        refute_equal plain, File.binread(file_name)
        assert_equal plain, ::IOStreams.path(file_name).read
      end

      it "writes and reads a line at a time" do
        ::IOStreams.path(file_name).writer(:line) do |io|
          io << "first line"
          io << "second line"
        end

        lines = []
        ::IOStreams.path(file_name).each { |line| lines << line } # rubocop:disable Style/MapIntoArray

        assert_equal ["first line", "second line"], lines
      end

      # IOStreams v3.0 does not wrap the stream that a format's writer yields, which with compress: false
      # takes only #write and #<<, so files.md points to writer(:line) for lines.
      it "writes and reads a line at a time without compressing" do
        ::IOStreams.path(file_name).option(:enc, compress: false).writer(:line) do |io|
          io << "first line"
          io << "second line"
        end

        refute_predicate header_of(File.binread(file_name)), :compressed?
        assert_equal "first line\nsecond line\n", ::IOStreams.path(file_name).read
      end

      it "writes with the options set on the path" do
        ::IOStreams.path(file_name).option(:enc, compress: false, cipher_name: "aes-256-gcm", chunk_size: 1024).write(plain)
        header = header_of(File.binread(file_name))

        refute_predicate header, :compressed?
        assert_equal 1024, header.chunk_size
        assert_equal plain, ::IOStreams.path(file_name).read
      end

      it "raises for an option that neither takes, when it is set" do
        assert_raises(ArgumentError) { ::IOStreams.path(file_name).option(:enc, compresss: false) }
      end

      it "keeps an existing file when the options cannot be used" do
        File.write(file_name, "precious")

        assert_raises(SymmetricEncryption::UnknownVersionError) do
          ::IOStreams.path(file_name).option(:enc, version: 99).write(plain)
        end
        assert_equal "precious", File.read(file_name)
      end

      it "tags a file that is not encrypted as Corrupt" do
        File.write(file_name, plain)

        error = assert_raises(SymmetricEncryption::DecryptionError) { ::IOStreams.path(file_name).read }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
      end

      it "tags an empty file as Corrupt" do
        File.write(file_name, "")

        error = assert_raises(::IOStreams::Errors::StreamFailure) { ::IOStreams.path(file_name).read }
        assert_kind_of ::IOStreams::Errors::Corrupt, error
      end

      it "decrypts and decompresses a .gz within a .enc" do
        name = File.join(@dir, "customers.csv.gz.enc")
        ::IOStreams.path(name).write(plain)

        assert_equal plain, ::IOStreams.path(name).read
        assert_equal plain, Zlib.gunzip(SymmetricEncryption::Reader.read(name))
      end
    end

    # Run in a process of their own, since this one has already loaded both.
    describe "loading" do
      # Puts this checkout's lib first once the bundle is set up, as test_helper.rb does, since the
      # bundle can hold the gem from another path.
      def run_ruby(script)
        lib = File.expand_path("../../lib", __dir__)
        Open3.capture2e(RbConfig.ruby, "-rbundler/setup", "-e", "$LOAD_PATH.unshift(#{lib.dump})\n#{script}")
      end

      it "does not load IOStreams when the gem is required, until the format is referenced" do
        output, status = run_ruby(<<~RUBY)
          require "symmetric_encryption"
          abort("IOStreams was loaded") if defined?(::IOStreams)
          # How IOStreams v3.1 asks whether this gem has the format, which sees the autoload without loading it.
          abort("No format") unless SymmetricEncryption.const_defined?(:IOStreams)
          abort("IOStreams was loaded by const_defined?") if defined?(::IOStreams)
          SymmetricEncryption::IOStreams::Format
          abort("IOStreams was not loaded") unless defined?(::IOStreams::StreamFormat)
          puts "ok"
        RUBY

        assert_predicate status, :success?, output
        assert_equal "ok\n", output
      end

      it "needs no cipher to load the format" do
        output, status = run_ruby(<<~RUBY)
          require "symmetric_encryption"
          format = SymmetricEncryption::IOStreams::Format
          p [format.reader_class, format.writer_class, format.encrypted?]
        RUBY

        assert_predicate status, :success?, output
        assert_equal "[SymmetricEncryption::IOStreams::Reader, SymmetricEncryption::IOStreams::Writer, true]\n", output
      end
    end
  end
end
