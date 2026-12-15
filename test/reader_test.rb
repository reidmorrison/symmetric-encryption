require_relative "test_helper"
require "stringio"

# Unit Test for SymmetricEncrypted::ReaderStream
#
class ReaderTest < Minitest::Test
  describe SymmetricEncryption::Reader do
    before do
      @data = [
        "Hello World\n",
        "Keep this secret\n",
        "And keep going even further and further..."
      ]
      @data_str = @data.inject(+"") { |sum, str| sum << str }
      @data_len = @data_str.length
      # Use Cipher 0 since it does not always include a header
      @cipher = SymmetricEncryption.cipher(0)
      @data_encrypted_without_header = @cipher.binary_encrypt(@data_str, header: false)

      header = SymmetricEncryption::Header.new(
        version:     @cipher.version,
        iv:          @cipher.iv,
        key:         @cipher.send(:key),
        cipher_name: @cipher.cipher_name
      )
      @data_encrypted_with_header = @cipher.binary_encrypt(@data_str, header: header)

      # Verify regular decrypt can decrypt this string
      @cipher.binary_decrypt(@data_encrypted_without_header)
      @cipher.binary_decrypt(@data_encrypted_with_header)

      refute_equal @data_encrypted_without_header, @data_encrypted_with_header
    end

    [true, false].each do |header|
      describe header do
        before do
          @data_encrypted = header ? @data_encrypted_with_header : @data_encrypted_without_header
        end

        it "#read()" do
          stream = StringIO.new(@data_encrypted)
          # Version 0 supplied if the file/stream does not have a header
          decrypted = SymmetricEncryption::Reader.open(stream, version: 0, &:read)

          assert_equal @data_str, decrypted
        end

        it "#read(size) followed by #read()" do
          stream = StringIO.new(@data_encrypted)
          # Version 0 supplied if the file/stream does not have a header
          decrypted = SymmetricEncryption::Reader.open(stream, version: 0) do |file|
            file.read(10)
            file.read
          end

          assert_equal @data_str[10..], decrypted
        end

        it "#each_line" do
          stream = StringIO.new(@data_encrypted)
          i      = 0
          # Version 0 supplied if the file/stream does not have a header
          SymmetricEncryption::Reader.open(stream, version: 0) do |file|
            file.each_line do |line|
              assert_equal @data[i], line
              i += 1
            end
          end
        end

        it "#read(size)" do
          stream = StringIO.new(@data_encrypted)
          # Version 0 supplied if the file/stream does not have a header
          SymmetricEncryption::Reader.open(stream, version: 0) do |file|
            index = 0
            [0, 10, 5, 5000].each do |size|
              buf = file.read(size)
              if size.zero?
                assert_equal "", buf
              else
                assert_equal @data_str[index..(index + size - 1)], buf
              end
              index += size
            end
          end
        end
      end
    end

    [
      # No Header
      {header: false, random_key: false, random_iv: false, compress: false},
      # Default Header with random key and iv
      {},
      # Header with no compression ( default anyway )
      {compress: false},
      # Compress and use Random key, iv
      {compress: true},
      # Header but not random key or iv
      {random_key: false},
      # Random iv only
      {random_key: false, random_iv: true},
      # Random iv only with compression
      {random_iv: true, compress: true}
    ].each do |options|
      %i[data empty blank].each do |usecase|
        describe "read from #{usecase} file with options: #{options.inspect}" do
          before do
            case usecase
            when :data
              # Create encrypted file
              @eof       = false
              @file_name = "_test"
              @header    = (options[:header] != false)
              SymmetricEncryption::Writer.open(@file_name, **options) do |file|
                @data.inject(0) { |sum, str| sum + file.write(str) }
              end
            when :empty
              @data_str  = ""
              @eof       = true
              @file_name = "_test_empty"
              @header    = (options[:header] != false)
              SymmetricEncryption::Writer.open(@file_name, **options) do |file|
                # Leave data portion empty
              end
            when :blank
              @data_str  = ""
              @eof       = true
              @file_name = File.join(File.dirname(__FILE__), "config/empty.csv")
              @header    = false

              assert_equal 0, File.size(@file_name)
            else
              raise "Unhandled usecase: #{usecase}"
            end
            @data_size = @data_str.length
          end

          after do
            File.delete(@file_name) if File.exist?(@file_name) && !@file_name.end_with?("empty.csv")
          end

          it ".empty?" do
            assert_equal @data_size.zero?, SymmetricEncryption::Reader.empty?(@file_name)
            assert_raises Errno::ENOENT do
              SymmetricEncryption::Reader.empty?("missing_file")
            end
          end

          it ".header_present?" do
            assert_equal @header, SymmetricEncryption::Reader.header_present?(@file_name)
            assert_raises Errno::ENOENT do
              SymmetricEncryption::Reader.header_present?("missing_file")
            end
          end

          it ".open return Zlib::GzipReader when compressed" do
            file = SymmetricEncryption::Reader.open(@file_name)
            # assert_equal (@header && (options[:compress]||false)), file.is_a?(Zlib::GzipReader)
            file.close
          end

          it "#read" do
            data   = nil
            eof    = nil
            result = SymmetricEncryption::Reader.open(@file_name) do |file|
              eof  = file.eof?
              data = file.read
            end

            assert_equal @eof, eof
            assert_equal @data_str, data
            assert_equal @data_str, result
          end

          it "#read(size)" do
            file = SymmetricEncryption::Reader.open(@file_name)
            eof  = file.eof?
            data = file.read(4096)
            file.close

            assert_equal @eof, eof
            if @data_size.positive?
              assert_equal @data_str, data
            else
              assert_nil data
            end
          end

          it "#read(size, outbuf)" do
            file = SymmetricEncryption::Reader.open(@file_name)
            # Not supported with compressed files
            if file.is_a?(SymmetricEncryption::Reader)
              eof           = file.eof?
              output_buffer = +"buffer"
              data          = file.read(4096, output_buffer)
              file.close

              assert_equal @eof, eof
              if @data_size.positive?
                assert_equal @data_str, data
                assert_same data, output_buffer
              else
                assert_nil data
                assert_empty output_buffer
              end
            end
          end

          it "#each_line" do
            SymmetricEncryption::Reader.open(@file_name) do |file|
              i = 0
              file.each_line do |line|
                assert_equal @data[i], line
                i += 1
              end
            end
          end

          it "#rewind" do
            decrypted = SymmetricEncryption::Reader.open(@file_name) do |file|
              file.read
              file.rewind
              file.read
            end

            assert_equal @data_str, decrypted
          end

          it "#gets(nil,size)" do
            file = SymmetricEncryption::Reader.open(@file_name)
            eof  = file.eof?
            data = file.gets(nil, 4096)
            file.close

            assert_equal @eof, eof
            if @data_size.positive?
              assert_equal @data_str, data
            elsif defined?(JRuby)
              # On JRuby Zlib::GzipReader.new(file) returns '' instead of nil on an empty file
              assert_predicate data, :blank?
            else
              assert_nil data
            end
          end

          it "#gets(delim)" do
            SymmetricEncryption::Reader.open(@file_name) do |file|
              i = 0
              while (line = file.gets("\n"))
                assert_equal @data[i], line
                i += 1
              end

              assert_equal (@data_size.positive? ? 3 : 0), i
            end
          end

          it "#gets(delim,size)" do
            SymmetricEncryption::Reader.open(@file_name) do |file|
              i = 0
              i += 1 while file.gets("\n", 128)

              assert_equal (@data_size.positive? ? 3 : 0), i
            end
          end
        end
      end
    end

    describe "reading from files with previous keys" do
      before do
        @file_name = "_test"
        # Create encrypted file with old encryption key
        SymmetricEncryption::Writer.open(@file_name, version: 0) do |file|
          @data.inject(0) { |sum, str| sum + file.write(str) }
        end
      end

      after do
        FileUtils.rm_f(@file_name)
      end

      it "decrypt from file in a single read" do
        decrypted = SymmetricEncryption::Reader.open(@file_name, &:read)

        assert_equal @data_str, decrypted
      end

      it "decrypt from file a line at a time" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          i = 0
          file.each_line do |line|
            assert_equal @data[i], line
            i += 1
          end
        end
      end

      it "support rewind" do
        decrypted = SymmetricEncryption::Reader.open(@file_name) do |file|
          file.read
          file.rewind
          file.read
        end

        assert_equal @data_str, decrypted
      end
    end

    describe "reading from files with previous keys without a header" do
      before do
        @file_name = "_test"
        # Create encrypted file with old encryption key
        SymmetricEncryption::Writer.open(@file_name, version: 0, header: false, random_key: false, random_iv: false, compress: false) do |file|
          @data.inject(0) { |sum, str| sum + file.write(str) }
        end
      end

      after do
        FileUtils.rm_f(@file_name)
      rescue Errno::EACCES
        # Required for Windows
        nil
      end

      it "decrypt from file in a single read" do
        decrypted = SymmetricEncryption::Reader.open(@file_name, version: 0, &:read)

        assert_equal @data_str, decrypted
      end

      it "decrypt from file in a single read with different version" do
        # Should fail since file was encrypted using version 0 key
        assert_raises SymmetricEncryption::DecryptionError do
          SymmetricEncryption::Reader.read(@file_name, version: 1)
        end
      end
    end

    # Decided from the start of the file alone, so that the answer does not depend on which
    # ciphers are configured here.
    describe ".header_present?" do
      before do
        @file_name       = "tmp/reader_header_present_test"
        @previous_cipher = SymmetricEncryption.cipher
        FileUtils.makedirs("tmp")
      end

      after do
        SymmetricEncryption.cipher = @previous_cipher
        FileUtils.rm_f(@file_name)
      end

      def gcm_cipher(key)
        SymmetricEncryption::Cipher.new(cipher_name: "aes-256-gcm", key: key, iv: "1234567890AB", version: 10)
      end

      # Which cannot read a stream without a header, so asking it to would raise.
      it "is false for a file that is not encrypted while the default cipher is an authenticated one" do
        File.write(@file_name, @data_str)
        SymmetricEncryption.cipher = gcm_cipher("1234567890ABCDEF" * 2)

        refute SymmetricEncryption::Reader.header_present?(@file_name)
      end

      it "is false for an empty file" do
        File.write(@file_name, "")

        refute SymmetricEncryption::Reader.header_present?(@file_name)
      end

      it "is true for an encrypted file whose key version is not configured here" do
        SymmetricEncryption::Writer.write(@file_name, @data_str)
        bytes = File.binread(@file_name)
        bytes.setbyte(4, 99)
        File.binwrite(@file_name, bytes)

        assert SymmetricEncryption::Reader.header_present?(@file_name)
      end

      it "is true for an encrypted file whose key is not the one configured here" do
        SymmetricEncryption.cipher = gcm_cipher("1234567890ABCDEF" * 2)
        SymmetricEncryption::Writer.write(@file_name, @data_str)
        SymmetricEncryption.cipher = gcm_cipher("ABCDEF1234567890" * 2)

        assert SymmetricEncryption::Reader.header_present?(@file_name)
      end
    end

    describe "stream methods" do
      before do
        @file_name = "tmp/reader_stream_test"
        FileUtils.makedirs("tmp")
        SymmetricEncryption::Writer.write(@file_name, @data_str, compress: false)
      end

      after do
        FileUtils.rm_f(@file_name)
      end

      it "#flush skips a stream beneath it that has no flush" do
        source = StringIO.new(File.binread(@file_name))
        stream = Object.new
        stream.define_singleton_method(:read) { |*args| source.read(*args) }
        stream.define_singleton_method(:eof?) { source.eof? }
        reader = SymmetricEncryption::Reader.new(stream)

        assert_same reader, reader.flush
        assert_equal @data_str, reader.read
      end

      # Reading from the stream beneath it would return the encrypted data.
      it "#flush returns the reader, as IO#flush returns the IO, never the stream beneath it" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          assert_same file, file.flush
          assert_equal @data_str, file.flush.read
        end
      end

      it "#size returns the encrypted size" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          assert_equal File.size(@file_name), file.size
        end
      end

      it "#readline returns each line" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          assert_equal @data[0], file.readline
          assert_equal @data[1], file.readline
        end
      end

      it "#readline raises at the end of the file" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          file.read
          assert_raises(EOFError) { file.readline }
        end
      end

      it "#gets with a length" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          assert_equal @data_str[0, 5], file.gets(nil, 5)
        end
      end

      it "#seek to an absolute position" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          file.read(5)

          assert_equal 0, file.seek(10, IO::SEEK_SET)
          assert_equal @data_str[10..], file.read
        end
      end

      it "#seek forwards from the current position" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          file.read(5)
          file.seek(5, IO::SEEK_CUR)

          assert_equal @data_str[10..], file.read
        end
      end

      it "#seek backwards from the current position" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          file.read(15)
          file.seek(-5, IO::SEEK_CUR)

          assert_equal @data_str[10..], file.read
        end
      end

      it "#seek relative to the end of the file" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          file.seek(-10, IO::SEEK_END)

          assert_equal @data_str[-10..], file.read
        end
      end

      it "#seek raises for an unknown whence" do
        SymmetricEncryption::Reader.open(@file_name) do |file|
          assert_raises(ArgumentError) { file.seek(0, :bad_whence) }
        end
      end
    end

    # Whether the block form of `.open` closes the stream it was given is exactly what is under
    # test here, so these streams are deliberately opened without a block.
    # rubocop:disable-next Style/FileOpen
    describe "closing" do
      before do
        @file_name = "tmp/reader_close_test"
        FileUtils.makedirs("tmp")
      end

      after do
        FileUtils.rm_f(@file_name)
      end

      [true, false].each do |compress|
        describe "compress: #{compress}" do
          before do
            SymmetricEncryption::Writer.write(@file_name, @data_str, compress: compress)
          end

          it "closes the stream it was given" do
            stream = File.open(@file_name, "rb")
            SymmetricEncryption::Reader.open(stream, &:read)

            assert_predicate stream, :closed?
          end

          it "closes the file it opened" do
            reader = nil
            SymmetricEncryption::Reader.open(@file_name) { |file| reader = file }

            assert_predicate reader, :closed?
          end

          it "leaves the stream open without a block, it belongs to the caller" do
            stream = File.open(@file_name, "rb")
            reader = SymmetricEncryption::Reader.open(stream)

            refute_predicate stream, :closed?

            reader.close

            assert_predicate stream, :closed?
          end
        end
      end

      it "#closed? is public so that .open can close the reader" do
        assert SymmetricEncryption::Reader.public_method_defined?(:closed?)
      end

      it "#closed? follows the underlying stream" do
        SymmetricEncryption::Writer.write(@file_name, @data_str, compress: false)
        stream = File.open(@file_name, "rb")
        reader = SymmetricEncryption::Reader.new(stream)

        refute_predicate reader, :closed?

        stream.close

        assert_predicate reader, :closed?
      end

      describe "when the stream cannot be opened" do
        # A header naming a key version that this configuration does not have.
        let(:the_unknown_version) { SymmetricEncryption::Header.new(version: 77).to_s + ("x" * 64) }

        # Fails its auth tag check, which the reader makes before .open hands it out.
        let(:the_tampered_data) do
          stream = StringIO.new
          SymmetricEncryption::Writer.open(stream, cipher_name: "aes-256-gcm", compress: false) { |file| file.write(@data_str) }
          data = stream.string
          data.setbyte(-1, data.getbyte(-1) ^ 0xFF)
          data
        end

        it "closes the file it opened, when its header names a key that is not configured" do
          File.binwrite(@file_name, the_unknown_version)
          opened = files_opened_by do
            assert_raises(SymmetricEncryption::UnknownVersionError) { SymmetricEncryption::Reader.open(@file_name, &:read) }
          end

          assert_equal 1, opened.size
          assert_predicate opened.first, :closed?
        end

        it "closes the file it opened, given a misspelt keyword" do
          File.binwrite(@file_name, the_unknown_version)
          opened = files_opened_by do
            assert_raises(ArgumentError) { SymmetricEncryption::Reader.open(@file_name, versoin: 2, &:read) }
          end

          assert_predicate opened.first, :closed?
        end

        it "closes the file it opened without a block, when the data fails to decrypt" do
          File.binwrite(@file_name, the_tampered_data)
          opened = files_opened_by do
            assert_raises(SymmetricEncryption::DecryptionError) do
              SymmetricEncryption::Reader.open(@file_name)
            end
          end

          assert_predicate opened.first, :closed?
        end

        it "leaves a stream that was passed in open, since it is still the caller's" do
          stream = StringIO.new(the_tampered_data)
          assert_raises(SymmetricEncryption::DecryptionError) do
            SymmetricEncryption::Reader.open(stream, &:read)
          end

          refute_predicate stream, :closed?
        end
      end
    end

    describe "data larger than the buffer size" do
      before do
        @file_name = "tmp/reader_large_test"
        FileUtils.makedirs("tmp")
        @large_data = "Hello World\n" * 5_000
        SymmetricEncryption::Writer.write(@file_name, @large_data, compress: false)
      end

      after do
        FileUtils.rm_f(@file_name)
      end

      it "reads across blocks" do
        assert_equal @large_data, SymmetricEncryption::Reader.read(@file_name)
      end

      it "reads a fixed length across blocks" do
        SymmetricEncryption::Reader.open(@file_name, buffer_size: 512) do |file|
          assert_equal @large_data[0, 4_096], file.read(4_096)
        end
      end

      it "reads line by line across blocks" do
        count = 0
        SymmetricEncryption::Reader.open(@file_name, buffer_size: 512) do |file|
          file.each_line { |_line| count += 1 }
        end

        assert_equal 5_000, count
      end
    end
  end
end
