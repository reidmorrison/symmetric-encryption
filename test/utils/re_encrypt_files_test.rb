require_relative "../test_helper"

module SymmetricEncryption
  module Utils
    class ReEncryptFilesTest < Minitest::Test
      describe SymmetricEncryption::Utils::ReEncryptFiles do
        let :the_test_path do
          "tmp/re_encrypt_files_test"
        end

        # Version of a secondary cipher in the test config, used to create "old" encrypted values.
        let :old_version do
          6
        end

        let :re_encrypt do
          SymmetricEncryption::Utils::ReEncryptFiles.new(version: nil)
        end

        let :old_encrypted do
          SymmetricEncryption.cipher(old_version).encrypt("Hello World")
        end

        before do
          FileUtils.rm_rf(the_test_path)
          FileUtils.makedirs(the_test_path)
        end

        after do
          FileUtils.rm_rf(the_test_path)
        end

        describe "#initialize" do
          it "defaults to the current cipher" do
            assert_equal SymmetricEncryption.cipher.version, re_encrypt.version
            assert_equal SymmetricEncryption.cipher.version, re_encrypt.cipher.version
          end

          it "uses the supplied version" do
            assert_equal old_version, SymmetricEncryption::Utils::ReEncryptFiles.new(version: old_version).version
          end

          it "raises when the chunk size cannot be used, before any file is touched" do
            error = assert_raises(SymmetricEncryption::CipherError) do
              SymmetricEncryption::Utils::ReEncryptFiles.new(chunk_size: 1000)
            end

            assert_includes error.message, "Chunk size 1000 is not supported"
          end

          it "raises when the version is unknown" do
            error = assert_raises(SymmetricEncryption::CipherError) do
              SymmetricEncryption::Utils::ReEncryptFiles.new(version: 99)
            end

            assert_includes error.message, "version:99"
          end
        end

        describe "#re_encrypt" do
          it "re-encrypts with the new cipher" do
            new_encrypted = re_encrypt.re_encrypt(old_encrypted)

            refute_equal old_encrypted, new_encrypted
            assert_equal "Hello World", SymmetricEncryption.decrypt(new_encrypted)
            assert_equal SymmetricEncryption.cipher.version, SymmetricEncryption.header(new_encrypted).version
          end

          it "returns the original value when it cannot be decrypted" do
            garbage = "#{SymmetricEncryption.cipher.encoded_magic_header}NotEncryptedAtAll"

            assert_equal garbage, re_encrypt.re_encrypt(garbage)
          end
        end

        describe "#re_encrypt_lines" do
          it "replaces every encrypted value it finds" do
            lines = "password: #{old_encrypted}\nusername: jack\nsecret: #{old_encrypted}\n"

            hits, output = re_encrypt.re_encrypt_lines(lines)

            assert_equal 2, hits
            assert_includes output, "username: jack"
            refute_includes output, old_encrypted
            output.each_line do |line|
              next unless line.start_with?("password: ", "secret: ")

              assert_equal "Hello World", SymmetricEncryption.decrypt(line.split(": ").last.strip)
            end
          end

          it "leaves lines without encrypted values unchanged" do
            lines = "username: jack\npassword: not encrypted\n"

            hits, output = re_encrypt.re_encrypt_lines(lines)

            assert_equal 0, hits
            assert_equal lines, output
          end

          it "leaves lines with invalid encoding unchanged" do
            lines = "username: jack\nbinary: \xC3\x28\n".dup.force_encoding(SymmetricEncryption::BINARY_ENCODING)

            hits, output = re_encrypt.re_encrypt_lines(lines)

            assert_equal 0, hits
            assert_equal lines.bytes, output.bytes
          end
        end

        describe "#re_encrypt_contents" do
          let :file_name do
            "#{the_test_path}/application.yml"
          end

          it "rewrites the file and returns the number of values re-encrypted" do
            File.write(file_name, "password: #{old_encrypted}\n")

            assert_equal 1, re_encrypt.re_encrypt_contents(file_name)

            new_value = File.read(file_name).split(": ").last.strip

            refute_equal old_encrypted, new_value
            assert_equal "Hello World", SymmetricEncryption.decrypt(new_value)
          end

          it "does not rewrite a file without encrypted values" do
            File.write(file_name, "username: jack\n")

            assert_equal 0, re_encrypt.re_encrypt_contents(file_name)
            assert_equal "username: jack\n", File.read(file_name)
          end

          it "skips files larger than 256KB" do
            File.write(file_name, "password: #{old_encrypted}\n#{'#' * 256 * 1024}")

            assert_equal 0, re_encrypt.re_encrypt_contents(file_name)
          end
        end

        describe "#re_encrypt_file" do
          let :file_name do
            "#{the_test_path}/encrypted.dat"
          end

          it "re-encrypts an entire encrypted file" do
            SymmetricEncryption::Writer.write(file_name, "Hello World", version: old_version)

            re_encrypt.re_encrypt_file(file_name)

            assert_equal "Hello World", SymmetricEncryption::Reader.read(file_name)
            ::File.open(file_name, "rb") do |file|
              assert_equal SymmetricEncryption.cipher.version, SymmetricEncryption::Reader.new(file).version
            end
          end

          it "does not leave the temp file behind when it fails" do
            File.write(file_name, "Not an encrypted file")

            assert_raises(StandardError) { re_encrypt.re_encrypt_file(file_name) }
            assert_empty Dir["#{the_test_path}/__re_encrypting_*"]
          end
        end

        describe "#process_directory" do
          it "re-encrypts values within files" do
            File.write("#{the_test_path}/application.yml", "password: #{old_encrypted}\n")

            out, = capture_io { re_encrypt.process_directory("#{the_test_path}/*.yml") }

            assert_includes out, "Re-encrypted 1 encrypted value(s) in"
            assert_equal "Hello World", SymmetricEncryption.decrypt(File.read("#{the_test_path}/application.yml").split(": ").last.strip)
          end

          it "re-encrypts whole files encrypted with an older version" do
            file_name = "#{the_test_path}/encrypted.dat"
            SymmetricEncryption::Writer.write(file_name, "Hello World", version: old_version)

            out, = capture_io { re_encrypt.process_directory("#{the_test_path}/*.dat") }

            assert_includes out, "Re-encrypting entire file"
            assert_equal "Hello World", SymmetricEncryption::Reader.read(file_name)
          end

          it "skips files already encrypted with the current version" do
            file_name = "#{the_test_path}/encrypted.dat"
            SymmetricEncryption::Writer.write(file_name, "Hello World", version: SymmetricEncryption.cipher.version)

            out, = capture_io { re_encrypt.process_directory("#{the_test_path}/*.dat") }

            assert_includes out, "Skipping already re-encrypted file"
          end

          # A directory can hold a file from another application or environment, encrypted with a
          # key that is not configured here. Files are processed in name order, so the one that
          # fails comes first.
          it "names a file it cannot re-encrypt, leaves it alone, and goes on to the others" do
            unknown = "#{the_test_path}/a_unknown_key.dat"
            SymmetricEncryption::Writer.write(unknown, "Hello World", version: old_version)
            bytes = File.binread(unknown)
            # The header's version byte, naming a key that is not configured.
            bytes.setbyte(4, 99)
            File.binwrite(unknown, bytes)
            older = "#{the_test_path}/b_older.dat"
            SymmetricEncryption::Writer.write(older, "Hello World", version: old_version)

            failed = nil
            out,   = capture_io { failed = re_encrypt.process_directory("#{the_test_path}/*.dat") }

            assert_equal [unknown], failed
            assert_includes out, "Failed re-encrypting: #{unknown}"
            assert_equal bytes, File.binread(unknown)
            assert_equal "Hello World", SymmetricEncryption::Reader.read(older)
          end

          it "returns no files when it could re-encrypt every one" do
            File.write("#{the_test_path}/application.yml", "password: #{old_encrypted}\n")

            failed = nil
            capture_io { failed = re_encrypt.process_directory("#{the_test_path}/*.yml") }

            assert_empty failed
          end

          it "skips directories" do
            FileUtils.makedirs("#{the_test_path}/subdir")

            out, = capture_io { re_encrypt.process_directory("#{the_test_path}/*") }

            assert_empty out
          end

          describe "while the current cipher is an authenticated one" do
            before do
              @previous_cipher           = SymmetricEncryption.cipher
              SymmetricEncryption.cipher = gcm_cipher("1234567890ABCDEF" * 2)
            end

            after do
              SymmetricEncryption.cipher = @previous_cipher
            end

            def gcm_cipher(key)
              SymmetricEncryption::Cipher.new(cipher_name: "aes-256-gcm", key: key, iv: "1234567890AB", version: 10)
            end

            it "re-encrypts whole files in chunks of the size it was given" do
              file_name = "#{the_test_path}/encrypted.dat"
              data      = OpenSSL::Random.random_bytes(5_000)
              SymmetricEncryption::Writer.write(file_name, data, version: old_version, compress: false)
              chunked = SymmetricEncryption::Utils::ReEncryptFiles.new(version: nil, chunk_size: 1024)

              capture_io { chunked.process_directory("#{the_test_path}/*.dat") }
              header = SymmetricEncryption::Header.new
              header.parse(File.binread(file_name))

              assert_equal 1024, header.chunk_size
              # Read back through Zlib, which does not return binary strings.
              assert_equal data, SymmetricEncryption::Reader.read(file_name).b
            end

            # Which cannot read a file without a header, so it must not be asked to when deciding
            # whether a file is itself encrypted or holds encrypted values.
            it "re-encrypts values within files" do
              File.write("#{the_test_path}/application.yml", "password: #{old_encrypted}\n")

              out, = capture_io { re_encrypt.process_directory("#{the_test_path}/*.yml") }

              assert_includes out, "Re-encrypted 1 encrypted value(s) in"
              assert_equal "Hello World", SymmetricEncryption.decrypt(File.read("#{the_test_path}/application.yml").split(": ").last.strip)
            end

            # Such as one from another environment whose key has the same version, rather than
            # taking it for a file that holds encrypted values and finding none.
            it "names an encrypted file whose key is not the one configured here" do
              file_name = "#{the_test_path}/encrypted.dat"
              SymmetricEncryption::Writer.write(file_name, "Hello World")
              bytes                      = File.binread(file_name)
              SymmetricEncryption.cipher = gcm_cipher("ABCDEF1234567890" * 2)

              failed = nil
              out,   = capture_io { failed = re_encrypt.process_directory("#{the_test_path}/*.dat") }

              assert_equal [file_name], failed
              assert_includes out, "Failed re-encrypting: #{file_name}"
              assert_equal bytes, File.binread(file_name)
            end
          end
        end
      end
    end
  end
end
