require_relative "test_helper"

class ExceptionTest < Minitest::Test
  describe SymmetricEncryption::Error do
    let :the_cbc_cipher do
      SymmetricEncryption::Cipher.new(cipher_name: "aes-256-cbc", key: "A" * 32, iv: "B" * 16, version: 9)
    end

    let :the_gcm_cipher do
      SymmetricEncryption::Cipher.new(cipher_name: "aes-256-gcm", key: "C" * 32, iv: "D" * 12, version: 9)
    end

    describe "hierarchy" do
      it "is a StandardError, so that `rescue => e` rescues it" do
        assert_operator SymmetricEncryption::Error, :<, StandardError
      end

      it "puts a version that no configured cipher has under ConfigError" do
        assert_operator SymmetricEncryption::UnknownVersionError, :<, SymmetricEncryption::ConfigError
        assert_operator SymmetricEncryption::ConfigError, :<, SymmetricEncryption::Error
      end

      it "keeps a decrypted value of the wrong type apart from data that cannot be decrypted" do
        assert_operator SymmetricEncryption::CoercionError, :<, SymmetricEncryption::Error
        refute_operator SymmetricEncryption::CoercionError, :<, SymmetricEncryption::DecryptionError
        refute_operator SymmetricEncryption::CoercionError, :<, SymmetricEncryption::ConfigError
      end

      it "keeps data that cannot be decrypted apart from a key that is missing" do
        assert_operator SymmetricEncryption::DecryptionError, :<, SymmetricEncryption::Error
        refute_operator SymmetricEncryption::DecryptionError, :<, SymmetricEncryption::ConfigError
        refute_operator SymmetricEncryption::UnknownVersionError, :<, SymmetricEncryption::DecryptionError
      end
    end

    describe "CipherError" do
      it "is the deprecated name of Error, so that rescuing it rescues everything it did" do
        capture_io do
          [SymmetricEncryption::DecryptionError, SymmetricEncryption::UnknownVersionError].each do |klass|
            rescued =
              begin
                raise(klass, "failed")
              rescue SymmetricEncryption::CipherError => e
                e
              end

            assert_instance_of klass, rescued
          end
        end
      end

      it "warns that it is deprecated" do
        deprecated           = Warning[:deprecated]
        Warning[:deprecated] = true

        assert_output(nil, /CipherError is deprecated/) { SymmetricEncryption::CipherError }
      ensure
        Warning[:deprecated] = deprecated
      end
    end

    describe "DecryptionError.translate" do
      it "returns the value of the block" do
        assert_equal(:decrypted, SymmetricEncryption::DecryptionError.translate { :decrypted })
      end

      it "raises in place of OpenSSL's error, which it keeps as the cause" do
        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption::DecryptionError.translate { raise(OpenSSL::Cipher::CipherError, "bad decrypt") }
        end

        assert_instance_of OpenSSL::Cipher::CipherError, error.cause
        assert_includes error.message, "(bad decrypt)"
      end

      it "raises in place of Zlib's errors, for compressed data that cannot be decompressed" do
        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption::DecryptionError.translate { Zlib::Inflate.inflate("not compressed") }
        end

        assert_kind_of Zlib::Error, error.cause
      end

      it "raises in place of an ArgumentError, which OpenSSL raises for a key or iv of the wrong length" do
        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption::DecryptionError.translate { raise(ArgumentError, "iv must be 16 bytes") }
        end

        assert_includes error.message, "(iv must be 16 bytes)"
      end

      it "names the class of an error that has no message, as OpenSSL's AuthTagError has none" do
        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption::DecryptionError.translate { raise(OpenSSL::Cipher::CipherError, "") }
        end

        assert_includes error.message, "(OpenSSL::Cipher::CipherError)"
      end

      it "lets any other error through unchanged" do
        assert_raises(TypeError) { SymmetricEncryption::DecryptionError.translate { raise(TypeError, "mistake") } }
        assert_raises(SymmetricEncryption::UnknownVersionError) do
          SymmetricEncryption::DecryptionError.translate { SymmetricEncryption.cipher(99) }
        end
      end
    end

    describe "decrypting a value" do
      it "raises UnknownVersionError, a ConfigError, for a header that names a version no cipher has" do
        value = the_gcm_cipher.encrypt("hello")

        error = assert_raises(SymmetricEncryption::UnknownVersionError) { SymmetricEncryption.decrypt(value) }
        assert_kind_of SymmetricEncryption::ConfigError, error
        assert_includes error.message, "version:9"
      end

      # The header of an unauthenticated value is not covered by anything, so its flags can be
      # changed without the decryption itself failing.
      it "raises DecryptionError, not Zlib's error, for a value whose compressed flag was turned on" do
        value = the_cbc_cipher.binary_encrypt("hello world", header: true)
        value.setbyte(5, value.getbyte(5) | 0b1000_0000)

        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_cbc_cipher) { the_cbc_cipher.binary_decrypt(value) }
        end
        assert_kind_of Zlib::Error, error.cause
      end

      it "raises DecryptionError, not OpenSSL's ArgumentError, for a header holding an iv of the wrong length" do
        value = SymmetricEncryption::Header.new(version: 9, iv: "x" * 5).to_s + ("0" * 16)

        assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_cbc_cipher) { the_cbc_cipher.binary_decrypt(value) }
        end
      end

      it "raises DecryptionError for a header holding an auth tag of the wrong length" do
        header = SymmetricEncryption::Header.new(version: 9, iv: "D" * 12, auth_tag: "T" * 16).to_s
        value  = "#{header.byteslice(0, header.bytesize - 18)}#{[4].pack('v')}TTTT"

        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_gcm_cipher) { the_gcm_cipher.binary_decrypt(value) }
        end
        assert_includes error.message, "The header is not valid. The auth tag must be exactly 16 bytes"
      end

      it "raises DecryptionError for a header holding a chunk size that cannot be used" do
        header = SymmetricEncryption::Header.new(version: 9, iv: "D" * 8, chunk_size: 1024).to_s
        header.setbyte(header.bytesize - 1, 3)

        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_gcm_cipher) { SymmetricEncryption::Header.new.parse(header) }
        end
        assert_includes error.message, "The header is not valid. Chunk size 8 is not supported"
      end
    end

    describe "decoding a value" do
      let :the_urlsafe_cipher do
        SymmetricEncryption::Cipher.new(
          cipher_name: "aes-256-cbc", key: "A" * 32, iv: "B" * 16, version: 9, encoding: :base64urlsafe
        )
      end

      it "raises DecryptionError, not ArgumentError, for a value that is not in the cipher's encoding" do
        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_urlsafe_cipher) { SymmetricEncryption.decrypt("not encrypted!") }
        end
        assert_kind_of ArgumentError, error.cause
      end

      it "has try_decrypt return nil for it" do
        assert_nil(SymmetricEncryption.with_cipher(the_urlsafe_cipher) { SymmetricEncryption.try_decrypt("not encrypted!") })
      end
    end

    describe ".try_decrypt" do
      it "returns nil for a value whose version no cipher has" do
        assert_nil SymmetricEncryption.try_decrypt(the_gcm_cipher.encrypt("hello"))
      end

      it "still raises when no cipher has been configured, which is not a fault of the value" do
        primary                    = SymmetricEncryption.cipher
        SymmetricEncryption.cipher = nil

        assert_raises(SymmetricEncryption::ConfigError) { SymmetricEncryption.try_decrypt("value") }
      ensure
        SymmetricEncryption.cipher = primary
      end
    end

    describe "reading a stream" do
      it "says that an empty stream under an authenticated cipher is empty, or not encrypted" do
        error = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_gcm_cipher) { SymmetricEncryption::Reader.new(StringIO.new("")) }
        end
        assert_includes error.message, "It is empty, not encrypted or changed"
      end

      it "raises DecryptionError, not OpenSSL's ArgumentError, for a header holding an iv of the wrong length" do
        stream = StringIO.new(SymmetricEncryption::Header.new(version: 9, iv: "x" * 5).to_s + ("0" * 32))

        assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_cbc_cipher) { SymmetricEncryption::Reader.read(stream) }
        end
      end

      it "raises DecryptionError, not ChunkedStream's ArgumentError, for a chunked header with a short nonce prefix" do
        stream = StringIO.new(SymmetricEncryption::Header.new(version: 9, iv: "D" * 5, chunk_size: 1024).to_s + ("0" * 64))

        assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_gcm_cipher) { SymmetricEncryption::Reader.read(stream) }
        end
      end
    end

    # aes-256-cbc does not detect a change, so a damaged compressed stream decrypts to data that
    # does not decompress.
    describe "reading a compressed stream under an unauthenticated cipher" do
      # Returns [String] the stream that the cipher writes for `data`, with one byte changed `where`
      # its encrypted data starts, or halfway through it.
      def damaged(data, where)
        SymmetricEncryption.with_cipher(the_cbc_cipher) do
          io = StringIO.new("".b)
          SymmetricEncryption::Writer.open(io, compress: true) { |file| file.write(data) }
          encrypted         = io.string.b
          header_size       = SymmetricEncryption::Header.new.parse(encrypted)
          offset            = where == :start ? header_size : header_size + ((encrypted.bytesize - header_size) / 2)
          encrypted[offset] = (encrypted.getbyte(offset) ^ 0x01).chr
          encrypted
        end
      end

      it "raises DecryptionError, not Zlib's error, when the start of the stream is damaged" do
        stream = StringIO.new(damaged("Hello World", :start))
        error  = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_cbc_cipher) { SymmetricEncryption::Reader.open(stream) }
        end
        assert_kind_of Zlib::Error, error.cause
      end

      it "raises DecryptionError from Reader.decrypt when the stream is damaged further in" do
        stream = StringIO.new(damaged((1..5000).map { |i| "line of text #{i}\n" }.join, :middle))
        error  = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_cbc_cipher) do
            SymmetricEncryption::Reader.decrypt(source: stream, target: StringIO.new)
          end
        end
        assert_kind_of Zlib::Error, error.cause
      end

      # Under MRI, reading all of it leaves the CRC to be checked as the stream is closed.
      it "raises DecryptionError from Reader.read when the stream is damaged further in, and closes it" do
        stream = StringIO.new(damaged((1..5000).map { |i| "line of text #{i}\n" }.join, :middle))
        error  = assert_raises(SymmetricEncryption::DecryptionError) do
          SymmetricEncryption.with_cipher(the_cbc_cipher) { SymmetricEncryption::Reader.read(stream) }
        end
        assert_kind_of Zlib::Error, error.cause
        assert_predicate stream, :closed?
      end
    end

    describe "a cipher name that OpenSSL does not support" do
      it "raises ArgumentError from Cipher.new, not OpenSSL's error" do
        error = assert_raises(ArgumentError) do
          SymmetricEncryption::Cipher.new(cipher_name: "aes-256-nope", key: "A" * 32, iv: "B" * 16)
        end
        assert error.message.start_with?("Unsupported cipher \"aes-256-nope\": ")
      end

      it "raises ArgumentError from Key.new, not OpenSSL's error" do
        error = assert_raises(ArgumentError) { SymmetricEncryption::Key.new(cipher_name: "aes-256-nope") }
        assert error.message.start_with?("Unsupported cipher \"aes-256-nope\": ")
      end
    end

    describe "writing a stream" do
      it "raises ArgumentError, with no cause, for a cipher name that the version does not permit" do
        error = assert_raises(ArgumentError) do
          SymmetricEncryption.with_cipher(the_gcm_cipher) do
            SymmetricEncryption::Writer.new(StringIO.new, cipher_name: "aes-256-cbc")
          end
        end
        assert_nil error.cause
      end
    end
  end
end
