require_relative "test_helper"

# Authenticated ciphers, such as aes-256-gcm, detect any change to the encrypted value instead of
# decrypting whatever they are given. Kept separate from cipher_test.rb, which covers the
# unauthenticated ciphers that every value encrypted before v5 was encrypted with.
class AuthenticatedCipherTest < Minitest::Test
  describe SymmetricEncryption::Cipher do
    let :clear_value do
      "Hello World"
    end

    let :the_cipher do
      SymmetricEncryption::Cipher.new(
        key:         "12345678901234567890123456789012",
        cipher_name: "aes-256-gcm",
        version:     2
      )
    end

    # The cipher every value encrypted before authenticated ciphers were supported was encrypted
    # with, kept alongside the new one so that those values can still be read.
    let :the_previous_cipher do
      SymmetricEncryption::Cipher.new(
        key:         "1234567890ABCDEF1234567890ABCDEF",
        iv:          "1234567890ABCDEF",
        cipher_name: "aes-256-cbc",
        version:     1
      )
    end

    let :binary_value do
      the_cipher.binary_encrypt(clear_value, random_iv: true)
    end

    # `SymmetricEncryption.cipher` is global, and the header of an encrypted value is parsed
    # against it, so it has to be set for the duration of each test and put back afterwards.
    before do
      @original_cipher            = SymmetricEncryption.cipher
      @original_secondary_ciphers = SymmetricEncryption.secondary_ciphers
      SymmetricEncryption.cipher            = the_cipher
      SymmetricEncryption.secondary_ciphers = [the_previous_cipher]
    end

    after do
      SymmetricEncryption.cipher            = @original_cipher
      SymmetricEncryption.secondary_ciphers = @original_secondary_ciphers
    end

    describe "#authenticated?" do
      it "is an authenticated cipher" do
        assert_predicate the_cipher, :authenticated?
      end

      it "is not an authenticated cipher" do
        refute_predicate the_previous_cipher, :authenticated?
      end
    end

    describe "#encrypt" do
      it "round trips" do
        assert_equal clear_value, the_cipher.decrypt(the_cipher.encrypt(clear_value))
      end

      it "round trips compressed data" do
        large = clear_value * 100
        encrypted = the_cipher.encrypt(large, compress: true, random_iv: true)

        assert_equal large, the_cipher.decrypt(encrypted)
      end

      it "returns a different value every time with a random iv" do
        refute_equal the_cipher.encrypt(clear_value, random_iv: true),
                     the_cipher.encrypt(clear_value, random_iv: true)
      end

      it "adds a header even when the cipher does not always add one" do
        cipher = SymmetricEncryption::Cipher.new(
          key: "12345678901234567890123456789012", cipher_name: "aes-256-gcm", version: 2, always_add_header: false
        )

        assert SymmetricEncryption::Header.present?(cipher.binary_encrypt(clear_value))
      end

      it "carries an auth tag in the header" do
        header = SymmetricEncryption::Header.new
        header.parse(binary_value)

        assert_predicate header, :authenticated?
        assert_equal SymmetricEncryption::Header::AUTH_TAG_SIZE, header.auth_tag.length
      end
    end

    describe "#encrypt without a random iv" do
      # Re-using one iv across different values would expose the data and make the auth tag
      # forgeable, so the iv is derived from the value instead of being re-used.
      it "returns the same value for the same input" do
        assert_equal the_cipher.encrypt(clear_value, random_iv: false),
                     the_cipher.encrypt(clear_value, random_iv: false)
      end

      it "returns a different value for a different input" do
        refute_equal the_cipher.encrypt(clear_value, random_iv: false),
                     the_cipher.encrypt("Different value", random_iv: false)
      end

      it "uses a different iv for a different input" do
        headers = [clear_value, "Different value"].collect do |value|
          header = SymmetricEncryption::Header.new
          header.parse(the_cipher.binary_encrypt(value, random_iv: false))
          header.iv
        end

        refute_equal headers.first, headers.last
      end

      # Compressing changes what is encrypted, so the same iv for both would encrypt two different
      # inputs under one iv, exposing the data and the key the auth tag is computed with.
      it "uses a different iv for the same input compressed" do
        ivs = [true, false].collect do |compress|
          header = SymmetricEncryption::Header.new
          header.parse(the_cipher.binary_encrypt(clear_value, random_iv: false, compress: compress))
          header.iv
        end

        refute_equal ivs.first, ivs.last
      end

      it "round trips" do
        assert_equal clear_value, the_cipher.decrypt(the_cipher.encrypt(clear_value, random_iv: false))
      end

      it "round trips compressed" do
        assert_equal clear_value,
                     the_cipher.decrypt(the_cipher.encrypt(clear_value, random_iv: false, compress: true))
      end

      # zlib-ng, for one, compresses the same value to different bytes than zlib does. An iv derived
      # from the value alone would then encrypt two different inputs under the same iv.
      it "uses a different iv for the same input compressed to different bytes" do
        compressed = [Zlib::Deflate.deflate(clear_value), Zlib::Deflate.deflate(clear_value, Zlib::NO_COMPRESSION)]
        values     = compressed.collect do |bytes|
          deflating_to(bytes) { the_cipher.binary_encrypt(clear_value, random_iv: false, compress: true) }
        end
        ivs = values.collect do |value|
          header = SymmetricEncryption::Header.new
          header.parse(value)
          header.iv
        end

        refute_equal ivs.first, ivs.last
        values.each { |value| assert_equal clear_value, the_cipher.binary_decrypt(value) }
      end

      # Queries match against these encrypted values, so they can never change once released: a
      # change to how the iv is derived would stop every lookup on data already stored. The
      # compressed value is pinned against the bytes zlib compressed the input to when it was
      # pinned, rather than against whatever zlib the tests run with.
      it "returns the value it has always returned" do
        assert_equal "QEVuQwJIDADJdb0kml0Bddel72kQAKnekh+iRyVDtr+va5Na6h2Zo2C0/TirnbXlRw==",
                     the_cipher.encrypt(clear_value, random_iv: false)
        calls = []

        deflating_to("x\x9C\xF3H\xCD\xC9\xC9W\b\xCF/\xCAI\x01\x00\x18\v\x04\x1D".b, calls: calls) do
          assert_equal "QEVuQwLIDADksa/WR0mWyydTsCIQAJbvHJB19oU7QJJjVNqT8ev1ZAOPHhu20qe10J6dibEqHT0C",
                       the_cipher.encrypt(clear_value, random_iv: false, compress: true)
        end
        # How the value is compressed, such as at which level, decides the bytes as much as zlib does.
        assert_equal [[clear_value]], calls
      end

      # Has Zlib::Deflate.deflate return these bytes for the duration of the block, standing in for
      # a zlib build that compresses differently from the one the tests run with. The arguments of
      # every call it stands in for are added to `calls`.
      def deflating_to(bytes, calls: [], &)
        stand_in = lambda do |*args|
          calls << args
          bytes
        end
        Zlib::Deflate.singleton_class.stub_any_instance(:deflate, stand_in, &)
      end

      it "does not use the configured iv" do
        cipher = SymmetricEncryption::Cipher.new(
          key: "12345678901234567890123456789012", iv: "123456789012", cipher_name: "aes-256-gcm", version: 2
        )
        header = SymmetricEncryption::Header.new
        header.parse(cipher.binary_encrypt(clear_value, random_iv: false))

        refute_equal cipher.iv, header.iv
      end
    end

    describe "#decrypt" do
      it "detects a change to the encrypted data" do
        tampered = binary_value.dup
        tampered.setbyte(tampered.bytesize - 1, tampered.getbyte(tampered.bytesize - 1) ^ 0xFF)

        assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(tampered)
        end
      end

      # The header is passed to the cipher as its additional authenticated data, so the version,
      # the flags, the iv and the cipher name are covered by the auth tag as well.
      it "detects a change to the header" do
        tampered = binary_value.dup
        # Turn on the compressed flag.
        tampered.setbyte(5, tampered.getbyte(5) | 0b1000_0000)

        assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(tampered)
        end
      end

      it "detects a change to the iv" do
        tampered = binary_value.dup
        tampered.setbyte(8, tampered.getbyte(8) ^ 0xFF)

        assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(tampered)
        end
      end

      it "refuses a value with no auth tag" do
        unauthenticated = the_previous_cipher.binary_encrypt(clear_value, header: false)

        error = assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(unauthenticated)
        end

        assert_includes error.message, "authenticated cipher"
      end

      # Without this an attacker could name an unauthenticated cipher in the header and have the
      # value decrypted without the auth tag being checked.
      it "refuses a value whose header names an unauthenticated cipher" do
        header = SymmetricEncryption::Header.new
        offset = header.parse(binary_value)
        forged = SymmetricEncryption::Header.new(
          version: the_cipher.version, iv: header.iv, cipher_name: "aes-256-cbc", auth_tag: header.auth_tag
        )

        error = assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(forged.to_s + binary_value[offset..])
        end

        assert_includes error.message, "can only be encrypted with that cipher"
      end

      # `aes-256-gcm` encrypts with `aes-256-ctr` under the hood, starting from the iv followed by a
      # counter of 2. Naming that cipher and that iv in the header, without an auth tag, would
      # decrypt the value with no check at all, so flipping bits in the encrypted data would flip
      # the same bits in what comes out.
      it "refuses a value rewritten to name the unauthenticated cipher underneath it" do
        header    = SymmetricEncryption::Header.new
        offset    = header.parse(binary_value)
        encrypted = binary_value[offset..].bytes
        encrypted[0] ^= "H".ord ^ "J".ord
        forged = SymmetricEncryption::Header.new(
          version: the_cipher.version, iv: header.iv + [2].pack("N"), cipher_name: "aes-256-ctr"
        )

        error = assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(forged.to_s + encrypted.pack("C*"))
        end

        assert_includes error.message, "can only be encrypted with that cipher"
      end

      it "refuses a value through the module level api" do
        header = SymmetricEncryption::Header.new
        offset = header.parse(binary_value)
        forged = SymmetricEncryption::Header.new(
          version: the_cipher.version, iv: header.iv + [2].pack("N"), cipher_name: "aes-256-ctr"
        )

        assert_raises SymmetricEncryption::DecryptionError do
          SymmetricEncryption.decrypt(the_cipher.encode(forged.to_s + binary_value[offset..]))
        end
      end

      it "refuses a value whose header names a cipher that does not exist under an authenticated cipher" do
        header = SymmetricEncryption::Header.new
        offset = header.parse(binary_value)
        forged = SymmetricEncryption::Header.new(
          version: the_cipher.version, iv: header.iv, cipher_name: "not-a-cipher", auth_tag: header.auth_tag
        )

        error = assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(forged.to_s + binary_value[offset..])
        end

        assert_includes error.message, "not-a-cipher"
      end

      # Encrypted data is random looking, so about one value in 2**32 begins with the same 4 bytes
      # as a header. The module level api has to parse the header once, and not again on what
      # follows it.
      it "decrypts a value whose encrypted data begins with the magic header" do
        iv = OpenSSL::Random.random_bytes(12)
        # GCM encrypts the first block by XORing it with the block cipher's output for the iv
        # followed by a counter of 2. Computed directly, since JRuby's GCM cipher holds back its
        # output until `final`.
        block_cipher         = OpenSSL::Cipher.new("aes-256-ecb").encrypt
        block_cipher.key     = the_cipher.send(:key)
        block_cipher.padding = 0
        keystream            = block_cipher.update("#{iv}\x00\x00\x00\x02".b)
        prefix               = "#{SymmetricEncryption::Header::MAGIC_HEADER}\x02\x00".b
        # Chosen so that it encrypts to the magic header followed by a version and no flags.
        encrypts_to_prefix = prefix.bytes.zip(keystream.bytes).map { |a, b| a ^ b }
        value              = "#{encrypts_to_prefix.pack('C*')}and the rest of the value".b

        header            = SymmetricEncryption::Header.new(version: the_cipher.version, iv: iv, authenticated: true)
        openssl           = OpenSSL::Cipher.new("aes-256-gcm").encrypt
        openssl.key       = the_cipher.send(:key)
        openssl.iv        = iv
        openssl.auth_data = header.auth_data
        encrypted         = openssl.update(value) + openssl.final
        header.auth_tag   = openssl.auth_tag(16)

        assert encrypted.start_with?(SymmetricEncryption::Header::MAGIC_HEADER)
        assert_equal value, SymmetricEncryption.decrypt(the_cipher.encode(header.to_s + encrypted)).b
      end

      # Even one that encrypted it correctly, with an auth tag covering the name: OpenSSL also calls
      # ciphers authenticated that verify nothing outside TLS, such as `aes-256-cbc-hmac-sha256`.
      # `aes-128-gcm` rather than, say, `chacha20-poly1305`, which JRuby's OpenSSL does not support.
      it "refuses a value whose header names another authenticated cipher" do
        iv     = OpenSSL::Random.random_bytes(12)
        header = SymmetricEncryption::Header.new(
          version: the_cipher.version, iv: iv, cipher_name: "aes-128-gcm", authenticated: true
        )
        openssl           = OpenSSL::Cipher.new("aes-128-gcm").encrypt
        openssl.key       = the_cipher.send(:key)[0, 16]
        openssl.iv        = iv
        openssl.auth_data = header.auth_data
        encrypted         = openssl.update(clear_value) + openssl.final
        header.auth_tag   = openssl.auth_tag(16)

        error = assert_raises SymmetricEncryption::DecryptionError do
          the_cipher.binary_decrypt(header.to_s + encrypted)
        end

        assert_includes error.message, "can only be encrypted with that cipher"
      end

      # Version 3 of the openssl gem raises a RuntimeError for an unknown cipher, and version 4 an
      # OpenSSL::Cipher::CipherError, neither of which is the gem's own.
      it "refuses a value whose header names a cipher that does not exist under an unauthenticated cipher" do
        previous_value = the_previous_cipher.binary_encrypt(clear_value, random_iv: true)
        header         = SymmetricEncryption::Header.new
        offset         = header.parse(previous_value)
        forged         = SymmetricEncryption::Header.new(
          version: the_previous_cipher.version, iv: header.iv, cipher_name: "not-a-cipher"
        )

        error = assert_raises SymmetricEncryption::DecryptionError do
          the_previous_cipher.binary_decrypt(forged.to_s + previous_value[offset..])
        end

        assert_includes error.message, "not-a-cipher"
      end

      # Which leaves nothing to decrypt, something JRuby's OpenSSL refuses to be given, unlike MRI's.
      # It has to fail as any other value that cannot be decrypted does, so that `try_decrypt`
      # returns nil rather than raising.
      describe "a value cut down to its header" do
        it "is refused under an authenticated cipher" do
          offset = SymmetricEncryption::Header.new.parse(binary_value)

          assert_raises SymmetricEncryption::DecryptionError do
            the_cipher.binary_decrypt(binary_value.byteslice(0, offset))
          end
          assert_nil SymmetricEncryption.try_decrypt(the_cipher.encode(binary_value.byteslice(0, offset)))
        end

        it "is refused under an unauthenticated cipher" do
          previous_value = the_previous_cipher.binary_encrypt(clear_value, random_iv: true)
          offset         = SymmetricEncryption::Header.new.parse(previous_value)

          assert_raises SymmetricEncryption::DecryptionError do
            the_previous_cipher.binary_decrypt(previous_value.byteslice(0, offset))
          end
          assert_nil SymmetricEncryption.try_decrypt(the_previous_cipher.encode(previous_value.byteslice(0, offset)))
        end
      end
    end

    # A stream is authenticated a chunk at a time once there is more than one chunk of data, so
    # that it can be verified as it is read. See chunked_stream_test.rb.
    describe "files and streams" do
      let :the_file_name do
        "._authenticated_test"
      end

      after do
        FileUtils.rm_f(the_file_name)
      end

      it "round trips a file" do
        SymmetricEncryption::Writer.open(the_file_name) { |file| file.write(clear_value) }

        assert_equal clear_value, SymmetricEncryption::Reader.open(the_file_name, &:read)
      end

      it "refuses a stream that has no auth tag" do
        SymmetricEncryption::Writer.open(the_file_name, version: the_previous_cipher.version) do |file|
          file.write(clear_value)
        end
        # Rewrite the header so that it claims the authenticated cipher's version, and names the
        # authenticated cipher for the data itself, but carries no auth tag.
        header = SymmetricEncryption::Header.new
        buffer = File.binread(the_file_name)
        offset = header.parse(buffer)
        forged = SymmetricEncryption::Header.new(
          version: the_cipher.version, iv: header.iv, key: header.key, cipher_name: "aes-256-gcm"
        )
        File.binwrite(the_file_name, forged.to_s + buffer[offset..])

        error = assert_raises SymmetricEncryption::DecryptionError do
          SymmetricEncryption::Reader.open(the_file_name, &:read)
        end

        assert_includes error.message, "no auth tag"
      end

      # Data under an authenticated cipher is always verified when it is read, so the reader would
      # refuse what an unauthenticated cipher_name wrote.
      it "refuses an unauthenticated cipher_name" do
        error = assert_raises ArgumentError do
          SymmetricEncryption::Writer.open(the_file_name, cipher_name: "aes-256-cbc") { |file| file.write(clear_value) }
        end

        assert_includes error.message, "can only be encrypted with that cipher"
      end

      it "refuses another authenticated cipher_name" do
        error = assert_raises ArgumentError do
          SymmetricEncryption::Writer.open(the_file_name, cipher_name: "chacha20-poly1305") { |file| file.write(clear_value) }
        end

        assert_includes error.message, "can only be encrypted with that cipher"
      end

      # `aes-256-gcm` encrypts with `aes-256-ctr` under the hood, so a header rewritten to name that
      # cipher, without an auth tag, would have the stream decrypted with no check at all.
      describe "rewritten to name the unauthenticated cipher underneath it" do
        def forge(stream_header, encrypted_data, iv: stream_header.iv)
          forged = SymmetricEncryption::Header.new(
            version: stream_header.version, iv: iv, key: stream_header.key, cipher_name: "aes-256-ctr"
          )
          File.binwrite(the_file_name, forged.to_s + encrypted_data)
        end

        it "refuses a stream with its auth tag in the header" do
          SymmetricEncryption::Writer.open(the_file_name) { |file| file.write(clear_value) }
          header = SymmetricEncryption::Header.new
          buffer = File.binread(the_file_name)
          offset = header.parse(buffer)
          forge(header, buffer[offset..], iv: header.iv + [2].pack("N"))

          error = assert_raises SymmetricEncryption::DecryptionError do
            SymmetricEncryption::Reader.open(the_file_name, &:read)
          end

          assert_includes error.message, "can only be encrypted with that cipher"
        end

        it "refuses a chunked stream" do
          data = "x" * 5_000
          SymmetricEncryption::Writer.open(the_file_name, chunk_size: 1024, compress: false) { |file| file.write(data) }
          header = SymmetricEncryption::Header.new
          buffer = File.binread(the_file_name)
          offset = header.parse(buffer)

          assert_predicate header, :chunked?

          forge(header, buffer[offset..])

          error = assert_raises SymmetricEncryption::DecryptionError do
            SymmetricEncryption::Reader.open(the_file_name, &:read)
          end

          assert_includes error.message, "can only be encrypted with that cipher"
        end
      end
    end

    describe "key rotation" do
      it "reads values encrypted by the previous cipher" do
        previous_value = the_previous_cipher.encrypt(clear_value)

        assert_equal clear_value, SymmetricEncryption.decrypt(previous_value)
      end

      it "encrypts new values with the authenticated cipher" do
        encrypted = SymmetricEncryption.encrypt(clear_value)

        assert_equal the_cipher.version, SymmetricEncryption.header(encrypted).version
        assert_equal clear_value, SymmetricEncryption.decrypt(encrypted)
      end

      it "reads a headerless value from the previous cipher when the version is supplied" do
        headerless = the_previous_cipher.encrypt(clear_value, header: false)

        assert_equal clear_value, SymmetricEncryption.decrypt(headerless, version: the_previous_cipher.version)
      end
    end
  end
end
