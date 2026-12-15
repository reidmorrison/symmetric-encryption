require_relative "test_helper"

module SymmetricEncryption
  class CLITest < Minitest::Test
    describe SymmetricEncryption::CLI do
      let :the_test_path do
        "tmp/cli_test"
      end

      let :config_file_name do
        "#{the_test_path}/symmetric-encryption.yml"
      end

      # The config file shipped with the test suite, used by the actions that load a config.
      let :the_config_file_name do
        File.join(File.dirname(__FILE__), "config", "symmetric-encryption.yml")
      end

      before do
        FileUtils.rm_rf(the_test_path)
        FileUtils.makedirs(the_test_path)

        # The CLI loads config files, which replaces the ciphers loaded by test_helper.
        @cipher            = SymmetricEncryption.cipher
        @secondary_ciphers = SymmetricEncryption.secondary_ciphers
      end

      after do
        SymmetricEncryption.cipher            = @cipher
        SymmetricEncryption.secondary_ciphers = @secondary_ciphers
        FileUtils.rm_rf(the_test_path)
      end

      # Generates a new config file with keys for the supplied environments.
      def generate_config(*environments, key_permissions: nil, cipher_name: nil)
        environments = %i[test preprod production] if environments.empty?
        args         =
          %W[--generate
             --config #{config_file_name}
             --key-path #{the_test_path}
             --app-name tester
             --environments #{environments.join(',')}]
        args += ["--key-permissions", key_permissions] if key_permissions
        args += ["--cipher-name", cipher_name] if cipher_name
        capture_io { CLI.new(args).run! }
      end

      def rotate_keys(*args)
        capture_io { CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester] + args).run! }
      end

      def ciphers_for(environment)
        Config.read_file(config_file_name)[environment][:ciphers]
      end

      def versions_for(environment)
        Config.read_file(config_file_name)[environment][:ciphers].collect { |c| c[:version] }
      end

      describe "#initialize" do
        it "displays the help and exits when no arguments are supplied" do
          out, = capture_io do
            assert_raises(SystemExit) { CLI.new([]) }
          end

          assert_includes out, "symmetric-encryption [options]"
        end

        it "defaults" do
          cli = CLI.new(%w[--generate])

          assert_equal "symmetric-encryption", cli.app_name
          # Each command has its own default, see "--generate" and "--rotate-keys" below.
          assert_nil cli.cipher_name
          # The Writer's own default applies.
          assert_nil cli.chunk_size
          assert_equal :file, cli.keystore
          assert_equal "#{Dir.home}/.symmetric-encryption", cli.key_path
          refute cli.rolling_deploy
          refute cli.prompt
          refute cli.show_version
        end

        # The same environment and file as everything else loads, which Config decides.
        it "defaults the environment and config file to Config's" do
          previous                        = ENV.fetch("SYMMETRIC_ENCRYPTION_ENV", nil)
          ENV["SYMMETRIC_ENCRYPTION_ENV"] = "release"
          cli                             = CLI.new(%w[--generate])

          assert_equal "release", cli.environment
          assert_equal File.expand_path(Config.default_file_name), cli.config_file_path
        ensure
          previous ? ENV["SYMMETRIC_ENCRYPTION_ENV"] = previous : ENV.delete("SYMMETRIC_ENCRYPTION_ENV")
        end

        it "parses the file and path options" do
          cli = CLI.new(%w[--encrypt in.txt --output out.txt --config cfg.yml --key-path /tmp/keys --app-name my_app])

          assert_equal "in.txt", cli.encrypt
          assert_equal "out.txt", cli.output_file_name
          assert_equal "cfg.yml", cli.config_file_path
          assert_equal "/tmp/keys", cli.key_path
          assert_equal "my_app", cli.app_name
        end

        it "reads from stdin when no file name is supplied to encrypt or decrypt" do
          assert_equal $stdin, CLI.new(%w[--encrypt]).encrypt
          assert_equal $stdin, CLI.new(%w[--decrypt]).decrypt
        end

        it "parses the key rotation options" do
          cli = CLI.new(%w[--rotate-keys --rolling-deploy --environments preprod,production --cipher-name aes-128-cbc])

          assert cli.rotate_keys
          assert cli.rolling_deploy
          assert_equal "aes-128-cbc", cli.cipher_name
          assert_equal %i[preprod production], cli.send(:environments)
        end

        it "parses the remaining flags" do
          assert CLI.new(%w[--migrate]).migrate
          assert CLI.new(%w[--rotate-kek]).rotate_kek
          assert CLI.new(%w[--activate-key]).activate_key
          assert CLI.new(%w[--cleanup-keys]).cleanup_keys
          assert CLI.new(%w[--version]).show_version
          assert CLI.new(%w[--prompt]).prompt
          assert CLI.new(%w[--compress]).compress
          refute CLI.new(%w[--no-compress]).compress
          assert_equal 3, CLI.new(%w[--key-version 3]).version
          assert_equal "preprod", CLI.new(%w[--env preprod]).environment
          assert_equal :heroku, CLI.new(%w[--keystore heroku]).keystore
          assert_equal %w[us-east-1 us-west-2], CLI.new(["--regions", "us-east-1, us-west-2"]).regions
          assert_equal %w[0644 0600], CLI.new(["--key-permissions", "0644, 0600"]).key_permissions
          assert_equal "0644", CLI.new(%w[--key-permissions 0644]).key_permissions
        end

        it "defaults the re-encrypt pattern" do
          assert_equal "**/*.{yml,rb}", CLI.new(%w[--re-encrypt]).re_encrypt
          assert_equal "**/*.yml", CLI.new(%w[--re-encrypt **/*.yml]).re_encrypt
        end

        it "defaults the new password size" do
          assert_equal 22, CLI.new(%w[--new-password]).random_password
          assert_equal 8, CLI.new(%w[--new-password 8]).random_password
        end
      end

      describe "#run!" do
        it "displays the version" do
          out, = capture_io { CLI.new(%w[--version]).run! }

          assert_includes out, "Symmetric Encryption v#{VERSION}"
          # The OpenSSL library on its own line, rather than the openssl gem's version labelled as
          # the library's.
          assert_includes out.lines(chomp: true), OpenSSL::OPENSSL_LIBRARY_VERSION
          assert_includes out.lines(chomp: true), "Ruby/OpenSSL v#{OpenSSL::VERSION}"
        end

        it "lists the ciphers of the OpenSSL library" do
          out, = capture_io do
            assert_raises(SystemExit) { CLI.new(%w[--ciphers]) }
          end
          lines = out.lines(chomp: true)

          assert_equal "#{OpenSSL::OPENSSL_LIBRARY_VERSION}. Available Ciphers:", lines.first
          assert_equal OpenSSL::Cipher.ciphers, lines.drop(1)
        end

        it "displays the help when no action is supplied" do
          out, = capture_io { CLI.new(%w[--compress]).run! }

          assert_includes out, "symmetric-encryption [options]"
        end

        it "refuses to cleanup and rotate keys at the same time" do
          cli = CLI.new(%w[--cleanup-keys --rotate-keys])
          assert_raises(ArgumentError) { cli.run! }
        end
      end

      describe "--generate" do
        it "creates a config file with a key file per environment" do
          generate_config(:test, :preprod, :production)

          assert_path_exists config_file_name
          config = Config.read_file(config_file_name)

          assert_equal %i[test preprod production], config.keys

          # development and test share the well known development keys, for the same cipher.
          assert_equal Keystore.dev_config(cipher_name: "aes-256-gcm"), config[:test]

          %i[preprod production].each do |env|
            cipher = config[env][:ciphers].first

            assert_equal 1, cipher[:version]
            assert_path_exists cipher[:key_filename], "Missing key file for #{env}"
          end
        end

        it "generates aes-256-gcm keys unless another cipher is supplied" do
          generate_config(:production)

          assert_equal "aes-256-gcm", ciphers_for(:production).first[:cipher_name]
        end

        it "creates the key files with the supplied permissions" do
          generate_config(:production, key_permissions: "0644")

          cipher = Config.read_file(config_file_name)[:production][:ciphers].first
          kekek  = cipher[:key_encrypting_key][:key_encrypting_key]

          assert_equal "0644", cipher[:permissions]
          assert_equal "0644", kekek[:permissions]
          assert_equal "100644", File.stat(cipher[:key_filename]).mode.to_s(8)
          assert_equal "100644", File.stat(kekek[:key_filename]).mode.to_s(8)

          # The generated config has to be loadable, otherwise the permissions were only written.
          assert Config.load!(file_name: config_file_name, env: "production")
        end

        it "does not overwrite an existing config file" do
          generate_config
          out, = capture_io do
            assert_raises(SystemExit) do
              CLI.new(%W[--generate --config #{config_file_name} --key-path #{the_test_path}]).run!
            end
          end

          assert_includes out, "Configuration file already exists"
        end

        it "rejects an unknown keystore" do
          out, = capture_io do
            assert_raises(SystemExit) do
              CLI.new(%W[--generate --keystore bad --config #{config_file_name}]).run!
            end
          end

          assert_includes out, "Invalid keystore option: bad"
        end
      end

      describe "--rotate-keys" do
        it "adds a new active key version" do
          generate_config
          capture_io do
            CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester]).run!
          end

          # The new key is first so that it is used immediately.
          assert_equal [2, 1], versions_for(:production)
        end

        it "carries the key file permissions over to the new key" do
          generate_config(:production, key_permissions: "0644")
          capture_io do
            CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester]).run!
          end

          cipher = Config.read_file(config_file_name)[:production][:ciphers].first

          assert_equal 2, cipher[:version]
          assert_equal "0644", cipher[:permissions]
          assert_equal "100644", File.stat(cipher[:key_filename]).mode.to_s(8)
          assert Config.load!(file_name: config_file_name, env: "production")
        end

        # The documented way to move an existing application to an authenticated cipher.
        it "moves to the supplied cipher, keeping the current key to read what it encrypted" do
          generate_config(:production, cipher_name: "aes-256-cbc")
          Config.load!(file_name: config_file_name, env: "production")
          encrypted = SymmetricEncryption.encrypt("Hello World")

          rotate_keys("--cipher-name", "aes-256-gcm")

          assert_equal([["aes-256-gcm", 2], ["aes-256-cbc", 1]], ciphers_for(:production).map { |c| [c[:cipher_name], c[:version]] })

          Config.load!(file_name: config_file_name, env: "production")

          assert_equal "Hello World", SymmetricEncryption.decrypt(encrypted)
          assert_equal "aes-256-gcm", SymmetricEncryption.cipher.cipher_name
        end

        it "keeps the cipher of the current key unless another is supplied" do
          generate_config(:production, cipher_name: "aes-256-cbc")
          rotate_keys

          assert_equal(%w[aes-256-cbc aes-256-cbc], ciphers_for(:production).map { |c| c[:cipher_name] })
        end

        # Every cipher has to share an encoding, which the configuration is checked for when it loads.
        it "keeps the encoding of the current key, so that the rotated file still loads" do
          generate_config(:production)
          config                                         = Config.read_file(config_file_name)
          config[:production][:ciphers].first[:encoding] = :base16
          Config.write_file(config_file_name, config)

          rotate_keys

          assert_equal(%i[base16 base16], ciphers_for(:production).map { |c| c[:encoding] })
          assert Config.load!(file_name: config_file_name, env: "production")
        end

        it "adds the new key second during a rolling deploy" do
          generate_config
          capture_io do
            CLI.new(%W[--rotate-keys --rolling-deploy --config #{config_file_name} --app-name tester]).run!
          end

          # The new key is readable, but not yet used for encrypting.
          assert_equal [1, 2], versions_for(:production)
        end

        it "only rotates the supplied environments" do
          generate_config
          capture_io do
            CLI.new(%W[--rotate-keys --environments production --config #{config_file_name} --app-name tester]).run!
          end

          assert_equal [2, 1], versions_for(:production)
          assert_equal [1], versions_for(:preprod)
        end

        it "writes the new key files alongside the current ones" do
          generate_config(:production)
          capture_io do
            CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester]).run!
          end

          cipher = Config.read_file(config_file_name)[:production][:ciphers].first

          assert_equal the_test_path, File.dirname(cipher[:key_filename])
          assert_path_exists cipher[:key_filename]
        end

        it "writes the new key files to the supplied key path" do
          generate_config(:production)
          other_path = "#{the_test_path}/rotated"
          FileUtils.makedirs(other_path)
          capture_io do
            CLI.new(%W[--rotate-keys --key-path #{other_path} --config #{config_file_name} --app-name tester]).run!
          end

          cipher = Config.read_file(config_file_name)[:production][:ciphers].first

          assert_equal other_path, File.dirname(cipher[:key_filename])
          assert_path_exists cipher[:key_filename]
        end

        it "reports which environments were rotated" do
          generate_config
          out, = capture_io do
            CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester]).run!
          end

          assert_includes out, "Rotated: preprod, production"
          assert_includes out, "Left unchanged, no keystore to rotate: test"
        end

        it "says so when there is nothing to rotate, rather than reporting success" do
          generate_config(:test)
          before = File.read(config_file_name)
          out, = capture_io do
            CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester]).run!
          end

          assert_includes out, "No new keys were generated."
          refute_includes out, "updated with new keys"
          # Nothing changed, so the config file is left as it is.
          assert_equal before, File.read(config_file_name)
        end

        it "rejects an unknown keystore" do
          generate_config
          out, = capture_io do
            assert_raises(SystemExit) do
              CLI.new(%W[--rotate-keys --keystore bad --config #{config_file_name}]).run!
            end
          end

          assert_includes out, "Invalid keystore option: bad"
        end
      end

      describe "--rotate-kek" do
        it "replaces the key encrypting key without changing the data encrypting key" do
          generate_config

          before_config = Config.read_file(config_file_name)[:production][:ciphers].first
          before_key    = Keystore.read_key(**Marshal.load(Marshal.dump(before_config)).except(:always_add_header, :encoding))

          capture_io do
            CLI.new(%W[--rotate-kek --config #{config_file_name} --app-name tester]).run!
          end

          after_config = Config.read_file(config_file_name)[:production][:ciphers].first
          after_key    = Keystore.read_key(**after_config.except(:always_add_header, :encoding))

          # Same data encrypting key, so previously encrypted data is still readable.
          assert_equal before_key.key, after_key.key
          # Secured by a new key encrypting key.
          refute_equal before_config[:key_encrypting_key], after_config[:key_encrypting_key]
          # The version is unchanged, only one cipher remains.
          assert_equal [1], versions_for(:production)
        end

        it "carries the key file permissions over to the new key encrypting key" do
          generate_config(:production, key_permissions: "0644")
          capture_io do
            CLI.new(%W[--rotate-kek --config #{config_file_name} --app-name tester]).run!
          end

          cipher = Config.read_file(config_file_name)[:production][:ciphers].first
          kekek  = cipher[:key_encrypting_key][:key_encrypting_key]

          assert_equal "0644", cipher[:permissions]
          assert_equal "0644", kekek[:permissions]
          assert_equal "100644", File.stat(kekek[:key_filename]).mode.to_s(8)
          assert Config.load!(file_name: config_file_name, env: "production")
        end
      end

      describe "--activate-key" do
        it "moves the highest version to the front" do
          generate_config
          capture_io do
            CLI.new(%W[--rotate-keys --rolling-deploy --config #{config_file_name} --app-name tester]).run!
          end

          assert_equal [1, 2], versions_for(:production)

          capture_io { CLI.new(%W[--activate-key --config #{config_file_name}]).run! }

          assert_equal [2, 1], versions_for(:production)
        end
      end

      describe "--cleanup-keys" do
        it "keeps only the highest version" do
          generate_config
          capture_io do
            CLI.new(%W[--rotate-keys --config #{config_file_name} --app-name tester]).run!
          end

          assert_equal [2, 1], versions_for(:production)

          capture_io { CLI.new(%W[--cleanup-keys --config #{config_file_name}]).run! }

          assert_equal [2], versions_for(:production)
        end
      end

      describe "--migrate" do
        it "rewrites the config file in the new format" do
          File.write(config_file_name, <<~CONFIG)
            production:
              cipher: aes-256-cbc
              key: ABCDEF1234567890ABCDEF1234567890
              iv: ABCDEF1234567890
          CONFIG

          out, = capture_io { CLI.new(%W[--migrate --config #{config_file_name}]).run! }

          assert_includes out, "successfully migrated"

          config = Config.read_file(config_file_name)
          cipher = config[:production][:ciphers].first
          # The inline cipher is moved under :ciphers and :cipher renamed to :cipher_name.
          assert_equal "aes-256-cbc", cipher[:cipher_name]
          assert_nil cipher[:cipher]
        end
      end

      describe "--re-encrypt" do
        # So that a script running it finds out, after every other file has been re-encrypted.
        it "exits with an error after naming a file it could not re-encrypt" do
          file_name = "#{the_test_path}/unknown_key.dat"
          # The header of an encrypted file, naming a key version that is not configured.
          File.binwrite(file_name, "@EnC#{[99, 0].pack('CC')}junk")

          error = nil
          out,  = capture_io do
            error = assert_raises(SystemExit) do
              CLI.new(%W[--re-encrypt #{the_test_path}/*.dat --config #{the_config_file_name} --env test]).run!
            end
          end

          refute_predicate error, :success?
          assert_includes out, "Failed re-encrypting: #{file_name}"
          assert_includes out, "Could not re-encrypt 1 file(s)"
        end
      end

      describe "--new-password" do
        it "generates and encrypts a new password" do
          out, = capture_io do
            CLI.new(%W[--new-password 8 --config #{the_config_file_name} --env test]).run!
          end

          assert_includes out, "Generated Password:"
          assert_includes out, "Encrypted:"
        end

        it "writes the encrypted password to the output file" do
          output_file_name = "#{the_test_path}/password.txt"
          capture_io do
            CLI.new(%W[--new-password 8 --output #{output_file_name} --config #{the_config_file_name} --env test]).run!
          end

          assert_path_exists output_file_name
          refute_nil SymmetricEncryption.decrypt(File.read(output_file_name))
        end
      end

      describe "--encrypt and --decrypt" do
        let :source_file_name do
          "#{the_test_path}/source.txt"
        end

        let :encrypted_file_name do
          "#{the_test_path}/encrypted.dat"
        end

        let :decrypted_file_name do
          "#{the_test_path}/decrypted.txt"
        end

        it "round trips a file" do
          File.write(source_file_name, "Hello World\nSecond Line\n")

          capture_io do
            CLI.new(
              %W[--encrypt #{source_file_name} --output #{encrypted_file_name} --config #{the_config_file_name} --env test]
            ).run!
          end

          refute_includes File.binread(encrypted_file_name), "Hello World"

          capture_io do
            CLI.new(
              %W[--decrypt #{encrypted_file_name} --output #{decrypted_file_name} --config #{the_config_file_name} --env test]
            ).run!
          end

          assert_equal "Hello World\nSecond Line\n", File.read(decrypted_file_name)
        end
      end

      describe "--chunk-size" do
        let :source_file_name do
          "#{the_test_path}/source.dat"
        end

        let :encrypted_file_name do
          "#{the_test_path}/encrypted.dat"
        end

        # More than one chunk of the size supplied, so that the file is chunked.
        let :the_data do
          OpenSSL::Random.random_bytes(5_000)
        end

        # Two authenticated ciphers, so that a file encrypted with the older one is re-encrypted
        # whole. Each command names the version, since the CLI defaults it to the cipher that was
        # loaded before it read this file.
        before do
          ciphers = {2 => "A", 1 => "B"}.map do |version, letter|
            {key: letter * 32, iv: "1234567890AB", cipher_name: "aes-256-gcm", version: version}
          end
          Config.write_file(config_file_name, test: {ciphers: ciphers})
          SymmetricEncryption.load!(config_file_name, "test")
        end

        def chunk_size_of(file_name)
          header = Header.new
          header.parse(File.binread(file_name))
          header.chunk_size
        end

        it "encrypts a file in chunks of the size supplied" do
          File.binwrite(source_file_name, the_data)

          capture_io do
            CLI.new(
              %W[--encrypt #{source_file_name} --output #{encrypted_file_name} --no-compress --chunk-size 1024
                 --key-version 2 --config #{config_file_name} --env test]
            ).run!
          end

          assert_equal 1024, chunk_size_of(encrypted_file_name)
          assert_equal the_data, Reader.read(encrypted_file_name)
        end

        it "re-encrypts whole files in chunks of the size supplied" do
          Writer.write(encrypted_file_name, the_data, version: 1, compress: false)

          capture_io do
            CLI.new(
              %W[--re-encrypt #{the_test_path}/*.dat --chunk-size 1024 --key-version 2
                 --config #{config_file_name} --env test]
            ).run!
          end

          assert_equal 1024, chunk_size_of(encrypted_file_name)
          assert_equal the_data, Reader.read(encrypted_file_name).b
        end

        it "refuses a size that cannot be used, before doing anything" do
          error = assert_raises(CipherError) { CLI.new(%w[--encrypt --chunk-size 1000]) }

          assert_includes error.message, "Chunk size 1000 is not supported"
        end
      end

      describe ".run!" do
        it "runs the supplied arguments" do
          out, = capture_io { CLI.run!(%w[--version]) }

          assert_includes out, "Symmetric Encryption v#{VERSION}"
        end
      end

      describe "--ciphers" do
        it "lists the available OpenSSL ciphers and exits" do
          out, = capture_io do
            assert_raises(SystemExit) { CLI.new(%w[--ciphers]) }
          end

          assert_includes out, "Available Ciphers:"
          assert_includes out, "aes-256-cbc"
        end
      end

      describe "--help" do
        it "displays the help and exits" do
          out, = capture_io do
            assert_raises(SystemExit) { CLI.new(%w[--help]) }
          end

          assert_includes out, "--rotate-keys"
        end
      end

      describe "--prompt" do
        let :the_value do
          "Hello World"
        end

        before do
          require "highline"
        end

        it "encrypts an entered value" do
          out, = capture_io do
            HighLine.stub_any_instance(:ask, the_value) do
              CLI.new(%W[--encrypt --prompt --config #{the_config_file_name} --env test]).run!
            end
          end

          assert_includes out, "Encrypted:"
          encrypted = out.split("Encrypted:").last.strip

          assert_equal the_value, SymmetricEncryption.decrypt(encrypted)
        end

        it "writes the encrypted value to the output file" do
          output_file_name = "#{the_test_path}/encrypted.txt"
          capture_io do
            HighLine.stub_any_instance(:ask, the_value) do
              CLI.new(%W[--encrypt --prompt --output #{output_file_name} --config #{the_config_file_name} --env test]).run!
            end
          end

          assert_equal the_value, SymmetricEncryption.decrypt(File.read(output_file_name))
        end

        it "decrypts an entered value" do
          SymmetricEncryption.load!(the_config_file_name, "test")
          encrypted = SymmetricEncryption.encrypt(the_value)

          out, = capture_io do
            HighLine.stub_any_instance(:ask, encrypted) do
              CLI.new(%W[--decrypt --prompt --config #{the_config_file_name} --env test]).run!
            end
          end

          assert_includes out, "Decrypted: #{the_value}"
        end

        it "writes the decrypted value to the output file" do
          SymmetricEncryption.load!(the_config_file_name, "test")
          encrypted        = SymmetricEncryption.encrypt(the_value)
          output_file_name = "#{the_test_path}/decrypted.txt"

          capture_io do
            HighLine.stub_any_instance(:ask, encrypted) do
              CLI.new(%W[--decrypt --prompt --output #{output_file_name} --config #{the_config_file_name} --env test]).run!
            end
          end

          assert_equal the_value, File.read(output_file_name)
        end
      end

      describe "without a configured cipher" do
        it "leaves the key version unset" do
          previous                   = SymmetricEncryption.cipher
          SymmetricEncryption.cipher = nil

          assert_nil CLI.new(%w[--generate]).version
        ensure
          SymmetricEncryption.cipher = previous
        end
      end

      describe "--re-encrypt" do
        it "re-encrypts encrypted values found in files" do
          SymmetricEncryption.load!(the_config_file_name, "test")
          # Encrypt with an older cipher version so that it has to be re-encrypted.
          encrypted = SymmetricEncryption.cipher(6).encrypt("Hello World")
          file_name = "#{the_test_path}/application.yml"
          File.write(file_name, "password: #{encrypted}\n")

          capture_io do
            CLI.new(%W[--re-encrypt #{the_test_path}/*.yml --config #{the_config_file_name} --env test]).run!
          end

          new_value = File.read(file_name).split(": ").last.strip

          refute_equal encrypted, new_value
          assert_equal "Hello World", SymmetricEncryption.decrypt(new_value)
        end
      end
    end
  end
end
