require_relative "test_helper"
require "open3"

module SymmetricEncryption
  class ConfigTest < Minitest::Test
    describe SymmetricEncryption::Config do
      let :the_test_path do
        "tmp/config_test"
      end

      let :the_config_file_name do
        File.join(File.dirname(__FILE__), "config", "symmetric-encryption.yml")
      end

      before do
        FileUtils.rm_rf(the_test_path)
        FileUtils.makedirs(the_test_path)
      end

      after do
        FileUtils.rm_rf(the_test_path)
      end

      # Sets environment variables for the duration of the block, a nil value unsetting one, and
      # puts back what they were afterwards.
      def with_env(vars)
        previous = vars.keys.to_h { |name| [name, ENV.fetch(name, nil)] }
        vars.each { |name, value| value.nil? ? ENV.delete(name) : ENV[name] = value }
        yield
      ensure
        previous&.each { |name, value| value.nil? ? ENV.delete(name) : ENV[name] = value }
      end

      # Rails is not a dependency of the test suite, so stand in for the parts of it that are read,
      # with the application nil as it is when the rails gem is loaded without one. Removed again
      # afterwards, so that the other tests run as they do without Rails.
      def with_rails(application:, env:, root:)
        Object.const_set(
          :Rails,
          Module.new do
            define_singleton_method(:application) { application }
            define_singleton_method(:env) { env }
            define_singleton_method(:root) { root }
          end
        )
        yield
      ensure
        Object.send(:remove_const, :Rails)
      end

      def migrate(config)
        SymmetricEncryption::Config.send(:migrate_old_formats!, config)
      end

      describe "#inspect" do
        it "leaves out the keys it read" do
          config = SymmetricEncryption::Config.new(file_name: the_config_file_name, env: "test")
          config.config

          refute_includes config.inspect, "6BCDEF1234567890ABCDEF1234567890"
          assert_includes config.inspect, "@env=\"test\""
        end
      end

      describe ".read_file" do
        it "reads every environment with symbolized keys" do
          config = SymmetricEncryption::Config.read_file(the_config_file_name)

          assert_equal %i[test], config.keys
          assert ciphers = config[:test][:ciphers]
          assert_equal 2, ciphers.first[:version]
          assert_equal "aes-128-cbc", ciphers.first[:cipher_name]
        end

        it "evaluates ERB" do
          file_name = "#{the_test_path}/erb.yml"
          File.write(file_name, <<~CONFIG)
            production:
              ciphers:
                - key: <%= "A" * 32 %>
                  iv: <%= "B" * 16 %>
                  cipher_name: aes-256-cbc
                  version: 1
          CONFIG

          config = SymmetricEncryption::Config.read_file(file_name)

          assert_equal "A" * 32, config[:production][:ciphers].first[:key]
        end

        it "raises a ConfigError naming the file when its YAML is not valid" do
          file_name = "#{the_test_path}/invalid.yml"
          File.write(file_name, "test:\n  ciphers: [\n")
          error = assert_raises(SymmetricEncryption::ConfigError) { SymmetricEncryption::Config.read_file(file_name) }

          assert error.message.start_with?("The configuration file #{file_name} could not be read: Psych::SyntaxError: ")
          assert_kind_of Psych::SyntaxError, error.cause
        end

        it "raises a ConfigError naming the file when its ERB is not valid Ruby, without quoting the file" do
          file_name = "#{the_test_path}/erb_syntax.yml"
          File.write(file_name, "test:\n  key: SECRET_KEY_IN_THE_FILE\n  iv: <%= ENV.fetch('X' %>\n")
          error = assert_raises(SymmetricEncryption::ConfigError) { SymmetricEncryption::Config.read_file(file_name) }

          assert_equal "The configuration file #{file_name} could not be read: its ERB is not valid Ruby", error.message
          assert_nil error.cause
          refute_includes error.full_message, "SECRET_KEY_IN_THE_FILE"
        end

        it "raises a ConfigError naming the file when it holds no environments" do
          file_name = "#{the_test_path}/empty.yml"
          File.write(file_name, "")
          error = assert_raises(SymmetricEncryption::ConfigError) { SymmetricEncryption::Config.read_file(file_name) }

          assert_equal "The configuration file #{file_name} does not hold a Hash of environments.", error.message
        end

        it "raises a ConfigError naming the file when it cannot be found" do
          file_name = "#{the_test_path}/missing.yml"
          error     = assert_raises(SymmetricEncryption::ConfigError) { SymmetricEncryption::Config.read_file(file_name) }

          assert_kind_of Errno::ENOENT, error.cause
        end
      end

      describe ".write_file" do
        let :file_name do
          "#{the_test_path}/symmetric-encryption.yml"
        end

        let :config do
          {
            production: {
              ciphers: [
                {key: "A" * 32, iv: "B" * 16, cipher_name: "aes-256-cbc", version: 3, always_add_header: true}
              ]
            }
          }
        end

        it "adds the generated by header" do
          SymmetricEncryption::Config.write_file(file_name, config)

          assert_includes File.read(file_name), "# This file was auto generated by symmetric-encryption."
        end

        it "round trips through read_file" do
          SymmetricEncryption::Config.write_file(file_name, config)

          assert_equal config, SymmetricEncryption::Config.read_file(file_name)
        end

        it "creates the directory when it does not exist" do
          nested = "#{the_test_path}/a/b/symmetric-encryption.yml"
          SymmetricEncryption::Config.write_file(nested, config)

          assert_path_exists nested
        end

        it "loads what it needs to write the file, in an application that has loaded nothing else" do
          # A fresh process, since anything already loaded here, such as the command line, could
          # have loaded what `write_file` needs on its behalf.
          script = <<~RUBY
            require "symmetric_encryption/core"
            SymmetricEncryption::Config.write_file(ARGV[0], production: {ciphers: [{key: "A" * 32, version: 1}]})
          RUBY
          output, status = Open3.capture2e(RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-e", script, file_name)

          assert_predicate status, :success?, output
          assert_path_exists file_name
        end

        it "writes string keys, not symbols" do
          SymmetricEncryption::Config.write_file(file_name, config)

          raw = YAML.safe_load_file(file_name, permitted_classes: [Symbol], aliases: true)

          assert_equal %w[production], raw.keys
          assert_equal %w[ciphers], raw["production"].keys
        end
      end

      describe ".default_env" do
        it "is SYMMETRIC_ENCRYPTION_ENV when it is set" do
          with_env("SYMMETRIC_ENCRYPTION_ENV" => "release", "RACK_ENV" => "production", "RAILS_ENV" => "production") do
            assert_equal "release", SymmetricEncryption::Config.default_env
          end
        end

        it "is RACK_ENV, then RAILS_ENV, outside Rails" do
          skip("Rails is loaded, so Rails.env decides") if defined?(Rails)

          with_env("SYMMETRIC_ENCRYPTION_ENV" => nil, "RACK_ENV" => "staging", "RAILS_ENV" => "production") do
            assert_equal "staging", SymmetricEncryption::Config.default_env
          end
          with_env("SYMMETRIC_ENCRYPTION_ENV" => nil, "RACK_ENV" => nil, "RAILS_ENV" => "production") do
            assert_equal "production", SymmetricEncryption::Config.default_env
          end
        end

        it "is development when nothing says otherwise" do
          skip("Rails is loaded, so Rails.env decides") if defined?(Rails)

          with_env("SYMMETRIC_ENCRYPTION_ENV" => nil, "RACK_ENV" => nil, "RAILS_ENV" => nil) do
            assert_equal "development", SymmetricEncryption::Config.default_env
          end
        end

        describe "with the rails gem loaded" do
          before do
            skip("Rails is loaded, so it cannot be stood in for") if defined?(Rails)
          end

          it "is the Rails environment in a Rails application" do
            with_env("SYMMETRIC_ENCRYPTION_ENV" => nil, "RACK_ENV" => "production", "RAILS_ENV" => "production") do
              with_rails(application: Object.new, env: "staging", root: Pathname.new("/app")) do
                assert_equal "staging", SymmetricEncryption::Config.default_env
              end
            end
          end

          it "is SYMMETRIC_ENCRYPTION_ENV in a Rails application too" do
            with_env("SYMMETRIC_ENCRYPTION_ENV" => "release") do
              with_rails(application: Object.new, env: "production", root: Pathname.new("/app")) do
                assert_equal "release", SymmetricEncryption::Config.default_env
              end
            end
          end

          # As in v4, so that an application with the gem in its bundle keeps loading the environment
          # it did. Rails.env reads RAILS_ENV before RACK_ENV, so the stand-in returns the former.
          it "is the Rails environment whenever the gem is loaded, even without a Rails application" do
            with_env("SYMMETRIC_ENCRYPTION_ENV" => nil, "RACK_ENV" => "staging", "RAILS_ENV" => "production") do
              with_rails(application: nil, env: "production", root: nil) do
                assert_equal "production", SymmetricEncryption::Config.default_env
              end
            end
          end

          it "is RACK_ENV, then RAILS_ENV, when Rails is only a namespace another gem defined" do
            with_env("SYMMETRIC_ENCRYPTION_ENV" => nil, "RACK_ENV" => "staging", "RAILS_ENV" => "production") do
              Object.const_set(:Rails, Module.new)

              assert_equal "staging", SymmetricEncryption::Config.default_env
            ensure
              Object.send(:remove_const, :Rails)
            end
          end
        end
      end

      describe ".default_file_name" do
        it "is SYMMETRIC_ENCRYPTION_CONFIG when it is set" do
          with_env("SYMMETRIC_ENCRYPTION_CONFIG" => the_config_file_name) do
            assert_equal File.expand_path(the_config_file_name), SymmetricEncryption::Config.default_file_name
          end
        end

        it "is config/symmetric-encryption.yml otherwise" do
          skip("Rails is loaded, so the file is in Rails.root") if defined?(Rails)

          with_env("SYMMETRIC_ENCRYPTION_CONFIG" => nil) do
            assert_equal File.join(".", "config", "symmetric-encryption.yml"), SymmetricEncryption::Config.default_file_name
          end
        end

        describe "with the rails gem loaded" do
          before do
            skip("Rails is loaded, so it cannot be stood in for") if defined?(Rails)
          end

          it "is in the root of the Rails application" do
            with_env("SYMMETRIC_ENCRYPTION_CONFIG" => nil) do
              with_rails(application: Object.new, env: "production", root: Pathname.new("/app")) do
                assert_equal "/app/config/symmetric-encryption.yml", SymmetricEncryption::Config.default_file_name
              end
            end
          end

          it "is in the current directory when Rails is only a namespace another gem defined" do
            with_env("SYMMETRIC_ENCRYPTION_CONFIG" => nil) do
              Object.const_set(:Rails, Module.new)

              assert_equal File.join(".", "config", "symmetric-encryption.yml"), SymmetricEncryption::Config.default_file_name
            ensure
              Object.send(:remove_const, :Rails)
            end
          end

          it "is in the current directory when there is no Rails application" do
            with_env("SYMMETRIC_ENCRYPTION_CONFIG" => nil) do
              with_rails(application: nil, env: "production", root: nil) do
                assert_equal File.join(".", "config", "symmetric-encryption.yml"), SymmetricEncryption::Config.default_file_name
              end
            end
          end
        end
      end

      describe "#initialize" do
        # Outside Rails it used to be ignored, so a standalone application that relied on it
        # loaded whichever environment RACK_ENV or RAILS_ENV named, or development.
        it "uses the SYMMETRIC_ENCRYPTION_ENV environment variable" do
          with_env("SYMMETRIC_ENCRYPTION_ENV" => "test", "RACK_ENV" => "production") do
            assert_equal "test", SymmetricEncryption::Config.new(file_name: the_config_file_name).env
          end
        end

        it "prefers the environment it is given to SYMMETRIC_ENCRYPTION_ENV" do
          with_env("SYMMETRIC_ENCRYPTION_ENV" => "release") do
            assert_equal "test", SymmetricEncryption::Config.new(file_name: the_config_file_name, env: "test").env
          end
        end

        it "raises when the config file cannot be found" do
          assert_raises(SymmetricEncryption::ConfigError) do
            SymmetricEncryption::Config.new(file_name: "#{the_test_path}/missing.yml", env: "test").config
          end
        end

        it "raises when the environment is not in the config file" do
          config = SymmetricEncryption::Config.new(file_name: the_config_file_name, env: "no_such_env")
          assert_raises(SymmetricEncryption::ConfigError) { config.config }
        end

        it "raises a ConfigError naming the file when its YAML is not valid" do
          file_name = "#{the_test_path}/invalid.yml"
          File.write(file_name, "test:\n  ciphers: [\n")
          config    = SymmetricEncryption::Config.new(file_name: file_name, env: "test")
          error     = assert_raises(SymmetricEncryption::ConfigError) { config.config }

          assert error.message.start_with?("The configuration file #{config.file_name} could not be read: Psych::SyntaxError: ")
          assert_kind_of Psych::SyntaxError, error.cause
        end

        it "raises a ConfigError naming the file when its ERB raises" do
          file_name = "#{the_test_path}/erb_error.yml"
          File.write(file_name, "test:\n  key: <%= ENV.fetch('SYMMETRIC_ENCRYPTION_NO_SUCH_VARIABLE') %>\n")
          config    = SymmetricEncryption::Config.new(file_name: file_name, env: "test")
          error     = assert_raises(SymmetricEncryption::ConfigError) { config.config }

          assert error.message.start_with?("The configuration file #{config.file_name} could not be read: KeyError: ")
          assert_kind_of KeyError, error.cause
        end

        it "uses the SYMMETRIC_ENCRYPTION_CONFIG environment variable" do
          previous                              = ENV.fetch("SYMMETRIC_ENCRYPTION_CONFIG", nil)
          ENV["SYMMETRIC_ENCRYPTION_CONFIG"]    = the_config_file_name
          config                                = SymmetricEncryption::Config.new(env: "test")

          assert_equal File.expand_path(the_config_file_name), config.file_name
          assert_equal "test", config.env
        ensure
          previous ? ENV["SYMMETRIC_ENCRYPTION_CONFIG"] = previous : ENV.delete("SYMMETRIC_ENCRYPTION_CONFIG")
        end
      end

      describe ".settings_shared_by_ciphers" do
        it "is the encoding, since every cipher has to read the others' values" do
          shared = SymmetricEncryption::Config.settings_shared_by_ciphers(
            {cipher_name: "aes-256-cbc", encoding: :base16, always_add_header: false, version: 3}
          )

          assert_equal({encoding: :base16}, shared)
        end

        it "leaves out settings that were not set, so that the defaults still apply" do
          assert_empty SymmetricEncryption::Config.settings_shared_by_ciphers({cipher_name: "aes-256-cbc", encoding: nil})
        end
      end

      describe "#ciphers" do
        it "builds a cipher for every entry" do
          config = SymmetricEncryption::Config.new(file_name: the_config_file_name, env: "test")

          ciphers = config.ciphers

          assert_equal 5, ciphers.size
          assert ciphers.all?(SymmetricEncryption::Cipher)
          assert_equal 2, ciphers.first.version
        end

        # A value is decoded with the primary cipher's encoding before its header says which
        # cipher encrypted it, so ciphers whose encodings disagree cannot read each other at all.
        it "accepts base64 alongside base64strict" do
          config = SymmetricEncryption::Config.new(file_name: the_config_file_name, env: "test")

          assert_equal %i[base64strict base64], config.ciphers.map(&:encoding).uniq
        end

        it "raises when the encodings cannot read each other" do
          file_name = File.join(the_test_path, "mixed_encodings.yml")
          SymmetricEncryption::Config.write_file(
            file_name,
            test: {
              ciphers: [
                {key: "1" * 32, iv: "2" * 16, cipher_name: "aes-256-cbc", version: 1, encoding: :base64strict},
                {key: "3" * 32, iv: "4" * 16, cipher_name: "aes-256-cbc", version: 2, encoding: :base16}
              ]
            }
          )

          error = assert_raises SymmetricEncryption::ConfigError do
            SymmetricEncryption::Config.new(file_name: file_name, env: "test").ciphers
          end

          assert_includes error.message, "cannot read each other"
        end
      end

      describe ".load!" do
        it "sets the primary and secondary ciphers" do
          previous_cipher    = SymmetricEncryption.cipher
          previous_secondary = SymmetricEncryption.secondary_ciphers

          SymmetricEncryption::Config.load!(file_name: the_config_file_name, env: "test")

          assert_equal 2, SymmetricEncryption.cipher.version
          assert_equal 4, SymmetricEncryption.secondary_ciphers.size
        ensure
          SymmetricEncryption.cipher            = previous_cipher
          SymmetricEncryption.secondary_ciphers = previous_secondary
        end
      end

      describe "migrating old formats" do
        it "moves an inline cipher under ciphers" do
          config = migrate(key: "A" * 32, iv: "B" * 16, cipher_name: "aes-256-cbc")

          assert_equal 1, config[:ciphers].size
          assert_equal "A" * 32, config[:ciphers].first[:key]
        end

        it "renames the old :cipher option to :cipher_name" do
          config = migrate(ciphers: [{key: "A" * 32, iv: "B" * 16, cipher: "aes-256-cbc"}])

          cipher = config[:ciphers].first

          assert_equal "aes-256-cbc", cipher[:cipher_name]
          refute cipher.key?(:cipher)
        end

        it "copies the top level private_rsa_key into every cipher" do
          config = migrate(
            private_rsa_key: "RSA KEY",
            ciphers:         [{encrypted_key: "1"}, {encrypted_key: "2"}]
          )

          refute config.key?(:private_rsa_key)
          assert(config[:ciphers].all? { |cipher| cipher[:private_rsa_key] == "RSA KEY" })
        end

        it "converts a string key_encrypting_key into private_rsa_key" do
          config = migrate(ciphers: [{encrypted_key: "1", key_encrypting_key: "RSA KEY"}])

          cipher = config[:ciphers].first

          assert_equal "RSA KEY", cipher[:private_rsa_key]
          refute cipher.key?(:key_encrypting_key)
        end

        it "leaves a nested key_encrypting_key alone" do
          config = migrate(ciphers: [{encrypted_key: "1", key_encrypting_key: {key: "A" * 32}}])

          cipher = config[:ciphers].first

          assert_equal({key: "A" * 32}, cipher[:key_encrypting_key])
          refute cipher.key?(:private_rsa_key)
        end

        it "warns when an encrypted key resolves to nil" do
          config = nil
          out, = capture_io { config = migrate(ciphers: [{encrypted_key: nil, iv: "B" * 16}]) }

          assert_includes out, "WARNING"
          assert_equal :placeholder, config[:ciphers].first[:key_env_var]
        end
      end
    end
  end
end
