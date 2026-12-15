module SymmetricEncryption
  # Encryption keys are secured in Keystores
  module Keystore
    # @formatter:off
    autoload :Aws,         "symmetric_encryption/keystore/aws"
    autoload :Environment, "symmetric_encryption/keystore/environment"
    autoload :Gcp,         "symmetric_encryption/keystore/gcp"
    autoload :File,        "symmetric_encryption/keystore/file"
    autoload :Heroku,      "symmetric_encryption/keystore/heroku"
    autoload :Memory,      "symmetric_encryption/keystore/memory"
    # @formatter:on

    # Returns [Hash] a new keystore configuration after generating data keys for each environment.
    #
    # Params:
    #   cipher_name: [String]
    #     The cipher to generate the keys for.
    #     Default: aes-256-gcm, which is authenticated, so that a value that has been changed fails
    #     to decrypt rather than decrypting to whatever the changed bytes produce.
    def self.generate_data_keys(keystore:, environments: %i[development test release production],
                                cipher_name: "aes-256-gcm", **args)
      keystore_class = keystore.is_a?(Symbol) || keystore.is_a?(String) ? constantize_symbol(keystore) : keystore

      configs = {}
      environments.each do |environment|
        environment          = environment.to_sym
        configs[environment] =
          if %i[development test].include?(environment)
            dev_config(cipher_name: cipher_name)
          else
            cfg = keystore_class.generate_data_key(environment: environment, cipher_name: cipher_name, **args)
            {
              ciphers: [cfg]
            }
          end
      end
      configs
    end

    # Returns [Hash] a new configuration file after performing key rotation.
    #
    # Perform key rotation for each of the environments in the configuration file, by
    # * generating a new key, and iv with an incremented version number.
    #
    # Params:
    #   full_config: [Hash]
    #     The current contents of `symmetric-encryption.yml`, every environment. Updated in place
    #     as well as returned.
    #
    #   app_name: [String]
    #     Application name, used to name the new key files or environment variables.
    #
    #   environments: [Array<Symbol>]
    #     List of environments to perform key rotation for.
    #     Default: All environments found in the current configuration file.
    #     Note: An environment that holds its key in the configuration file itself, which is how
    #       development and test are generated, is skipped either way. There is no keystore to
    #       generate a new key from.
    #
    #   rolling_deploy: [true|false]
    #     To support a rolling deploy of the new key it must added initially as the second key.
    #     Then in a subsequent deploy the key can be moved into the first position to activate it.
    #     In this way during a rolling deploy encrypted values written by updated servers will be readable
    #     by the servers that have not been updated yet.
    #     Default: false
    #
    #   keystore: [Symbol]
    #     If supplied, changes the keystore during key rotation.
    #
    #   cipher_name: [String]
    #     If supplied, the cipher to generate the new keys for, which is how an application moves to
    #     another cipher, such as from aes-256-cbc to aes-256-gcm. The current keys stay in the
    #     configuration, so that every value they encrypted with a header, which names the key that
    #     encrypted it, is still readable.
    #     Default: the cipher of each environment's current key.
    #
    #   key_path: [String]
    #     If supplied, writes the new key files to this path instead of alongside the current ones.
    #
    #   regions: [Array<String>]
    #     AWS KMS only. If supplied, encrypts the new data key with the master key in these regions
    #     instead of the regions the current key files cover.
    #
    # Notes:
    # * iv_filename is no longer supported and is removed when creating a new random cipher.
    #     * `iv` does not need to be encrypted and is included in the clear.
    # * The new key keeps what `Config.settings_shared_by_ciphers` says every cipher in an
    #   environment has to share with the others, such as a non-default `encoding`.
    # * The new key always adds a header, even when the current key was set not to with
    #   `always_add_header: false`. The header is what tells the new key's values apart from the
    #   values the current key encrypted without one.
    def self.rotate_keys!(full_config, app_name:, environments: [], rolling_deploy: false, keystore: nil,
                          cipher_name: nil, key_path: nil, regions: nil)
      full_config.each_pair do |environment, cfg|
        # Only rotate keys for specified environments. Default, all
        next if !environments.empty? && !environments.include?(environment.to_sym)

        # Find the highest version number
        version = cfg[:ciphers].collect { |c| c[:version] || 0 }.max

        config = cfg[:ciphers].first

        # Development and test hold their key in the config file itself, so there is no keystore
        # to generate a new key from.
        next if config[:key]

        new_data_key = next_data_key(
          config,
          app_name:    app_name,
          environment: environment,
          version:     version,
          keystore:    keystore,
          cipher_name: cipher_name,
          key_path:    key_path,
          regions:     regions
        )

        # Add as second key so that key can be published now and only used in a later deploy.
        if rolling_deploy
          cfg[:ciphers].insert(1, new_data_key)
        else
          cfg[:ciphers].unshift(new_data_key)
        end
      end
      full_config
    end

    # Returns [Hash] the cipher entry for a new key to follow the current one, `config`, written
    # where the current keys are and set up the way they are, except for what was supplied to
    # change it.
    #
    # Params: as for `.rotate_keys!`, where nil means the same as the current key.
    def self.next_data_key(config, app_name:, environment:, version:, keystore:, cipher_name:, key_path:, regions:)
      current_keystore_class = keystore_for(config)
      keystore_class         = keystore ? constantize_symbol(keystore) : current_keystore_class

      args = {
        # A cipher entry without a cipher name has always meant aes-256-cbc.
        cipher_name: cipher_name || config[:cipher_name] || "aes-256-cbc",
        app_name:    app_name,
        version:     version,
        environment: environment
      }
      # Where the current keys live, so that the new keys are written alongside them. Read from
      # the keystore the config describes, which is still the source when migrating to another.
      args.merge!(current_keystore_class.rotate_args(config))
      # Supplied values win, since they are how the destination is changed.
      args[:key_path] = key_path if key_path
      args[:regions]  = regions if regions && !regions.empty?
      # Carry over what the current key files are expected to look like, otherwise the rewritten
      # config no longer describes the key files it names.
      %i[permissions owner group].each { |name| args[name] = config[name] if config.key?(name) }
      new_data_key = keystore_class.generate_data_key(**args)

      new_data_key.merge(Config.settings_shared_by_ciphers(config))
    end
    private_class_method :next_data_key

    # Rotates just the key encrypting keys for the current cipher version.
    # The existing data encryption key is not changed, it is secured using the
    # new key encrypting keys.
    #
    # Returns [Hash] the configuration, updated in place as well as returned.
    #
    # Params: as for `.rotate_keys!`.
    #
    # Note: Only the keystores that hold the key encrypting key in the configuration file can be
    #   rotated here. AWS KMS and GCP Cloud KMS hold the master key themselves, where it is
    #   rotated through their own management interface.
    def self.rotate_key_encrypting_keys!(full_config, app_name:, environments: [])
      full_config.each_pair do |environment, cfg|
        # Only rotate keys for specified environments. Default, all
        next if !environments.empty? && !environments.include?(environment.to_sym)

        config = cfg[:ciphers].first

        # Only the keystores that hold the key encrypting key in the config file can rotate it
        # here. AWS KMS and GCP Cloud KMS hold the master key themselves, where it is rotated
        # through their own management interface. Development and test hold the data encrypting
        # key in the config file in the clear, so there is nothing securing it to replace.
        next unless config[:key_encrypting_key]

        current_version = config.delete(:version)
        version         = (current_version || 1) - 1

        always_add_header = config.delete(:always_add_header)
        encoding          = config.delete(:encoding)

        migrate_config!(config)

        # The current data encrypting key without any of the key encrypting keys.
        key            = Keystore.read_key(**config, version: current_version)
        cipher_name    = key.cipher_name
        keystore_class = keystore_for(config)

        args = {
          cipher_name: cipher_name,
          app_name:    app_name,
          version:     version,
          environment: environment,
          dek:         key
        }
        # Where the current keys live, so that the new keys are written alongside them.
        args.merge!(keystore_class.rotate_args(config))
        # Carry over what the current key files are expected to look like, otherwise the rewritten
        # config no longer describes the key files it names.
        %i[permissions owner group].each { |name| args[name] = config[name] if config.key?(name) }

        new_config                     = keystore_class.generate_data_key(**args)
        # Only carry over these settings when they were set explicitly, otherwise the
        # rewritten config file overrides the defaults with nil.
        new_config[:always_add_header] = always_add_header unless always_add_header.nil?
        new_config[:encoding]          = encoding unless encoding.nil?

        # Replace existing config entry
        cfg[:ciphers].shift
        cfg[:ciphers].unshift(new_config)
      end
      full_config
    end

    # Returns [Hash] the configuration that every generated configuration file gives development and
    # test, with the key held in the file itself.
    #
    # The key and iv are the same well known, published values in every file, cut to the lengths
    # `cipher_name` takes, so that a new developer needs no key files to run the application or its
    # tests, and nobody mistakes them for a secret. They are for the same cipher as the other
    # environments, so that development and test encrypt the way production does.
    def self.dev_config(cipher_name:)
      openssl_cipher = OpenSSL::Cipher.new(cipher_name)
      {
        ciphers:
                 [
                   {
                     key:         dev_secret(openssl_cipher.key_len),
                     iv:          dev_secret(openssl_cipher.iv_len),
                     cipher_name: cipher_name,
                     version:     1
                   }
                 ]
      }
    end

    # Returns [String] the well known development value, `length` bytes long.
    def self.dev_secret(length)
      ("1234567890ABCDEF" * ((length / 16) + 1)).byteslice(0, length)
    end
    private_class_method :dev_secret

    # Returns [Key] by recursively navigating the config tree.
    #
    # Supports N level deep key encrypting keys.
    #
    # `version` is the version of the cipher whose key is being read, which is only used to say
    # which key could not be read, and is kept out of `args`, which is passed on to the keystore.
    #
    # Raises SymmetricEncryption::KeystoreError when a keystore cannot supply its key, and
    # SymmetricEncryption::ConfigError when the configuration names no keystore it knows, or leaves
    # out a setting that its keystore needs.
    def self.read_key(iv:, key: nil, key_encrypting_key: nil, cipher_name: "aes-256-cbc", keystore: nil, version: nil, **args)
      if key_encrypting_key.is_a?(Hash)
        # Recurse up the chain returning the parent key_encrypting_key
        key_encrypting_key = read_key(cipher_name: cipher_name, **key_encrypting_key, version: version)
      end

      unless key
        store = store_for(keystore, version, key_encrypting_key: key_encrypting_key, **args)
        key   = read_from(store, version)
      end

      Key.new(key: key, iv: iv, cipher_name: cipher_name)
    end

    # Returns the keystore that a cipher's configuration, `args`, names in `keystore`, or else the one
    # that its settings imply.
    #
    # Raises SymmetricEncryption::ConfigError naming the version, for a keystore that does not
    # exist, or that the configuration leaves out a setting for, which the keystore reports as an
    # ArgumentError, since it is the configuration that is at fault.
    def self.store_for(keystore, version, **args)
      keystore_for(keystore: keystore, **args).new(**args)
    rescue KeystoreError
      raise
    rescue ArgumentError, ConfigError => e
      raise(ConfigError, "The configuration of the key#{" for version #{version}" if version} is not valid: #{e.message}")
    end
    private_class_method :store_for

    # Returns [String] the key that `store` holds.
    #
    # Raises SymmetricEncryption::KeystoreError in place of whatever the keystore ran into, such as
    # an error from the AWS or Google Cloud SDK, a key encrypting key that cannot decrypt the key,
    # or a KeystoreError of its own, naming the version and the keystore, and keeping the original
    # as the cause. Any other ConfigError already says what is wrong, and is raised as it is.
    def self.read_from(store, version)
      store.read
    rescue KeystoreError => e
      raise(KeystoreError, "#{key_description(store, version)} could not be read: #{e.message}")
    rescue ConfigError
      raise
    rescue DecryptionError
      raise(KeystoreError, "#{key_description(store, version)} could not be decrypted with its key encrypting key, " \
                           "which is not the key that encrypted it, or the encrypted key has been changed.")
    rescue StandardError => e
      raise(KeystoreError, "#{key_description(store, version)} could not be read: #{e.class}: #{e.message}")
    end
    private_class_method :read_from

    # Returns [String] which key `store` holds, for messages.
    def self.key_description(store, version)
      "The key#{" for version #{version}" if version} held by #{store.class.name}"
    end
    private_class_method :key_description

    #
    # Internal use only methods
    #

    # Returns the keystore class that the cipher configuration `config` names, or else the one that
    # its settings imply.
    #
    # Raises SymmetricEncryption::ConfigError when it names a keystore that does not exist, or says
    # nothing of where its key is.
    def self.keystore_for(config)
      if config[:keystore]
        begin
          constantize_symbol(config[:keystore])
        rescue ArgumentError => e
          raise(ConfigError, e.message)
        end
      elsif config[:encrypted_key]
        Keystore::Memory
      elsif config[:key_filename]
        Keystore::File
      elsif config[:key_env_var]
        Keystore::Environment
      else
        raise(
          ConfigError,
          "The cipher configuration does not say where its key is: supply one of key, keystore, encrypted_key, " \
          "key_filename or key_env_var."
        )
      end
    end

    def self.constantize_symbol(symbol, namespace = "SymmetricEncryption::Keystore")
      klass = "#{namespace}::#{camelize(symbol.to_s)}"
      begin
        Object.const_get(klass)
      rescue NameError
        raise(ArgumentError, "Keystore: #{symbol.inspect} not found. Looking for: #{klass}")
      end
    end

    # Borrow from Rails, when not running Rails
    def self.camelize(term)
      string = term.to_s
      string = string.sub(/^[a-z\d]*/, &:capitalize)
      string.gsub!(%r{(?:_|(/))([a-z\d]*)}i) { "#{Regexp.last_match(1)}#{Regexp.last_match(2).capitalize}" }
      string.gsub!("/".freeze, "::".freeze)
      string
    end

    # Migrate a prior config.
    #
    # Note:
    # * The config cannot be saved back to the config file once
    #   migrated, without generating new Key Encrypting Keys.
    # * Only run this migration in the target environment so that the
    #   current key encrypting files are present.
    def self.migrate_config!(config)
      # Backward compatibility - Deprecated
      private_rsa_key = config.delete(:private_rsa_key)

      # Migrate old encrypted_iv
      if (encrypted_iv = config.delete(:encrypted_iv)) && private_rsa_key
        config[:iv] = RSAKey.new(private_rsa_key).decrypt(::Base64.decode64(encrypted_iv))
      end

      # Migrate old iv_filename
      if (file_name = config.delete(:iv_filename)) && private_rsa_key
        encrypted_iv = ::File.read(file_name)
        config[:iv]  = RSAKey.new(private_rsa_key).decrypt(encrypted_iv)
      end

      # Backward compatibility - Deprecated
      config[:key_encrypting_key] = RSAKey.new(private_rsa_key) if private_rsa_key

      # Migrate old encrypted_key to new binary format
      return unless (encrypted_key = config[:encrypted_key]) && private_rsa_key

      config[:encrypted_key] = ::Base64.decode64(encrypted_key)
    end
  end
end
