require "base64"
require "openssl"
require "zlib"
require "yaml"
require "erb"

# Transparently encrypt and decrypt data with a symmetric key that is held outside of the
# application, in a keystore. See `SymmetricEncryption::Keystore`.
#
# `symmetric-encryption.yml` names the ciphers, and where each of their keys lives. The default
# cipher is `aes-256-cbc`; `aes-256-gcm` is also supported and additionally detects any change to
# an encrypted value. See `SymmetricEncryption::Cipher#authenticated?`.
module SymmetricEncryption
  # List of types supported when encrypting or decrypting data
  #
  # Each type maps to the built-in Ruby types as follows:
  #   :string    => String
  #   :integer   => Integer
  #   :float     => Float
  #   :decimal   => BigDecimal
  #   :datetime  => DateTime
  #   :time      => Time
  #   :date      => Date
  #   :boolean   => TrueClass, or FalseClass
  #   :json      => Uses JSON serialization, useful for hashes and arrays
  #   :yaml      => Uses YAML serialization, useful for hashes and arrays
  COERCION_TYPES = %i[string integer float decimal datetime time date boolean json yaml].freeze

  # Set the Primary Symmetric Cipher to be used
  #
  # Example: For testing purposes the following test cipher can be used:
  #
  #   SymmetricEncryption.cipher = SymmetricEncryption::Cipher.new(
  #     key:         "1234567890ABCDEF1234567890ABCDEF",
  #     iv:          "1234567890AB",
  #     cipher_name: "aes-256-gcm"
  #   )
  def self.cipher=(cipher)
    unless cipher.nil? || (cipher.respond_to?(:encrypt) && cipher.respond_to?(:decrypt))
      raise(ArgumentError, "Cipher must respond to :encrypt and :decrypt")
    end

    @cipher = cipher
  end

  # Returns the Primary Symmetric Cipher being used
  # If a version is supplied
  #   Returns the cipher with that version
  #   Returns the primary cipher if no match was found and version == 0, since a value with no
  #     header reports version 0 and was encrypted with whichever cipher was primary at the time.
  #
  # Inside a `with_cipher` block the ciphers supplied to it are used instead, and are searched
  # before the configured ones.
  #
  # Raises SymmetricEncryption::UnknownVersionError when no cipher has the supplied version.
  def self.cipher(version = nil)
    scoped  = scoped_ciphers if @cipher_scoping
    primary = scoped ? scoped.first : @cipher
    unless primary
      raise(
        SymmetricEncryption::ConfigError,
        "Call SymmetricEncryption.load! or SymmetricEncryption.cipher= prior to encrypting or decrypting data"
      )
    end

    return primary if version.nil? || (primary.version == version)

    cipher_for(version, scoped, primary) || raise(
      SymmetricEncryption::UnknownVersionError,
      "Cipher with version:#{version.inspect} not found in any of the configured SymmetricEncryption ciphers. " \
      "Available versions: #{available_versions(scoped).inspect}."
    )
  end

  # Returns [SymmetricEncryption::Cipher] with the supplied version, or nil when there is none.
  #
  # Searches the scoped ciphers first, so that one of them wins a version it shares with a
  # configured cipher, then the configured ones, so that data encrypted before the block still
  # reads.
  def self.cipher_for(version, scoped, primary)
    scoped&.find { |c| c.version == version } ||
      (@cipher if @cipher && (@cipher.version == version)) ||
      secondary_ciphers.find { |c| c.version == version } ||
      (primary if version.zero?)
  end
  private_class_method :cipher_for

  # Returns [Array<Integer>] the versions that can be selected right now, for error messages.
  def self.available_versions(scoped)
    ciphers = [*scoped, @cipher, *secondary_ciphers].compact
    ciphers.map(&:version).uniq.sort
  end
  private_class_method :available_versions

  # Returns [Array<SymmetricEncryption::Cipher>] the ciphers that `with_cipher` scoped on this
  # thread, primary first, or nil outside its block.
  #
  # Every new thread copies the fiber storage the scope is held in, so a scope copied into a thread
  # started inside the block is ignored there: that thread can outlive the block, as a thread
  # pool's worker does, and would otherwise use the block's cipher for everything it handles
  # afterwards. A fiber started inside the block runs on the same thread, and keeps the scope.
  #
  # Each scope names its thread by the thread's owner token rather than by `Thread.current`,
  # which JRuby answers with a different object inside every fiber. See `.scope_owner`.
  def self.scoped_ciphers
    scope = Fiber[SCOPED_CIPHERS]
    return unless scope

    scope.ciphers if scope.owner.equal?(Thread.current.thread_variable_get(SCOPE_OWNER))
  end
  private_class_method :scoped_ciphers

  # Returns [Object] the token that stands for the current thread in a scope, made the first time
  # the thread sets one.
  #
  # Held in a thread variable, which every fiber of a thread shares, on JRuby as well as MRI, and
  # which a new thread starts without. A scope holds this token rather than the thread itself, so
  # that a worker that copied the scope does not keep the thread that set it, and everything that
  # thread held, alive after it ends.
  def self.scope_owner
    Thread.current.thread_variable_get(SCOPE_OWNER) || Thread.current.thread_variable_set(SCOPE_OWNER, Object.new)
  end
  private_class_method :scope_owner

  # Returns whether a primary cipher has been set
  def self.cipher?
    !((scoped_ciphers&.first if @cipher_scoping) || @cipher).nil?
  end

  # Use the supplied cipher for the duration of the block, instead of the configured primary
  # cipher, and put the previous one back afterwards.
  #
  # Intended for data that is encrypted with a key of its own, held somewhere other than
  # `symmetric-encryption.yml`. The usual case is a key per customer, read from a database table
  # and itself encrypted with the global cipher:
  #
  #   SymmetricEncryption.with_cipher(cipher_for(customer)) do
  #     person.save!
  #   end
  #
  # Everything encrypted or decrypted inside the block uses that cipher, including Active Record
  # attributes, Mongoid fields, files and streams, since all of them ask for the cipher rather
  # than holding on to one.
  #
  # Parameters
  #   cipher [SymmetricEncryption::Cipher]
  #     The cipher to encrypt with, and the first one searched when decrypting.
  #
  #   secondary_ciphers [Array<SymmetricEncryption::Cipher>]
  #     Ciphers that are only decrypted with, so that the key in `cipher` can be rotated the same
  #     way the configured keys are: add the new key here first, then make it the primary one.
  #     Default: none.
  #
  # Notes:
  # * The ciphers supplied here are searched before the configured ones, so a version that is
  #   also configured is taken from here for the duration of the block.
  # * The configured ciphers are still searched, so data encrypted before the block's cipher
  #   existed is still readable inside the block.
  # * Fibers started inside the block inherit the scope, which includes Enumerators, and what they
  #   do with it does not leak back out. Threads do not, whether they were started inside the
  #   block or before it: a thread started inside the block can outlive it, as a thread pool's
  #   worker does, and would go on using the block's cipher for everything it handles afterwards.
  #   Handing work to another thread inside the block runs that work without the scope, so set it
  #   again there.
  # * Decrypting one customer's data inside another customer's block decrypts it with the wrong
  #   key. An authenticated cipher, `aes-256-gcm`, fails when that happens. `aes-256-cbc` cannot
  #   detect it and returns whatever the wrong key produces, so use an authenticated cipher for
  #   anything encrypted this way.
  def self.with_cipher(cipher, secondary_ciphers: [])
    unless cipher.respond_to?(:encrypt) && cipher.respond_to?(:decrypt)
      raise(ArgumentError, "Cipher must respond to :encrypt and :decrypt")
    end

    raise(ArgumentError, "secondary_ciphers must be a collection") unless secondary_ciphers.respond_to?(:each)

    # Looking in fiber storage on every encryption costs about 2% of the time it takes to encrypt
    # a value, which an application that never scopes a cipher should not pay. Set before the
    # scope so that a fiber started inside the block sees it, and never unset, since another
    # fiber can still be inside a scope of its own.
    @cipher_scoping = true

    previous = Fiber[SCOPED_CIPHERS]
    begin
      Fiber[SCOPED_CIPHERS] = Scope.new(owner: scope_owner, ciphers: [cipher, *secondary_ciphers].freeze)
      yield
    ensure
      Fiber[SCOPED_CIPHERS] = previous
    end
  end

  # Set the Secondary Symmetric Ciphers Array to be used
  def self.secondary_ciphers=(secondary_ciphers)
    raise(ArgumentError, "secondary_ciphers must be a collection") unless secondary_ciphers.respond_to? :each

    secondary_ciphers.each do |cipher|
      unless cipher.respond_to?(:encrypt) && cipher.respond_to?(:decrypt)
        raise(ArgumentError, "secondary_ciphers can only consist of SymmetricEncryption::Ciphers")
      end
    end
    @secondary_ciphers = secondary_ciphers
  end

  # Returns [Array<SymmetricEncryption::Cipher>] the Secondary Symmetric Ciphers being used.
  # These are only ever decrypted with, never encrypted with.
  def self.secondary_ciphers
    @secondary_ciphers
  end

  # Whether to randomize the iv by default.
  # true: Generate a new random IV by default. [HIGHLY RECOMMENDED]
  # false: Do not generate a new random IV by default.
  def self.randomize_iv?
    @randomize_iv
  end

  def self.randomize_iv=(randomize_iv)
    @randomize_iv = randomize_iv
  end

  # Whether to add Active Record attributes declared with the `:encrypted` type to the model's
  # `filter_attributes`, so that `inspect` and the Rails logs show `[FILTERED]` instead of the
  # decrypted value.
  # true: Filter encrypted attributes. [DEFAULT]
  # false: Leave filtering to the application.
  #
  # Applied when the attribute is declared, so it has to be set before the models are loaded:
  #   config.symmetric_encryption.filter_encrypted_attributes = false
  def self.filter_encrypted_attributes?
    @filter_encrypted_attributes
  end

  def self.filter_encrypted_attributes=(filter_encrypted_attributes)
    @filter_encrypted_attributes = filter_encrypted_attributes
  end

  # Decrypt supplied string.
  #
  #  Returns [String] the decrypted string.
  #  Returns [nil] if the supplied value is nil.
  #  Returns [''] if it is a string and it is empty.
  #
  #  Parameters
  #    string [String]
  #      Encrypted string to decrypt.
  #    version [Integer]
  #      Specify which cipher version to use if no header is present on the
  #      encrypted string.
  #    type [Symbol]
  #      One of SymmetricEncryption::COERCION_TYPES.
  #      If type is set to something other than :string, then the decrypted string is coerced
  #      into that type: :json and :yaml are deserialized, everything else is coerced by the
  #      coercible gem. This assumes that the value was stored using the same type.
  #      Default: :string
  #
  #  If the supplied string has an encryption header then the cipher matching
  #  the version number in the header will be used to decrypt the string
  #
  #  When no header is present in the encrypted data, a custom Block/Proc can
  #  be supplied to determine which cipher to use to decrypt the data.
  #  see #cipher_selector=
  #
  # Raises SymmetricEncryption::DecryptionError when the value cannot be decrypted: it is not
  # encrypted, it has been damaged or changed, or it was encrypted with another key under the same
  # version. Raises SymmetricEncryption::UnknownVersionError when its header names a version that no
  # configured cipher has.
  #
  # NOTE: #decrypt will _not_ attempt to use a secondary cipher if it fails
  #       to decrypt the current string. This is because in a very small
  #       yet significant number of cases it is possible to decrypt data using
  #       the incorrect key. Clearly the data returned is garbage, but it still
  #       successfully returns a string of data
  def self.decrypt(encrypted_and_encoded_string, version: nil, type: :string)
    return encrypted_and_encoded_string if encrypted_and_encoded_string.nil? || (encrypted_and_encoded_string == "")

    str = encrypted_and_encoded_string.to_s

    # Decode before decrypting supplied string
    decoded = cipher.decode(str)
    return unless decoded
    return decoded if decoded.empty?

    # Binary, since every offset in a header counts bytes, and since a `select_cipher` block has
    # always been handed binary data. `encoding: :none` returns it in the encoding it came in.
    decoded = decoded.b unless decoded.encoding == BINARY_ENCODING
    decrypted =
      # Only the version is read here, to choose the cipher, which parses the whole header itself.
      # Parsing and removing the header here would have `binary_decrypt` parse the encrypted data
      # that follows as if it were a header whenever that data happens to begin with the same 4 bytes.
      if (header_cipher = Header.cipher_for(decoded))
        header_cipher.binary_decrypt(decoded)
      else
        c =
          if version
            # Supplied version takes preference
            cipher(version)
          elsif @select_cipher
            # Use cipher_selector if present to decide which cipher to use
            @select_cipher.call(str, decoded)
          else
            # Global cipher
            cipher
          end
        c.binary_decrypt(decoded)
      end

    # Try to force result to UTF-8 encoding, but if it is not valid, force it back to Binary
    unless decrypted.force_encoding(SymmetricEncryption::UTF8_ENCODING).valid_encoding?
      decrypted.force_encoding(SymmetricEncryption::BINARY_ENCODING)
    end
    Coerce.coerce_from_string(decrypted, type)
  end

  # Returns the header for the encrypted string
  # Returns [nil] if no header is present
  def self.header(encrypted_and_encoded_string)
    return if encrypted_and_encoded_string.nil? || (encrypted_and_encoded_string == "")

    # Decode before decrypting supplied string
    decoded = cipher.encoder.decode(encrypted_and_encoded_string.to_s)
    return if decoded.nil? || decoded.empty?

    h = Header.new
    h.parse(decoded).zero? ? nil : h
  end

  # AES Symmetric Encryption of supplied string
  #  Returns the encrypted result, encoded according to the encoding of the cipher used.
  #    Base64 encoded for every encoding other than :none, which returns raw binary data.
  #  Returns nil if the supplied str is nil
  #  Returns "" if it is a string and it is empty
  #
  # Parameters
  #   str [Object]
  #     String to be encrypted. If str is not a string, #to_s will be called on it
  #     to convert it to a string
  #
  #   random_iv [true|false]
  #     Whether the encrypted value should use a random IV every time the field is encrypted.
  #     It is recommended to set this to true where possible.
  #
  #     If the encrypted value could be used as part of a SQL where clause, or as part
  #     of any lookup, then it must be false.
  #     Setting random_iv to true will result in a different encrypted output for
  #     the same input string.
  #     Note: Only set to true if the field will never be used as part of
  #       the where clause in an SQL query.
  #     Note: When random_iv is true the header grows by 2 bytes, plus the bytes to store the
  #       random IV, in every returned encrypted string, prior to the encoding if any.
  #       For `aes-256-cbc` that is 18 bytes, taking the header from 6 bytes to 24.
  #     Default: `SymmetricEncryption.randomize_iv?`
  #     Highly Recommended where feasible: true
  #
  #   compress [true|false]
  #     Whether to compress str before encryption
  #     Should only be used for large strings since compression overhead and
  #     the overhead of adding the 'magic' header may exceed any benefits of
  #     compression
  #     Note: Forces the 6 byte header when it would otherwise be left out.
  #     Default: false
  #
  #   type [Symbol]
  #     Expected data type of the value to encrypt. One of SymmetricEncryption::COERCION_TYPES.
  #     :json and :yaml are serialized, everything else is coerced into a string by the coercible
  #     gem. When type is set to :string (the default), uses #to_s to convert non-string values
  #     to string values.
  #     Default: :string
  #
  #   version [Integer]
  #     Encrypt with the cipher that has this version, instead of the primary cipher.
  #     The version is written into the header of the encrypted value, so nothing has to be
  #     supplied when decrypting it again.
  #     Default: the primary cipher.
  #
  #   header [true|false]
  #     Whether to add the header to the encrypted value. A header is added regardless when it is
  #     needed to decrypt the value again: when random_iv or compress is true, or when the cipher
  #     is an authenticated one.
  #     ** Highly recommended to leave this true, since it is what makes key rotation work. **
  #     Default: `always_add_header` of the cipher being encrypted with.
  def self.encrypt(str, random_iv: SymmetricEncryption.randomize_iv?, compress: false, type: :string,
                   version: nil, header: cipher(version).always_add_header)
    return str if str.nil? || (str == "")

    # Encrypt and then encode the supplied string
    cipher(version).encrypt(Coerce.coerce_to_string(str, type), random_iv: random_iv, compress: compress,
                                                                header: header)
  end

  # Invokes decrypt
  #  Returns decrypted String
  #  Return nil if it fails to decrypt a String
  #
  # Useful for example when decoding passwords encrypted using a key from a
  # different environment. I.e. We cannot decode production passwords
  # in the test or development environments but still need to be able to load
  # YAML config files that contain encrypted development and production passwords
  #
  # WARNING: It is possible to decrypt data using the wrong key, so the value
  #          returned should not be relied upon
  def self.try_decrypt(str)
    decrypt(str)
  rescue SymmetricEncryption::DecryptionError, SymmetricEncryption::UnknownVersionError
    nil
  end

  # Returns [true|false] whether the string is encrypted.
  #
  # Notes:
  # * This method only works reliably when the encrypted data includes the symmetric encryption header.
  # * nil and '' are considered "encrypted" so that validations do not blow up on empty values.
  def self.encrypted?(encrypted_data)
    return false if encrypted_data.nil? || (encrypted_data == "")

    # Not memoized here. The primary cipher is replaced by `cipher=` and by every `Config.load!`,
    # which would leave a module level copy pointing at the previous cipher's encoding.
    # `Cipher#encoded_magic_header` memoizes per cipher, so this stays a single ivar read.
    encrypted_data.to_s.start_with?(cipher.encoded_magic_header)
  end

  # When no header is present in the encrypted data, this custom Block/Proc is
  # used to determine which cipher to use to decrypt the data.
  #
  # The Block must return a valid cipher
  #
  # Parameters
  #   encoded_str
  #     The original encoded string
  #
  #   decoded_str
  #     The string after being decoded using the global encoding
  #
  # NOTE: Do _not_ attempt to use a secondary cipher if the previous fails
  #       to decrypt with a SymmetricEncryption::DecryptionError.
  #       This is because in a very small, yet significant number of cases it is
  #       possible to decrypt data using the incorrect key.
  #       Clearly the data returned is garbage, but it still successfully
  #       returns a string of data
  #
  # Example:
  #   SymmetricEncryption.select_cipher do |encoded_str, decoded_str|
  #     # Use cipher version 0 if the encoded string ends with "\n" otherwise
  #     # use the current default cipher
  #     encoded_str.end_with?("\n") ? SymmetricEncryption.cipher(0) : SymmetricEncryption.cipher
  #   end
  def self.select_cipher(&block)
    @select_cipher = block || nil
  end

  # Load the Encryption Configuration from a YAML file
  #  file_name:
  #    Name of file to read.
  #    Default: `SYMMETRIC_ENCRYPTION_CONFIG`, otherwise config/symmetric-encryption.yml, in
  #    Rails.root in a Rails application. See `Config.default_file_name`.
  #  environment:
  #    Which environments config to load. Usually: production, development, etc.
  #    Default: `SYMMETRIC_ENCRYPTION_ENV`, otherwise Rails.env when the rails gem is loaded,
  #    otherwise RACK_ENV, RAILS_ENV or development. See `Config.default_env`.
  def self.load!(file_name = nil, env = nil)
    Config.load!(file_name: file_name, env: env)
  end

  # Generate a Random password
  def self.random_password(size = 22)
    require "securerandom" unless defined?(SecureRandom)
    SecureRandom.urlsafe_base64(size)
  end

  BINARY_ENCODING = Encoding.find("binary")
  UTF8_ENCODING   = Encoding.find("UTF-8")

  # Where `with_cipher` holds the ciphers for the current scope. Fiber storage rather than a
  # thread variable, so that a fiber started inside the block, which is what an Enumerator is,
  # inherits the scope instead of silently encrypting with the configured cipher.
  SCOPED_CIPHERS = :symmetric_encryption_scoped_ciphers

  # Where each thread keeps the token that stands for it in a scope. See `.scope_owner`.
  SCOPE_OWNER = :symmetric_encryption_scope_owner

  # A scope, with the owner token of the thread that set it, since a new thread copies it too.
  # See `.scoped_ciphers`.
  Scope = Data.define(:owner, :ciphers)
  private_constant :SCOPED_CIPHERS, :SCOPE_OWNER, :Scope

  # Defaults
  @cipher                      = nil
  @secondary_ciphers           = []
  @select_cipher               = nil
  @randomize_iv                = false
  @filter_encrypted_attributes = true
  @cipher_scoping              = false
end
