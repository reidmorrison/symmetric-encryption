module SymmetricEncryption
  # Every exception that Symmetric Encryption raises itself is one of these, so that
  # `rescue SymmetricEncryption::Error` handles anything that went wrong with the configuration
  # or with the data.
  #
  # A mistake in the arguments a method is called with is not: it raises `ArgumentError`. Nor are
  # the `IOError` and `EOFError` that `Reader` and `Writer` raise where Ruby's own IO does.
  #
  # The subclasses say who has to act:
  # * ConfigError: whoever runs the application, by fixing the configuration, the keys or the
  #   environment, and starting it again.
  # * DecryptionError: whoever owns the data, since this data cannot be decrypted however the
  #   application is configured.
  # * CoercionError: whoever wrote the code that decrypts the value, or stored it, since it was
  #   decrypted but is not of the type it is read as.
  class Error < StandardError
  end

  # The configuration is wrong, or does not hold a key that is needed.
  class ConfigError < Error
  end

  # No configured cipher has the version that encrypted data names in its header, or that was
  # asked for with `version:`.
  #
  # Usually the key for that version was removed from `symmetric-encryption.yml` while data
  # encrypted with it remained. Add it back as a secondary cipher.
  class UnknownVersionError < ConfigError
  end

  # A keystore could not supply the key for a cipher: its key file is missing, or does not have
  # the permissions or owner it should, its environment variable is not set, the cloud KMS refused
  # or could not be reached, or the key encrypting key could not decrypt the key.
  #
  # The error that the keystore ran into, such as one from the AWS or Google Cloud SDK, is kept
  # as the cause.
  class KeystoreError < ConfigError
  end

  # The data cannot be decrypted with the cipher that its version selects. It is not encrypted, or
  # it was damaged, cut short or changed, or it was encrypted with another key under the same
  # version.
  #
  # Deliberately a single class. Which of these it is cannot be told apart reliably: an
  # authenticated cipher reports a changed value and a value encrypted with another key the same
  # way, and an unauthenticated one cannot detect most of them at all. Under an unauthenticated
  # cipher, telling them apart would also tell an attacker whether the padding of a value they
  # made up was valid.
  #
  # The error raised by OpenSSL or Zlib is kept as the cause. Neither quotes the data.
  class DecryptionError < Error
    # Returns the result of the block, raising DecryptionError in place of the errors that
    # OpenSSL and Zlib raise for data that cannot be decrypted or decompressed.
    #
    # `ArgumentError` is translated as well, since OpenSSL raises it for a key or an iv of the
    # wrong length. Only wrap code whose keys, ivs and data come from the encrypted data itself,
    # so that this never hides a mistake in how a method was called.
    def self.translate
      yield
    rescue ::OpenSSL::Cipher::CipherError, ::Zlib::Error, ::ArgumentError => e
      # OpenSSL raises its AuthTagError without a message.
      reason = e.message.empty? ? e.class.name : e.message
      raise(self, "The data could not be decrypted (#{reason}). It is not encrypted, it has been damaged or " \
                  "changed, or it was encrypted with another key under the same version.")
    end
  end

  # The value was decrypted, but cannot be converted to the `type:` it was asked for as. It was
  # stored as another type, or was not written by `encrypt` with that `type:`. A `:yaml` value
  # written by `encrypt` can also hold what `YAML.load` refuses to load, such as a Date, a Time,
  # or a Hash, Array or other object that appears in it more than once.
  #
  # The error that the conversion raised is not kept as the cause, since its message quotes the
  # value, which was decrypted. Its class is named in the message instead.
  class CoercionError < Error
  end

  # DEPRECATED: Use SymmetricEncryption::Error, or the subclass for the failure to be handled.
  #
  # Kept so that a `rescue SymmetricEncryption::CipherError` written for an earlier version still
  # rescues everything it did, rather than raising a NameError in place of the error it was meant
  # to handle. Will be removed in v6.
  CipherError = Error
  deprecate_constant :CipherError
end
