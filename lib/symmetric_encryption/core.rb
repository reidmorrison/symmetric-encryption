# Used for compression
require "zlib"
# Used to coerce data types between string and their actual types
require "coercible"

require "symmetric_encryption/version"
require "symmetric_encryption/cipher"
require "symmetric_encryption/symmetric_encryption"
require "symmetric_encryption/exception"

# @formatter:off
module SymmetricEncryption
  autoload :ChunkedStream,          "symmetric_encryption/chunked_stream"
  autoload :Coerce,                 "symmetric_encryption/coerce"
  autoload :Config,                 "symmetric_encryption/config"
  autoload :Encoder,                "symmetric_encryption/encoder"
  autoload :Generator,              "symmetric_encryption/generator"
  autoload :Header,                 "symmetric_encryption/header"
  # Only loaded when IOStreams asks for it, since it loads IOStreams, a soft dependency.
  autoload :IOStreams,              "symmetric_encryption/io_streams"
  autoload :Key,                    "symmetric_encryption/key"
  autoload :Reader,                 "symmetric_encryption/reader"
  autoload :RSAKey,                 "symmetric_encryption/rsa_key"
  autoload :Writer,                 "symmetric_encryption/writer"
  autoload :CLI,                    "symmetric_encryption/cli"
  autoload :Keystore,               "symmetric_encryption/keystore"
  module ActiveRecord
    autoload :AutoFilteredAttributes, "symmetric_encryption/active_record/auto_filtered_attributes"
    autoload :EncryptedAttribute,     "symmetric_encryption/active_record/encrypted_attribute"
    autoload :ExcludeFromJson,        "symmetric_encryption/active_record/exclude_from_json"
    autoload :RailsEncryptor,         "symmetric_encryption/active_record/rails_encryptor"
  end

  module Utils
    autoload :Aws,                  "symmetric_encryption/utils/aws"
    autoload :FileAccess,           "symmetric_encryption/utils/file_access"
    autoload :Files,                "symmetric_encryption/utils/files"
    autoload :ReEncryptFiles,       "symmetric_encryption/utils/re_encrypt_files"
  end
end
# @formatter:on
