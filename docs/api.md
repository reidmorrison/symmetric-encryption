---
layout: default
title: API
description: >-
  Reference for every method the gem exposes: encrypt, decrypt, try_decrypt,
  encrypted?, with_cipher, cipher, load! and random_password.
---

**Contents**

* TOC
{:toc}

Reference for the methods this gem exposes. For a walk through of how to use them, start with the
[Guide](guide.html).

## SymmetricEncryption.encrypt

~~~ruby
SymmetricEncryption.encrypt(value, random_iv: SymmetricEncryption.randomize_iv?, compress: false,
                            type: :string, version: nil,
                            header: SymmetricEncryption.cipher(version).always_add_header)
~~~

Encrypts the supplied value and encodes the result.

Returns the encoded, encrypted value. Base64 text for every encoding other than `:none`, which
returns raw binary. Returns `nil` when the value is `nil`, and `""` when it is an empty string.

| Parameter | Description |
|---|---|
| `value` | The value to encrypt. Anything that is not a String has `#to_s` called on it, unless `type:` says otherwise. |
| `random_iv` | Use a new random initialization vector every time, so the same input does not encrypt to the same output. Set to `false` when the value must be searchable. Default: `SymmetricEncryption.randomize_iv?`, itself `false` unless configured otherwise. |
| `compress` | Compress before encrypting. Worth it only for large values. Default: `false` |
| `type` | The type of the value being encrypted. One of `SymmetricEncryption::COERCION_TYPES`. Default: `:string` |
| `version` | Encrypt with the configured cipher that has this version, rather than the primary one. The version is written into the header, so nothing is needed when decrypting. Default: the primary cipher. |
| `header` | Whether to add the header. Default: the cipher's `always_add_header`, itself `true`. Passing `nil` turns the header off, as `false` does. |

A header is added regardless of `header:` whenever it is needed to decrypt the value again: when
`random_iv` or `compress` is true, or when the cipher is an authenticated one.

~~~ruby
SymmetricEncryption.encrypt("Hello World")
# => "QEVuQwFIDAAdKZl6fo6G+hNVjI8QAD125lrvVOg8vZ50gzdBR/Zc4MHh5hKU7U6jEw=="

SymmetricEncryption.encrypt(21, type: :integer)
SymmetricEncryption.encrypt("Hello World", random_iv: true, compress: true)
~~~

### Size

An encrypted value is longer than its input. Base64 expands by roughly a third, and the header adds:

| | Header size |
|---|---|
| Header only | 6 bytes |
| With a random IV, `aes-256-cbc` | 24 bytes |
| Every value, `aes-256-gcm` | 38 bytes |

`random_iv: true` adds 2 bytes for the length plus the initialization vector itself, which is 16
bytes for `aes-256-cbc`. An `aes-256-gcm` value always carries a 12 byte initialization vector and
a 16 byte auth tag, each with its 2 byte length, whatever `random_iv` and `header` say, but its
encrypted data is not padded, whereas `aes-256-cbc` pads it to a multiple of 16 bytes. An
encrypted key or cipher name in the header adds more again.

## SymmetricEncryption.decrypt

~~~ruby
SymmetricEncryption.decrypt(encrypted_and_encoded_string, version: nil, type: :string)
~~~

Decodes and decrypts the supplied value.

Returns the decrypted value, coerced to `type`. Returns `nil` when the value is `nil`, and `""` when
it is an empty string.

| Parameter | Description |
|---|---|
| `encrypted_and_encoded_string` | The value to decrypt. |
| `version` | Which cipher to decrypt with, for a value that has **no header**. Ignored when the value has one, since the header names its own version. |
| `type` | The type the value was encrypted as. Must match what was supplied to `encrypt`. Default: `:string` |

Raises `SymmetricEncryption::DecryptionError` when the value cannot be decrypted: it is not
encrypted, it has been damaged or changed, or it was encrypted with another key under the same
version. Under an authenticated cipher that includes a value whose auth tag does not match, and one
whose header disagrees with the cipher about authentication, such as a value with no header or no
auth tag under `aes-256-gcm`, or one with an auth tag under `aes-256-cbc`. Raises
`SymmetricEncryption::UnknownVersionError` when its header names a version that no configured
cipher has, which is a problem with the configuration rather than with the value. Raises
`SymmetricEncryption::CoercionError` when the decrypted value cannot be converted to `type`. See
[Exceptions](#exceptions).

**Decryption never falls back to another cipher when one fails.** Decrypting with the wrong key can
quietly succeed and return meaningless data, so a failure is reported rather than guessed at.

## SymmetricEncryption.try_decrypt

~~~ruby
SymmetricEncryption.try_decrypt(str)
~~~

As `decrypt`, but returns `nil` instead of raising `SymmetricEncryption::DecryptionError` or
`SymmetricEncryption::UnknownVersionError`. It still raises when no cipher has been configured at all.

Intended for configuration files that hold passwords for several environments, where the current
environment holds the key for only one of them:

~~~yaml
password: <%= SymmetricEncryption.try_decrypt("QEVuQwFIDABejQxDgdzufIQI...") %>
~~~

The value it returns should not be relied upon, since it is possible to decrypt data with the wrong
key and get something back.

## SymmetricEncryption.encrypted?

~~~ruby
SymmetricEncryption.encrypted?(value)
~~~

Returns whether the value was encrypted by this library, by looking for the header. It does not
attempt to decrypt, so it is cheap and does not need the right key.

~~~ruby
SymmetricEncryption.encrypted?("QEVuQwFIDAAdKZl6fo6G+hNVjI8QAD125lrvVOg8vZ50gzdBR/Zc4MHh5hKU7U6jEw==")
# => true
SymmetricEncryption.encrypted?("Hello World")
# => false
~~~

Only reliable for values that carry a header, which is the default. `nil` and `""` return `false`.

## SymmetricEncryption.with_cipher

~~~ruby
SymmetricEncryption.with_cipher(cipher, secondary_ciphers: []) { ... }
~~~

Uses the supplied cipher for the duration of the block instead of the configured primary cipher.

Intended for data encrypted with a key of its own, held somewhere other than
`symmetric-encryption.yml`, such as a key per customer read from a database table. See
[Key Rotation](key_rotation.html#a-key-per-customer).

~~~ruby
SymmetricEncryption.with_cipher(customer.cipher) do
  person.save!
end
~~~

Everything encrypted or decrypted inside the block uses that cipher, including Active Record
attributes, Mongoid fields, files and streams. The configured ciphers are still searched when
decrypting, so data encrypted before the block is still readable inside it, as long as the block's
ciphers have versions of their own. A version is looked up among the block's ciphers first. A
value with no header is decrypted with the block's cipher unless a `version:` or a
`select_cipher` block names another. Only a cipher that is not authenticated, such as
`aes-256-cbc`, writes one, when it encrypts without a random initialization vector or
compression, and either under `always_add_header: false` or when asked for `header: false`.
Every value is decoded with the block's cipher's `encoding`, so a value in an encoding it cannot
decode is not readable inside the block.

Fibers started inside the block, which includes Enumerators, inherit the scope. Threads do not,
whether they were started inside the block or before it, so handing work to another thread or a
thread pool inside the block runs that work **without** the scope.

## SymmetricEncryption.cipher

~~~ruby
SymmetricEncryption.cipher            # The primary cipher
SymmetricEncryption.cipher(3)         # The configured cipher with version 3
SymmetricEncryption.cipher?           # Whether a primary cipher has been set
SymmetricEncryption.secondary_ciphers # Ciphers that are only ever decrypted with
~~~

`cipher(version)` raises `SymmetricEncryption::UnknownVersionError` when no configured cipher has
that version, naming the versions that are available.

## SymmetricEncryption.load!

~~~ruby
SymmetricEncryption.load!(file_name = nil, env = nil)
~~~

Loads the configuration. Not needed in Rails, where the railtie does it during boot.

~~~ruby
SymmetricEncryption.load!("config/symmetric-encryption.yml", "production")
~~~

The file defaults to `SYMMETRIC_ENCRYPTION_CONFIG`, otherwise `config/symmetric-encryption.yml`, in
`Rails.root` in a Rails application and in the current directory outside one. The environment defaults
to `SYMMETRIC_ENCRYPTION_ENV`, otherwise `Rails.env` when the rails gem is loaded, even outside a Rails
application, otherwise `RACK_ENV` or `RAILS_ENV`, and `development` when none of them is set. The railtie and the `symmetric-encryption` command use the same
defaults.

## SymmetricEncryption.random_password

~~~ruby
SymmetricEncryption.random_password(size = 22)
~~~

Returns a random URL-safe base64 password.

## Settings

~~~ruby
SymmetricEncryption.cipher = cipher            # Set the primary cipher directly
SymmetricEncryption.secondary_ciphers = [...]  # Ciphers that are only decrypted with
SymmetricEncryption.randomize_iv = true        # Default for random_iv:. Default: false
SymmetricEncryption.filter_encrypted_attributes = false  # See below. Default: true
SymmetricEncryption.select_cipher { |encoded, decoded| ... }  # For headerless values
~~~

`filter_encrypted_attributes` controls whether Active Record attributes declared `:encrypted` are
added to the model's `filter_attributes`. It is applied when the attribute is declared, so it has to
be set before the models are loaded. See [Rails](rails.html#keeping-values-out-of-logs).

## Writer and Reader

Encrypt and decrypt files and IO streams. See [Files](files.html) for the full treatment.

~~~ruby
SymmetricEncryption::Writer.open(file_name_or_stream, compress: nil, close_stream: true, **args) { |file| ... }
SymmetricEncryption::Writer.write(file_name_or_stream, data, **args)
SymmetricEncryption::Writer.encrypt(source:, target:, **args)

SymmetricEncryption::Reader.open(file_name_or_stream, buffer_size: 16_384, **args) { |file| ... }
SymmetricEncryption::Reader.read(file_name_or_stream, **args)
SymmetricEncryption::Reader.decrypt(source:, target:, **args)
SymmetricEncryption::Reader.empty?(file_name_or_stream)
SymmetricEncryption::Reader.header_present?(file_name)
~~~

`Writer.encrypt` and `Reader.decrypt` both return the number of **unencrypted** bytes that passed
through them, not the size of the encrypted file.

`Writer.new` accepts `version:`, `cipher_name:`, `header:`, `random_key:`, `random_iv:`, `compress:`,
`chunk_size:` and `close_stream:`. `Reader.new` accepts `buffer_size:` and `version:`. Under an authenticated cipher,
such as `aes-256-gcm`, `cipher_name:` can only name that same cipher, and neither `random_key:` nor
`random_iv:` can be `false`. Any other cipher writes no chunks and ignores `chunk_size:`, but every
cipher refuses a size that cannot be used. See [Choosing the chunk size](security.html#choosing-the-chunk-size).

`Writer#abandon` closes the underlying stream without finishing the encrypted one, for use in place
of `close` after a failure part way through, which is what `Writer.open` does when its block
raises, or its thread is killed. `abandon(close_stream: false)` leaves the underlying stream open.
`Writer.new(stream, close_stream: false)` makes that the default for both `close` and `abandon`, as
`Writer.open(stream, close_stream: false)` does for what it yields or returns, so that a `close`
finishes the encrypted stream and leaves the underlying one open. See
[Who closes what](files.html#who-closes-what).

## Cipher

Building a cipher by hand, rather than loading one from the configuration file:

~~~ruby
SymmetricEncryption::Cipher.new(
  key:               "...",              # Required. Raw binary, exactly the cipher's key length.
  iv:                "...",              # Optional. Raw binary, exactly the cipher's iv length.
  cipher_name:       "aes-256-cbc",      # Default: aes-256-cbc
  version:           0,                  # 0..255. Default: 0
  always_add_header: true,               # Default: true
  encoding:          :base64strict       # Default: :base64strict
)
~~~

Encodings: `:base64strict`, `:base64`, `:base64urlsafe`, `:base16`, `:none`.

`key` and `iv` are raw binary data of an exact length, not text. See
[Configuration](configuration.html#supplying-the-key-in-the-configuration-file).

## Coercion types

`SymmetricEncryption::COERCION_TYPES`:

| Type | Ruby class |
|---|---|
| `:string` | `String` |
| `:integer` | `Integer` |
| `:float` | `Float` |
| `:decimal` | `BigDecimal` |
| `:datetime` | `DateTime` |
| `:time` | `Time` |
| `:date` | `Date` |
| `:boolean` | `TrueClass` or `FalseClass` |
| `:json` | Serialized with JSON |
| `:yaml` | Serialized with YAML |

## Exceptions

Every exception that Symmetric Encryption raises itself is a `SymmetricEncryption::Error`, which is a
`StandardError`. Its subclasses say who has to act:

| Exception | Raised when | Who acts |
|---|---|---|
| `SymmetricEncryption::ConfigError` | The configuration is wrong, such as a configuration file that cannot be found or whose ERB or YAML cannot be read, a cipher whose configuration does not say how to read its key, or nothing has been configured yet. | Whoever runs the application: fix the configuration and start it again. |
| `SymmetricEncryption::UnknownVersionError`, a `ConfigError` | No configured cipher has the version that a value or file names in its header, or that was asked for with `version:`. | Whoever runs the application: put the key for that version back as a secondary cipher. |
| `SymmetricEncryption::KeystoreError`, a `ConfigError` | A keystore cannot supply the key for a cipher: its key file is missing or does not have the permissions or owner it should, its environment variable is not set, the cloud KMS refused or could not be reached, or its key encrypting key cannot decrypt it. | Whoever runs the application: put the key, its file or the access to the KMS right, and start it again. |
| `SymmetricEncryption::DecryptionError` | The data cannot be decrypted with the cipher that its version selects. It is not encrypted, it has been damaged, cut short or changed, or it was encrypted with another key under the same version. | Whoever owns the data, since no configuration reads it. |
| `SymmetricEncryption::CoercionError` | The value was decrypted, but cannot be converted to the `type:` that `decrypt` was asked for: it was stored as another type, or it is `:yaml` holding what `YAML.load` refuses to load, such as a Date, a Time, or a Hash, Array or other object that appears in it more than once. | Whoever wrote the code that reads the value, or stored it. |

`DecryptionError` is deliberately a single class. Which of those it is cannot be told apart
reliably: an authenticated cipher reports a changed value and a value encrypted with another key the
same way, and `aes-256-cbc` cannot detect most of them at all. The error that OpenSSL or Zlib raised
is kept as its `cause`, and neither quotes the data. Under `aes-256-cbc`, a damaged compressed
stream can still raise `Zlib::GzipReader`'s own errors from a read inside the block of
`Reader.open`: see [Errors while reading](files.html#errors-while-reading).

`KeystoreError` names the version of the cipher whose key could not be read, and the keystore that
holds it. The error the keystore ran into, such as one from the AWS or Google Cloud SDK, is kept as
its `cause`. It is a `ConfigError`, so a `rescue SymmetricEncryption::ConfigError` around loading
the configuration still rescues a key file that cannot be read.

Keeping `UnknownVersionError` apart from `DecryptionError` means that a job which skips the records
it cannot decrypt does not quietly skip every record when a key has been removed from the
configuration too early. Rescue both to handle any value that cannot be decrypted, as `try_decrypt`
does:

~~~ruby
begin
  SymmetricEncryption.decrypt(value)
rescue SymmetricEncryption::DecryptionError, SymmetricEncryption::UnknownVersionError
  nil
end
~~~

`CoercionError` names the class of the error that the conversion raised, but does not quote the
value, and does not keep that error as its `cause`, since its message quotes the value, which was
decrypted.

A mistake in the arguments a method is called with raises `ArgumentError`, such as a `chunk_size`
that a header cannot record, a `cipher_name` that data under the version may not be encrypted
with, or a `cipher_name` that OpenSSL does not support, given to `Cipher.new` or `Key.new`, or held
by a cipher in the configuration file.
`Reader` and `Writer` raise `IOError` and `EOFError` where Ruby's own IO does.

`SymmetricEncryption::CipherError` is the deprecated name of `SymmetricEncryption::Error`, kept so
that code written for v4 still rescues everything it did. It will be removed in v6.

## Next steps

* [Guide](guide.html): these methods in context.
* [Files](files.html): `Writer` and `Reader` in depth.
* [Configuration](configuration.html): the configuration file and the keystores.
