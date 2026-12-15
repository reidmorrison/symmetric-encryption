---
layout: default
title: Upgrading
description: >-
  What changes between major versions and what to do about it, for v5, v4 and v3.
  Data encrypted by any earlier version stays readable.
---

**Contents**

* TOC
{:toc}

What changes between major versions, and what to do about it. Each section covers upgrading *to*
that version, so read from your current version downwards.

Data encrypted by any earlier version stays readable throughout. The encrypted value format has not
changed, and backward compatibility with it is a hard requirement.

Moving *away* from this gem to Active Record encryption is a different job: see
[Rails](rails.html#migrating-to-active-record-encryption).

## Upgrading to v5

### Minimum versions

Ruby 3.2 and Rails 7.2. Earlier versions are end-of-life and are no longer tested.

### New configurations are generated with `aes-256-gcm`

`symmetric-encryption --generate` now writes `aes-256-gcm` instead of `aes-256-cbc`. `aes-256-cbc`
keeps data secret but cannot tell whether it has been changed; `aes-256-gcm` is authenticated, so
decryption fails rather than returning whatever the altered bytes decrypt to. See
[Security](security.html). Development and test are generated with the same cipher instead of
`aes-128-cbc`, using the same well known key cut to the length the cipher takes.

**Existing configuration files are unaffected.** They name their own `cipher_name`, and a cipher
entry that omits it still defaults to `aes-256-cbc`, so data already encrypted stays readable.
Nothing has to be done to upgrade.

To move an existing application over, add a new key with the new cipher and keep the old one as a
secondary, which is ordinary [key rotation](key_rotation.html):

~~~
symmetric-encryption --rotate-keys --rolling-deploy --cipher-name aes-256-gcm --environments production
~~~

`--rolling-deploy` adds the new key after the current one, so that every server can read it before
any server writes with it. Make it the active key with `--activate-key` once it is everywhere.

Values encrypted with the old key keep being read, because the cipher version travels in each
value's header. Values written without one, under `always_add_header: false`, need the extra step
described in [Key Rotation](key_rotation.html), taken before the new key is activated.

`--rotate-keys` leaves development and test alone, since they hold their key in the configuration
file itself. So that they encrypt the way production does, add the entry shown in
[Supplying the key in the configuration file](configuration.html#supplying-the-key-in-the-configuration-file)
in front of the current one by hand, with a higher `version`.

Three things to know before switching:

* Encrypted values can grow. An authenticated value always carries a 38 byte header, which holds a
  12 byte initialization vector and a 16 byte auth tag, and its data is not padded. Compared with an
  `aes-256-cbc` value that has a random initialization vector, which is what an encrypted Active
  Record attribute writes by default, it is between 2 bytes smaller and 13 bytes larger, up to 20
  more base64 characters. Compared with one written with `random_iv: false`, which carries a 6 byte
  header, it is 16 to 31 bytes larger, 20 to 44 more base64 characters. Compared with one that has
  no header at all, written under `always_add_header: false`, it is 22 to 37 bytes larger, 28 to
  52 more base64 characters. Check any column whose length is tight.
* A value encrypted with `random_iv: false`, so that it can be queried, derives its initialization
  vector from the bytes being encrypted rather than using the configured one. The same input still
  encrypts to the same output, so lookups keep working.
* Changes to values are only always detected once the old `aes-256-cbc` key has been removed. Until
  then, anyone who can write a value can replace it with one the old key decrypts without any check.
  See [While an unauthenticated cipher is still configured](security.html#while-an-unauthenticated-cipher-is-still-configured).

### `attr_encrypted` has been removed

It was already unusable under Rails 7, which defines its own conflicting `encrypted_attributes`
method. Replace each declaration with the equivalent `attribute` declaration. The options are
the same, but one default is not, see below:

~~~ruby
# Before
class Person < ActiveRecord::Base
  attr_encrypted :name, random_iv: false
  attr_encrypted :age, random_iv: true, type: :integer
end

# After
class Person < ActiveRecord::Base
  attribute :name, :encrypted, random_iv: false
  attribute :age, :encrypted, type: :integer
end
~~~

Data encrypted by `attr_encrypted` is still readable, the encrypted value format is unchanged.

**Keep `random_iv: false` on every attribute that is queried.** An `attr_encrypted` declaration
that left `random_iv:` out printed a warning and encrypted *without* a random initialization
vector, unless `SymmetricEncryption.randomize_iv` had been turned on, whereas the `:encrypted` type
uses one unless told otherwise. A value encrypted with a
random initialization vector is different every time, so after the conversion `where(name: ...)`
finds nothing. Add `random_iv: false` to the `attribute` declaration of any such attribute that is
used in a query.

The other thing to watch: `attr_encrypted` required the database column to be named
`encrypted_name`, whereas the attribute type uses a column with the same name as the attribute.
Either rename the columns in a migration, or declare the attributes against the existing column
names.

Removed along with it: `encrypted_attributes`, `encrypted_keys`, `encrypted_columns`,
`encrypted_attribute?` and `encrypted_column?`.

### Encrypted attributes are cast when assigned

Previously an assigned value kept its original type until the record had been saved and reloaded:

~~~ruby
person.age = "124"
person.age
# Before: "124"
# After:  124
~~~

The declared type is now applied immediately, using Active Record's own casting rules, so an
encrypted attribute behaves like the equivalent unencrypted one. Two consequences worth checking
before upgrading:

* A blank string becomes `nil` for every type other than `:string`, so the column now holds `NULL`
  rather than an encrypted `""`.
* A value that cannot be cast no longer raises `Coercible::UnsupportedCoercion`. It becomes whatever
  Active Record would use: `0` for `:integer` (and `"12abc"` becomes `12`), `0.0` for `:float` and
  `:decimal`, `nil` for `:date`, `:datetime` and `:time`, and `true` for `:boolean`. Add
  `validates :age, numericality: true` to reject it, exactly as for an unencrypted attribute. The
  assigned value is still available in `age_before_type_cast`, which is what that validation reports
  on.

A `type:` that is not one of the supported types is now rejected with an `ArgumentError` naming the
valid ones when the attribute is declared, rather than failing later with a coercion error.

See [Rails](rails.html#type-casting) for the full casting rules.

### Encrypted attributes are filtered from logs

Attributes declared with the `:encrypted` type are added to the model's `filter_attributes` as they
are declared, so `inspect` and the Rails logs show `[FILTERED]` instead of the decrypted value. Each
one is also added to the application's `config.filter_parameters`, as `person.ssn`, so that a value
submitted for it is filtered out of the request parameters in the logs. This is what Active
Record's own `encrypts` does.

Anything that reads a decrypted value back out of `inspect` or the logs, including a test that
asserts on them, sees `[FILTERED]` instead. Reading the attribute is unchanged.

Turn it off before the models are loaded if the previous behaviour is wanted:

~~~ruby
# config/application.rb
config.symmetric_encryption.filter_encrypted_attributes = false
~~~

`as_json` is deliberately not covered. See [Rails](rails.html#rendering-json).

### Google Cloud KMS requires `google-cloud-kms` v2

Update the dependency if you use that keystore.

### Some configurations are refused when they are loaded

v5 checks three things when the configuration is loaded that v4 left until the cipher concerned
was used, or never checked at all. An application whose configuration fails one of them stops
at boot instead of starting, so boot it under v5 in each environment, with that environment's key
files, before deploying there.

* **A key or iv that is not exactly the length its cipher requires.** v4 left that to OpenSSL,
  which only looks when the key is used, so it could go unnoticed in a secondary cipher that
  nothing reads, or in an `iv` that is never used because every value has a random one. Loading
  now raises an `ArgumentError` naming the cipher and the number of bytes supplied. The usual
  cause is a `key` or `iv` held in the configuration file as hex or base64 text rather than as
  binary: see
  [Supplying the key in the configuration file](configuration.html#supplying-the-key-in-the-configuration-file).
  An `aes-256-gcm` cipher's `iv` has to be 12 bytes, although it is not used to encrypt data.
* **Ciphers whose encodings cannot read each other.** A value is decoded with the primary
  cipher's encoding before its header says which cipher encrypted it, so a secondary cipher with
  a different encoding could not decrypt anything through `SymmetricEncryption.decrypt`. Only
  `base64` and `base64strict` can be mixed. Give every cipher in an environment an encoding the
  others can read.
* **AWS KMS and Google Cloud KMS key files that other users can read.** Both keystores hold the
  encrypted data encryption key in a local file, which v4 read without checking. It now has to
  pass the same check as the file keystore's key file: `0600` or `0400`, and owned by the user
  running the application. Either fix the file, or say in the configuration what its permissions,
  owner and group are allowed to be, as described in
  [Key file permissions and ownership](configuration.html#key-file-permissions-and-ownership).

### Exceptions have classes of their own

Every exception that Symmetric Encryption raises itself is now a `SymmetricEncryption::Error`, and
its class says what went wrong, rather than which library noticed it. See
[Exceptions](api.html#exceptions).

| v4 | v5 |
|---|---|
| `OpenSSL::Cipher::CipherError`, for a value or file that cannot be decrypted | `SymmetricEncryption::DecryptionError`, with OpenSSL's error as its `cause` |
| `Zlib::DataError` and the other `Zlib::Error`s, for a compressed value that cannot be decompressed | `SymmetricEncryption::DecryptionError`, with Zlib's error as its `cause` |
| `SymmetricEncryption::CipherError`, for a version that no configured cipher has | `SymmetricEncryption::UnknownVersionError`, a `SymmetricEncryption::ConfigError` |
| `ArgumentError`, for a header holding an iv or a key of the wrong length | `SymmetricEncryption::DecryptionError` |
| `ArgumentError`, for a value that is not base64 under `encoding: base64urlsafe` | `SymmetricEncryption::DecryptionError`, so that `try_decrypt` returns `nil` for it |
| `OpenSSL::Cipher::CipherError`, for a key encrypting key that cannot decrypt its key when the configuration is loaded | `SymmetricEncryption::KeystoreError`, a `SymmetricEncryption::ConfigError`, naming the version |
| `RuntimeError`, for a `key_env_var` that is not set, or a Google Cloud KMS keystore without `GOOGLE_CLOUD_PROJECT` or `GOOGLE_CLOUD_KEYFILE` | `SymmetricEncryption::KeystoreError` |
| The AWS or Google Cloud SDK's own errors, for a KMS that refused or could not be reached when the configuration is loaded | `SymmetricEncryption::KeystoreError`, with the SDK's error as its `cause` |
| `SymmetricEncryption::ConfigError`, for a key file that is missing or does not have the permissions, owner or group it should | `SymmetricEncryption::KeystoreError`, which is still a `ConfigError` |
| `ArgumentError`, for a cipher that does not say where its key is, names a `keystore:` that does not exist, or leaves out a setting that its keystore needs | `SymmetricEncryption::ConfigError` |
| `Psych::SyntaxError`, or whatever the ERB raised, for a configuration file that cannot be read | `SymmetricEncryption::ConfigError` naming the file, with the original as its `cause` |
| `NoMethodError`, for a configuration file that is empty | `SymmetricEncryption::ConfigError` naming the file |
| `Coercible::UnsupportedCoercion`, `JSON::ParserError`, a `Psych::Exception`, `ArgumentError` or `FloatDomainError`, for a decrypted value that cannot be converted to the `type:` asked for | `SymmetricEncryption::CoercionError`, naming the original's class but not keeping it, since its message quotes the value |
| `OpenSSL::Cipher::CipherError` or `RuntimeError`, for a `cipher_name` that OpenSSL does not support, given to `Cipher.new` or `Key.new`, or held by a cipher in the configuration file | `ArgumentError` |

**A `rescue OpenSSL::Cipher::CipherError` no longer rescues data that cannot be decrypted.** The error
propagates instead. Rescue `SymmetricEncryption::DecryptionError` in its place, along with
`SymmetricEncryption::UnknownVersionError` to handle a value whose key is not configured as well.
Code that has to run under both v4 and v5 can rescue
`OpenSSL::Cipher::CipherError, SymmetricEncryption::Error`, since `SymmetricEncryption::Error`
exists in v4 too.

A compressed file that cannot be decompressed raises `SymmetricEncryption::DecryptionError` from
`Reader.read` and `Reader.decrypt`, and from `Reader.open` as it opens and closes the file, where v4
raised the `Zlib::Error`. Under `aes-256-cbc` a read inside the block of `Reader.open` can still
raise `Zlib::GzipReader`'s own errors: see [Errors while reading](files.html#errors-while-reading).

`SymmetricEncryption::CipherError` is now the deprecated name of `SymmetricEncryption::Error`, so a
`rescue SymmetricEncryption::CipherError` still rescues everything it did, and more: a
`SymmetricEncryption::ConfigError` as well, which it did not rescue in v4. A loop that rescues it to
skip the values it cannot decrypt now also skips every value when nothing has been configured, or
when a key is missing. Rescue `SymmetricEncryption::DecryptionError` there instead. Referring to
`CipherError` warns when Ruby's deprecation warnings are on, such as under `ruby -W:deprecated`. It
will be removed in v6.

A mistake in the arguments a method is called with raises `ArgumentError`, where some raised
`SymmetricEncryption::CipherError`: a `chunk_size` that a header cannot record, given to `Writer`,
`ReEncryptFiles` or `--chunk-size`. So does a `cipher_name` that OpenSSL does not support, given
to `Cipher.new` or `Key.new`, or held by a cipher in the configuration file, which raised OpenSSL's
own error.

IOStreams 3.0 tells why it could not read a `.enc` file by rescuing
`SymmetricEncryption::CipherError` first, which it reports as `IOStreams::Errors::MissingKey`. Under
v5 that rescues every `SymmetricEncryption::DecryptionError` too, so a damaged `.enc` file is
reported as `MissingKey` rather than `IOStreams::Errors::Corrupt`. IOStreams 3.1 reads and writes
`.enc` through this gem's own format, which reports each failure as what it is. Under IOStreams
3.0, register that format in place of its copy, once both gems are loaded:

~~~ruby
IOStreams.register_extension(:enc, SymmetricEncryption::IOStreams::Format)
~~~

See [Streaming with IOStreams](files.html#which-version-of-iostreams).

### `SymmetricEncryption.cipher(version)` raises for an unknown version

It returned `nil` when no cipher had the version asked for, and now raises
`SymmetricEncryption::UnknownVersionError` naming the versions that are available. Code that tested
the result for `nil` has to rescue the exception instead.
`SymmetricEncryption::Utils::ReEncryptFiles.new` raises the same exception for an unknown
`version:`, where it raised `ArgumentError`.

`ReEncryptFiles#process_directory` no longer raises for a file it cannot re-encrypt. It names the
file, goes on to the rest, and returns the names of the files it could not re-encrypt. A task that
relied on the exception to stop, before removing the old key for example, has to check what it
returns.

### Key file permission errors

The constant `SymmetricEncryption::Keystore::File::ALLOWED_PERMISSIONS` has been replaced by
`SymmetricEncryption::Utils::FileAccess::DEFAULT_PERMISSIONS`, which holds file modes as Integers,
`0o600`, rather than as strings that included the file type bits, `"100600"`.

The error raised for a key file with the wrong permissions reports the mode alone, `0644`, instead
of `100644`. A key file with the wrong owner or group is reported in two separate messages, each
naming what it found and what it expected. Update anything that matches on the old messages.

### `Writer.open` leaves already compressed files uncompressed

Compression has been documented since v4.1 to default to off for file names ending in `.zip`,
`.gz`, `.gzip` or an Excel extension such as `.xlsx`, whose contents are compressed already, but a
bug compressed them anyway. They are now left uncompressed. Files
written before are unaffected and read back as before. Pass `compress: true` to keep compressing
them.

### `Writer.open` abandons the file when its block raises

When the block given to `Writer.open` raised, the stream was finished anyway, so whatever had been
written before the exception read back as the whole file, and under an authenticated cipher even
passed authentication. `Writer.encrypt` and `Writer.write` did the same when copying failed part way
through. The stream is now abandoned instead: nothing more is written, and the file or stream is
closed. Under an authenticated cipher such as `aes-256-gcm`, reading a chunked stream back then
raises, and data that fitted in one chunk leaves an empty file. Under `aes-256-cbc` the stream is
left without its final block, so reading it back either fails or returns less than was written,
possibly nothing, since data still held by compression is never written. Code that rescued the
exception and went on to use the partial file has to write the file again. Killing the thread while
the block runs, or `Thread.exit` from within it, neither of which raises anything in the block,
now abandons the stream in the same way. A `break` or `return` out of the block still finishes the
stream. See
[Who closes what](files.html#who-closes-what).

`Writer#write` raises `IOError` once the writer is closed, as `IO#write` does. It used to accept the
data, and then either never wrote it to the file or, under `aes-256-cbc`, could write it after the
end of the stream, which left the file unreadable.

`Reader.open` with a block no longer closes a stream that was passed to it when the data after the
header is not valid gzip. Whenever opening fails, a stream it did not open is now left to the
caller, so close it yourself. Once the block runs, `Reader.open` still closes the stream when the
block finishes, as before.

### Command line changes

* `--cleanup-keys` names the key versions it is about to remove and asks before removing them,
  unless standard input is not a terminal, as under cron or CI. A script started from a terminal is
  asked too, so supply `--force` in scripts.
* `--re-encrypt` no longer stops at the first file it cannot re-encrypt. It names each one with
  the reason, goes on to the rest, and exits with an error at the end if any failed.
* `--rotate-keys` now rotates environments whose key is held in AWS KMS or Google Cloud KMS. It
  used to skip them while reporting that the configuration file had been updated, so check that an
  earlier rotation of such an environment really happened.
* `--rotate-keys` and `--rotate-kek` name the environments they rotated, and say so when there was
  nothing to rotate instead of reporting success.
* Whenever the rails gem is installed where the command can load it, the command takes the
  environment from `Rails.env`, as a Rails application does, so `RAILS_ENV` now wins over
  `RACK_ENV` when both are set. Supply `--env`, or set `SYMMETRIC_ENCRYPTION_ENV`, to name it
  explicitly.

## Upgrading to v4

### Keyword arguments

Version 4 adopted keyword arguments for optional arguments across the API.

This does *not* change:

~~~ruby
encrypted = SymmetricEncryption.encrypt("Hello World")
SymmetricEncryption.decrypt(encrypted)
~~~

These are not backward compatible:

~~~ruby
# Before
SymmetricEncryption.encrypt("Hello World", false, false, :date)
SymmetricEncryption.decrypt(encrypted, 2, :date)

# After
SymmetricEncryption.encrypt("Hello World", random_iv: false, compress: false, type: :date)
SymmetricEncryption.decrypt(encrypted, version: 2, type: :date)
~~~

Only the arguments that are needed have to be supplied:

~~~ruby
SymmetricEncryption.encrypt("Hello World", type: :date)
~~~

### Rake tasks replaced by a command line interface

Key generation and configuration are managed by the `symmetric-encryption` command:

~~~
symmetric-encryption --help
~~~

See [Command Line](cli.html).

### Configuration file changes

The configuration file is now modified in place rather than generated from templates, so that the
command line interface can generate new keys and update the file itself.

**Back up `symmetric-encryption.yml` before upgrading** if it is not already in version control.
This matters most for configurations with custom code, and for earlier Heroku configurations.

The defaults for `encoding` and `always_add_header` also changed. If they are not set explicitly,
set them to the old defaults *before* upgrading, then move to the new ones deliberately:

~~~yaml
# Prior defaults. Set these explicitly before upgrading if they are missing.
encoding:          :base64
always_add_header: false
~~~

~~~yaml
# New defaults.
encoding:          :base64strict
always_add_header: true
~~~

`always_add_header: true` is strongly recommended: the header is what carries the cipher version,
and therefore what makes [key rotation](key_rotation.html) possible.

## Upgrading to v3

* `SymmetricEncryption.decrypt` no longer rotates through every configured key when one fails to
  decrypt. In a small but significant number of cases it was possible to decrypt data with the wrong
  key: the result was garbage, but it was returned as a string rather than raising. Supply
  `SymmetricEncryption.select_cipher` to choose the cipher yourself when an encrypted value has no
  header and several ciphers are configured.
* The configuration file format prior to v1 is no longer supported.
* Encryption keys can be set from environment variables, through the new `:encrypted_key` and
  `:encrypted_iv` options. This also supports reading them from other sources, such as LDAP or a
  central directory service.
* `Cipher.parse_magic_header!` returns a Struct rather than an Array.

## Next steps

* [Configuration](configuration.html): the configuration file and the keystores.
* [Key Rotation](key_rotation.html): introducing a new key without downtime.
* [Rails](rails.html): encrypted Active Record attributes, and migrating to Active Record encryption.
