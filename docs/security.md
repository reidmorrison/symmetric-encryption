---
layout: default
title: Security
redirect_from:
  - /authenticated_encryption.html
  - /pci_compliance.html
description: >-
  Detecting tampering with an authenticated cipher, what is and is not protected,
  post-quantum security, and what Symmetric Encryption contributes towards PCI compliance.
---

**Contents**

* TOC
{:toc}

This page covers detecting tampering with an authenticated cipher, how Symmetric Encryption stands
against quantum computers, and what it contributes towards PCI compliance.

## Authenticated encryption
`aes-256-gcm` is the cipher `symmetric-encryption --generate` writes, and it is authenticated.

`aes-256-cbc`, which earlier versions generated, keeps data secret but does not detect changes to
it. Anyone
who can write to the encrypted value can change it, and the value that comes back out of
`SymmetricEncryption.decrypt` is whatever those changed bytes decrypt to.

An authenticated cipher, `aes-256-gcm`, produces an auth tag along with the encrypted data. The
tag is checked when the value is decrypted, and decryption fails if anything at all has changed.
It is chosen by the `cipher_name` of a cipher entry, whichever keystore holds its key:

~~~yaml
production:
  ciphers:
  - keystore: :file
    cipher_name: aes-256-gcm
    version: 2
    key_filename: "/home/deploy/.symmetric-encryption/my_app_production_v2.encrypted_key"
    iv: !binary |-
      8grdvwteP4dqJ3hf
    key_encrypting_key:
      encrypted_key: !binary |-
        uNk0OGKv6pCBFI8nIjvsJ3TY4YuIPIzcmd7BKwQm7r0Zo/+HE3ADjYPXVBOlgtwJ
      iv: !binary |-
        ow0EZR31zOQqZzOV
      key_encrypting_key:
        key_filename: "/home/deploy/.symmetric-encryption/my_app_production_v2.kekek"
        iv: !binary |-
          55s1irP/Ryyuf/Q/
~~~

`symmetric-encryption --generate` writes an entry like this one for every environment, and
`symmetric-encryption --rotate-keys --cipher-name aes-256-gcm` adds one to an existing
configuration. See [Key Rotation](key_rotation.html).

Nothing else changes. `SymmetricEncryption.encrypt` and `attribute :ssn, :encrypted` behave
exactly as before:

~~~ruby
encrypted = SymmetricEncryption.encrypt("Hello World")
SymmetricEncryption.decrypt(encrypted)
# => "Hello World"
~~~

## What is protected

The auth tag covers the encrypted data _and_ the header, so the version, the compression flag,
the initialization vector and the cipher name cannot be changed either, as long as every cipher
configured is authenticated (see below). Decrypting a value that has been tampered with anywhere
raises `SymmetricEncryption::DecryptionError` instead of returning data, whether the auth tag check
fails or the header has been rewritten into one that is refused before the check is made, such as
one with no auth tag, or one that names another cipher:

~~~ruby
SymmetricEncryption.decrypt(tampered_value)
# SymmetricEncryption::DecryptionError
~~~

Rescue it when tampered data is to be handled rather than reported. A value encrypted with another
key under the same version fails the same way, since the auth tag cannot tell the two apart.

A header names a cipher of its own when the data was written with `SymmetricEncryption::Writer`
and a `cipher_name:` of its own. Under an authenticated cipher, data can only be encrypted with
that same cipher: a header naming any other is refused, since `aes-256-gcm` encrypts with
`aes-256-ctr` underneath, and naming that would decrypt the data without any check. Under
`aes-256-cbc`, a header may still name any cipher, so a stream written with
`cipher_name: "aes-256-gcm"` detects changes to its data, but not a header rewritten to name an
unauthenticated cipher. Configure the authenticated cipher itself, and no unauthenticated one
beside it, for data that must always be verified.

The auth tag is always the full 16 bytes. OpenSSL accepts a shorter one, and a truncated tag is
not expensive to forge, so a value carrying a short tag is rejected rather than trusted.

An authenticated cipher also refuses to decrypt a value that has no auth tag at all. Without
that check, removing the tag would be enough to skip the check entirely.

## While an unauthenticated cipher is still configured

Every value says in its header which of the configured ciphers decrypts it, and that has to be
read before any auth tag can be checked. So while an `aes-256-cbc` cipher is still configured,
such as the secondary that reads the data encrypted before the switch, anyone who can write to a
stored value can replace it with one that cipher decrypts without any check. They need no key to
do it: flipping bits in the initialization vector of any `aes-256-cbc` value whose contents they
know turns its first block into text of their choosing.

Data is only always verified once no unauthenticated cipher is configured at all, primary or
secondary. Re-encrypt the older data with the authenticated cipher, see
[Key rotation](key_rotation.html), and then remove the `aes-256-cbc` cipher from the
configuration.

## How much larger encrypted values are

An authenticated value always carries a header, whatever `always_add_header` is set to, because
that is where the auth tag lives. The header is 38 bytes: 6 bytes of header, 2 + 12 bytes of
initialization vector, and 2 + 16 bytes of auth tag. The encrypted data is the same length as the
data, with no padding.

Compared with `aes-256-cbc` that comes to:

| An `aes-256-cbc` value | An `aes-256-gcm` value is |
|---|---|
| With a random initialization vector, the default for an encrypted Active Record attribute | 2 bytes smaller to 13 bytes larger |
| With a header but no random initialization vector | 16 to 31 bytes larger |
| With no header | 22 to 37 bytes larger |

Base64 encoding adds a third to each of those.

## Values that have to be queried

A value that is used in a `where` clause has to encrypt to the same ciphertext every time, which
is what `random_iv: false` is for:

~~~ruby
class User < ActiveRecord::Base
  attribute :api_key, :encrypted, random_iv: false
end

User.where(api_key: "secret")
~~~

The attribute encrypts the value it is given to look up, so pass `where` the plain value. Encrypting
it first would encrypt it twice, and find nothing.

This works with `aes-256-gcm`, but it does not work the way it does for `aes-256-cbc`. Re-using
one initialization vector across different values is far more damaging for an authenticated
cipher than it is for `aes-256-cbc`: it exposes the encrypted data and makes the auth tag
forgeable. So the initialization vector is derived from the bytes being encrypted, the value
after any compression, rather than taken from the configuration. The same value still encrypts
to the same result, which is what makes the query work, and two different values never share an
initialization vector.

A configured `iv:` is therefore ignored by an authenticated cipher. Every value gets its own. The
configured one still has to be 12 bytes long, since every `iv` is checked when the configuration
is loaded.

A compressed value only encrypts to the same result while zlib compresses it to the same bytes,
with `aes-256-cbc` as much as with `aes-256-gcm`. A host whose zlib differs, such as one built on
zlib-ng, or the same host after its zlib changes, cannot look up compressed values stored before.

Unlike Active Record encryption, the key for these values can still be rotated. See
[Key Rotation](key_rotation.html).

## Files and streams

Files and streams work exactly as they do with any other cipher:

~~~ruby
SymmetricEncryption::Writer.open("file.enc") { |file| file.write("data") }
SymmetricEncryption::Reader.open("file.enc", &:read)
~~~

There is a problem to solve behind that, though. The auth tag of an authenticated cipher only
exists once everything has been encrypted, and it can only be checked once everything has been
decrypted. Reading a large file as one encrypted value would mean handing out data long before
there was any way to know whether it had been tampered with, which is the one thing the cipher
is there to prevent.

So a stream is split into chunks, each with its own auth tag, and each chunk is verified before
any of it is returned. Which of the two forms a stream takes is decided by how much data there
turns out to be, and needs nothing from the caller:

* Up to one chunk of data, 64 KB by default, is written as a single encrypted value with its
  auth tag in the header, exactly as an encrypted string is written. No chunk overhead at all.
* More than that is written as a chunked stream, at a cost of 16 bytes per chunk. That is 0.02%
  with the default chunk size.

Nothing is written until that is known, not even the header, because the smaller form has to put
its auth tag in the header.

Reading decrypts a whole chunk at a time and holds it, handing out whatever the caller asks for,
so `read`, `read(count)`, `gets` and `each_line` behave as they always have. Only one chunk is
held in memory at a time, so the size of the file does not matter.

## Seeking

Chunking also makes a stream seekable. Each chunk is encrypted on its own, against a nonce
derived from where it sits in the stream, so the chunk holding an offset can be decrypted without
decrypting anything before it:

~~~ruby
SymmetricEncryption::Reader.open("file.enc") do |file|
  file.seek(-1024, IO::SEEK_END)
  file.read
end
~~~

Only the chunk holding the offset is decrypted, however far into the file it is. `IO::SEEK_END`
needs the size of the decrypted stream, and a chunked stream works that out from the size of the
encrypted stream and its last chunk, rather than by decrypting all of it, so this is how to ask
how much data a stream holds:

~~~ruby
SymmetricEncryption::Reader.open("file.enc") do |file|
  file.seek(0, IO::SEEK_END)
  file.pos
end
~~~

The size of the encrypted stream is the one thing here that no auth tag covers, and nothing is
trusted to it. The last chunk is decrypted as the last one to confirm the size, so a stream that
has been truncated at a chunk boundary, which leaves a chunk that was written as a middle chunk at
the end, fails when asked for its size, and when seeking to or past its end, as well as when it
is read. So does a stream cut down to its header.

Seeking this way needs a stream that has a `size` and a `pos` as well as `seek`, such as a `File`
or a `StringIO`. One that does not, such as `$stdin` redirected from a file, seeks by reading from
its beginning instead, as every other stream does.

Write the file with `compress: false` if it has to be seekable. `Reader.open` yields a
`Zlib::GzipReader` for a compressed stream, and that has no `seek` at all. See
[What `Reader.open` yields](files.html#what-readeropen-yields).

Every other stream is a single cipher text that can only be decrypted from its beginning, so
seeking backwards re-reads the stream up to the point asked for, and `IO::SEEK_END` reads all of
it to find out how long it is and then re-reads up to the point asked for.

## What a chunked stream detects

Each chunk is encrypted with a nonce derived from where it sits in the stream, rather than one
stored next to it, and is authenticated against the bytes of the stream's header. A stored value
is a value an attacker can change, a derived one is not. So a chunked stream detects:

* Any change to the encrypted data, as any authenticated cipher does.
* A chunk moved to another position in the stream, or repeated.
* A chunk moved from a different stream.
* Any change to the header, including to the version, the compression flag and the chunk size.
* **Truncation.** Whether a chunk is the last one is part of what it is authenticated against, so
  cutting the end off a file is detected: the chunk left at the end was encrypted as a middle
  chunk. Without that, every chunk remaining after a truncation would verify perfectly.

## Choosing the chunk size

64 KB unless `chunk_size` says otherwise. It has to be a power of two between 1 KB and 16 MB:

~~~ruby
SymmetricEncryption::Writer.open("file.enc", chunk_size: 256 * 1024) do |file|
  file.write(data)
end
~~~

Only an authenticated cipher writes chunks, so another cipher, such as `aes-256-cbc`, ignores
`chunk_size`. It still refuses a size outside that range, so that code passing one fails straight
away rather than on the day the application moves to `aes-256-gcm`. Passing `nil` gives the
default.

On the command line, `--chunk-size` does the same for the files that `--encrypt` and `--re-encrypt`
write:

~~~
symmetric-encryption --encrypt data.csv --output data.csv.enc --chunk-size 262144
~~~

`--re-encrypt` skips a file that is already encrypted with the key version it would use, so it does
not change the chunk size of such a file.

The reader takes the chunk size from the header, so a file written with one chunk size is read
back without being told what it was. Larger chunks cost less per byte and hold more in memory at
a time; smaller chunks return the first data sooner.

## Moving existing data to an authenticated cipher

Data already encrypted with `aes-256-cbc` cannot be decrypted by an `aes-256-gcm` cipher. Add
the new cipher as described in [Key Rotation](key_rotation.html) and keep the old one in
`symmetric-encryption.yml` as a secondary cipher. Every value carries the version of the cipher
that encrypted it in its header, so old values continue to be read by the old cipher while new
values are encrypted with the new one.

Values written before headers were enabled carry no version, so they can only be read by
supplying the version explicitly:

~~~ruby
SymmetricEncryption.decrypt(old_value, version: 1)
~~~

## Post-quantum security

Symmetric Encryption encrypts data with AES, and quantum computers do not break AES. With a 256 bit
key, as `aes-256-gcm` and `aes-256-cbc` use, encrypted data stays out of reach of one. What quantum
computers do break is public key cryptography: the RSA and elliptic curve key exchanges that TLS and
SSH use, which is what protects a key while it crosses a network on its way to your servers.

### What a quantum computer changes

* **Public key cryptography is broken.** Shor's algorithm recovers the private key of RSA and
  elliptic curve cryptography. NIST will deprecate these algorithms after 2030 and disallow them
  after 2035, in favor of post-quantum ones such as ML-KEM for agreeing keys
  ([NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547)). Symmetric Encryption itself uses no
  public key cryptography, apart from the RSA key encrypting key that a configuration written
  before v4 can still name.
* **Symmetric keys are weakened, not broken.** Grover's algorithm speeds up a brute force search
  for a key, which in theory halves the key's strength in bits. NIST places AES-128 in the lowest
  of its five post-quantum security categories and AES-256 in the highest.
* **What is recorded today can be decrypted later.** An attacker can keep stolen or intercepted
  data until a large enough quantum computer exists, so data that has to stay secret for years is
  already at risk. A value stolen from the database is protected by its AES key alone. A key that
  crossed the network is protected by the key exchange of the TLS or SSH session that carried it.

### Recommendations

**Encrypt with a 256 bit key.** Check the `cipher_name` of every production entry in
`symmetric-encryption.yml`, or its `cipher` in an older configuration. An entry that has neither
uses `aes-256-cbc`. One that names a 128 or 192 bit cipher, such as `aes-128-cbc`, is worth moving
to `aes-256-gcm`: rotate the key and re-encrypt the data, as described in
[Key Rotation](key_rotation.html):

    symmetric-encryption --rotate-keys --rolling-deploy --cipher-name aes-256-gcm --app-name my_app --environments production

Re-encrypting does not reach copies made before it, such as database backups, which stay
encrypted with the old key.

**Retire an RSA key encrypting key.** A configuration written before v4 can protect its keys with a
`private_rsa_key`. A quantum computer gains an attacker little here, since Symmetric Encryption
keeps the RSA public key nowhere but inside the private key in the configuration file, and whoever
has that file has the private key already. But it is the one place Symmetric Encryption uses an
algorithm that NIST will disallow. `--rotate-keys` protects the new key with AES key encrypting
keys, as every key written since v4 is, and keeps the old one readable until the data has been
re-encrypted and its entry removed.

**Carry keys over a post-quantum key exchange.** Wherever a key crosses a network, the session that
carries it should agree its own key with a post-quantum algorithm, or a recording of it can be
decrypted later:

* **AWS KMS and Google Cloud KMS keystores.** The data encryption key travels over TLS to the
  cloud each time a key is written, and back, decrypted, each time the application reads its
  keys. Both services accept `X25519MLKEM768`, a hybrid of ML-KEM and X25519, from a client that
  offers it, as checked in December 2026.
  * The `aws-sdk-kms` gem connects through Ruby's `openssl`. On CRuby it offers it when Ruby is
    built against OpenSSL 3.5 or later. To see which OpenSSL Ruby uses:

        ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'

    On JRuby, `openssl` is JRuby-OpenSSL, which uses the TLS of the Java runtime instead. JRuby
    10.1 on Java 25 does not offer it, so a JRuby application reaches AWS KMS with a classical key
    exchange.

  * The `google-cloud-kms` gem connects through gRPC, which brings its own TLS library rather than
    using Ruby's. Version 1.84 of the `grpc` gem, the one checked, offers it.
* **File keystore.** The application reads its key files from disk, so no key crosses the network
  while it runs. Copy the key files to the servers over SSH with OpenSSH 9.0 or later at both ends,
  which agree a post-quantum hybrid key exchange by default: `mlkem768x25519-sha256` from 10.0,
  and `sntrup761x25519-sha512` before that.
* **Environment and Heroku keystores, and an `encrypted_key` in the configuration file.** The
  configuration file holds the key encrypting key unencrypted and travels with the application's
  source code, and the encrypted data encryption key travels with it or in an environment
  variable. Each channel they cross, such as `git` over SSH or HTTPS and the deployment tooling,
  needs a post-quantum key exchange too.

**Rotate a key that has already crossed a network without one.** A key that a cloud keystore
read over a classical key exchange, such as from a Ruby built against an OpenSSL older than 3.5,
or a key file copied with an older SSH, is only as safe as the key exchange of that session,
however long its own key is. Once the channel uses a post-quantum key
exchange, rotate the key and re-encrypt the data that has to stay secret for years. As above,
copies made before then, such as backups, stay encrypted with the old key.

**Nothing else needs to change.** Post-quantum algorithms such as ML-KEM replace the public key
cryptography that two parties use to agree on a key. Symmetric Encryption encrypts and decrypts with
the same key on the same servers, so it has no use for one, and offers no post-quantum setting. Data
encrypted with a 256 bit key whose key never crossed a network without a post-quantum key exchange
does not need to be encrypted again.

## PCI compliance
The primary purpose of Symmetric Encryption is to secure data at rest and in-flight. It also
secures encrypted fields in flight between the application servers and the backend
databases, since the encryption/decryption occurs within the application.
Additionally, it can be used to secure files containing PII data, securing both the
network traffic generated while the file is being read/written to a network share
as well as while the files are at rest locally or on a remote network share.

Symmetric Encryption secures
* fields/attributes/data at rest.
* fields/attributes/data fields in flight since those values are encrypted within the application.
* files at rest.
* file data in flight when written across the network. 

Key:
* `data-encrypting key` is the key that is actually used to encrypt and decrypt data.
* `key-encrypting key` is used to encrypt/decrypt the `data-encrypting key` to keep it secure.

Since Symmetric Encryption is used to encrypt any sensitive data, such fields will
be refered to as PII (Personally Identifiable Information) and not just PANs as
mentioned in the PCI DSS.

PCI DSS offers 3 different ways of securing the `data-encrypting key`:
* "Encrypted with a key-encrypting key"
* "Within a secure cryptographic device (such as a hardware (host) security module (HSM) or PTS-approved point-of-interaction device)"
* "As key components or key shares, in accordance with an industry-accepted method"

#### Key-encrypting Key

By default, Symmetric Encryption uses the `key-encrypting key` approach to secure the `data-encrypting key` that
is actually used to encrypt/decrypt data.

Benefits:
* Simple.
* Great place to start.

Disadvantages:
* As the development team grows, the number of people with access to the source code and therefore the 
`key-encrypting key` increases.
* As the system administration team grows, the number of people with access to the `data-encrypting key` increases.
* Every developer needs to acknowledge in writing that they are a key custodian.

#### Secure cryptographic device

Benefits:
* `data-encrypting key` is never exposed.
* Performs encryption with dedicated hardware.

Disadvantages:
* Usually requires purchasing additional hardware.
* Cost.

#### Secure centralized Keystore / key share:

Benefits:
* `key-encrypting key` is not required.
* Reduces the number of key custodians.

Disadvantages:
* Access control cannot be secured by userid and password, since such credentials would be stored in the clear on the server.
* Using a certificate stored in the clear on the system is not sufficient since such certificate could be used 
  by an attacker to gain access to the `data-encrypting key` by connecting directly to the keystore.

### PCI Procedures

Note that Symmetric Encryption does not address the PCI DSS requirements relating to documentation.

In order to assist with PCI DSS audits, below are some of the ways that Symmetric Encryption 
assists with _v3.2_ of the [PCI DSS](https://www.pcisecuritystandards.org/security_standards/documents.php)

#### Requirement 3: Protect stored cardholder data

#### 3.4 Strong Cryptography of PII wherever it is stored (PCI DSS v3.2)

3.4.a

Strong Cryptography is used to secure PII data.

The use of this strong cryptography is on a per attribute/column/field level. Not all data is encrypted, only that
which is considered PII and marked for encryption by the developer.

Testing Procedure:
* All PII fields are marked for strong cryptography in the source code as follows: 

~~~ruby
# Rails ActiveRecord example of securing `bank_account_number`
#
# The `bank_account_number` column in the database holds the encrypted value.
class User < ActiveRecord::Base
  attribute :bank_account_number, :encrypted, random_iv: false
  attribute :long_string, :encrypted, compress: true
~~~

~~~ruby
# Mongoid example of securing `bank_account_number`
#
# A column called `encrypted_bank_account_number` should exist in MongoDB
# that contains the encrypted bank account number. There should not be a column
# called `bank_account_number`
class User
  include Mongoid::Document

  field :encrypted_bank_account_number, type: String,  encrypted: true
  field :encrypted_long_string,         type: String,  encrypted: {random_iv: true, compress: true}
~~~

Notes:

* It is recommended to set `random_iv: true` for all fields that are encrypted, since
the same data will always result in different encrypted output.
    * However, it is not possible for any field that is used in lookups to use this option.
    * For example, looking for all previous instances of a specific `bank_account_number` requires
that the encrypted data always have the same output for the same input.
    * When the `random_iv` is not set for any field it should be kept short as encrypting
large amounts of data with the same `data-encrypting key` and `initialization-vector` (IV)
can eventually expose the `data-encrypting key`
    * Rotation policies to change the `data-encrypting key` can help mitigate this exposure

3.4.b, 3.4.c

* Browse the data stored in the Database, for example: MySQL, MongoDB, to confirm that
identified fields are unreadable (not plain text)
* For any files consumed or generated by the system confirm that
the required fields, or that the entire file is unreadable (not plain text)
    * This includes any files uploaded to the system, or made available for download from the system

3.4.d

* Active Record attributes declared with the `:encrypted` type are added to the model's
`filter_attributes`, so their decrypted values are replaced with `[FILTERED]` in `inspect` and in
the request parameters written to the Rails logs.
* Include `SymmetricEncryption::ActiveRecord::ExcludeFromJson` in a model to keep its encrypted
attributes out of `as_json`, and therefore out of any API response rendered from the model.
* See [Rails](rails.html) for both.
* Anywhere else that a decrypted value is written out is outside the scope of Symmetric Encryption.
    * Use features built into Rails to filter logged PII fields.

#### 3.5 Procedures to protect keys (PCI DSS v3.2)

3.5.1

Review the `production` environment setting in the file `symmetric-encryption.yml`:
* `ciphers` is the list of encryption keys active in that environment.
  * The first item in the list is the key being used to encrypt data.
  * Subsequent items, each with their own version number, are used to decrypt older data.
  * `key_encrypting_key` is the `key-encrypting key`. It uses the same cipher as the
    `data-encrypting key`. Where it is held depends on the keystore:
    * The file keystore holds it in the configuration file encrypted with a third key, which is in
      the `.kekek` file that its own `key_filename` names.
    * The environment and Heroku keystores, and an `encrypted_key` held in the configuration file
      itself, hold it in the configuration file unencrypted, as its `key` and `iv`. Anyone who can
      read the configuration file has the `key-encrypting key`, so protect the file as key
      material.
    * The AWS KMS and Google Cloud KMS keystores have no `key_encrypting_key` entry. The
      `key-encrypting key` is the master key, which never leaves the cloud.
    * A configuration written before v4 can still name a `private_rsa_key`, an RSA
      `key-encrypting key`.
* `key_filename` is the file name of the `data-encrypting key`, for the file keystore.
  * This file was encrypted using the `key-encrypting key` above.
* `cipher_name` is the encryption algorithm and mode in use.
  * For example: `aes-256-gcm` specifies AES 256 bit encryption in GCM mode, which also detects any
    change to the encrypted data.
* `encoding` specifies how the encrypted data is encoded into a text form for storage.
  * For example:  `base64strict` specifies Base 64 encoding without the trailing newline.
  
3.5.2

Maintain separation of key custodians so that anyone with access to the `data-encrypting key` 
does _not_ also have access to the `key-encrypting key`.

* The `data-encrypting key` is limited to the user under which the application runs and
  to any production system administrator that has root / administrator access to override the read-only
  restriction
    * Verify that the `data-encrypting key` is only readable by the application user
      and not by group or everyone (Example: rails)
* The `key-encrypting key` is stored in the source code that should only be accessible to the application development team.

3.5.3a

* The `key-encrypting key` uses the same cipher and key length as the `data-encrypting key`, so it
  is at least as strong. With AWS KMS or Google Cloud KMS it is the master key held there.
* The `data-encrypting key` is always encrypted with the `key-encrypting key`.
* The `data-encrypting key` must be placed on the system directly by a system administrator
  and must _not_ be included in the source code, or the source control repository.
* The `key-encrypting key` is stored in the source code that should only be accessible to the application development team.

3.5.3b

* Verify that the file `key_filename` above is encrypted with the `key-encrypting key`. 

3.5.3c

* The `key-encrypting key` uses the same cipher and key length as the `data-encrypting key`, so it
  is at least as strong. With AWS KMS or Google Cloud KMS it is the master key held there.
* The `data-encrypting key` is always encrypted with the `key-encrypting key`.
* The `data-encrypting key` must be placed on the system directly by a system administrator
  and must _not_ be included in the source code, or the source control repository.
* The `key-encrypting key` is stored in the source code that should only be accessible to the application development team.

3.5.4

* The `data-encrypting key` is secured by the system administrators in key management repository with proper access controls.
* The `key-encrypting key` is only stored in the source code accessible to the application development team.
* Only servers actually running the application should contain the `data-encrypting key`.

#### 3.6 Key Management Procedures (PCI DSS v3.2)

3.6.1a Key Generation

* See the `cipher_name` in `symmetric-encryption.yml` (per 3.5.1 above) and confirm that the encryption algorithm 
  and strength meet or exceed minimum requirements.

3.6.1b

* Instructions on how new keys are [generated](configuration.html) for the very first time.
* Instructions on how new keys are generated during the regular [key rotation](key_rotation.html).

3.6.2 Key Distribution

Verify the `data-encrypting key` is copied from a secure location with limited access and installed on the
required servers. 
  
Verify the `key-encrypting key` is copied from the secured source code control system during deployment.
  
3.6.3 Key Storage

Verify the `data-encrypting key` is
* only readable by the application user and not by group or everyone on the production server(s).
  * See `key_filename` in 3.5.1.
* stored by the System Administrators in a secure location with limited access.
  * Backups of the `data-encrypting key` need to be properly secured and controlled.
  
Verify the `key-encrypting key` is
* only readable by the application user and not by group or everyone on the production server(s).
  * The file `config/symmetric-encryption.yml`.
* stored in the source code in a private, secure location with limited access.
  * Backups of the source code need to be properly secured and controlled.

3.6.4, 3.6.5 Key Rotation

* Retiring or replacing active encryption keys: [key rotation](key_rotation.html).

After key rotation the retired/compromised/old `data-encrypting keys` will no longer be used for encrypting data.

The retired/compromised/old `data-encrypting keys` are retained to decrypt old or archived data.
It is however recommended to remove these old keys once all data has been re-encrypted with the new keys and old
archive data no longer needs these keys: 
* Confirm that the prior `data-encrypting keys` are no longer listed in `config/symmetric-encryption.yml`.
  * After key rotation and re-encryption of all data, there should only be one key listed under the
    `ciphers` section identified in 3.5.1.
* Confirm that the prior `data-encrypting keys` are no longer on any of the servers.

3.6.6

N/A, only applies to clear-text keys, whereas in Symmetric Encryption the `data-encrypting key` is secured 
using a `key-encrypting key`

3.6.7 Unauthorized key substitution

Procedures in place to prevent unauthorized replacement of keys:
* OS security must limit write access for `data-encryption-keys` to System Administrators only.
* A `data-encrypting key` encrypted with a different `key-encrypting key` will
  be rejected by the system on startup.

Other:

The PCI DSS also makes the following recommendation:

"In addition to the above practices, organizations may also wish to consider implementing separation of duties for 
their security functions so that security and/or audit functions are separated from operational functions. 
In environments where one individual performs multiple roles (for example, administration and security operations), 
duties may be assigned such that no single individual has end-to-end control of a process without an independent checkpoint. 
For example, responsibility for configuration and responsibility for approving changes could be assigned to separate individuals." 

Maintain separation of custodians so that anyone with access to the `data-encrypting key` 
does _not_ also have access to the `key-encrypting key`.

* The `data-encrypting key` is limited to the user under which the application runs and
  to any production system administrator that has root / administrator access to override the read-only
  restriction
    * Verify that the `data-encrypting key` is only readable by the application user
      and not by group or everyone (Example: rails)
* The `key-encrypting key` is stored in the source code that should only be accessible to the application development team.

Recommend that neither of the above key custodians have access to the database backups or media.

## Next steps

* [Configuration](configuration.html): keystores, including AWS KMS and Google Cloud KMS.
* [Key Rotation](key_rotation.html): rotating keys without downtime.
* [Files](files.html): encrypting files and streams.
