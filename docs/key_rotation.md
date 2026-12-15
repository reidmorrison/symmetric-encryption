---
layout: default
title: Key Rotation
redirect_from:
  - /multiple_ciphers.html
description: >-
  Rotating an encryption key without downtime: add the new key as secondary,
  re-encrypt, deploy, activate it, then remove the old one.
---

**Contents**

* TOC
{:toc}

According to the PCI Compliance documentation: "Cryptographic keys must be changed on an annual basis."

During the transition period of moving from one encryption key to another symmetric-encryption supports multiple 
Symmetric Encryption keys. Since every encrypted value has a header that contains the version number of the key
that was used to encrypt it, that key will be used to decrypt it, even though a new key is already active and
is being used to encrypt new values.

The active key is the first key in the list in `symmetric-encryption.yml`. Other keys are only used to decrypt
values that were encrypted with those keys.

Outside development and test, which hold their key in the configuration file, the key that encrypts data is
never stored in the clear. With the file keystore, every new key comes with key encrypting
keys of its own, and is written to two new key files, `.encrypted_key` and `.kekek`, next to the current ones. With
AWS KMS or Google Cloud KMS, the new key is encrypted by the master key held in the cloud. See
[Configuration](configuration.html#keystores).


## Recommended steps

Below are the recommended steps to perform "hot" key rotation, so that the encryption key can be changed without
requiring system downtime or maintenance window.

The steps can be reduced if they are being performed during a maintenance window. In this case do not supply
the `--rolling-deploy` option below so that the new key is active immediately, and skip step 4 below.

## Step 1: Add the new key as secondary key

During a rolling deploy it is possible for servers to encrypt data using a new
key before the other servers have been updated. This would result in cipher
errors should any of the servers try to decrypt the data since they do not have
the new key.

To avoid this race-condition add the new key as the second key in the configuration
file. That way it will continue decrypting using the current key, but can also
decrypt with the new key during the rolling deploy.

Use the command line interface to update the config file and generate the new keys:

    symmetric-encryption --rotate-keys --rolling-deploy  --app-name my_app

The `--rolling-deploy` option stores the new key as the second key so that it will not be activated yet.

Replace `my_app` with the name of the application that is going to use this key. Recommend using lower case.

By default a new key is generated for every environment, to limit it to just production:

    symmetric-encryption --rotate-keys --rolling-deploy  --app-name my_app --environments production
    
The command names the environments it rotated. Development and test hold their key in the configuration file
itself, so there is no keystore to generate a new key from and they are left unchanged.

The new key uses the same cipher and `encoding` as the current one. Supply `--cipher-name` to move to another
cipher, such as from `aes-256-cbc` to `aes-256-gcm`, or from a 128 bit cipher to a 256 bit one (see
[Post-quantum security](security.html#post-quantum-security)):

    symmetric-encryption --rotate-keys --rolling-deploy --cipher-name aes-256-gcm --app-name my_app

The current key stays in the file either way, so every value it encrypted with a header is still readable, since
the header names the key that encrypted it. The new key always adds a header, even when the current one was set
not to with `always_add_header: false`. A value written without a header is decrypted with the first key in the
file, so once the new key is first, reading those values needs a
[`select_cipher`](api.html#settings) block that chooses the old key for them, or
re-encrypting them with the new key before it is activated. `--rolling-deploy` leaves the current key first until
`--activate-key`, so in the meantime each such value can be read as before and re-encrypted with the new key's
version, which gives it a header:

    SymmetricEncryption.encrypt(SymmetricEncryption.decrypt(value), version: 2) # The new key's version

`--re-encrypt`, in Step 2, finds only values that already have a header, so it does not cover these.

Copy the new key files to every server in that particular environment that runs the application or uses Symmetric
Encryption. With the file keystore there are two for each environment, the `.encrypted_key` file and the `.kekek`
file, and both are needed.

If the keys for multiple environments are generated above, then move the relevant key files to the servers for that environment.

New key files are written alongside the current ones, wherever the configuration file says they are. Supply
`--key-path` to write them somewhere else.

    
## Step 2: Re-encrypt all passwords in the source repository

Passwords, such as those for the database, need to be re-encrypted using the new key.
Scan the source code repository for YAML files or other files that contain any encrypted passwords or
other encrypted values.

Since the new key is the secondary key, its version must be supplied when re-encrypting.

For example, to re-encrypt yaml files:

    symmetric-encryption --re-encrypt --key-version 2
    
Where key-version `2` above must be the version of the new key generated above.

Note:
* Since the keys for each environment are different, the above step must be run in each
  environment and then the modified files committed back into version control. 
    
## Step 3: Deploy

Deploy the updated source code to each environment so that the new key is available to all
servers for decryption purposes.

## Step 4: Activate the new key

Once the new key has been deployed as a secondary key, the next deploy can move
the new key to the top of the list so that it will be the active key for encrypting new data.
The previous key should be kept as the second key in the list so that it can continue to
decrypt old data using the previous key(s).

Move the new key ( the key with the highest version ) to the top of the list so that all 
new data is encrypted with this key.

    symmetric-encryption --activate-key

Restart the application so that it will encrypt using the new encryption key.

## Step 5: Re-encrypting existing data

For PCI Compliance it is necessary to re-encrypt old data with the new key and
then to destroy the old key so that it cannot be used again.

Re-encrypt the attributes of each model by reading each row and writing its values back through
the model, once the new key is active:

~~~ruby
Person.unscoped.in_batches do |batch|
  batch.ids.each do |id|
    Person.transaction do
      person = Person.unscoped.lock.find_by(id: id)
      next unless person # Deleted since its id was read

      Person.unscoped.where(id: id).update_all(ssn: person.ssn, email: person.email)
    end
  end
end
~~~

* `update_all` writes every value it is given, whether or not it has changed, and each attribute
  encrypts it with the active key and with the options it was declared with, so an attribute
  declared with `random_iv: false` can still be queried afterwards and a compressed one stays
  compressed. It skips validations, callbacks and `updated_at`. A plain `save` does not
  re-encrypt anything, since it only writes the attributes that have changed.
* Each row is read again, locked, in the transaction that writes it back. Otherwise a change that
  the application saves while the loop runs could be overwritten with the value read before it.
  `with_lock` would do the same, but raises for a record that an `after_initialize` callback has
  changed.
* `unscoped` takes in the rows that a `default_scope` hides, such as soft deleted ones, including
  one declared with `all_queries: true`. Left on the old key, they become unreadable once it is
  destroyed.
* List every encrypted attribute of every model. An attribute declared with `version:` keeps
  encrypting with that version, so it stays on the old key until its declaration names the new one.

Before removing the old key in Step 7, check that nothing is still encrypted with it. Read the
columns as they are stored, a batch at a time, since reading them through the model would decrypt
them:

~~~ruby
# 2 is the new key's version.
%w[ssn email].each do |column|
  left = 0
  Person.unscoped.in_batches do |batch|
    Person.connection.select_values(batch.select(column).to_sql).each do |value|
      next if value.nil? || value.empty?

      left += 1 unless SymmetricEncryption.header(value)&.version == 2
    end
  end
  puts "people.#{column}: #{left} values not yet encrypted with the new key"
end
~~~

**An attribute that is queried only finds what has been re-encrypted.** The value that `where`
looks up is encrypted with the active key, so between activating the new key in Step 4 and
re-encrypting, `where(email: "...")` misses every value still encrypted with the old one.
Re-encrypt the attributes declared with `random_iv: false` straight after activating the key. A
lookup that cannot miss anything in the meantime can search for the value as each key encrypts it,
in SQL of its own, since `where` with a Hash would encrypt the values a second time. Pass the
value as the attribute would cast it, and the attribute's own `type:` and `compress:` if it
declares them:

~~~ruby
# 2 is the new key's version, and 1 the old key's.
encrypted = [2, 1].map { |version| SymmetricEncryption.encrypt(email, random_iv: false, version: version) }
Person.where("email IN (?)", encrypted)
~~~

The sister project [RocketJob](https://rocketjob.reidmorrison.com) has a batch job that re-encrypts a
whole relational database across many workers, `RocketJob::Jobs::ReEncrypt::RelationalJob`. It only
finds columns whose names start with `encrypted_`, which is how the `attr_encrypted` of earlier
versions named them, so it does not see attributes declared with the `:encrypted` type, whose
column has the attribute's own name.

## Step 6: Re-encrypting Files

Remember to re-encrypt any files on disk that were encrypted with Symmetric Encryption
if they need to be kept after the old encryption key has been destroyed.

For example, to re-encrypt files:

    symmetric-encryption --re-encrypt "/export/**/*"
    
Replace `"/export/**/*"` above as needed to point to where the encrypted files are that
should be re-encrypted using the new key.
    
## Step 7: Remove old key from configuration file

Once all data and files have been re-encrypted using the new key, remove the
old key from the configuration file. 

    symmetric-encryption --cleanup-keys

If you get cipher errors, you can restore the old key in the configuration file and 
then re-encrypt that data too.

## Step 8: Destroying old key

Once sufficient time has passed and you are 100% certain that there is no data
around that is still encrypted with the old key, wipe the old key from all the production
servers.

## Using more than one key at a time

The same versioning that makes rotation work also makes it possible to encrypt different data with
different keys at the same time. There are two quite different things people want here, and they
have different answers.


### Different keys for different data

Give each key its own version in the configuration file, and name the version when encrypting:

~~~ruby
encrypted = SymmetricEncryption.encrypt("Hello World", version: 3)

SymmetricEncryption.decrypt(encrypted)
# => "Hello World"
~~~

Decryption needs nothing extra. The version is in the header, so the right cipher is chosen
automatically.

Files and streams take the same option:

~~~ruby
SymmetricEncryption::Writer.open("archive.enc", version: 3) { |file| file.write(data) }
~~~

Active Record attributes and Mongoid fields take it when they are declared:

~~~ruby
class Person < ActiveRecord::Base
  attribute :ssn,     :encrypted
  attribute :api_key, :encrypted, version: 3
end

class Person
  include Mongoid::Document

  field :encrypted_ssn,     type: String, encrypted: true
  field :encrypted_api_key, type: String, encrypted: {version: 3}
end
~~~

Changing the version of an attribute leaves values that were already written readable, since each
value records the version it was encrypted with. New values are written with the new key, so the
data moves over as records are saved.

Two things to know before relying on this:

* The command line interface treats every version as a rotation of the same key.
  `--activate-key` moves the highest version to the top, and `--cleanup-keys` removes everything
  except the highest. `--cleanup-keys` names the versions it is about to remove and asks first,
  but `--activate-key` will still reorder a configuration file that holds keys for more than one
  purpose, which changes which key new data is encrypted with.
* All of the ciphers have to use a compatible `encoding`, since a value is decoded before its
  header is read. `:base64` and `:base64strict` work together, and mixing anything else is
  refused when the configuration file is loaded.

**If this is a Rails application, and the data is nothing but Active Record attributes, use
[Active Record encryption](rails.html#migrating-to-active-record-encryption) instead.** `encrypts :ssn, key: "..."` does the
same job, without a version number to allocate and without the two warnings above.

### A key per customer

The version is a single byte, so a configuration file holds at most 256 ciphers. That is plenty
for rotating a key, and nowhere near enough for a key per customer.

Keys held somewhere else, usually a database table and each encrypted with the global cipher,
are used with `with_cipher`:

~~~ruby
class Customer < ActiveRecord::Base
  attribute :encryption_key, :encrypted

  def cipher
    @cipher ||= SymmetricEncryption::Cipher.new(
      key:         encryption_key,
      cipher_name: "aes-256-gcm",
      version:     200
    )
  end
end

SymmetricEncryption.with_cipher(customer.cipher) do
  person.update!(ssn: "123-45-6789")
end
~~~

Everything encrypted or decrypted inside the block uses that customer's key: Active Record
attributes, Mongoid fields, files and streams alike. Data encrypted with the configured ciphers
is still readable inside the block, so a customer key does not cut the application off from
everything else it encrypted, with two exceptions. A value with no header is decrypted with the
customer's key, unless a `version:` or a `select_cipher` block names another. Only a cipher that
is not authenticated, such as `aes-256-cbc`, writes one, when it encrypts without a random
initialization vector or compression, and either under `always_add_header: false` or when asked
for `header: false`.
And every value is decoded with the customer cipher's `encoding` before its header is read, so
the values the configured ciphers wrote have to be in an encoding it can decode.

In a Rails application the natural place for it is around the request:

~~~ruby
class ApplicationController < ActionController::Base
  around_action :with_customer_encryption_key

  def with_customer_encryption_key(&block)
    return yield if current_customer.nil?

    SymmetricEncryption.with_cipher(current_customer.cipher, &block)
  end
end
~~~

Because the key is chosen by what is in scope rather than by what is in the data, versions no
longer have to be unique across customers. Two customers can both use version 200.

They do have to differ from the versions of the ciphers in `symmetric-encryption.yml`. Inside the
block a version is looked up among the block's ciphers first, so a customer key that shares a
version with a configured cipher is used to decrypt the data that the configured cipher encrypted.
Keep the two apart, here by starting customer keys at 200.

#### Use an authenticated cipher

That is also the risk. Decrypting one customer's data while another customer's cipher is in
scope decrypts it with the wrong key, and nothing in the value says which customer it belonged
to.

With `aes-256-gcm` that fails, loudly:

~~~ruby
SymmetricEncryption.with_cipher(other_customer.cipher) do
  SymmetricEncryption.decrypt(value)
end
# SymmetricEncryption::DecryptionError
~~~

With `aes-256-cbc` it cannot be detected. Decryption occasionally succeeds with the wrong key and
returns whatever that key produces. Use an authenticated cipher for anything encrypted this way.
See [Security](security.html).

#### Rotating a customer's key

Supply the previous key so that data encrypted with it is still readable while new data is
encrypted with the new one. Give the new key a version of its own, such as 201 after 200: a value
is decrypted by the first of the block's ciphers with the version in its header, so if both keys
had the same version, data encrypted with the old key would be decrypted with the new one, and
fail.

~~~ruby
SymmetricEncryption.with_cipher(customer.cipher, secondary_ciphers: [customer.previous_cipher]) do
  Person.where(customer_id: customer.id).find_each { |person| person.update_column(:ssn, person.ssn) }
end
~~~

Once nothing is left holding the old key, drop it from the call.

#### Where the scope reaches

The scope belongs to the current fiber and its thread. Fibers started inside the block inherit
it, which includes Enumerators, and what they do with it does not leak back out.

Threads do not inherit it, whether they were started inside the block or before it. A thread
started inside the block can outlive it, as a thread pool's worker does, and would otherwise go
on encrypting everything it handles afterwards with the block's key. Handing work to another
thread, a thread pool, or a background job, runs that work without the scope. Set it again there:

~~~ruby
class PersonJob < ApplicationJob
  def perform(customer_id, person_id)
    customer = Customer.find(customer_id)
    SymmetricEncryption.with_cipher(customer.cipher) do
      # ...
    end
  end
end
~~~

## Next steps

* [Command Line](cli.html): every option of the `symmetric-encryption` command.
* [Configuration](configuration.html): the configuration file and the keystores.
* [Security](security.html): authenticated encryption, which matters when using more than one key.
