---
layout: default
title: Files and Streams
description: >-
  Encrypting whole files and IO streams a block at a time with Writer and Reader,
  including compression, change detection, and streaming to an HTTP client.
---

**Contents**

* TOC
{:toc}

`SymmetricEncryption::Writer` and `SymmetricEncryption::Reader` encrypt and decrypt entire files
and IO streams. Data is processed a block at a time, so files larger than available memory are
handled without loading them into memory.

Every file or stream written by `Writer` begins with a header that carries a randomly generated
key and initialization vector, encrypted with the configured cipher, along with the cipher version
and whether the data was compressed. Because the key and iv are random per file, encrypting the
same file twice produces different output, and `Reader` needs nothing beyond the configuration to
read it back. Key rotation does not invalidate existing files: the version in the header selects
the cipher used to decrypt.

For encrypting and decrypting files from a shell, see the [Command Line](cli.html),
which uses the same classes.

If encryption is one step in a larger pipeline, reach for
[IOStreams](https://iostreams.reidmorrison.com/) instead of using `Writer` and `Reader` directly.
See [Streaming with IOStreams](#streaming-with-iostreams) below.

## Step 1: Encrypt a file

Encrypt an existing file on disk. The contents are streamed, so the file is never fully loaded
into memory:

~~~ruby
SymmetricEncryption::Writer.encrypt(source: "customers.csv", target: "customers.csv.enc")
~~~

Returns the number of unencrypted bytes read from the source.

Write data directly, instead of copying an existing file:

~~~ruby
SymmetricEncryption::Writer.open("customers.csv.enc") do |file|
  file.write "id,name\n"
  file.write "1,Jack\n"
end
~~~

Write a string that is already in memory:

~~~ruby
SymmetricEncryption::Writer.write("secret.enc", "Keep this safe")
~~~

## Step 2: Decrypt a file

Decrypt an entire file to another file:

~~~ruby
SymmetricEncryption::Reader.decrypt(source: "customers.csv.enc", target: "customers.csv")
~~~

Read a line at a time, without writing an unencrypted copy to disk:

~~~ruby
SymmetricEncryption::Reader.open("customers.csv.enc") do |file|
  file.each_line { |line| puts line }
end
~~~

Read the entire decrypted file into memory. Not recommended for large files:

~~~ruby
data = SymmetricEncryption::Reader.read("customers.csv.enc")
~~~

## Step 3: Compress before encrypting

Compression is applied before encryption, and is on by default. `Reader` decompresses
automatically: the header records whether the data was compressed, so nothing needs to be
supplied when reading.

The default is `false` only when the target file name ends in an extension that indicates the
data is already compressed (`.zip`, `.gz`, `.gzip`, and the zip based Excel formats such as
`.xlsx`). A stream has no file name to go by, so it is always compressed unless told otherwise.
Set `compress` explicitly to override either default:

~~~ruby
SymmetricEncryption::Writer.encrypt(source: "photo.jpg", target: "photo.jpg.enc", compress: false)
~~~

## Step 4: Detect changes to an encrypted file

`aes-256-cbc`, the cipher used before v5, keeps a file secret but does not detect changes to it. Anyone
who can write to the file can change it, and what comes back out is whatever those changed bytes
decrypt to.

Configuring an authenticated cipher, `aes-256-gcm`, changes that: a file that has been tampered
with, or truncated, fails to decrypt instead of returning data. Nothing about the code above
changes, files are simply written and read as before. See
[Security](security.html) for how a stream of any size is
verified as it is read.

## Step 5: Use a stream instead of a file

Anywhere a file name is accepted, an IO stream can be supplied instead. This is how encrypted
data is produced for, or consumed by, a library that works with streams rather than paths.

Encrypt a file on disk into memory:

~~~ruby
require "stringio"

buffer = StringIO.new(+"".b)
SymmetricEncryption::Writer.encrypt(source: "customers.csv", target: buffer)

encrypted = buffer.string
~~~

Note that `buffer` is closed once `Writer.encrypt` completes, since `Writer` closes the stream it
was given. `StringIO#string` is still readable afterwards. To keep the stream open, pass
`close_stream: false` to `Writer.encrypt`, or to `Writer.open`, see
[Who closes what](#who-closes-what).

Decrypt from a stream:

~~~ruby
SymmetricEncryption::Reader.read(StringIO.new(encrypted))
~~~

### Who closes what

* `Writer.open` and `Reader.open` **with a block** close both the encrypted stream and the
  underlying file or stream when the block completes.
* **Without a block** they return the reader or writer and closing it is the caller's
  responsibility. Calling `close` on it also closes the underlying stream, unless `Writer.open`
  was given `close_stream: false`. Closing a writer finishes its stream even after a failure, and
  a compressed one, the default, is returned as a `Zlib::GzipWriter`, which cannot be abandoned
  as described below. Call `close` on it, not `finish`: `Zlib::GzipWriter#finish` leaves the end
  of the encrypted stream unwritten. Use the block form wherever a failure part way through must
  not leave a file that reads as complete.
* `close(false)` closes only the encryption layer and leaves the underlying stream open. `Writer`
  must be closed before the stream beneath it, since closing is what writes the final block.
* **When the block raises, or its thread is killed**, `Writer.open` closes the file or stream
  without finishing the encrypted stream, so that what was written before then cannot be read
  back as if it were all of it. With an authenticated cipher, such as `aes-256-gcm`, a file that
  outgrew one chunk then fails to read as truncated, and a smaller one is left empty. A `break` or
  `return` out of the block finishes the stream as usual, and so does a block that only started
  once its thread was being killed, from an `ensure` for example. `Thread.exit` from within the
  block counts as a kill, since it ends the thread the same way: use `break` or `return` to finish
  early. To do the same with a writer from `Writer.new`, call `abandon` on it instead of `close`.
* **To keep a stream that you passed in open**, pass `close_stream: false` to `Writer.open`. The
  encrypted stream is still finished, or abandoned, as above, and the stream is left for you to
  close. Nothing closes it then: a `close` on what the block is given, or on what `.open` returns
  without a block, finishes the encrypted stream and leaves yours open, and a stream with no
  `close` of its own, such as one that uploads as it goes, is never asked to close. `.open`
  raises `ArgumentError` for a file name, since it always closes a file it opened.
  `Writer.new(stream, close_stream: false)` does the same for a writer from `Writer.new`: its
  `close` and `abandon` leave the stream open unless given `true`.
* **When `.open` fails before the block runs**, for example because the file was encrypted with a
  key that is not configured, it closes a file it opened from a file name, and leaves a stream that
  was passed in open, since that stream is still yours. `Writer.open` has emptied the file by then,
  as `File.open` empties any file it opens for writing.

## What `Reader.open` yields

`Reader.open` yields one of two objects, depending on whether the data was compressed:

* `Zlib::GzipReader` for compressed data, which is the default for anything this gem writes.
* `SymmetricEncryption::Reader` otherwise.

Both support `read`, `read(length)`, `read(length, outbuf)`, `gets`, `readline`, `each_line`,
`eof?`, `pos`, `rewind`, `close` and `closed?`, which is enough for `IO.copy_stream` and for most
libraries that accept a stream. Neither is a complete IO implementation, and beyond that common
set they differ:

| Method | `SymmetricEncryption::Reader` | `Zlib::GzipReader` |
|---|---|---|
| `seek`, `size`, `flush` | yes | no |
| `readpartial`, `getc`, `readbyte`, `getbyte`, `readlines`, `to_io`, `external_encoding` | no | yes |
| `path`, `fileno`, `binmode`, `set_encoding` | no | no |

Since compression is the default, code that works against an encrypted file written by this gem
should not rely on `seek` or `size`. If a library needs a method that neither provides, decrypt to
a `Tempfile` first and hand it a real `File`.

`seek` also differs in cost. On a stream encrypted with `aes-256-gcm` it jumps straight to the
chunk holding the offset, however far into the file that is. On any other stream it re-reads the
file up to that point, and `IO::SEEK_END` reads the whole file to find out how long it is. See
[Seeking](security.html#seeking).

### Errors while reading

A stream that cannot be decrypted raises `SymmetricEncryption::DecryptionError`. See
[Exceptions](api.html#exceptions).

Under an unauthenticated cipher such as `aes-256-cbc`, a damaged compressed stream can decrypt
without error into data that then does not decompress. `Reader.read` and `Reader.decrypt` read the
whole stream themselves, so they raise `DecryptionError` for it, under MRI and JRuby alike.
`Reader.open` raises it as well when the stream does not decompress from the start, and when it
checks the CRC as it closes the stream after the block. The reads in the block are the block's
own, though, and so is a `close` when `Reader.open` is given no block. They raise whatever
`Zlib::GzipReader` raises, which depends on the Ruby: a `Zlib::Error` under MRI, and under JRuby an
`IOError` or `Errno::EPIPE` as well, from `eof?`, `gets` and `each_line` as much as from `read`.
Use `Reader.read` or `Reader.decrypt` to have every one of them reported as a `DecryptionError`.
Under `aes-256-gcm` a damaged stream fails its authentication before anything is decompressed, so
it always raises `DecryptionError`.

### Encoding

The decrypted bytes are always exact, but the encoding they are tagged with depends on which of
the two objects produced them. `SymmetricEncryption::Reader#read` returns `ASCII-8BIT` for data
containing non-ASCII bytes, while `Zlib::GzipReader#read` tags its result with the default
external encoding, usually `UTF-8`, even for data that is not text at all. So a compressed read
compares unequal to the original binary string despite holding identical bytes, and an
uncompressed read raises `Encoding::UndefinedConversionError` when written to a file opened with a
text encoding.

Avoid both by never routing binary content through a String. Decrypt straight to the target:

~~~ruby
SymmetricEncryption::Reader.decrypt(source: "photo.jpg.enc", target: "photo.jpg")
~~~

Or, when the target is a stream, open it in binary mode:

~~~ruby
SymmetricEncryption::Reader.open("photo.jpg.enc") do |input|
  File.open("photo.jpg", "wb") do |output|
    IO.copy_stream(input, output)
  end
end
~~~

Where a String is unavoidable, call `.b` on it before comparing it with, or appending it to, other
binary data.

## Sending encrypted data to an HTTP client

Most HTTP clients accept a readable IO as the request body. `Net::HTTP` requires either a
`Content-Length` or `Transfer-Encoding: chunked` when `body_stream` is used.

Encrypt to a temporary file, then upload it. The encrypted size is known up front, so
`Content-Length` can be set:

~~~ruby
require "tempfile"

Tempfile.create(["upload", ".enc"]) do |encrypted|
  SymmetricEncryption::Writer.encrypt(source: "customers.csv", target: encrypted.path)

  File.open(encrypted.path, "rb") do |io|
    request                 = Net::HTTP::Post.new(uri)
    request["Content-Type"] = "application/octet-stream"
    request.content_length  = File.size(encrypted.path)
    request.body_stream     = io

    Net::HTTP.start(uri.host, uri.port, use_ssl: true) { |http| http.request(request) }
  end
end
~~~

To avoid writing the encrypted copy to disk at all, encrypt through a pipe and send it chunked.
Nothing larger than the pipe buffer is held in memory:

~~~ruby
read_io, write_io = IO.pipe

producer = Thread.new do
  SymmetricEncryption::Writer.open(write_io) do |file|
    IO.copy_stream("customers.csv", file)
  end
end

request                      = Net::HTTP::Post.new(uri)
request["Transfer-Encoding"] = "chunked"
request.body_stream          = read_io

Net::HTTP.start(uri.host, uri.port, use_ssl: true) { |http| http.request(request) }
producer.join
~~~

## Sending decrypted data to another library

To pass the decrypted contents of a file to a library or method that reads a stream, hand it the
reader itself. Nothing is written to disk and the whole file is not held in memory:

~~~ruby
SymmetricEncryption::Reader.open("customers.csv.enc") do |io|
  other_library(io)
end
~~~

The same applies to a Rails controller that streams a decrypted file to the browser:

~~~ruby
def download
  SymmetricEncryption::Reader.open(document.path) do |io|
    send_data io.read, filename: "customers.csv", type: "text/csv"
  end
end
~~~

When uploading a decrypted stream, use chunked encoding. The decrypted size is not known before
the file has been read, and in particular it is **not** the size of the encrypted file:

~~~ruby
SymmetricEncryption::Reader.open("customers.csv.enc") do |io|
  request                      = Net::HTTP::Post.new(uri)
  request["Transfer-Encoding"] = "chunked"
  request.body_stream          = io

  Net::HTTP.start(uri.host, uri.port, use_ssl: true) { |http| http.request(request) }
end
~~~

Setting `request.content_length = File.size("customers.csv.enc")` here silently truncates the
upload to the size of the encrypted file, which is smaller than the plaintext whenever the file
was compressed.

## CSV files

`CSV` accepts the reader and the writer directly. Supply `row_sep` when writing, otherwise `CSV`
attempts to read from and rewind the output stream:

~~~ruby
require "csv"

SymmetricEncryption::Writer.open("customers.csv.enc") do |file|
  csv = CSV.new(file, row_sep: "\n")
  csv << %w[id name]
  csv << [1, "Jack"]
end

SymmetricEncryption::Reader.open("customers.csv.enc") do |file|
  CSV.new(file).each { |row| p row }
end
~~~

## Streaming with IOStreams

`Writer` and `Reader` encrypt and decrypt. They do not know about compression formats other than
gzip, file formats, or where the file lives. The sister project
[IOStreams](https://iostreams.reidmorrison.com/) does, and reads and writes `.enc` files with this
gem. Prefer it whenever encryption is one step among several.

Add both gems to the `Gemfile`. IOStreams treats `symmetric-encryption` as a soft dependency and
only loads it when a `.enc` file is read or written:

~~~ruby
gem "iostreams"
gem "symmetric-encryption"
~~~

IOStreams derives the pipeline from the file name extensions, so `.enc` alone selects Symmetric
Encryption, using the same configuration this gem already loaded:

~~~ruby
require "iostreams"

IOStreams.path("customers.csv.enc").writer do |io|
  io.write("id,name\n")
end

IOStreams.path("customers.csv.enc").read
~~~

Extensions combine, and are applied in order. Reading `customers.csv.gz.enc` decrypts first and
then decompresses, and writing it does the reverse:

~~~ruby
IOStreams.path("customers.csv.gz.enc").reader { |io| io.read }
~~~

The file format and the storage location are extensions of the same idea, which is what makes
IOStreams worth reaching for. A record at a time out of an encrypted, compressed CSV held in S3,
never landing on local disk and never held in memory in full:

~~~ruby
IOStreams.path("s3://my-bucket/customers.csv.gz.enc").each(:hash) do |record|
  puts record["name"]
end
~~~

IOStreams also handles PGP, Zip and BZip2, reads Excel spreadsheets, and reads and writes over
SFTP and HTTP. See the [IOStreams tutorial](https://iostreams.reidmorrison.com/tutorial) and the
[list of supported extensions](https://iostreams.reidmorrison.com/extensions).

### Options of `.enc`

Set them on the path with `option`. Writing takes the options of `Writer`, with the same defaults,
and reading those of `Reader`:

~~~ruby
IOStreams.path("customers.csv.enc").option(:enc, compress: false, version: 6).write(csv)
~~~

| Option | Default | What it does |
|---|---|---|
| `compress` | `true` | Compresses the data before it is encrypted. Turn it off for data that is already compressed. |
| `version` | the primary cipher | The version of the cipher that encrypts the data, or its random key. When reading, the version of the cipher that decrypts data without a header. |
| `cipher_name` | the cipher of the version | The OpenSSL cipher that encrypts the data, with a random key and iv. |
| `header` | `true` | Writes the header, which names the cipher's version and holds the random key and iv. Written whatever this says when one of them needs it. |
| `random_key` | `true` | Encrypts with a key of its own, held in the header, encrypted by the cipher. |
| `random_iv` | `true` | Encrypts with an iv of its own, held in the header. |
| `chunk_size` | 64 KiB | The size of each chunk that an authenticated cipher, such as `aes-256-gcm`, encrypts and authenticates on its own. See [Choosing the chunk size](security.html#choosing-the-chunk-size). |
| `buffer_size` | 16,384 | When reading, the number of bytes read from the file at a time. |

A path shares one set of options between reading and writing, so that the same path can be
written and then read back. Reading ignores the options that only apply to writing, such as
`compress`, since the header records what they were, and writing ignores `buffer_size`. An option
that neither takes raises `ArgumentError` as soon as it is set.

### When a `.enc` file cannot be read

The exception is this gem's own, so `rescue SymmetricEncryption::DecryptionError` still works.
IOStreams also tags it with the kind of failure, so that it can be rescued the same way whatever
format failed:

* `IOStreams::Errors::MissingKey` when no cipher is configured, a `SymmetricEncryption::ConfigError`,
  or none has the version that the header names, or that `version` names for data without a
  header, a `SymmetricEncryption::UnknownVersionError`.
* `IOStreams::Errors::Corrupt` when the data cannot be decrypted, a
  `SymmetricEncryption::DecryptionError`: it is not encrypted, or it was damaged, cut short or
  changed, or encrypted with another key under the same version. Also for compressed data that
  cannot be decompressed, a `Zlib::Error`, which is how damage shows under a cipher that is not
  authenticated, such as `aes-256-cbc`. Also for an empty file, an
  `IOStreams::Errors::StreamFailure`, whatever the ciphers, since the writer never leaves one unless
  writing failed part way through, see [Who closes what](#who-closes-what).

~~~ruby
begin
  IOStreams.path("customers.csv.enc").each(:hash) { |record| import(record) }
rescue IOStreams::Errors::MissingKey
  # Configure the key that encrypted it.
rescue IOStreams::Errors::Corrupt
  # Ask for the file again.
end
~~~

An exception raised by the block itself is never tagged, even one from this gem, such as a
`SymmetricEncryption::DecryptionError` from decrypting a value within the file.

### Which version of IOStreams

IOStreams v3.1 and later read and write `.enc` through `SymmetricEncryption::IOStreams::Format`,
which this gem provides, so the options and failures above are this gem's own. Neither gem depends
on the other: this gem only loads IOStreams when IOStreams asks for the format.

IOStreams v3.0 has a copy of its own, which takes no `chunk_size`, and reports a file that v5
cannot decrypt as `MissingKey`, see
[Upgrading](upgrading.html#exceptions-have-classes-of-their-own). To read and write `.enc` with this
gem's format under IOStreams v3.0, register it once both gems are loaded:

~~~ruby
IOStreams.register_extension(:enc, SymmetricEncryption::IOStreams::Format)
~~~

IOStreams v3.0 hands a writer block the stream that the format yields as it is, where v3.1 wraps
it. With `compress: false` that stream only takes `write` with one argument, and `<<`, so write
lines with `writer(:line)` in place of calling `puts` on it.

`SymmetricEncryption::IOStreams` needs IOStreams v3.0 or later, which needs Ruby 3.3 or later.

Use `Writer` and `Reader` from this gem directly when encryption is all that is needed, when the
encrypted data has no file name to infer a pipeline from, or when adding another dependency is not
worthwhile.

## Reading files encrypted without a header

Files written by other tools, or by `Writer` with `header: false, random_key: false,
random_iv: false, compress: false` and an unauthenticated cipher, carry no version information.
`header: false` on its own leaves the header in place, since a random key or iv, or compression,
cannot be read back without one, and `Writer.open`, `.write` and `.encrypt` compress by default. Supply the cipher version explicitly when reading them:

~~~ruby
SymmetricEncryption::Reader.read("legacy.enc", version: 0)
~~~

Symmetric Encryption never guesses which cipher to use, so a file with no header and no
`version` is read with the current primary cipher. If that is not the cipher it was encrypted
with, an `aes-256-cbc` primary usually raises an error, but can appear to succeed and return
meaningless data instead. An authenticated primary cipher refuses a file with no header at
all.

## Next steps

* [Security](security.html): authenticated encryption, and verifying a stream as it is read.
* [Command Line](cli.html): encrypting and decrypting files from a shell.
* [Guide](guide.html): the library, one step at a time.
* [API](api.html): the full `Writer` and `Reader` reference.
