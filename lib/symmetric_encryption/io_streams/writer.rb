require "stringio"

module SymmetricEncryption
  module IOStreams
    # Encrypts a `.enc` stream for IOStreams, see `SymmetricEncryption::IOStreams`, with
    # `SymmetricEncryption::Writer`, compressing the data first unless `compress` is false.
    #
    # Takes the options of `SymmetricEncryption::Writer`, with the same defaults, as IOStreams v3.0
    # did, plus `chunk_size`.
    class Writer < ::IOStreams::Writer
      # Returns [Array<Symbol>] the options that `.stream` and `.check` take.
      def self.option_names
        %i[compress version cipher_name header random_key random_iv chunk_size]
      end

      # Raises what `.stream` would raise before it writes anything, so that IOStreams can check the
      # options before it opens a file, which would replace an existing one: `ConfigError` when no
      # cipher is configured, `UnknownVersionError` for a `version` that is not, and `ArgumentError`
      # for options that cannot be combined, such as a `cipher_name` without a random key and iv, or
      # for a `chunk_size` that cannot be used. Returns nil.
      #
      # Takes the same options as `.stream`. The gem checks them as it creates its writer, so one is
      # created on a stream that is discarded.
      def self.check(compress: true, version: nil, cipher_name: nil, header: true, random_key: true,
                     random_iv: true, chunk_size: nil)
        ::SymmetricEncryption::Writer.new(
          ::StringIO.new,
          compress: compress, version: version, cipher_name: cipher_name, header: header,
          random_key: random_key, random_iv: random_iv, chunk_size: chunk_size
        )
        nil
      end

      # Yields the stream that encrypts the data written to it into the output stream, and returns
      # the result of the block. It responds to `#write` and `#<<`.
      #
      # Never closes the output stream, which belongs to the caller, not even when the block closes
      # the stream it is given: that only finishes the encrypted stream. Otherwise the encrypted
      # stream is finished when the block returns, including with `break`. It is abandoned when the
      # block raises, or its thread is killed, so that the output cannot be decrypted as a complete
      # file of the partial data, see `SymmetricEncryption::Writer.open`.
      #
      # Parameters, see `SymmetricEncryption::Writer.new`:
      #   compress: [true|false]
      #     Whether to compress the data before it is encrypted.
      #     Default: true
      #
      #   version: [Integer]
      #     The version of the cipher that encrypts the data, or its random key.
      #     Default: the primary cipher
      #
      #   cipher_name: [String]
      #     The name of the OpenSSL cipher that encrypts the data with a random key and iv.
      #     Default: the cipher of the version
      #
      #   header: [true|false]
      #     Whether to write a header, which names the version of the cipher, and holds the random
      #     key and iv, and whether the data is compressed. Written whenever one of them needs it.
      #     Default: true
      #
      #   random_key: [true|false]
      #     Whether to encrypt with a random key, which the header holds, encrypted by the cipher.
      #     Default: true
      #
      #   random_iv: [true|false]
      #     Whether to encrypt with a random iv, which the header holds.
      #     Default: true
      #
      #   chunk_size: [Integer]
      #     The number of bytes of data in each chunk that an authenticated cipher, such as
      #     `aes-256-gcm`, encrypts and authenticates on its own.
      #     Default: nil, `SymmetricEncryption::Header::DEFAULT_CHUNK_SIZE`
      def self.stream(output_stream, compress: true, version: nil, cipher_name: nil, header: true, random_key: true,
                      random_iv: true, chunk_size: nil, &)
        ::SymmetricEncryption::Writer.open(
          output_stream,
          close_stream: false, compress: compress, version: version, cipher_name: cipher_name, header: header,
          random_key: random_key, random_iv: random_iv, chunk_size: chunk_size, &
        )
      end
    end
  end
end
