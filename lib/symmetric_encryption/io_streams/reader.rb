require "delegate"

module SymmetricEncryption
  module IOStreams
    # Decrypts a `.enc` stream for IOStreams, see `SymmetricEncryption::IOStreams`, with
    # `SymmetricEncryption::Reader`, and decompresses it when its header says that it is compressed.
    class Reader < ::IOStreams::Reader
      # The message of the failure for empty data.
      EMPTY_MESSAGE = "The encrypted data is empty".freeze

      # The input stream, noting whether any data was read from it, so that empty data is told apart
      # from encrypted data that holds nothing. Every other method is the input stream's own.
      class Input < SimpleDelegator
        def read(...)
          data = __getobj__.read(...)
          @read ||= !data.nil? && !data.empty?
          data
        end

        # Returns [true|false] whether any data was read from the input stream.
        def read?
          @read || false
        end
      end
      private_constant :Input

      # The decompressed data, read with `#read(length, outbuf)`, as `::IOStreams::BlockReader` reads
      # it, since `Zlib::GzipReader#read` on JRuby takes no buffer.
      class Gunzip
        def initialize(gzip)
          @gzip = gzip
        end

        # Returns [String] upto `length` bytes, or nil at the end of the data, replacing the contents of
        # `outbuf` when it is supplied, as `IO#read` does.
        def read(length, outbuf = nil)
          data = @gzip.read(length)
          return data unless outbuf

          data ? outbuf.replace(data) : outbuf.clear
          outbuf if data
        end

        def closed?
          @gzip.closed?
        end
      end
      private_constant :Gunzip

      # Returns [Array<Symbol>] the options that `.stream` takes.
      def self.option_names
        %i[buffer_size version]
      end

      # Returns [Module] the kind of failure that an exception raised while reading means, see
      # `::IOStreams::Reader.failure_kind`, or nil when it is none of them:
      # * `::IOStreams::Errors::MissingKey` for a `SymmetricEncryption::ConfigError`: no cipher is
      #   configured, or none has the version that the header names, an `UnknownVersionError`.
      # * `::IOStreams::Errors::Corrupt` for a `SymmetricEncryption::DecryptionError`: data that is
      #   not encrypted, or was damaged, cut short or changed, or, since a cipher cannot tell them
      #   apart, was encrypted with another key under the same version. Also for a `Zlib::Error`
      #   from decompressing it, which under an unauthenticated cipher such as `aes-256-cbc` is how
      #   damage to compressed data shows.
      def self.failure_kind(exception)
        case exception
        when ::SymmetricEncryption::ConfigError
          ::IOStreams::Errors::MissingKey
        when ::SymmetricEncryption::DecryptionError, ::Zlib::Error
          ::IOStreams::Errors::Corrupt
        end
      end

      # Yields an `::IOStreams::BlockReader` of the decrypted data, decompressed when the header says
      # that it is compressed, and returns the result of the block.
      #
      # Never closes the input stream, which belongs to the caller.
      #
      # Parameters:
      #   buffer_size: [Integer]
      #     The number of bytes to read from the input stream at a time.
      #     Default: 16,384
      #
      #   version: [Integer]
      #     The version of the cipher that decrypts data without a header. Data with a header names
      #     its own.
      #     Default: the primary cipher
      #
      # Raises the gem's exceptions, tagged with the kind of failure, see `.failure_kind`. Raises
      # `::IOStreams::Errors::StreamFailure`, tagged as `::IOStreams::Errors::Corrupt`, for empty
      # data, which the writer never writes, whatever the ciphers: encrypting nothing still writes
      # a header, and under an authenticated cipher an auth tag. It is what a write that failed
      # before finishing its stream leaves behind, see `SymmetricEncryption::Writer#abandon`.
      def self.stream(input_stream, buffer_size: 16_384, version: nil)
        input      = Input.new(input_stream)
        reader     = tag_failure { open_reader(input, buffer_size, version) }
        compressed = tag_failure { !reader.eof? && reader.compressed? }
        # Bytes, like every other stream, rather than text in the default external encoding.
        gzip       = tag_failure { ::Zlib::GzipReader.new(reader, external_encoding: ::Encoding::BINARY) } if compressed

        yield(::IOStreams::BlockReader.new(gzip ? Gunzip.new(gzip) : reader, failures: self))
      ensure
        # Neither closes the input stream: GzipReader#close would close the reader beneath it.
        begin
          tag_failure { gzip.finish } if gzip && !gzip.closed?
        ensure
          reader&.close(false)
        end
      end

      # Returns [SymmetricEncryption::Reader] the reader of the input, once it has read the header.
      #
      # Raises `::IOStreams::Errors::StreamFailure` when the input holds no data at all, in place of
      # what the gem makes of it: an authenticated cipher reports it as data that it cannot decrypt,
      # any other cipher reads it as a stream that holds nothing, and without a cipher of the version
      # it raises a `ConfigError`. The gem reads the header before it looks for a cipher, so an
      # exception before anything was read is one about empty data.
      def self.open_reader(input, buffer_size, version)
        reader = ::SymmetricEncryption::Reader.new(input, buffer_size: buffer_size, version: version)
        return reader if input.read?

        reader.close(false)
        raise_empty
      rescue ::SymmetricEncryption::DecryptionError, ::SymmetricEncryption::ConfigError
        raise if input.read?

        raise_empty
      end
      private_class_method :open_reader

      def self.raise_empty
        raise(::IOStreams::Errors::Corrupt.tag(::IOStreams::Errors::StreamFailure.new(EMPTY_MESSAGE)))
      end
      private_class_method :raise_empty
    end
  end
end
