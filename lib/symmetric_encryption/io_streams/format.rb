module SymmetricEncryption
  module IOStreams
    # The `.enc` format, which IOStreams v3.1 and later read and write through, see
    # `SymmetricEncryption::IOStreams`. `::IOStreams::StreamFormat` checks the options set on a path
    # against those that `Reader` and `Writer` declare, and opens them with the options that each
    # uses.
    module Format
      extend ::IOStreams::StreamFormat

      # Returns [Class] the class that decrypts a `.enc` stream.
      def self.reader_class
        Reader
      end

      # Returns [Class] the class that encrypts a `.enc` stream.
      def self.writer_class
        Writer
      end

      # Returns [false] since whether the data is compressed is recorded in its encrypted header,
      # which only the reader sees, and the default, compressing, is a choice of the writer.
      def self.compressed?
        false
      end

      # Returns [true] since `.enc` data is always encrypted.
      def self.encrypted?
        true
      end
    end
  end
end
