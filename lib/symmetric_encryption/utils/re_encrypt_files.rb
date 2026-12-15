# Used for re-encrypting encrypted passwords stored in configuration files.
#
# Search for any encrypted value and re-encrypt it using the latest encryption key.
# Note:
# * Only works with encrypted values that have the standard header.
#   * The search looks for the header and then replaces the encrypted value.
#
# Example:
#   re_encrypt = SymmetricEncryption::Utils::ReEncryptFiles.new(version: 4)
#   failed     = re_encrypt.process_directory('../../**/*.yml')
#   raise "Could not re-encrypt: #{failed.join(', ')}" unless failed.empty?
#
# Notes:
# * Only supports the output from encrypting data.
#   * I.e. Manually adding newlines to base 64 output is not supported.
# * For now only supports one encrypted value per line.
module SymmetricEncryption
  module Utils
    # ReEncrypt files
    #
    #   If a file is encrypted, it is re-encrypted with the cipher that has the supplied version.
    #   A file that is already encrypted with that key version is not re-encrypted.
    #   If an encrypted value cannot be decrypted in the current environment it is left unmodified.
    #
    #   If a file is not encrypted, the file is searched for any encrypted values, and those values are re-encrypted.
    #
    #   symmetric-encryption --re-encrypt "**/*.yml"
    class ReEncryptFiles
      attr_accessor :cipher, :version
      attr_reader :chunk_size

      # Parameters:
      #   version: [Integer]
      #     Version of the encryption key to use when re-encrypting the value.
      #     Default: Default cipher ( first in the list of configured ciphers )
      #
      #   chunk_size: [Integer]
      #     The chunk size of each whole file re-encrypted with an authenticated cipher.
      #     See `SymmetricEncryption::Writer#initialize`.
      #     Default: the Writer's
      def initialize(version: SymmetricEncryption.cipher.version, chunk_size: nil)
        @version    = version || SymmetricEncryption.cipher.version
        # Raises when there is no cipher with this version.
        @cipher     = SymmetricEncryption.cipher(@version)
        # Checked now rather than by the Writer for each whole file in turn, by which time other
        # files may already have been rewritten.
        @chunk_size = chunk_size && Header.verify_chunk_size!(chunk_size)
      end

      # Re-encrypt the supplied encrypted value with the new cipher
      def re_encrypt(encrypted)
        if (unencrypted = SymmetricEncryption.try_decrypt(encrypted))
          cipher.encrypt(unencrypted)
        else
          encrypted
        end
      end

      # Process a single file, replacing the encrypted values within it.
      #
      # Returns [Integer] number of encrypted values re-encrypted.
      #
      # Note: The whole file is read into memory, so anything over 256KB is skipped and returns 0.
      #       A file that large is not a config file holding a handful of encrypted passwords.
      def re_encrypt_contents(file_name)
        return 0 if File.size(file_name) > 256 * 1024

        lines              = File.read(file_name)
        hits, output_lines = re_encrypt_lines(lines)

        File.binwrite(file_name, output_lines) if hits.positive?
        hits
      end

      # Replaces instances of encrypted data within lines of text with re-encrypted values
      def re_encrypt_lines(lines)
        hits         = 0
        output_lines = +""
        r            = regexp
        lines.each_line do |line|
          line.force_encoding(SymmetricEncryption::UTF8_ENCODING)
          output_lines <<
            if line.valid_encoding? && (result = line.match(r))
              encrypted = result[0]
              new_value = re_encrypt(encrypted)
              if new_value == encrypted
                line
              else
                hits += 1
                line.gsub(encrypted, new_value)
              end
            else
              line
            end
        end
        [hits, output_lines]
      end

      # Re Encrypt an entire file
      def re_encrypt_file(file_name)
        # Write the temp file into the same directory as the file being re-encrypted.
        temp_file_name = ::File.join(::File.dirname(file_name), "__re_encrypting_#{::File.basename(file_name)}")
        SymmetricEncryption::Reader.open(file_name) do |source|
          SymmetricEncryption::Writer.encrypt(
            source: source, target: temp_file_name, compress: true, version: version, **writer_options
          )
        end
        File.delete(file_name)
        File.rename(temp_file_name, file_name)
      rescue StandardError
        File.delete(temp_file_name) if temp_file_name && File.exist?(temp_file_name)
        raise
      end

      # Process a directory of files.
      #
      # Every file is processed on its own. One that cannot be re-encrypted, such as an encrypted
      # file that has been damaged, or that was encrypted with a key that is not configured here,
      # is named along with the reason rather than raised, and the files after it are still
      # processed.
      #
      # Returns [Array<String>] the names of the files that could not be re-encrypted.
      #
      # Parameters:
      #   path: [String]
      #     Search path to look for files in.
      #     Example: '../../**/*.yml'
      def process_directory(path)
        failed = []
        Dir[path].each do |file_name|
          next if File.directory?(file_name)

          process_file(file_name)
        rescue StandardError => e
          failed << file_name
          puts "Failed re-encrypting: #{file_name}. #{e.class.name}: #{e.message}"
        end
        failed
      end

      private

      # Re-encrypts the whole file when it is an encrypted file, otherwise the encrypted values in it.
      def process_file(file_name)
        if (v = encrypted_file_version(file_name))
          if v == version
            puts "Skipping already re-encrypted file: #{file_name}"
          else
            puts "Re-encrypting entire file: #{file_name}"
            re_encrypt_file(file_name)
          end
        else
          count = re_encrypt_contents(file_name)
          puts "Re-encrypted #{count} encrypted value(s) in: #{file_name}" if count.positive?
        end
      end

      # Only the chunk size when it was supplied, so that the Writer's own default applies otherwise.
      def writer_options
        chunk_size ? {chunk_size: chunk_size} : {}
      end

      def regexp
        @regexp ||= %r{#{SymmetricEncryption.cipher.encoded_magic_header}([A-Za-z0-9+/]+[=\\n]*)}
      end

      # Returns [Integer] encrypted file key version.
      # Returns [nil] if the file is not encrypted or does not have a header.
      #
      # Lets through any error from reading the start of an encrypted file, such as one encrypted
      # with a key that is not configured here, rather than taking it for a file that holds
      # encrypted values.
      def encrypted_file_version(file_name)
        return unless SymmetricEncryption::Reader.header_present?(file_name)

        ::File.open(file_name, "rb") { |file| SymmetricEncryption::Reader.new(file).version }
      end
    end
  end
end
