require_relative "../test_helper"
require "stringio"
require "tmpdir"

# Shared by the tests of `SymmetricEncryption::IOStreams`, the `.enc` format of IOStreams.
module IOStreamsTestHelper
  # The files that IOStreams v3.0.0 wrote with symmetric-encryption v4.6.0, see files/generate.rb.
  FILES = File.join(__dir__, "files")

  # Returns [true|false] whether the iostreams gem is in the bundle. It needs Ruby 3.3 or later, so the
  # Gemfile leaves it out on Ruby 3.2, as does the rails_7.2 appraisal, which CI runs on Ruby 3.2, and
  # then these tests skip themselves.
  def self.available?
    return @available unless @available.nil?

    @available =
      begin
        require "iostreams"
        true
      rescue LoadError
        puts "Skipping the tests in test/io_streams, since the iostreams gem is not in this bundle."
        false
      end
  end

  # Returns [String] the name of the named file in `FILES`.
  def fixture_path(name)
    File.join(FILES, name)
  end

  # Returns [String] the bytes of the named file in `FILES`.
  def fixture(name)
    File.binread(fixture_path(name))
  end

  # Returns [String] the data that every file in `FILES` encrypts, apart from empty.csv.enc.
  def plain
    fixture("plain.csv")
  end

  # Returns [String] the bytes that `SymmetricEncryption::IOStreams::Writer` writes for the data.
  def encrypt(data, **options)
    output = StringIO.new(+"".b)
    SymmetricEncryption::IOStreams::Writer.stream(output, **options) { |io| io.write(data) }
    output.string
  end

  # Returns [String] the data that `SymmetricEncryption::IOStreams::Reader` reads from the bytes.
  def decrypt(encrypted, **)
    SymmetricEncryption::IOStreams::Reader.stream(StringIO.new(encrypted), **, &:read)
  end

  # Returns [SymmetricEncryption::Header] the header that the bytes start with.
  def header_of(encrypted)
    header = SymmetricEncryption::Header.new
    header.parse(encrypted)
    header
  end
end
