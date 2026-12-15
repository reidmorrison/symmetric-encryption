# Writes the `.enc` files that test/io_streams/reader_test.rb reads, as IOStreams v3.0.0 wrote them
# with symmetric-encryption v4.6.0, so that the reader is known to read every file that they wrote:
# compressed or not, with a header or without one, with a random key and iv or with the cipher's
# own, with another cipher name, with a secondary cipher, and with no data at all.
#
# Each file encrypts plain.csv, apart from empty.csv.enc, which encrypts nothing.
#
# Run it from the root of the repository, with only those two releases installed:
#
#   mkdir -p /tmp/enc-fixtures && cat > /tmp/enc-fixtures/Gemfile <<'GEMFILE'
#   source "https://rubygems.org"
#   gem "iostreams", "3.0.0"
#   gem "symmetric-encryption", "4.6.0"
#   gem "base64"
#   gem "bigdecimal"
#   GEMFILE
#   BUNDLE_GEMFILE=/tmp/enc-fixtures/Gemfile bundle install
#   BUNDLE_GEMFILE=/tmp/enc-fixtures/Gemfile bundle exec ruby test/io_streams/files/generate.rb
require "iostreams"
require "symmetric-encryption"

unless IOStreams::VERSION == "3.0.0" && SymmetricEncryption::VERSION == "4.6.0"
  abort("Needs iostreams 3.0.0 and symmetric-encryption 4.6.0, not #{IOStreams::VERSION} and #{SymmetricEncryption::VERSION}")
end

SymmetricEncryption.load!("test/config/symmetric-encryption.yml", "test")

dir   = File.expand_path(__dir__)
plain = File.binread(File.join(dir, "plain.csv"))

# The options of each file, as they are set on an IOStreams path.
{
  "default"               => {},
  "uncompressed"          => {compress: false},
  "random_iv_only"        => {compress: false, random_key: false},
  "cipher_key_and_iv"     => {compress: false, random_key: false, random_iv: false},
  "no_header"             => {compress: false, random_key: false, random_iv: false, header: false},
  "compressed_cipher_key" => {random_key: false, random_iv: false},
  "cipher_name"           => {cipher_name: "aes-256-cbc"},
  "secondary_version"     => {version: 6},
  "empty"                 => {}
}.each_pair do |name, options|
  path = IOStreams.path(File.join(dir, "#{name}.csv.enc"))
  path.option(:enc, **options) unless options.empty?
  path.write(name == "empty" ? "" : plain)
  puts "#{File.basename(path.to_s)}: #{File.size(path.to_s)} bytes, #{options.inspect}"
end
