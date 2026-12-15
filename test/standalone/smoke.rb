# Loads the gem from a bundle that holds nothing but its gemspec, as an application without Rails
# would, and uses each part of it that loads another library, apart from those that need a gem
# the gemspec does not declare: the AWS and Google Cloud keystores, the command line's prompts,
# and the Rails and Mongoid integrations. Rails declares several of those libraries itself, so
# the test suite, which loads Rails, cannot tell when this gem forgets to.
#
#   BUNDLE_GEMFILE=test/standalone/Gemfile bundle exec ruby test/standalone/smoke.rb
require "symmetric_encryption"
require "tmpdir"

SymmetricEncryption.cipher = SymmetricEncryption::Cipher.new(
  key:         "1234567890ABCDEF1234567890ABCDEF",
  iv:          "1234567890AB",
  cipher_name: "aes-256-gcm",
  version:     1
)

values = {
  string:   "Hello World",
  integer:  42,
  float:    1.5,
  decimal:  BigDecimal("12.5"),
  date:     Date.new(2026, 12, 14),
  datetime: DateTime.new(2026, 12, 14, 1, 2, 3),
  time:     Time.utc(2026, 12, 14, 1, 2, 3),
  boolean:  true,
  json:     {"a" => [1, 2]},
  yaml:     {"b" => 2}
}
values.each_pair do |type, value|
  decrypted = SymmetricEncryption.decrypt(SymmetricEncryption.encrypt(value, type: type), type: type)
  raise "#{type}: #{value.inspect} decrypted as #{decrypted.inspect}" unless decrypted == value
end

Dir.mktmpdir do |dir|
  file_name = File.join(dir, "data.enc")
  data      = "x" * 100_000
  SymmetricEncryption::Writer.open(file_name, compress: true) { |file| file.write(data) }
  raise "The compressed, chunked stream did not decrypt" unless SymmetricEncryption::Reader.read(file_name) == data
end

# Generates a configuration file and its key files with the command line, as an application's first
# `symmetric-encryption --generate` does, then loads them.
Dir.mktmpdir do |dir|
  config_file = File.join(dir, "symmetric-encryption.yml")
  SymmetricEncryption::CLI.run!(
    ["--generate", "--app-name", "smoke", "--environments", "production", "--key-path", dir, "--config", config_file]
  )
  hand_made = SymmetricEncryption.cipher
  SymmetricEncryption.load!(config_file, "production")
  raise "The generated configuration did not load" if SymmetricEncryption.cipher.equal?(hand_made)
  raise "The generated key did not decrypt" unless SymmetricEncryption.decrypt(SymmetricEncryption.encrypt("Hi")) == "Hi"
end

raise "No random password" if SymmetricEncryption.random_password.empty?

puts "Loaded and used without Rails on Ruby #{RUBY_VERSION}"
