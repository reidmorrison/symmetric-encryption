source "https://rubygems.org"

gemspec

gem "activerecord", "~> 8.0.0"
gem "activerecord-jdbcsqlite3-adapter", "~> 80.0.pre1", platform: :jruby
gem "google-cloud-kms", platform: :ruby
gem "jdbc-sqlite3", platform: :jruby
gem "mongoid", "~> 9.0.0"
# Rails 7.2 and 8.0 pass quirks_mode to JSON.generate, which json 3 rejects.
gem "json", "< 3"
gem "sqlite3", platform: :ruby

gem "amazing_print"
gem "appraisal"
gem "minitest"
gem "minitest-stub_any_instance"
gem "rake"
gem "rubocop"
gem "rubocop-minitest"
gem "rubocop-rake"
gem "simplecov", require: false
gem "solargraph", require: false, platform: :ruby

# Optional gem used by rake task for user to enter text to be encrypted
gem "highline"

# Soft dependency, only required when storing encryption keys in AWS KMS
gem "aws-sdk-kms"

# Soft dependency, only loaded when IOStreams reads or writes a .enc file, see
# lib/symmetric_encryption/io_streams.rb. Needs Ruby 3.3 or later, which this gem does not, so it is
# left out below that, and the tests in test/io_streams skip themselves. Appraisal evaluates this
# when it generates gemfiles/, so the Appraisals name it for each appraisal, and the rails_7.2
# appraisal, which CI runs on Ruby 3.2, removes it.
gem "iostreams", ">= 3.0" if RUBY_VERSION >= "3.3"
