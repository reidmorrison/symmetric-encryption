# IOStreams is a soft dependency, which the gemspec does not declare: this file is only loaded when
# `SymmetricEncryption::IOStreams` is first referenced, which IOStreams v3.1 and later do when they
# read or write a `.enc` file. Required here, once, rather than in a method, since a `require` in a
# Ractor other than the main one is handed to the main one on every call.
require "iostreams"

if Gem::Version.new(IOStreams::VERSION) < Gem::Version.new("3.0")
  raise(LoadError, "SymmetricEncryption::IOStreams needs IOStreams v3.0 or later, not v#{IOStreams::VERSION}")
end

module SymmetricEncryption
  # Reads and writes `.enc` files for IOStreams, see https://iostreams.reidmorrison.com.
  #
  # IOStreams v3.1 and later read and write `.enc` through `Format`, whenever the gem defines it,
  # in place of a copy of their own, so that the options of `.enc`, and what each failure means,
  # belong to the gem that encrypts the files. Nothing has to be registered: an application uses
  # IOStreams as before, such as `IOStreams.path("customers.csv.enc").read`, and sets the options
  # of `Writer` and `Reader` with `IOStreams::Path#option`, such as `option(:enc, compress: false)`.
  #
  # These classes are the contract between the two gems, and answer what IOStreams asks of a format
  # registered with `IOStreams.register_extension`. Applications call IOStreams, not these classes.
  #
  # Within this module, `IOStreams` names this module, so the classes of the IOStreams gem are named
  # from the top, such as `::IOStreams::Reader`.
  module IOStreams
    autoload :Format, "symmetric_encryption/io_streams/format"
    autoload :Reader, "symmetric_encryption/io_streams/reader"
    autoload :Writer, "symmetric_encryption/io_streams/writer"
  end
end
