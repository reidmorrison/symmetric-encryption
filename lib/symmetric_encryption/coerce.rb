require "bigdecimal"
require "date"
# Used to coerce values to and from json
require "json"

module SymmetricEncryption
  # For coercing data types to and from strings
  module Coerce
    # The Ruby class for each of SymmetricEncryption::COERCION_TYPES that the coercible gem
    # handles. :json and :yaml are serialized here rather than coerced, and :boolean is absent
    # because TrueClass and FalseClass are separate classes. See `.coercion_type`.
    TYPE_MAP = {
      string:   String,
      integer:  Integer,
      float:    Float,
      decimal:  BigDecimal,
      datetime: DateTime,
      time:     Time,
      date:     Date
    }.freeze

    # Coerce given value into given type
    # Does not coerce json or yaml values
    def self.coerce(value, type, from_type = nil)
      return value if value.nil? || (value == "")

      from_type ||= value.class
      case type
      when :json, :yaml
        value
      else
        coercer = Coercible::Coercer.new
        coercer[from_type].send(:"to_#{type}", value)
      end
    end

    # Coerce the decrypted string back into the target type.
    # Notes:
    # * If the type is :string, then the value is returned as is, and the coercible gem is not
    #   used at all.
    # * :json and :yaml are deserialized rather than coerced.
    #
    # Raises SymmetricEncryption::CoercionError when the value cannot be converted to the type.
    def self.coerce_from_string(value, type)
      return value if value.nil? || (value == "")

      case type
      when :string
        value
      when :json
        JSON.parse(value)
      when :yaml
        YAML.load(value)
      else
        coerce(value, type, String)
      end
    rescue Coercible::UnsupportedCoercion, JSON::ParserError, Psych::Exception, ArgumentError, RangeError => e
      # Coercible, JSON and the ArgumentError of a YAML scalar tagged with a type it does not hold,
      # such as `!!float`, quote the value they could not convert, which here is the decrypted
      # data, and an error message ends up in logs and error trackers. Raised without it, and
      # without the original as its cause, which would carry the same message. The other YAML
      # errors are treated the same way, since JRuby's quote a character of the data, and so is
      # the FloatDomainError, a RangeError, that Coercible lets through for an infinite :integer.
      #
      # Built before it is raised, since JRuby 10.0 refuses `raise` given a backtrace as well as
      # `cause:`, with an ArgumentError whose cause is the original error, message and all.
      error = CoercionError.new(
        "The decrypted value could not be converted to #{type.inspect} (#{e.class}). It is left out of this " \
        "message, since it was encrypted."
      )
      error.set_backtrace(e.backtrace)
      raise(error, cause: nil)
    end

    # Coerce the value into the string that is then encrypted.
    # Notes:
    # * If the type is :string, and value is not nil, then #to_s is called on the value and the
    #   coercible gem is not used at all.
    # * :json and :yaml are serialized rather than coerced.
    def self.coerce_to_string(value, type)
      return value if value.nil? || (value == "")

      case type
      when :string
        value.to_s
      when :json
        value.to_json
      when :yaml
        value.to_yaml
      else
        coerce(value, :string, coercion_type(type, value))
      end
    end

    # Returns the correct coercion type to use for the specified symbol and value
    def self.coercion_type(symbol, value)
      if symbol == :boolean
        value.class
      else
        TYPE_MAP[symbol]
      end
    end
  end
end
