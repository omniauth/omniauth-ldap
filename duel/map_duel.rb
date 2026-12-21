# frozen_string_literal: true

require_relative "duel_helper"

# map_user turns the directory entry into OmniAuth's info hash, once per
# login, with the default mapping unless the app gives its own.

duel "map: a sparse entry" do
  once do
    @mapping = OmniAuth::Strategies::LDAP.default_options[:mapping]
    @entry = sparse_entry
  end
  OmniAuth::Strategies::LDAP.map_user(@mapping, @entry)
end

duel "map: a typical entry" do
  once do
    @mapping = OmniAuth::Strategies::LDAP.default_options[:mapping]
    @entry = typical_entry
  end
  OmniAuth::Strategies::LDAP.map_user(@mapping, @entry)
end

duel "map: a large Active Directory entry" do
  once do
    @mapping = OmniAuth::Strategies::LDAP.default_options[:mapping]
    @entry = large_entry
  end
  OmniAuth::Strategies::LDAP.map_user(@mapping, @entry)
end
