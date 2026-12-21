# frozen_string_literal: true

require_relative "duel_helper"

# The strategy builds a new Adaptor for every callback, validating the
# configuration and preparing the Net::LDAP connection and its auth.

duel "adaptor: validate a configuration" do
  once { @config = ldap_options(bind_dn: "CN=svc,DC=example,DC=com", password: "secret") }
  OmniAuth::LDAP::Adaptor.validate(@config)
end

duel "adaptor: new, plain and anonymous" do
  once { @config = ldap_options }
  OmniAuth::LDAP::Adaptor.new(@config)
end

duel "adaptor: new, simple TLS with a bind DN" do
  once do
    @config = ldap_options(
      port: 636,
      encryption: :simple_tls,
      bind_dn: "CN=svc,DC=example,DC=com",
      password: "secret",
      tls_options: {verify_hostname: true, min_version: :TLS1_2}
    )
    OmniAuth::LDAP::Adaptor.new(@config)
  end
  OmniAuth::LDAP::Adaptor.new(@config)
end

duel "adaptor: new, SASL DIGEST-MD5" do
  once do
    @config = ldap_options(try_sasl: true, sasl_mechanisms: ["DIGEST-MD5"], bind_dn: "svc", password: "secret")
  end
  OmniAuth::LDAP::Adaptor.new(@config)
end

duel "adaptor: new, SASL GSS-SPNEGO" do
  once do
    @config = ldap_options(try_sasl: true, sasl_mechanisms: ["GSS-SPNEGO"], bind_dn: "EXAMPLE\\svc", password: "secret")
  end
  OmniAuth::LDAP::Adaptor.new(@config)
end

# bind_as, with the connection's network calls answered by a fake: the
# search, building the bind, and reading the password policy.

duel "adaptor: bind as a user" do
  once do
    @adaptor = OmniAuth::LDAP::Adaptor.new(ldap_options)
    @adaptor.instance_variable_set(:@connection, FakeLdapConnection.new(entries: [typical_entry]))
    @filter = Net::LDAP::Filter.equals("sAMAccountName", "alovelace")
  end
  @adaptor.bind_as(filter: @filter, size: 1, password: "secret")
end

duel "adaptor: bind as a user who isn't there" do
  once do
    @adaptor = OmniAuth::LDAP::Adaptor.new(ldap_options)
    @adaptor.instance_variable_set(:@connection, FakeLdapConnection.new(entries: []))
    @filter = Net::LDAP::Filter.equals("sAMAccountName", "nobody")
  end
  @adaptor.bind_as(filter: @filter, size: 1, password: "secret")
end

duel "adaptor: bind with a password policy" do
  once do
    @adaptor = OmniAuth::LDAP::Adaptor.new(ldap_options(password_policy: true))
    @adaptor.instance_variable_set(:@connection, FakeLdapConnection.new(entries: [typical_entry]))
    @filter = Net::LDAP::Filter.equals("sAMAccountName", "alovelace")
  end
  @adaptor.bind_as(filter: @filter, size: 1, password: "secret")
end
