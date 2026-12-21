# frozen_string_literal: true

require_relative "duel_helper"

# The search filter for the user, built once per login.

duel "filter: the uid attribute" do
  once do
    @strategy = ldap_middleware
    @adaptor = OmniAuth::LDAP::Adaptor.new(ldap_options)
  end
  @strategy.filter(@adaptor, "alovelace")
end

duel "filter: a custom filter, escaped" do
  once do
    template = "(&(objectClass=user)(|(sAMAccountName=%{username})(mail=%{username})))"
    @strategy = ldap_middleware(filter: template)
    @adaptor = OmniAuth::LDAP::Adaptor.new(ldap_options(filter: template))
  end
  @strategy.filter(@adaptor, "ada*(lovelace)\\")
end
