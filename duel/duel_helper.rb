# frozen_string_literal: true

# Shared fixtures for omniauth-ldap's Duel benchmarks.
#
# Inputs are built from literals with net-ldap and Rack, never with this
# gem's own code, so both versions get the same work. Nothing here touches
# the network: LDAP connections are replaced by FakeLdapConnection, either
# on one adaptor instance or, for the Rack benchmarks, by stubbing
# Net::LDAP for that benchmark alone (see stub_net_ldap and
# restore_net_ldap).

require "logger"
require "securerandom"
require "stringio"
require "uri"

require "net/ldap"
require "omniauth"

BASE_DN = "dc=example,dc=com"
USER_DN = "CN=Ada Lovelace,OU=Engineering,OU=People,DC=example,DC=com"

# A directory entry with only a DN, as a search that asks for no
# attributes returns.
def sparse_entry
  Net::LDAP::Entry.new(USER_DN)
end

# A typical person entry, with an attribute for each of the default
# mapping's keys.
def typical_entry
  entry = Net::LDAP::Entry.new(USER_DN)
  {
    cn: ["Ada Lovelace"],
    givenname: ["Ada"],
    sn: ["Lovelace"],
    mail: ["ada@example.com"],
    telephonenumber: ["+44 20 7946 0000"],
    mobile: ["+44 7700 900000"],
    samaccountname: ["alovelace"],
    title: ["Analyst"],
    postaladdress: ["12 St James's Square"],
    l: ["London"],
    st: ["Westminster"],
    co: ["United Kingdom"],
    postofficebox: ["SW1Y 4LB"],
    wwwhomepage: ["https://example.com/~ada"],
    description: ["Wrote the first published algorithm"]
  }.each { |name, values| entry[name] = values }
  entry
end

# An Active Directory entry as a search with no attribute list returns it:
# every attribute the default mapping looks for, multi-valued ones, a
# photo, and many attributes the mapping never reads.
def large_entry
  entry = typical_entry
  entry[:mail] = %w[ada@example.com ada.lovelace@example.com a.lovelace@example.org]
  entry[:jpegphoto] = ["\xFF\xD8\xFF\xE0".b * 2_048]
  entry[:memberof] = Array.new(200) { |i| "CN=Group #{i},OU=Groups,DC=example,DC=com" }
  entry[:objectclass] = %w[top person organizationalPerson user]
  80.times { |i| entry[:"extensionattribute#{i}"] = ["value #{i}"] }
  entry
end

# What the adaptor's connection does without a server: open yields it,
# search finds the entries it was given, and bind succeeds or fails as
# told.
class FakeLdapConnection
  OperationResult = Struct.new(:code, :message, :controls)

  def initialize(entries:, bind: true)
    @entries = entries
    @bind = bind
    @result = OperationResult.new(0, "Success", [{oid: "1.3.6.1.4.1.42.2.27.8.5.1", value: nil}])
  end

  def open
    yield self
  end

  def search(_args = {})
    @entries
  end

  def bind(_args = nil)
    @bind
  end

  def get_operation_result
    @result
  end
end

# Replaces Net::LDAP's network methods with FakeLdapConnection's, for the
# benchmark that calls it, until restore_net_ldap puts them back.
def stub_net_ldap(entries:)
  @net_ldap_originals = %i[open search bind].to_h { |name| [name, Net::LDAP.instance_method(name)] }
  Net::LDAP.send(:define_method, :open) { |&block| block.call(self) }
  Net::LDAP.send(:define_method, :search) { |_args = {}| entries }
  Net::LDAP.send(:define_method, :bind) { |_args = nil| true }
end

def restore_net_ldap
  @net_ldap_originals.each { |name, method| Net::LDAP.send(:define_method, name, method) }
end

# OmniAuth's default logger writes every phase to $stdout: a benchmark of
# the Rack phases swaps in one that writes nothing, and puts it back.
def silence_omniauth
  @omniauth_logger = OmniAuth.config.logger
  OmniAuth.config.logger = Logger.new(nil)
end

def restore_omniauth_logger
  OmniAuth.config.logger = @omniauth_logger
end

def ldap_options(**overrides)
  {host: "ldap.example.com", port: 389, base: BASE_DN, uid: "sAMAccountName", encryption: :plain}.merge(overrides)
end

# The OmniAuth middleware, in front of an app that answers 200.
def ldap_middleware(**options)
  OmniAuth::Strategies::LDAP.new(->(_env) { [200, {"content-type" => "text/plain"}, ["ok"]] }, ldap_options(**options))
end

# A fixed token, 32 bytes as Rack::Protection requires (not a secret).
CSRF_TOKEN = "ZHVlbGR1ZWxkdWVsZHVlbGR1ZWxkdWVsZHVlbGR1ZWw="

# A Rack env for a POST, with a form body and a session that holds the
# CSRF token OmniAuth checks in the request phase.
def post_env(path, params = {}, extra = {})
  body = URI.encode_www_form({authenticity_token: CSRF_TOKEN}.merge(params))
  {
    "REQUEST_METHOD" => "POST",
    "SCRIPT_NAME" => "",
    "PATH_INFO" => path,
    "QUERY_STRING" => "",
    "SERVER_NAME" => "app.example.com",
    "SERVER_PORT" => "443",
    "HTTPS" => "on",
    "rack.url_scheme" => "https",
    "CONTENT_TYPE" => "application/x-www-form-urlencoded",
    "CONTENT_LENGTH" => body.bytesize.to_s,
    "rack.input" => StringIO.new(body),
    "rack.session" => {csrf: CSRF_TOKEN}
  }.merge(extra)
end
