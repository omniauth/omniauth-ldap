# frozen_string_literal: true

require_relative "duel_helper"

# Whole requests through the OmniAuth middleware, as an app sees them.
# Each iteration gets a Rack env of its own, built untimed, as Rack
# consumes the body and OmniAuth writes to the session.

setup { silence_omniauth }
teardown { restore_omniauth_logger }

duel "request: render the login form" do |n|
  once { @app = ldap_middleware }
  envs = untimed { Array.new(n) { post_env("/auth/ldap") } }
  envs.each { |env| @app.call(env) }
end

duel "request: send posted credentials on" do |n|
  once { @app = ldap_middleware }
  envs = untimed { Array.new(n) { post_env("/auth/ldap", username: "alovelace", password: "secret") } }
  envs.each { |env| @app.call(env) }
end

duel "callback: reject a missing password" do |n|
  once { @app = ldap_middleware }
  envs = untimed { Array.new(n) { post_env("/auth/ldap/callback", username: "alovelace") } }
  envs.each { |env| @app.call(env) }
end

# The callbacks below talk to the directory: Net::LDAP's network methods
# answer from a fake while they run, and are put back after.

duel "callback: log in with a password",
  setup: -> { stub_net_ldap(entries: [typical_entry]) },
  teardown: -> { restore_net_ldap } do |n|
  once { @app = ldap_middleware }
  envs = untimed { Array.new(n) { post_env("/auth/ldap/callback", username: "alovelace", password: "secret") } }
  envs.each { |env| @app.call(env) }
end

duel "callback: log in by a trusted header",
  setup: -> { stub_net_ldap(entries: [typical_entry]) },
  teardown: -> { restore_net_ldap } do |n|
  once { @app = ldap_middleware(header_auth: true) }
  envs = untimed { Array.new(n) { post_env("/auth/ldap/callback", {}, "REMOTE_USER" => "alovelace") } }
  envs.each { |env| @app.call(env) }
end
