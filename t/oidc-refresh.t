#!/usr/bin/perl
# The proxy's OpenID provider issues a refresh token with every code
# exchange and takes grant_type=refresh_token (RFC 6749 S6).  Bulwark's
# webmail brings an OAuth account back after a reload only by refreshing it,
# and the proxy gave it none: its account was gone at every reload ("Failed
# to restore account ... token may be expired").
#
# Runs the server itself on a data directory whose accounts.sqlite3 is at
# schema 4, so the migration to 5 runs too; the account signs in with its
# session cookie, so no mail server is needed.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use HTTP::Tiny;
use JSON::XS qw(encode_json decode_json);
use DBI;
use IO::Socket::INET;
use Digest::SHA qw(sha256);
use MIME::Base64 qw(encode_base64url decode_base64url);
use URI;
use Cwd qw(getcwd);

my $dir = tempdir(CLEANUP => 1);
my $aid = 'acct1';
my $email = 'user@example.org';
my $cookie_token = 'c' x 64;
my $redirect = 'https://webmail.example/de/auth/callback';

sub accounts_dbh {
  my $dbh = DBI->connect("dbi:SQLite:dbname=$dir/accounts.sqlite3", '', '', { RaiseError => 1, AutoCommit => 1 });
  $dbh->sqlite_busy_timeout(5000);
  return $dbh;
}

# accounts.sqlite3 as schema 4 left it, with one account and its web session
{
  my $dbh = accounts_dbh();
  $dbh->do("CREATE TABLE accounts (email TEXT PRIMARY KEY, accountid TEXT, type TEXT, poolid TEXT, needs_backfill INTEGER NOT NULL DEFAULT 1, cred_fingerprint TEXT, nextsend INTEGER)");
  $dbh->do("CREATE TABLE tokens (token TEXT PRIMARY KEY, accountid TEXT NOT NULL, last_used INTEGER, last_ip TEXT)");
  $dbh->do("CREATE TABLE push_subscriptions (id TEXT PRIMARY KEY, accountid TEXT NOT NULL, credential TEXT, deviceClientId TEXT NOT NULL, url TEXT NOT NULL, types TEXT, expires INTEGER NOT NULL, verificationCode TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)");
  $dbh->do("PRAGMA user_version = 4");
  $dbh->do("INSERT INTO accounts (email, accountid, type, poolid, needs_backfill) VALUES (?, ?, 'imap', ?, 0)", {}, $email, $aid, $aid);
  $dbh->do("INSERT INTO tokens (token, accountid, last_used, last_ip) VALUES (?, ?, ?, '127.0.0.1')", {}, $cookie_token, $aid, time());
  $dbh->disconnect;
}

sub free_port {
  my $s = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp') or die "no port: $!";
  my $p = $s->sockport;
  close $s;
  return $p;
}
my ($port, $mport) = (free_port(), free_port());
my $base = "http://127.0.0.1:$port";

my $pid = fork // die "fork: $!";
if (!$pid) {
  $ENV{JMAP_HOME}         = getcwd();
  $ENV{JMAP_DATADIR}      = $dir;
  $ENV{JMAP_PORT}         = $port;
  $ENV{JMAP_MGMT_PORT}    = $mport;
  $ENV{JMAP_MGMT_HOST}    = '127.0.0.1';
  $ENV{BASEURL}           = $base;
  $ENV{JMAP_MGMT_TOKEN}   = 'm' x 32;
  $ENV{JMAP_SECRET_KEY}   = 'ab' x 32;   # the proxy starts only with a credential key
  $ENV{JMAP_OIDC_CLIENTS} = encode_json({ 'bulwark-webmail' => [$redirect], 'other-client' => ['https://other.example/cb'] });
  open STDOUT, '>', "$dir/proxy.out";
  open STDERR, '>', "$dir/proxy.log";
  exec $^X, (map { "-I$_" } grep { !ref } @INC), 'bin/jmap-proxy.pl';
  die "exec: $!";
}
END {
  if ($pid) {
    kill 'TERM', $pid;
    waitpid $pid, 0;
    if (!Test::More->builder->is_passing && open my $log, '<', "$dir/proxy.log") {
      diag "proxy log:\n" . join '', <$log>;
    }
  }
}

my $http = HTTP::Tiny->new(max_redirect => 0, timeout => 15);
my $up;
for (1 .. 100) {
  $up = $http->get("http://127.0.0.1:$mport/healthz")->{success} and last;
  select undef, undef, undef, 0.2;
}
ok($up, 'the proxy started') or BAIL_OUT('no proxy');

sub token_call {
  my (%form) = @_;
  my $r = $http->post_form("$base/oauth/token", \%form);
  my $data = eval { decode_json($r->{content}) } // {};
  return ($r, $data);
}
sub jwt_payload { my ($jwt) = @_; return decode_json(decode_base64url((split /\./, $jwt)[1])) }
sub userinfo {
  my ($token) = @_;
  return $http->get("$base/oauth/userinfo", { headers => { Authorization => "Bearer $token" } });
}

# Discovery says what the token endpoint now does
my $disc = decode_json($http->get("$base/.well-known/openid-configuration")->{content});
ok((grep { $_ eq 'refresh_token' } @{ $disc->{grant_types_supported} }), 'discovery: refresh_token grant');
ok((grep { $_ eq 'offline_access' } @{ $disc->{scopes_supported} }), 'discovery: offline_access scope');

# The schema moved to 5 when __accounts__ started
is(accounts_dbh()->selectrow_array('PRAGMA user_version'), 5, 'accounts.sqlite3 migrated to schema 5');

# Sign in: the session cookie gets a code at once
my $verifier = 'v' x 50;
my $challenge = encode_base64url(sha256($verifier));
my $auth_url = URI->new("$base/oauth/authorize");
$auth_url->query_form(response_type => 'code', client_id => 'bulwark-webmail', redirect_uri => $redirect,
  state => 's1', scope => 'openid email profile offline_access', code_challenge => $challenge,
  code_challenge_method => 'S256', nonce => 'n1');
my $auth = $http->get("$auth_url", { headers => { Cookie => "jmap_proxy=$cookie_token" } });
is($auth->{status}, 302, 'authorize: the signed-in session gets a code');
my $code = { URI->new($auth->{headers}{location} // '')->query_form }->{code};
ok($code, 'authorize: a code in the redirect');

# The code exchange answers a refresh token too; a client_secret sent along
# (Bulwark sends its global one) is not read
my ($r, $t) = token_call(grant_type => 'authorization_code', code => $code, redirect_uri => $redirect,
  client_id => 'bulwark-webmail', code_verifier => $verifier, client_secret => 'not-ours');
is($r->{status}, 200, 'code exchange: 200');
ok($t->{access_token} && $t->{refresh_token}, 'code exchange: an access token and a refresh token');
isnt($t->{refresh_token}, $t->{access_token}, 'code exchange: two different tokens');
is($t->{token_type}, 'Bearer', 'code exchange: token_type Bearer');
like($r->{headers}{'cache-control'} // '', qr/no-store/, 'code exchange: Cache-Control: no-store');
is(jwt_payload($t->{id_token})->{nonce}, 'n1', 'code exchange: the id_token carries the nonce');
my ($access, $refresh) = @$t{qw(access_token refresh_token)};

is(userinfo($access)->{status}, 200, 'the access token works');
is(userinfo($refresh)->{status}, 401, 'the refresh token is no access token');
{
  my $dbh = accounts_dbh();
  my ($n) = $dbh->selectrow_array('SELECT COUNT(*) FROM refresh_tokens WHERE accountid = ?', {}, $aid);
  is($n, 1, 'one refresh token stored');
  my ($clear) = $dbh->selectrow_array('SELECT COUNT(*) FROM refresh_tokens WHERE hash = ? OR access_token = ?', {}, $refresh, $refresh);
  is($clear, 0, 'the refresh token is not stored in clear');
}

# A refresh hands out the same access token and the same refresh token
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'bulwark-webmail',
  client_secret => 'not-ours');
is($r->{status}, 200, 'refresh: 200');
is($t->{access_token}, $access, 'refresh: the access token it was issued with, while that lives');
is($t->{refresh_token}, $refresh, 'refresh: the refresh token again (no rotation)');
my $claims = jwt_payload($t->{id_token});
is_deeply([@$claims{qw(iss sub aud email)}], [$base, $aid, 'bulwark-webmail', $email], 'refresh: the id_token names the same account');
ok(!exists $claims->{nonce}, 'refresh: the id_token has no nonce');

# What a refresh refuses
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh);
is_deeply([$r->{status}, $t->{error}], [400, 'invalid_request'], 'refresh: client_id is required');
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'nobody');
is_deeply([$r->{status}, $t->{error}], [400, 'invalid_client'], 'refresh: an unknown client');
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'other-client');
is_deeply([$r->{status}, $t->{error}], [400, 'invalid_grant'], 'refresh: only the client it was issued to');
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => 'f' x 64, client_id => 'bulwark-webmail');
is_deeply([$r->{status}, $t->{error}], [400, 'invalid_grant'], 'refresh: an unknown refresh token');
($r, $t) = token_call(grant_type => 'password', username => $email, password => 'x', client_id => 'bulwark-webmail');
is_deeply([$r->{status}, $t->{error}], [400, 'unsupported_grant_type'], 'an unknown grant_type');

# Its access token idled out (JMAP_TOKEN_IDLE_DAYS): the refresh makes a new one
my $long_ago = time() - 91 * 86400;
accounts_dbh()->do('UPDATE tokens SET last_used = ? WHERE token = ?', {}, $long_ago, $access);
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'bulwark-webmail');
is($r->{status}, 200, 'refresh after the access token idled out: 200');
isnt($t->{access_token}, $access, 'refresh after the access token idled out: a new access token');
is(userinfo($t->{access_token})->{status}, 200, 'the new access token works');
is(accounts_dbh()->selectrow_array('SELECT COUNT(*) FROM tokens WHERE token = ?', {}, $access), 0,
   'the idled-out access token is gone');
$access = $t->{access_token};

# Both unused that long: the refresh token is gone too
{
  my $dbh = accounts_dbh();
  $dbh->do('UPDATE tokens SET last_used = ? WHERE token = ?', {}, $long_ago, $access);
  $dbh->do('UPDATE refresh_tokens SET last_used = ? WHERE accountid = ?', {}, $long_ago, $aid);
}
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh, client_id => 'bulwark-webmail');
is_deeply([$r->{status}, $t->{error}], [400, 'invalid_grant'], 'refresh token and access token both idle: refused');
is(accounts_dbh()->selectrow_array('SELECT COUNT(*) FROM refresh_tokens WHERE accountid = ?', {}, $aid), 0,
   'the idle refresh token is deleted');

# Revoking the other sessions revokes their refresh tokens: a revoked
# session must not come back by refreshing
$auth = $http->get("$auth_url", { headers => { Cookie => "jmap_proxy=$cookie_token" } });
$code = { URI->new($auth->{headers}{location} // '')->query_form }->{code};
($r, $t) = token_call(grant_type => 'authorization_code', code => $code, redirect_uri => $redirect,
  client_id => 'bulwark-webmail', code_verifier => $verifier);
is($r->{status}, 200, 'a second sign-in');
my $refresh2 = $t->{refresh_token};
my $del = $http->request('POST', "$base/accounts/tokens/delete-others",
  { headers => { Cookie => "jmap_proxy=$cookie_token", 'Content-Type' => 'application/x-www-form-urlencoded' }, content => '' });
is($del->{status}, 301, 'revoke the other sessions');
($r, $t) = token_call(grant_type => 'refresh_token', refresh_token => $refresh2, client_id => 'bulwark-webmail');
is_deeply([$r->{status}, $t->{error}], [400, 'invalid_grant'], 'a revoked session cannot refresh');
is(accounts_dbh()->selectrow_array('SELECT COUNT(*) FROM tokens WHERE token = ?', {}, $cookie_token), 1,
   'the session that revoked the others stays');

done_testing();
