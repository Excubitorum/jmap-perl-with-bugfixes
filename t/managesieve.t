#!/usr/bin/perl
# JMAP::Sync::ManageSieve against a scripted server (RFC 5804).  The fake
# socket hands the client one octet per read, so every reply is parsed from
# pieces, the way a slow server would send it.
use strict;
use warnings;
use utf8;
use Test::More;
use MIME::Base64 qw(decode_base64);
use Symbol ();
use lib '.';

use JMAP::Sync::ManageSieve;

package FakeSock {
  sub TIEHANDLE { my ($c) = @_; return bless { in => '', out => '' }, $c }
  sub READ {
    my ($s, undef, $len, $off) = @_;
    return 0 unless length $s->{in};
    my $byte = substr($s->{in}, 0, 1, '');
    $_[1] //= '';
    substr($_[1], $off // 0) = $byte;
    return 1;
  }
  sub WRITE { my ($s, $buf, $len, $off) = @_; $s->{out} .= substr($buf, $off // 0, $len); return $len }
  sub CLOSE { $_[0]{closed} = 1; 1 }
}

sub fake {
  my ($greeting) = @_;
  my $fh = Symbol::gensym();
  my $t = tie *$fh, 'FakeSock';
  $t->{in} = $greeting;
  return ($fh, $t);
}

my $GREETING = join '', map { "$_\r\n" }
  '"IMPLEMENTATION" "Dovecot Pigeonhole"',
  '"SIEVE" "fileinto reject envelope mailbox imap4flags vacation"',
  '"NOTIFY" "mailto"',
  '"SASL" ""',
  '"STARTTLS"',
  '"VERSION" "1.0"',
  'OK "Dovecot ready."';

my ($fh, $srv) = fake($GREETING);
my $ms = JMAP::Sync::ManageSieve->new(socket => $fh);
is($ms->capabilities->{IMPLEMENTATION}, 'Dovecot Pigeonhole', 'greeting: implementation');
is($ms->capabilities->{STARTTLS}, '', 'greeting: a capability without a value');
is($ms->capabilities->{SASL}, '', 'greeting: no SASL before TLS');

# no PLAIN offered: the password is never sent
ok(!eval { $ms->authenticate('ken', 'secret'); 1 }, 'no PLAIN, no login');
like($@, qr/offers no PLAIN/, '... says why');
is($srv->{out}, '', '... and sent nothing');

# STARTTLS: the capabilities that follow the handshake replace the first
$srv->{in} = "OK \"Begin TLS negotiation now.\"\r\n";
my $upgraded;
$ms->starttls(sub {
  $upgraded = 1;
  is($srv->{out}, "STARTTLS\r\n", 'STARTTLS sent');
  $srv->{in} = join '', map { "$_\r\n" } '"IMPLEMENTATION" "Dovecot Pigeonhole"',
    '"SIEVE" "fileinto vacation"', '"SASL" "PLAIN LOGIN"', '"VERSION" "1.0"', 'OK "TLS negotiation successful."';
  return $_[0];
});
ok($upgraded, 'the upgrade callback ran');
is($ms->capabilities->{SASL}, 'PLAIN LOGIN', 'capabilities after STARTTLS');
ok(!exists $ms->capabilities->{STARTTLS}, '... replaced, not merged');

# data the server sent before the handshake is refused (STARTTLS injection)
{
  my ($fh2, $srv2) = fake($GREETING);
  my $ms2 = JMAP::Sync::ManageSieve->new(socket => $fh2);
  $srv2->{in} = "OK\r\n\"SASL\" \"PLAIN\"\r\nOK\r\n";
  # one octet per read: the injected line is only in the buffer once read,
  # so make it arrive with the OK, as a real socket would
  no warnings 'redefine';
  local *FakeSock::READ = sub { my ($s, undef, $len, $off) = @_; my $all = $s->{in}; $s->{in} = ''; $_[1] //= ''; substr($_[1], $off // 0) = $all; length $all };
  ok(!eval { $ms2->starttls(sub { $_[0] }); 1 }, 'data before the TLS handshake: refused');
  like($@, qr/unexpected data/, '... says why');
}

# a failed handshake
{
  my ($fh2, $srv2) = fake($GREETING);
  my $ms2 = JMAP::Sync::ManageSieve->new(socket => $fh2);
  $srv2->{in} = "OK\r\n";
  ok(!eval { $ms2->starttls(sub { die "certificate verify failed\n" }); 1 }, 'handshake fails: dies');
  like($@, qr/TLS handshake failed: certificate verify failed/, '... with the reason');
  ok($ms2->is_closed, '... and the connection is not used again');
}

# AUTHENTICATE PLAIN with an initial response, then CAPABILITY
$srv->{out} = '';
$srv->{in} = "OK \"Logged in.\"\r\n" . join('', map { "$_\r\n" } '"IMPLEMENTATION" "Dovecot Pigeonhole"',
  '"SIEVE" "fileinto vacation mailboxid"', '"MAXREDIRECTS" "4"', '"SASL" "PLAIN"', 'OK');
ok($ms->authenticate('kén', 'pässword'), 'login');
my ($auth, $cap) = split /\r\n/, $srv->{out};
like($auth, qr/\AAUTHENTICATE "PLAIN" "([A-Za-z0-9+\/=]+)"\z/, 'AUTHENTICATE PLAIN with an initial response');
my ($b64) = $auth =~ /"([A-Za-z0-9+\/=]+)"\z/;
is(decode_base64($b64), "\0k\xc3\xa9n\0p\xc3\xa4ssword", '... of the UTF-8 octets');
is($cap, 'CAPABILITY', 'then the capabilities again');
is($ms->capabilities->{MAXREDIRECTS}, '4', '... and they are kept');

# a refused login
{
  my ($fh2, $srv2) = fake($GREETING =~ s/"SASL" ""/"SASL" "PLAIN"/r);
  my $ms2 = JMAP::Sync::ManageSieve->new(socket => $fh2);
  $srv2->{in} = "NO \"Authentication failed.\"\r\n";
  ok(!eval { $ms2->authenticate('ken', 'wrong'); 1 }, 'a refused login dies');
  like($@, qr/login failed: Authentication failed/, '... with the reason');
}

# LISTSCRIPTS: quoted names, a literal name, ACTIVE in any case
$srv->{out} = '';
$srv->{in} = qq{"summer_script"\r\n"vac\\"ation\\\\" ACTIVE\r\n{8}\r\nrob\r\nots\r\n"m\xc3\xbcll" active\r\nOK\r\n};
my $list = $ms->listscripts;
is($srv->{out}, "LISTSCRIPTS\r\n", 'LISTSCRIPTS');
is_deeply($list, [
  { name => 'summer_script', active => 0 },
  { name => 'vac"ation\\', active => 1 },
  { name => "rob\r\nots", active => 0 },
  { name => "m\xc3\xbcll", active => 1 },
], 'names, unescaped and as octets, and which is active');

# GETSCRIPT: the content is a literal, CRLFs and all
my $script = qq{require "fileinto";\r\nif header :contains "subject" "x" {\r\n  fileinto "INBOX/x";\r\n}\r\n};
$srv->{out} = '';
$srv->{in} = '{' . length($script) . "}\r\n$script\r\nOK \"Getscript completed.\"\r\n";
is($ms->getscript('a'), $script, 'GETSCRIPT: the content, as it is');
is($srv->{out}, qq{GETSCRIPT "a"\r\n}, '... asked for by a quoted name');

$srv->{in} = qq{NO (NONEXISTENT) "Script does not exist."\r\n};
is($ms->getscript('gone'), undef, 'GETSCRIPT of a script that is not there: undef');

# PUTSCRIPT: a name that needs escaping, the content as a literal
$srv->{out} = '';
$srv->{in} = "OK\r\n";
my $r = $ms->putscript(qq{a"b\\c}, "keep;\r\n");
ok($r->{ok}, 'PUTSCRIPT ok');
is($srv->{out}, qq{PUTSCRIPT "a\\"b\\\\c" {7+}\r\nkeep;\r\n\r\n}, '... a quoted name, a non-synchronizing literal');

# a character string is sent as its UTF-8 octets
$srv->{out} = '';
$srv->{in} = "OK\r\n";
$ms->setactive("Müll");
is($srv->{out}, qq{SETACTIVE "M\xc3\xbcll"\r\n}, 'a character string name goes out as UTF-8');

# a long name or one with a line break is a literal
$srv->{out} = '';
$srv->{in} = "OK\r\n";
$ms->deletescript('x' x 1025);
is($srv->{out}, 'DELETESCRIPT {1025+}' . "\r\n" . ('x' x 1025) . "\r\n", 'a name over 1024 octets: a literal');

# refusals come back with their response code
$srv->{in} = qq{NO (QUOTA/MAXSIZE) "Quota exceeded"\r\n};
$r = $ms->putscript('big', 'x' x 10);
is_deeply([ @$r{qw(ok status code message)} ], [0, 'NO', 'QUOTA/MAXSIZE', 'Quota exceeded'], 'NO with a response code');

$srv->{in} = qq{No (ACTIVE) "You may not delete an active script"\r\n};
$r = $ms->deletescript('a');
is_deeply([ @$r{qw(ok code)} ], [0, 'ACTIVE'], 'status and code in any case');

# the human-readable text may be a literal
$srv->{in} = "NO {30}\r\nline 2: error: unknown command\r\n";
$r = $ms->checkscript("bogus;\r\n");
is_deeply([ @$r{qw(ok message)} ], [0, 'line 2: error: unknown command'], 'a message sent as a literal');

$srv->{in} = qq{OK (WARNINGS) "line 8: server redirect action limit is 2"\r\n};
$r = $ms->checkscript("keep;\r\n");
is_deeply([ @$r{qw(ok code)} ], [1, 'WARNINGS'], 'OK with WARNINGS is ok');

# a response code with arguments
$srv->{in} = qq{NO (TAG "x1") "nope"\r\n};
$r = $ms->renamescript('a', 'b');
is_deeply($r->{codeargs}, ['x1'], 'response code arguments');

# HAVESPACE takes a number, not a string
$srv->{out} = '';
$srv->{in} = "OK\r\n";
$ms->havespace('a', 123);
is($srv->{out}, qq{HAVESPACE "a" 123\r\n}, 'HAVESPACE: the size as a number');
ok(!eval { $ms->havespace('a', '1 2'); 1 }, '... and nothing else');

# BYE: the server is going away; nothing more is sent
$srv->{in} = qq{BYE "Too many invalid commands."\r\n};
ok(!eval { $ms->listscripts; 1 }, 'BYE dies');
like($@, qr/closed the connection: Too many invalid commands/, '... with the reason');
ok($ms->is_closed, '... the connection is closed');
ok(!eval { $ms->listscripts; 1 }, 'and is not used again');
ok(!$ms->noop, 'NOOP on a closed connection: false');

# a reply that does not parse, or a connection that ends mid-reply
{
  my ($fh2, $srv2) = fake($GREETING);
  my $ms2 = JMAP::Sync::ManageSieve->new(socket => $fh2);
  $srv2->{in} = "OK (UNCLOSED\r\n";
  ok(!eval { $ms2->noop or die "false\n"; 1 }, 'unbalanced parentheses: NOOP fails');
  my ($fh3, $srv3) = fake($GREETING);
  my $ms3 = JMAP::Sync::ManageSieve->new(socket => $fh3);
  $srv3->{in} = qq{"half};
  ok(!eval { $ms3->listscripts; 1 }, 'connection lost mid-reply dies');
  like($@, qr/closed the connection/, '... saying so');
  my ($fh4, $srv4) = fake($GREETING);
  my $ms4 = JMAP::Sync::ManageSieve->new(socket => $fh4);
  $srv4->{in} = qq{{99999999999}\r\n};
  ok(!eval { $ms4->listscripts; 1 }, 'a huge literal is refused');
  like($@, qr/too large/, '... saying so');
  my ($fh5, $srv5) = fake($GREETING);
  my $ms5 = JMAP::Sync::ManageSieve->new(socket => $fh5);
  $srv5->{in} = qq{"a" {x}\r\nOK\r\n};
  ok(!eval { $ms5->listscripts; 1 }, 'garbage is refused');
  like($@, qr/cannot parse/, '... saying so');
}

# a server that refuses at once
{
  my ($fh2) = fake(qq{BYE "Too busy"\r\n});
  ok(!eval { JMAP::Sync::ManageSieve->new(socket => $fh2); 1 }, 'a refusing greeting dies');
  like($@, qr/refused the connection: Too busy/, '... with the reason');
}

# NOOP and LOGOUT
$srv->{in} = '';
{
  my ($fh2, $srv2) = fake($GREETING);
  my $ms2 = JMAP::Sync::ManageSieve->new(socket => $fh2);
  $srv2->{in} = "OK \"NOOP completed.\"\r\n";
  ok($ms2->noop, 'NOOP');
  $srv2->{out} = '';
  $srv2->{in} = "OK \"Logout completed.\"\r\n";
  $ms2->logout;
  is($srv2->{out}, "LOGOUT\r\n", 'LOGOUT');
  ok($ms2->is_closed && $srv2->{closed}, '... closes the socket');
}

done_testing;
