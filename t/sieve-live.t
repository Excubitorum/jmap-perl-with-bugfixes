#!/usr/bin/perl
# JMAP Sieve (RFC 9661) end to end against a real ManageSieve server: the
# SieveScript methods, the mirror, JMAP::Sync::Common's connection (STARTTLS,
# certificate checks, PLAIN) and JMAP::Sync::ManageSieve.  It deletes every
# script of the user it logs in as.  With Dovecot (as mailcow runs it):
#
#   docker run -d --name dovecot -p 4190:4190 dovecot/dovecot:2.3.21
#   SIEVE_HOST=localhost SIEVE_USER=ken SIEVE_PASS=pass prove -l t/sieve-live.t
#
# The image's certificate is self-signed: the test expects a verified
# connection to fail, and runs with the check off (IGNORE_INVALID_CERT).
use strict;
use warnings;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use JSON ();
use lib '.';

plan skip_all => 'set SIEVE_HOST (and SIEVE_USER, SIEVE_PASS, SIEVE_PORT) to run' unless $ENV{SIEVE_HOST};
$ENV{JMAP_SIEVE_PORT} = $ENV{SIEVE_PORT} if $ENV{SIEVE_PORT};
$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;
require JMAP::API;

sub account {
  my ($id, %iserver) = @_;
  my $db = JMAP::ImapDB->new($id);
  $db->begin();
  $db->dinsert('iserver', { username => $ENV{SIEVE_USER} // 'ken', password => $ENV{SIEVE_PASS} // 'pass',
                            imapHost => $ENV{SIEVE_HOST}, imapPort => 993, imapSSL => 2, %iserver });
  $db->commit();
  return $db;
}

# --- the connection ---
{
  local $ENV{IGNORE_INVALID_CERT} = 0;
  my $db = account('verify');
  ok(!eval { $db->sieve_cmd('listscripts'); 1 }, 'a certificate that does not verify: no login');
  like($@, qr/TLS handshake failed/, '... the handshake fails') or diag $@;
  my $plain = account('plain', imapPort => 143, imapSSL => 1);
  ok(eval { $plain->sieve_cmd('listscripts'); 1 }, 'an account on unencrypted IMAP: TLS, unverified') or diag $@;
}
$ENV{IGNORE_INVALID_CERT} = 1;
my $wrong = account('wrong', password => 'not the password');
$wrong->{backend} = undef;
SKIP: {
  # Dovecot's image takes any password (passdb static); a real server would not
  skip 'the server takes any password', 2 if eval { $wrong->sieve_cmd('listscripts'); 1 };
  like($@, qr/login failed/, 'a wrong password: login failed');
  pass('... and the error says so');
}

my $db = account('live');
my $api = JMAP::API->new($db);

# start from nothing
$db->sieve_cmd('setactive', '');
$db->sieve_cmd('deletescript', $_->{name}) for @{ $db->sieve_cmd('listscripts') };
is_deeply($db->sieve_cmd('listscripts'), [], 'the user has no scripts');

my @USING = ('urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:sieve');
sub call {
  my ($method, $args) = @_;
  my $r = $api->handle_request({ using => \@USING, methodCalls => [[$method, { accountId => 'live', %$args }, 't']] });
  return (grep { $_->[2] eq 't' } @{ $r->{methodResponses} })[0];
}
sub upload { return $db->put_file('live', 'application/sieve', $_[0])->{blobId} }

my $r = call('SieveScript/get', { ids => undef });
is($r->[0], 'SieveScript/get', 'SieveScript/get: the account has Sieve') or diag explain $r;
is_deeply($r->[1]{list}, [], '... and no scripts');
my $f = $db->sieve_features();
like($f->{implementation}, qr/\S/, "the implementation: $f->{implementation}");
ok((grep { $_ eq 'fileinto' } @{ $f->{extensions} }), 'the server\'s extensions are known');
my $cap = JMAP::Sieve::account_capability($f);
ok(!(grep { $_ eq 'mailboxid' } @{ $cap->{sieveExtensions} }), 'mailboxid is not offered');

# Bulwark's filters, created and activated in one call
my $script = qq{require ["fileinto", "imap4flags"];\r\n\r\n# Bulwark: Newsletter\r\nif header :contains "subject" "Newsletter" {\r\n  addflag "\\\\Seen";\r\n  fileinto "INBOX/Newsletter";\r\n  stop;\r\n}\r\n};
$r = call('SieveScript/set', { create => { s => { name => 'filters', blobId => upload($script) } },
                               onSuccessActivateScript => '#s' });
my $id = $r->[1]{created}{s}{id};
ok($id, 'created') or diag explain $r;
is_deeply($r->[1]{created}{s}{isActive}, JSON::true, '... and active');
is_deeply($db->sieve_cmd('listscripts'), [ { name => 'filters', active => 1 } ], 'the server has it, active');
is($db->sieve_cmd('getscript', 'filters'), $script, '... with the content, byte for byte');

$r = call('SieveScript/get', { ids => [$id] });
my ($type, $content) = $db->get_blob($r->[1]{list}[0]{blobId});
is($content, $script, 'the blobId downloads it');

# what the server refuses
$r = call('SieveScript/validate', { blobId => upload("require \"fileinto\";\r\nfileint \"x\";\r\n") });
is($r->[1]{error}{type}, 'invalidSieve', 'validate: a typo is invalidSieve');
like($r->[1]{error}{description} // '', qr/line 2/i, "... at its line: " . ($r->[1]{error}{description} // ''));
$r = call('SieveScript/validate', { blobId => upload($script) });
is($r->[1]{error}, undef, 'validate: a good script');
$r = call('SieveScript/validate', { blobId => upload("require \"no-such-extension\";\r\nkeep;\r\n") });
is($r->[1]{error}{type}, 'invalidSieve', 'an extension the server does not have is invalidSieve');

$r = call('SieveScript/set', { update => { $id => { blobId => upload("if true { fileint \"x\"; }\r\n") } } });
is($r->[1]{notUpdated}{$id}{type}, 'invalidSieve', 'update with a bad script: invalidSieve');
is($db->sieve_cmd('getscript', 'filters'), $script, '... and the server still has the old one');

my $script2 = $script =~ s/Newsletter"/Werbung"/r;
$r = call('SieveScript/set', { update => { $id => { blobId => upload($script2), name => 'Bulwark' } } });
ok(exists $r->[1]{updated}{$id}, 'update content and name') or diag explain $r;
is_deeply($db->sieve_cmd('listscripts'), [ { name => 'Bulwark', active => 1 } ], '... renamed, still active');
is($db->sieve_cmd('getscript', 'Bulwark'), $script2, '... the new content');

# a non-ASCII name, and a sync that finds what another client did
$r = call('SieveScript/set', { create => { u => { name => 'Müll', blobId => upload("discard;\r\n") } } });
ok($r->[1]{created}{u}, 'a non-ASCII name') or diag explain $r;
ok((grep { $_->{name} eq "M\xc3\xbcll" } @{ $db->sieve_cmd('listscripts') }), '... stored as UTF-8');
$db->sieve_cmd('putscript', 'other client', "keep;\r\n");
$db->sieve_cmd('setactive', 'other client');
$db->begin(); $db->dupdate('iserver', { lastsievesync => 0 }); $db->commit();
$r = call('SieveScript/get', { ids => undef });
my %by = map { $_->{name} => $_ } @{ $r->[1]{list} };
is_deeply([ sort keys %by ], [ 'Bulwark', 'Müll', 'other client' ], 'the sync finds the other client\'s script, names as characters');
ok($by{'other client'}{isActive} && !$by{Bulwark}{isActive}, '... and that it is the active one now');
is($by{Bulwark}{id}, $id, '... ids stay');

# destroy: not while active
$r = call('SieveScript/set', { destroy => [ $by{'other client'}{id} ] });
is($r->[1]{notDestroyed}{ $by{'other client'}{id} }{type}, 'sieveIsActive', 'the active script cannot be destroyed');
$r = call('SieveScript/set', { onSuccessDeactivateScript => JSON::true });
is_deeply($r->[1]{updated}, { $by{'other client'}{id} => { isActive => JSON::false } }, 'deactivated');
$r = call('SieveScript/set', { destroy => [ map { $_->{id} } values %by ] });
is(scalar @{ $r->[1]{destroyed} || [] }, 3, 'then all three destroyed') or diag explain $r;
is_deeply($db->sieve_cmd('listscripts'), [], 'the server has none left');

done_testing;
