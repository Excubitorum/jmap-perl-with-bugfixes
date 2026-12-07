#!/usr/bin/perl
# JMAP::Sieve: the pure part of JMAP Sieve (RFC 9661) over ManageSieve.
use strict;
use warnings;
use utf8;
use Test::More;
use JSON ();
use lib '.';

use JMAP::Sieve;

# --- the capabilities, from what the ManageSieve server says ---
my $f = JMAP::Sieve::features_from_capabilities({
  IMPLEMENTATION => 'Dovecot Pigeonhole',
  SIEVE          => 'fileinto reject envelope encoded-character vacation subaddress comparator-i;ascii-numeric relational regex imap4flags copy include body variables enotify environment mailbox date index ihave duplicate mime foreverypart extracttext mailboxid',
  NOTIFY         => 'mailto',
  MAXREDIRECTS   => '4',
  SASL           => 'PLAIN',
  VERSION        => '1.0',
});
is($f->{implementation}, 'Dovecot Pigeonhole', 'implementation');
ok((grep { $_ eq 'comparator-i;ascii-numeric' } @{ $f->{extensions} }), 'extensions, split on spaces');
is($f->{maxRedirects}, 4, 'MAXREDIRECTS as a number');
is_deeply($f->{notify}, ['mailto'], 'NOTIFY');

my $round = JMAP::Sieve::decode_features(JMAP::Sieve::encode_features($f));
is_deeply($round, $f, 'kept and read back');
is(JMAP::Sieve::decode_features(undef), undef, 'nothing kept: no features');
is(JMAP::Sieve::decode_features('not json'), undef, 'a broken value: no features');
is(JMAP::Sieve::decode_features('{"x":1}'), undef, 'no extensions list: no features');

my $acct = JMAP::Sieve::account_capability($f);
is($acct->{maxSizeScriptName}, 512, 'maxSizeScriptName is at least 512 (S1.2.1)');
ok(exists $acct->{maxSizeScript} && !defined $acct->{maxSizeScript}, 'maxSizeScript: null, ManageSieve does not say');
ok(exists $acct->{maxNumberScripts} && !defined $acct->{maxNumberScripts}, 'maxNumberScripts: null');
is($acct->{maxNumberRedirects}, 4, 'maxNumberRedirects');
ok(!(grep { $_ eq 'mailboxid' } @{ $acct->{sieveExtensions} }), 'mailboxid is not offered: proxy Mailbox ids are not MAILBOXIDs');
ok((grep { $_ eq 'fileinto' } @{ $acct->{sieveExtensions} }), '... the rest is');
is_deeply($acct->{notificationMethods}, ['mailto'], 'notificationMethods with enotify');
ok(exists $acct->{externalLists} && !defined $acct->{externalLists}, 'externalLists: null without extlists');
is_deeply(JMAP::Sieve::session_capability($f), { implementation => 'Dovecot Pigeonhole' }, 'session capability');

my $bare = JMAP::Sieve::features_from_capabilities({ SIEVE => 'fileinto extlists', NOTIFY => 'mailto' });
is($bare->{implementation}, 'ManageSieve', 'no IMPLEMENTATION: a name all the same (it MUST be there)');
is($bare->{maxRedirects}, undef, 'no MAXREDIRECTS: null');
my $bacct = JMAP::Sieve::account_capability($bare);
is($bacct->{notificationMethods}, undef, 'notificationMethods null without enotify, whatever NOTIFY says');
is_deeply($bacct->{externalLists}, [], 'externalLists [] with extlists');
is(JMAP::Sieve::features_from_capabilities({ MAXREDIRECTS => 'lots' })->{maxRedirects}, undef, 'a MAXREDIRECTS that is not a number: null');

# --- names (S2.1) ---
is(JMAP::Sieve::name_problem('filters'), undef, 'a name');
is(JMAP::Sieve::name_problem('Müll / Spam'), undef, 'non-ASCII and "/" (the server decides about "/")');
like(JMAP::Sieve::name_problem(''), qr/empty/, 'empty');
like(JMAP::Sieve::name_problem(undef), qr/string/, 'null');
like(JMAP::Sieve::name_problem(['x']), qr/string/, 'not a string');
like(JMAP::Sieve::name_problem("a\tb"), qr/control/, 'U+0009');
like(JMAP::Sieve::name_problem("a\x{7f}"), qr/control/, 'U+007F');
like(JMAP::Sieve::name_problem("a\x{85}"), qr/control/, 'U+0085');
like(JMAP::Sieve::name_problem("a\x{2028}"), qr/separator/, 'U+2028');
like(JMAP::Sieve::name_problem("a\x{2029}"), qr/separator/, 'U+2029');
is(JMAP::Sieve::name_problem('x' x 512), undef, '512 octets');
like(JMAP::Sieve::name_problem('x' x 513), qr/512 octets/, '513 octets');
like(JMAP::Sieve::name_problem('ü' x 257), qr/512 octets/, 'counted in UTF-8 octets, not characters');

# --- content (S2.2) ---
is(JMAP::Sieve::content_problem("keep;\r\n"), undef, 'a script');
is(JMAP::Sieve::content_problem("# M\xc3\xbcll\r\nkeep;"), undef, 'UTF-8 octets');
like(JMAP::Sieve::content_problem(''), qr/empty/, 'empty');
like(JMAP::Sieve::content_problem("# M\xfcll\r\nkeep;"), qr/UTF-8/, 'Latin-1 is not UTF-8');

# --- ManageSieve refusals as SetErrors ---
my %cases = (
  'QUOTA/MAXSIZE'    => 'tooLarge',
  'QUOTA/MAXSCRIPTS' => 'overQuota',
  'QUOTA'            => 'overQuota',
  'ALREADYEXISTS'    => 'alreadyExists',
  'NONEXISTENT'      => 'notFound',
  'ACTIVE'           => 'sieveIsActive',
  'TRYLATER'         => 'serverUnavailable',
);
for my $code (sort keys %cases) {
  is(JMAP::Sieve::refusal_error({ ok => 0, code => $code }, 'script')->{type}, $cases{$code}, "$code is $cases{$code}");
}
my $e = JMAP::Sieve::refusal_error({ ok => 0, message => "line 3: error: unknown command 'fileint'." }, 'script');
is_deeply($e, { type => 'invalidSieve', description => "line 3: error: unknown command 'fileint'." },
  'a script refused without a code is invalidSieve, with the line (S2.4)');
is(JMAP::Sieve::refusal_error({ ok => 0, message => 'x' }, 'name')->{type}, 'forbidden', 'another refusal without a code: forbidden');
is(JMAP::Sieve::refusal_error({ ok => 0, message => "Gr\xc3\xb6\xc3\x9fe" }, 'script')->{description}, 'Größe',
  'the server text is UTF-8');

# --- query ---
my $t = JSON::true;
my $no = JSON::false;
ok(JMAP::Sieve::condition_matches({ name => 'Mail Cleanup', isActive => 1 }, { name => 'Clean' }), 'name contains');
ok(!JMAP::Sieve::condition_matches({ name => 'Mail Cleanup', isActive => 1 }, { name => 'clean' }), '... as it is written');
ok(JMAP::Sieve::condition_matches({ name => 'a', isActive => 1 }, { isActive => $t }), 'isActive true');
ok(!JMAP::Sieve::condition_matches({ name => 'a', isActive => 0 }, { isActive => $t }), 'isActive true, not active');
ok(JMAP::Sieve::condition_matches({ name => 'a', isActive => 0 }, { isActive => $no }), 'isActive false');
ok(JMAP::Sieve::condition_matches({ name => 'a', isActive => 0 }, {}), 'an empty condition matches');
is(JMAP::Sieve::condition_problem({ name => 'x', isActive => $t }), undef, 'good values');
like(JMAP::Sieve::condition_problem({ isActive => 1 }), qr/boolean/, 'isActive must be a boolean');
like(JMAP::Sieve::condition_problem({ name => undef }), qr/string/, 'name must be a string');

my $sorted = JMAP::Sieve::sort_scripts([
  { id => 'c', name => 'beta',  isActive => 0 },
  { id => 'a', name => 'Alpha', isActive => 1 },
  { id => 'b', name => 'alpha', isActive => 0 },
], [ { property => 'name' } ]);
is_deeply([ map { $_->{id} } @$sorted ], [qw(a b c)], 'by name, case-insensitively by default, ties by id');
$sorted = JMAP::Sieve::sort_scripts([
  { id => 'c', name => 'beta',  isActive => 0 },
  { id => 'a', name => 'Alpha', isActive => 1 },
  { id => 'b', name => 'alpha', isActive => 0 },
], [ { property => 'isActive', isAscending => $no }, { property => 'name', isAscending => $no } ]);
is_deeply([ map { $_->{id} } @$sorted ], [qw(a c b)], 'active first, then by name descending');

done_testing;
