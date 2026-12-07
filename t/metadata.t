#!/usr/bin/perl
# JMAP::Metadata: the pure rules of draft-ietf-jmap-metadata-05 for Mailbox.
use strict;
use warnings;
use utf8;
use Test::More;
use JSON;
use lib '.';

use JMAP::Metadata;

my $NS = 'org.bulwarkmail.plugin.mail-cleanup';

# --- namespaces (S2.1)
is(JMAP::Metadata::namespace_kind($NS), 'vendor', 'a lowercase domain name is a vendor namespace');
is(JMAP::Metadata::namespace_kind('xn--bcher-kva.example'), 'vendor', 'an A-label is fine');
is(JMAP::Metadata::namespace_kind('exif'), 'registered', 'no dot: a registered name');
is(JMAP::Metadata::namespace_kind('my_name-2'), 'registered', 'underscore and hyphen in a registered name');
is(JMAP::Metadata::namespace_kind('Example.com'), undef, 'uppercase is no identifier');
is(JMAP::Metadata::namespace_kind('example..com'), undef, 'an empty label is no identifier');
is(JMAP::Metadata::namespace_kind('-a.com'), undef, 'a label starting with "-" is no identifier');
is(JMAP::Metadata::namespace_kind(''), undef, 'empty is no identifier');
ok(JMAP::Metadata::is_supported($NS), 'vendor namespaces are supported');
ok(!JMAP::Metadata::is_supported('exif'), 'no registered name is supported');

# --- the capability
my $cap = JMAP::Metadata::account_capability();
ok($cap->{dataTypes}{Mailbox}{supportsVendorNamespaces}, 'Mailbox takes vendor namespaces');
ok(!$cap->{dataTypes}{Mailbox}{supportsPrivate}, 'no private metadata');
is_deeply($cap->{dataTypes}{Mailbox}{namespaces}, [], 'no registered namespaces');

# --- /set updates (S3.2)
my $apply = sub { JMAP::Metadata::apply_update(@_) };

# Bulwark's accountData.set: one namespace replaced whole
my $rules = { v => 1, r => [{ s => 'news@example.com', f => 'inbox', t => 'archive', k => 'n' }] };
my ($new, $err) = $apply->({}, { "metadata/$NS" => $rules }, 1);
is_deeply($new, { $NS => $rules }, 'metadata/<ns> sets the namespace') or diag explain $err;

# other namespaces are left alone
my $stored = { 'org.bulwarkmail.tags' => { a => 1 }, $NS => { old => 1 } };
($new) = $apply->($stored, { "metadata/$NS" => $rules }, 1);
is_deeply($new, { 'org.bulwarkmail.tags' => { a => 1 }, $NS => $rules }, 'a patch of one namespace keeps the others');
is_deeply($stored->{$NS}, { old => 1 }, 'the stored value is not changed in place');

# null removes it
($new) = $apply->($stored, { "metadata/$NS" => undef }, 1);
is_deeply($new, { 'org.bulwarkmail.tags' => { a => 1 } }, 'null removes the namespace');

# a member below a namespace
($new, $err) = $apply->($stored, { 'metadata/org.bulwarkmail.tags/work~1clients' => { color => 'red' } }, 1);
is_deeply($new->{'org.bulwarkmail.tags'}, { a => 1, 'work/clients' => { color => 'red' } }, '~1 in a member name is "/"') or diag explain $err;
($new) = $apply->($stored, { 'metadata/org.bulwarkmail.tags/a' => undef }, 1);
is_deeply($new->{'org.bulwarkmail.tags'}, {}, 'a member set to null is removed');

# the parent must exist
(undef, $err) = $apply->({}, { "metadata/$NS/x" => 1 }, 1);
is($err->{type}, 'invalidPatch', 'a member of a namespace that does not exist: invalidPatch');
(undef, $err) = $apply->({ $NS => { list => [1, 2] } }, { "metadata/$NS/list/0" => 3 }, 1);
is($err->{type}, 'invalidPatch', 'a path through an array: invalidPatch');
(undef, $err) = $apply->({ $NS => { b => { '@type' => 'Binary', base64 => 'AAAA' } } }, { "metadata/$NS/b/base64" => 'BBBB' }, 1);
is($err->{type}, 'invalidPatch', 'a path into a Binary value: invalidPatch');

# static patch errors come first
(undef, $err) = $apply->({}, { "metadata/$NS" => {}, "metadata/$NS/x" => 1 }, 1);
is($err->{type}, 'invalidPatch', 'one path the prefix of another: invalidPatch');
(undef, $err) = $apply->({}, { metadata => {}, "metadata/$NS" => {} }, 1);
is($err->{type}, 'invalidPatch', 'the whole value and a patch together: invalidPatch');
(undef, $err) = $apply->({ $NS => {} }, { "metadata/$NS/a~2b" => 1 }, 1);
is($err->{type}, 'invalidPatch', 'a "~" that is no escape: invalidPatch');

# invalidProperties
(undef, $err) = $apply->({}, { "metadata/$NS" => {} }, 0);
is($err->{type}, 'invalidProperties', 'without the capability in using: invalidProperties');
(undef, $err) = $apply->({}, { 'privateMetadata/example.com' => {} }, 1);
is($err->{type}, 'invalidProperties', 'privateMetadata: invalidProperties');
(undef, $err) = $apply->({}, { 'metadata/exif' => {} }, 1);
is($err->{type}, 'invalidProperties', 'a registered name that is not listed: invalidProperties');
is_deeply($err->{properties}, ['metadata/exif'], '... naming the path');
(undef, $err) = $apply->({}, { 'metadata/Example.com' => {} }, 1);
is($err->{type}, 'invalidProperties', 'an uppercase namespace: invalidProperties');
(undef, $err) = $apply->({}, { "metadata/$NS" => 'text' }, 1);
is($err->{type}, 'invalidProperties', 'a namespace value that is not an object: invalidProperties');
(undef, $err) = $apply->({}, { "metadata/$NS" => { b => { '@type' => 'Binary', base64 => 'AAA' } } }, 1);
is($err->{type}, 'invalidProperties', 'unpadded base64 in a Binary value: invalidProperties');
(undef, $err) = $apply->({}, { "metadata/$NS" => { b => { '@type' => 'Binary', base64 => 'AAAA', x => 1 } } }, 1);
is($err->{type}, 'invalidProperties', 'a Binary value with another member: invalidProperties');
($new, $err) = $apply->({}, { "metadata/$NS" => { b => { '@type' => 'Binary', base64 => 'AAAA' } } }, 1);
ok($new, 'a good Binary value is taken') or diag explain $err;

# the whole value
($new) = $apply->($stored, { metadata => { $NS => { x => 1 } } }, 1);
is_deeply($new, { $NS => { x => 1 } }, 'a whole value replaces everything');
($new) = $apply->($stored, { metadata => undef }, 1);
is_deeply($new, {}, 'in an update, null is {}');

# data under a namespace that is no longer supported (S2.1.2)
my $legacy = { exif => { a => 1 }, $NS => {} };
(undef, $err) = $apply->($legacy, { 'metadata/exif/a' => 2 }, 1);
is($err->{type}, 'invalidProperties', 'an unsupported namespace cannot be extended');
($new) = $apply->($legacy, { 'metadata/exif' => undef }, 1);
is_deeply($new, { $NS => {} }, '... but can be removed');
($new, $err) = $apply->($legacy, { metadata => { exif => { a => 1 }, 'b.example' => {} } }, 1);
is_deeply($new, { exif => { a => 1 }, 'b.example' => {} }, '... and kept unchanged by a whole value') or diag explain $err;
(undef, $err) = $apply->($legacy, { metadata => { exif => { a => 2 } } }, 1);
is($err->{type}, 'invalidProperties', '... but not changed by one');

# --- creates
($new) = JMAP::Metadata::create_value({ $NS => { a => 1 } }, 1);
is_deeply($new, { $NS => { a => 1 } }, 'a create takes a whole object');
(undef, $err) = JMAP::Metadata::create_value(undef, 1);
is($err->{type}, 'invalidProperties', 'a create with null: invalidProperties');
(undef, $err) = JMAP::Metadata::create_value({}, 0);
is($err->{type}, 'invalidProperties', 'a create without the capability: invalidProperties');

# --- /get (S3.1)
my $sel = sub { [JMAP::Metadata::get_selection(@_)] };
is_deeply($sel->(undef, 1), [undef, 'all'], 'no properties, capability used: all of it');
is_deeply($sel->(undef, 0), [undef, undef], 'no properties, capability not used: not a default property');
is_deeply($sel->([qw(id metadata)], 0), [undef, 'all'], 'asked for by name: all of it, capability or not');
is_deeply($sel->(["metadata/$NS", 'metadata/b.example'], 1), [undef, { $NS => 1, 'b.example' => 1 }], 'subselectors combine');
is_deeply($sel->(['metadata', "metadata/$NS"], 1), [undef, 'all'], 'the root wins over a subselector');
is_deeply($sel->(['privateMetadata'], 1), [undef, undef], 'privateMetadata: nothing');
ok(($sel->(['metadata/'], 1))->[0], 'an empty namespace: invalidArguments');
ok(($sel->(["metadata/$NS/x"], 1))->[0], 'a path below a namespace: invalidArguments');
ok(JMAP::Metadata::is_get_property("metadata/$NS"), 'subselectors are /get properties');
ok(JMAP::Metadata::is_get_property('privateMetadata'), 'so is privateMetadata');
ok(!JMAP::Metadata::is_get_property('metadatafoo'), 'but not other names');
is_deeply(JMAP::Metadata::select_value($stored, { $NS => 1, 'none.example' => 1 }), { $NS => { old => 1 } },
          'a namespace with no data is left out');
is_deeply(JMAP::Metadata::select_value(undef, 'all'), {}, 'no metadata: {}');

# --- storage
is(JMAP::Metadata::encode({}), undef, 'no metadata is stored as NULL');
is_deeply(JMAP::Metadata::decode(JMAP::Metadata::encode($stored)), $stored, 'encode and decode');
is_deeply(JMAP::Metadata::decode('garbage'), {}, 'garbage decodes to {}');

# --- /query (S3.6)
my $m = { $NS => { name => 'Ünïcode Name', list => [1] }, 'empty.example' => {} };
my $match = sub { JMAP::Metadata::condition_matches($m, $_[0]) };
ok($match->({ metadataExists => $NS }), 'metadataExists: a namespace with data');
ok(!$match->({ metadataExists => 'empty.example' }), 'metadataExists: a namespace holding {} does not match');
ok($match->({ metadataExists => "$NS/name" }), 'metadataExists: a member');
ok(!$match->({ metadataExists => "$NS/list/0" }), 'metadataExists: nothing inside an array');
ok(!$match->({ metadataExists => 'NOT A NAMESPACE' }), 'metadataExists: no identifier, no match');
ok($match->({ metadataTextContains => { path => "$NS/name", value => 'ünïCODE' } }), 'metadataTextContains folds case');
ok(!$match->({ metadataTextContains => { path => "$NS/list", value => '1' } }), 'metadataTextContains: not a string');
ok($match->({ metadataTextEquals => { path => "$NS/name", value => 'Ünïcode Name' } }), 'metadataTextEquals');
ok(!$match->({ metadataTextEquals => { path => "$NS/name", value => 'ünïcode name' } }), 'metadataTextEquals does not fold');
my $numbers = JMAP::Metadata::decode('{"a.example":{"n":1,"s":"1"}}');
ok(!JMAP::Metadata::condition_matches($numbers, { metadataTextEquals => { path => 'a.example/n', value => '1' } }),
   'a number is not the string "1"');
ok(JMAP::Metadata::condition_matches($numbers, { metadataTextEquals => { path => 'a.example/s', value => '1' } }),
   'the string "1" is');
ok(!JMAP::Metadata::condition_matches($numbers, { metadataTextContains => { path => 'a.example/n', value => '1' } }),
   '... also for metadataTextContains, after the number was compared once');
ok(JMAP::Metadata::filter_problem({ metadataExists => "$NS/a~9" }), 'a bad escape is invalidArguments');
ok(JMAP::Metadata::filter_problem({ operator => 'AND', conditions => [{ metadataTextEquals => { path => $NS } }] }),
   'a MetadataTextMatch without value is invalidArguments');
ok(!JMAP::Metadata::filter_problem({ metadataExists => $NS }), 'a good path is fine');
ok(JMAP::Metadata::filter_uses({ operator => 'NOT', conditions => [{ metadataExists => $NS }] }), 'filter_uses looks into operators');
ok(!JMAP::Metadata::filter_uses({ role => 'inbox' }), 'filter_uses: no metadata condition');

done_testing;
