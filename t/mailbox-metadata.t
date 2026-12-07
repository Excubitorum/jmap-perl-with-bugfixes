#!/usr/bin/perl
# draft-ietf-jmap-metadata on Mailbox, through handle_request, with the
# calls Bulwark makes for a plugin's api.accountData (the Inbox's metadata,
# lib/jmap/client.ts getBulwarkMetadata / setBulwarkMetadata).
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON ();
use lib '.';

$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;
require JMAP::API;
require JMAP::Capabilities;

my $CAP  = 'urn:ietf:params:jmap:metadata';
my @MAIL = ('urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail');
my $NS   = 'org.bulwarkmail.plugin.mail-cleanup';

my $db = JMAP::ImapDB->new('md');
my $api = JMAP::API->new($db);
{
  no warnings qw(redefine once);
  *JMAP::ImapDB::backend_cmd = sub { die "no backend in this test: $_[1]\n" };
  *JMAP::ImapDB::sync_folders = sub { return };
}

# The Inbox is called INBOX as on the server, so an update of it renames nothing
$db->begin();
$db->dmake('jmailboxes', { jmailboxid => 'inbox', name => 'INBOX', role => 'inbox', sortOrder => 1, isSubscribed => 1 }, 'jnoncountsmodseq');
$db->dmake('jmailboxes', { jmailboxid => 'news', name => 'News', sortOrder => 3, isSubscribed => 1 }, 'jnoncountsmodseq');
$db->dinsert('ifolders', { ifolderid => 1, jmailboxid => 'inbox', sep => '/', imapname => 'INBOX', label => 'INBOX' });
$db->dinsert('ifolders', { ifolderid => 2, jmailboxid => 'news',  sep => '/', imapname => 'News',  label => 'News' });
$db->commit();

sub call {
  my ($using, @calls) = @_;
  my $r = $api->handle_request({ using => $using, methodCalls => [ map { [ $_->[0], { accountId => 'md', %{$_->[1]} }, $_->[2] // 'c' ] } @calls ] });
  $db->reset();
  my $list = ref $r eq 'HASH' ? $r->{methodResponses} : $r;
  return wantarray ? @$list : $list->[-1];
}
sub state { (call([@MAIL], ['Mailbox/get', { ids => [] }]))->[1]{state} }

# --- the session
my $caps = JMAP::Capabilities::imap_account_capabilities({});
ok($caps->{$CAP}{dataTypes}{Mailbox}{supportsVendorNamespaces}, 'the account advertises vendor metadata on Mailbox');
ok(!$caps->{$CAP}{dataTypes}{Mailbox}{supportsPrivate}, '... and no private metadata');

# --- Bulwark's read: the Inbox by role, then its metadata
my @read = (['Mailbox/query', { filter => { role => 'inbox' } }, 'q'],
            ['Mailbox/get', { '#ids' => { resultOf => 'q', name => 'Mailbox/query', path => '/ids' }, properties => ['id', 'metadata'] }, 'g']);
my $g = call([@MAIL, $CAP], @read);
is($g->[0], 'Mailbox/get', 'Mailbox/get answers') or diag explain $g;
is_deeply($g->[1]{list}, [{ id => 'inbox', metadata => {} }], 'an Inbox with no metadata has {}');

# --- Bulwark's write: one namespace, as Mailbox/set's patch
my $before = state();
my $rules = { v => 1, r => [{ s => 'news@example.com', f => 'inbox', t => 'news', k => 'o', d => 10 }] };
my $s = call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { "metadata/$NS" => $rules } } }]);
is($s->[0], 'Mailbox/set', 'Mailbox/set answers') or diag explain $s;
ok(exists $s->[1]{updated}{inbox}, 'the Inbox is updated') or diag explain $s;
ok(!$s->[1]{notUpdated}, 'nothing refused');
isnt($s->[1]{newState}, $before, 'the Mailbox state moved on');

$g = call([@MAIL, $CAP], @read);
is_deeply($g->[1]{list}[0]{metadata}, { $NS => $rules }, 'the value reads back');

# a second namespace leaves the first
call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { 'metadata/org.bulwarkmail.tags' => { work => { color => 'red' } } } } }]);
$g = call([@MAIL, $CAP], ['Mailbox/get', { ids => ['inbox'], properties => ["metadata/$NS"] }]);
is_deeply($g->[1]{list}[0], { id => 'inbox', metadata => { $NS => $rules } }, 'a subselector returns that namespace only');

# a member of an existing namespace (patchBulwarkMetadata)
$s = call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { 'metadata/org.bulwarkmail.tags/home' => { color => 'blue' } } } }]);
ok(exists $s->[1]{updated}{inbox}, 'a member can be patched') or diag explain $s;
$s = call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { 'metadata/org.bulwarkmail.templates/x' => {} } } }]);
is($s->[1]{notUpdated}{inbox}{type}, 'invalidPatch', 'a member of a namespace that does not exist is invalidPatch');

# removal with null (a plugin's accountData.set(undefined, null))
call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { 'metadata/org.bulwarkmail.tags' => undef } } }]);
$g = call([@MAIL, $CAP], ['Mailbox/get', { ids => ['inbox'], properties => ['metadata'] }]);
is_deeply([sort keys %{ $g->[1]{list}[0]{metadata} }], [$NS], 'null removes a namespace');

# --- without the capability
$g = call([@MAIL], ['Mailbox/get', { ids => ['inbox'] }]);
ok(!exists $g->[1]{list}[0]{metadata}, 'metadata is not a default property without the capability');
ok(!exists $g->[1]{list}[0]{myRights}{maySetMetadata}, '... nor is maySetMetadata');
$g = call([@MAIL], ['Mailbox/get', { ids => ['inbox'], properties => ['metadata'] }]);
ok(exists $g->[1]{list}[0]{metadata}, '... but is returned when asked for by name');
$s = call([@MAIL], ['Mailbox/set', { update => { inbox => { "metadata/$NS" => {} } } }]);
is($s->[1]{notUpdated}{inbox}{type}, 'invalidProperties', 'a write without the capability is invalidProperties');

# --- with it
$g = call([@MAIL, $CAP], ['Mailbox/get', { ids => ['inbox'] }]);
ok(exists $g->[1]{list}[0]{metadata}, 'with the capability metadata is a default property');
ok($g->[1]{list}[0]{myRights}{maySetMetadata}, '... and myRights has maySetMetadata');
$g = call([@MAIL, $CAP], ['Mailbox/get', { ids => ['inbox'], properties => ['metadata/'] }]);
is_deeply([$g->[0], $g->[1]{type}], ['error', 'invalidArguments'], 'an empty subselector is invalidArguments');
$g = call([@MAIL, $CAP], ['Mailbox/get', { ids => ['inbox'], properties => ['privateMetadata'] }]);
ok(!exists $g->[1]{list}[0]{privateMetadata}, 'privateMetadata is never returned');
$s = call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { 'privateMetadata/example.com' => {} } } }]);
is($s->[1]{notUpdated}{inbox}{type}, 'invalidProperties', 'privateMetadata cannot be written');
$s = call([@MAIL, $CAP], ['Mailbox/set', { update => { inbox => { "metadata/$NS" => { big => 'x' x 70000 } } } }]);
is($s->[1]{notUpdated}{inbox}{type}, 'overQuota', 'past 64 KB: overQuota');
like($s->[1]{notUpdated}{inbox}{description}, qr/exceeds the maximum/i, '... in words Bulwark recognises');
$s = call([@MAIL, $CAP], ['Mailbox/set', { update => { nosuch => { "metadata/$NS" => {} } } }]);
is($s->[1]{notUpdated}{nosuch}{type}, 'notFound', 'an unknown mailbox is notFound');

# a metadata write and a property change together, the property refused: neither is made
$s = call([@MAIL, $CAP], ['Mailbox/set', { update => { news => { "metadata/$NS" => { a => 1 }, sortOrder => -1 } } }]);
is($s->[1]{notUpdated}{news}{type}, 'invalidProperties', 'a bad sortOrder refuses the update');
$g = call([@MAIL, $CAP], ['Mailbox/get', { ids => ['news'], properties => ['metadata'] }]);
is_deeply($g->[1]{list}[0]{metadata}, {}, '... and its metadata is not written');

# --- /changes (S3.3)
my $since = state();
call([@MAIL, $CAP], ['Mailbox/set', { update => { news => { "metadata/$NS" => { a => 1 } } } }]);
my $c = call([@MAIL, $CAP], ['Mailbox/changes', { sinceState => $since }]);
is_deeply($c->[1]{updated}, ['news'], 'a metadata change is a change of the mailbox');
is_deeply($c->[1]{updatedProperties}, ['metadata'], '... and updatedProperties says it was the metadata');
$c = call([@MAIL, $CAP], ['Mailbox/changes', { sinceState => $since, ignoreMetadataOnlyChanges => JSON::true }]);
is_deeply($c->[1]{updated}, [], 'ignoreMetadataOnlyChanges leaves it out');
is($c->[1]{newState}, state(), '... and the state still moves on');
$c = call([@MAIL], ['Mailbox/changes', { sinceState => $since }]);
is_deeply($c->[1]{updated}, [], 'without the capability it is left out too');

$db->begin(); $db->dmaybedirty('jmailboxes', { sortOrder => 5 }, { jmailboxid => 'news' }, 'jnoncountsmodseq'); $db->commit();
$c = call([@MAIL, $CAP], ['Mailbox/changes', { sinceState => $since, ignoreMetadataOnlyChanges => JSON::true }]);
is_deeply($c->[1]{updated}, ['news'], 'an id with another change stays');
is($c->[1]{updatedProperties}, undef, '... and updatedProperties is null');

# --- /query (S3.6)
my $q = call([@MAIL, $CAP], ['Mailbox/query', { filter => { metadataExists => $NS } }]);
is_deeply([sort @{ $q->[1]{ids} }], ['inbox', 'news'], 'metadataExists finds the mailboxes with the namespace');
$q = call([@MAIL, $CAP], ['Mailbox/query', { filter => { metadataTextEquals => { path => "$NS/a", value => '1' } } }]);
is_deeply($q->[1]{ids}, [], 'metadataTextEquals does not match a number');
$q = call([@MAIL], ['Mailbox/query', { filter => { metadataExists => $NS } }]);
is_deeply([$q->[0], $q->[1]{type}], ['error', 'unsupportedFilter'], 'without the capability: unsupportedFilter');
$q = call([@MAIL, $CAP], ['Mailbox/query', { filter => { privateMetadataExists => $NS } }]);
is_deeply([$q->[0], $q->[1]{type}], ['error', 'unsupportedFilter'], 'privateMetadataExists: unsupportedFilter');
$q = call([@MAIL, $CAP], ['Mailbox/query', { filter => { metadataExists => "$NS/~x" } }]);
is_deeply([$q->[0], $q->[1]{type}], ['error', 'invalidArguments'], 'a malformed path: invalidArguments');

# --- schema v20 migrates an older database
$db->begin();
$db->dbh->do("ALTER TABLE jmailboxes DROP COLUMN $_") for qw(metadata jcountsmodseq jmetadatamodseq);
$db->dbh->do('PRAGMA user_version = 19');
$db->commit();
my $again = JMAP::ImapDB->new('md');
$again->begin();
my ($v) = $again->dbh->selectrow_array('PRAGMA user_version');
my %cols = map { $_->[1] => 1 } @{ $again->dbh->selectall_arrayref('PRAGMA table_info(jmailboxes)') };
my ($nocounts) = $again->dbh->selectrow_array('SELECT COUNT(*) FROM jmailboxes WHERE jcountsmodseq IS NULL');
$again->commit();
is($v, 20, 'migrated to v20');
ok($cols{metadata} && $cols{jcountsmodseq} && $cols{jmetadatamodseq}, 'with the new columns');
is($nocounts, 0, 'every existing mailbox has a jcountsmodseq');

done_testing;
