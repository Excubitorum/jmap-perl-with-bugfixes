#!/usr/bin/perl
# t/mailbox-subscribe.t -- a Mailbox's isSubscribed is its folder's IMAP
# subscription. Mailbox/set used to keep it only in the proxy's database, so a
# folder created through JMAP was on the server but unsubscribed, and every
# client that lists folders by LSUB (Thunderbird, Outlook, SOGo) hid it. Also:
# a folder created or renamed here carries the label sync_folders derives from
# its IMAP name, so the next sync keeps its row and its mailbox id.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON;
use lib '.';

$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;
require JMAP::Sync::Common;

# --- Sync::Common::subscribe_mailbox against a fake IMAP connection ----------

{
  package FakeIMAP;
  sub new            { my ($class, %args) = @_; bless { log => [], fail => {}, %args }, $class }
  sub _cmd           { my ($Self, $cmd, $name) = @_; push @{$Self->{log}}, [$cmd, $name]; $Self->{fail}{$cmd} ? undef : 'ok' }
  sub subscribe      { $_[0]->_cmd('subscribe', $_[1]) }
  sub unsubscribe    { $_[0]->_cmd('unsubscribe', $_[1]) }
  sub get_last_error { 'IMAP Command : \'subscribe\' failed. Response was : no - Mailbox doesn\'t exist' }
  sub logout         {}
}

sub common_subscribe {
  my ($imap, @args) = @_;
  my $backend = bless { imap => $imap, auth => {} }, 'JMAP::Sync::Common';
  return $backend->subscribe_mailbox(@args);
}

{
  my $imap = FakeIMAP->new();
  is_deeply(common_subscribe($imap, 'Work', 1), ['subscribe', 'ok'], 'SUBSCRIBE answers ok');
  is_deeply(common_subscribe($imap, 'Work', 0), ['unsubscribe', 'ok'], 'UNSUBSCRIBE answers ok');
  is_deeply($imap->{log}, [['subscribe', 'Work'], ['unsubscribe', 'Work']], '... one command each, on the name given');
}
{
  my $imap = FakeIMAP->new(fail => { subscribe => 1 });
  my $res = common_subscribe($imap, 'Gone', 1);
  is($res->[1], 'no', 'a refused SUBSCRIBE is not ok');
  like($res->[2], qr/doesn't exist/, '... and says why');
}

# --- ImapDB Mailbox writes with a fake backend --------------------------------

my (@calls, %fail, %list);
{
  package FakeBackend;
  sub new              { bless {}, shift }
  sub connection_lost  { 0 }
  sub create_mailbox   { push @calls, ['create', $_[1]]; ['create', 'ok', { uidvalidity => 5, uidnext => 1, highestmodseq => 1 }] }
  sub rename_mailbox   { push @calls, ['rename', $_[1], $_[2]]; ['rename', 'ok'] }
  sub delete_mailbox   { push @calls, ['delete', $_[1]]; ['delete', 'ok'] }
  sub subscribe_mailbox {
    my ($Self, $name, $on) = @_;
    my $cmd = $on ? 'subscribe' : 'unsubscribe';
    push @calls, [$cmd, $name];
    return $fail{$cmd} ? [$cmd, 'no', 'refused'] : [$cmd, 'ok'];
  }
  # what sync_folders asks for: a LIST of the names in %list, labelled as
  # Sync::Common::folders labels them, and nothing else to report
  sub folders {
    ['', { map { $_ => ['/', JMAP::Sync::Common::folder_label('', [[], '/', $_])] } keys %list }, '/']
  }
  sub imap_status      { {} }
  sub imap_getuniqueid { {} }
  sub imap_myrights    { {} }
}

my $db = JMAP::ImapDB->new('subscribetest');
$db->{change_cb} = sub {};
$db->{backend} = FakeBackend->new();
my @warnings;
$db->{logger} = sub { push @warnings, "@_" if $_[0] ne 'debug' };

$db->begin();
$db->dinsert('ifolders', { ifolderid => 1, jmailboxid => 'jinbox', sep => '/', imapname => 'INBOX', label => 'INBOX',
                           uidvalidity => 7, uidfirst => 1, uidnext => 1, highestmodseq => 1 });
$db->dmake('jmailboxes', { jmailboxid => 'jinbox', role => 'inbox', name => 'Inbox', isSubscribed => 1 }, 'jnoncountsmodseq');
$db->commit();
%list = (INBOX => 'INBOX');

sub folder {
  my $jid = shift;
  $db->begin();
  my $f = $db->dgetone('ifolders', { jmailboxid => $jid }, 'ifolderid,imapname,label');
  $db->commit();
  return $f;
}
sub mailbox {
  my $jid = shift;
  $db->begin();
  my $m = $db->dgetone('jmailboxes', { jmailboxid => $jid }, 'name,parentId,isSubscribed,active');
  $db->commit();
  return $m;
}
sub create {
  @calls = ();
  my ($created, $notcreated) = $db->create_mailboxes({ @_ }, sub { shift });
  return ($created, $notcreated);
}
sub update {
  @calls = ();
  return $db->update_mailboxes({ @_ }, sub { shift });
}

# create: subscribed unless the client says otherwise

my ($work, $buero, $child, $hidden);
{
  my ($created, $notcreated) = create(a => { name => 'Work' });
  $work = $created->{a}{id};
  ok($work, 'created a mailbox');
  is_deeply(\@calls, [['create', 'Work'], ['subscribe', 'Work']], '... and SUBSCRIBEd its folder');
}
{
  my ($created) = create(a => { name => 'Hidden', isSubscribed => JSON::false });
  $hidden = $created->{a}{id};
  is_deeply(\@calls, [['create', 'Hidden']], 'isSubscribed false: no SUBSCRIBE');
  is(mailbox($hidden)->{isSubscribed}, 0, '... and stored unsubscribed');
}
{
  my ($created) = create(a => { name => 'Explicit', isSubscribed => JSON::true });
  is_deeply(\@calls, [['create', 'Explicit'], ['subscribe', 'Explicit']], 'isSubscribed true: SUBSCRIBE');
}
{
  @warnings = ();
  local $fail{subscribe} = 1;
  my ($created, $notcreated) = create(a => { name => 'Refused' });
  ok($created->{a}{id}, 'a refused SUBSCRIBE still creates the mailbox: the folder is there');
  ok(!$notcreated->{a}, '... and is not notCreated');
  like("@warnings", qr/SUBSCRIBE Refused failed: no refused/, '... but is logged');
}

# create: the label is what sync_folders derives from the IMAP name

{
  # a name as the request carries it: JSON-decoded, so a character string
  my ($created) = create(a => { name => JSON::decode_json('["Büro"]')->[0] });
  $buero = $created->{a}{id};
  is(folder($buero)->{imapname}, 'B&APw-ro', 'a non-ASCII name is created in modified UTF-7');
  is(folder($buero)->{label}, 'B&APw-ro', '... and labelled so, not with the JMAP name');
}
{
  my ($created) = create(a => { name => 'Rechnungen', parentId => 'jinbox' });
  $child = $created->{a}{id};
  is(folder($child)->{imapname}, 'INBOX/Rechnungen', 'a child of INBOX');
  is(folder($child)->{label}, 'INBOX/Rechnungen', '... is labelled with its whole name');
}
{
  my %before = map { $_ => folder($_)->{ifolderid} } $work, $buero, $child;
  $db->begin();
  %list = map { $_->{imapname} => 1 } @{$db->dget('ifolders', {}, 'imapname')};
  $db->commit();
  $db->sync_folders();
  my %what = ($work => 'Work', $buero => 'B&APw-ro', $child => 'INBOX/Rechnungen');
  for my $jid ($work, $buero, $child) {
    my $f = folder($jid);
    ok($f, "after a sync, $what{$jid} still belongs to its mailbox");
    is($f->{ifolderid}, $before{$jid}, '... the same folder row, not a new one');
    is(mailbox($jid)->{active}, 1, '... and the mailbox is still there');
  }
}

# update: isSubscribed goes to the server

{
  update($hidden => { isSubscribed => JSON::true });
  is_deeply(\@calls, [['subscribe', 'Hidden']], 'isSubscribed true: SUBSCRIBE');
  is(mailbox($hidden)->{isSubscribed}, 1, '... and stored');
}
{
  update($hidden => { isSubscribed => JSON::false });
  is_deeply(\@calls, [['unsubscribe', 'Hidden']], 'isSubscribed false: UNSUBSCRIBE');
  is(mailbox($hidden)->{isSubscribed}, 0, '... and stored');
}
{
  update($work => { sortOrder => 4 });
  is_deeply(\@calls, [], 'an update without isSubscribed or a new name sends nothing');
}
{
  my ($changed, $notchanged) = update($buero => { isSubscribed => JSON::true });
  ok(exists $changed->{$buero}, 'a non-ASCII mailbox is updated');
  is_deeply(\@calls, [['subscribe', 'B&APw-ro']], '... with no RENAME: its stored name is read as characters');
  is(folder($buero)->{imapname}, 'B&APw-ro', '... and its folder keeps its name');
}

# update: a rename moves the subscriptions of the whole subtree

my $sub;
{
  my ($created) = create(a => { name => 'Sub', parentId => $work });
  $sub = $created->{a}{id};
  is(folder($sub)->{imapname}, 'Work/Sub', 'a child of Work');
  update($work => { name => 'Job' });
  is_deeply(\@calls, [['rename', 'Work', 'Job'],
                      ['subscribe', 'Job'], ['unsubscribe', 'Work'],
                      ['subscribe', 'Job/Sub'], ['unsubscribe', 'Work/Sub']],
    'a rename: RENAME, then the subscriptions of it and its child move along');
  is(folder($work)->{imapname}, 'Job', '... the folder has its new name');
  is(folder($work)->{label}, 'Job', '... and the label to match');
}
{
  update($hidden => { name => 'Hidden2' });
  is_deeply(\@calls, [['rename', 'Hidden', 'Hidden2']], 'an unsubscribed folder is renamed without subscribing it');
}
{
  update($hidden => { name => 'Hidden3', isSubscribed => JSON::true });
  is_deeply(\@calls, [['rename', 'Hidden2', 'Hidden3'], ['subscribe', 'Hidden3']],
    'rename and subscribe at once: SUBSCRIBE the new name');
}
{
  $db->begin();
  $db->dinsert('ifolders', { ifolderid => 99, jmailboxid => 'jsent', sep => '/', imapname => 'Sent', label => '\\Sent',
                             uidvalidity => 7, uidfirst => 1, uidnext => 1, highestmodseq => 1 });
  $db->dmake('jmailboxes', { jmailboxid => 'jsent', role => 'sent', name => 'Sent', isSubscribed => 1 }, 'jnoncountsmodseq');
  $db->commit();
  update(jsent => { name => 'Gesendet' });
  is(folder('jsent')->{label}, '\\Sent', 'a special-use label survives a rename');
}

# destroy: the subscription goes with the folder

{
  @calls = ();
  my ($destroyed) = $db->destroy_mailboxes([$buero]);
  is_deeply($destroyed, [$buero], 'destroyed');
  is_deeply(\@calls, [['delete', 'B&APw-ro'], ['unsubscribe', 'B&APw-ro']], '... DELETE, then UNSUBSCRIBE');
}

done_testing;
