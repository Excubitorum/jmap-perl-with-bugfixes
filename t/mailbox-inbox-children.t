#!/usr/bin/perl
#
# sync_jmailboxes: a folder below INBOX is a mailbox in the inbox, unless the
# server's personal namespace has INBOX as its prefix. The proxy used to take
# "INBOX" off every folder name, whatever the prefix, so on Dovecot (mailcow)
# "INBOX/Rechnungen" was shown at the top, beside the inbox, while Outlook,
# Thunderbird and SOGo show it in the inbox. Renaming such a mailbox then
# RENAMEd its folder out of INBOX, and a "Rechnungen" beside the inbox shared
# its mailbox. Mailboxes made that way are put back on the next sync.

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use lib '.';

$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;

# --- _folder_path --------------------------------------------------------------

{
  my $path = sub { my ($bits, $parent) = JMAP::ImapDB::_folder_path(@_); [$bits, $parent] };
  is_deeply($path->('', '/', 'INBOX/Rechnungen'), [['INBOX', 'Rechnungen'], 'INBOX'],
    'no prefix: a folder below INBOX is in INBOX');
  is_deeply($path->('', '/', 'INBOX/1&-1/Alt'), [['INBOX', '1&1', 'Alt'], 'INBOX/1&-1'],
    '... decoded, at any depth, with the IMAP name of the folder above');
  is_deeply($path->('', '/', 'Sent'), [['Sent'], undef], '... and a folder at the top has none above');
  is_deeply($path->('INBOX.', '.', 'INBOX.Work'), [['Work'], undef], 'prefix "INBOX.": INBOX.Work is at the top');
  is_deeply($path->('INBOX.', '.', 'INBOX.Work.Sub'), [['Work', 'Sub'], 'INBOX.Work'], '... and its child below it');
  is_deeply($path->('INBOX.', '.', 'INBOX'), [['INBOX'], undef], '... INBOX itself is INBOX');
  is_deeply($path->('INBOX/', '/', 'INBOX/Work'), [['Work'], undef], 'prefix "INBOX/" alike');
  is_deeply($path->('', '/', '[Gmail]/Sent Mail'), [['Sent Mail'], undef], '[Gmail] is not a level');
  is_deeply($path->('', '/', 'a^b'), [['a/b'], undef], "Cyrus's ^ is the separator inside a name");
}

# --- sync_jmailboxes ---------------------------------------------------------

my $n = 0;
sub new_db {
  my %opt = @_;
  my $db = JMAP::ImapDB->new('inboxchildren' . ++$n);
  $db->begin();
  $db->dinsert('iserver', { username => 'u', imapPrefix => $opt{prefix} // '', imapSep => $opt{sep} // '/' });
  $db->commit();
  return $db;
}
sub add_folders {
  my ($db, @folders) = @_;   # [imapname, label, jmailboxid?]
  $db->begin();
  for (@folders) {
    my ($name, $label, $jid) = @$_;
    my $sep = $name =~ /^INBOX\./ ? '.' : '/';
    $db->dinsert('ifolders', { sep => $sep, imapname => $name, label => $label, ($jid ? (jmailboxid => $jid) : ()) });
  }
  $db->commit();
}
sub add_mailbox {
  my ($db, %m) = @_;
  $db->begin();
  $db->dmake('jmailboxes', { isSubscribed => 1, %m }, 'jnoncountsmodseq');
  $db->commit();
}
sub state_of {
  my $db = shift;
  $db->begin();
  my $boxes = $db->dget('jmailboxes', { active => 1 });
  my %box = map { $_->{jmailboxid} => $_ } @$boxes;
  my %of = map { $_->{imapname} => $box{$_->{jmailboxid}} } @{$db->dget('ifolders')};
  my $todo = $db->dgetcol('imsgidtodo', {}, 'msgid');
  $db->commit();
  return (\%of, scalar @$boxes, [sort @$todo]);
}

{
  my $db = new_db();
  add_folders($db, ['INBOX', 'INBOX'], ['INBOX/Rechnungen', 'INBOX/Rechnungen'], ['INBOX/1&-1', 'INBOX/1&-1'],
              ['INBOX/Rechnungen/2026', 'INBOX/Rechnungen/2026'], ['Sent', '\\Sent'], ['Privat', 'Privat']);
  $db->sync_jmailboxes();
  my ($of, $count) = state_of($db);
  my $inbox = $of->{INBOX}{jmailboxid};
  is($of->{INBOX}{role}, 'inbox', 'Dovecot: INBOX is the inbox');
  is($of->{'INBOX/Rechnungen'}{parentId}, $inbox, '... INBOX/Rechnungen is in it');
  is($of->{'INBOX/Rechnungen'}{name}, 'Rechnungen', '... called by its own name');
  is($of->{'INBOX/1&-1'}{parentId}, $inbox, '... so is INBOX/1&-1');
  is($of->{'INBOX/1&-1'}{name}, '1&1', '... decoded');
  is($of->{'INBOX/Rechnungen/2026'}{parentId}, $of->{'INBOX/Rechnungen'}{jmailboxid}, '... and a grandchild in its parent');
  is($of->{Sent}{parentId}, undef, 'Sent is at the top');
  is($of->{Privat}{parentId}, undef, 'a folder beside the inbox too');
  is($count, 6, 'no mailbox made up for a level in between');
}

{
  my $db = new_db(prefix => 'INBOX.', sep => '.');
  add_folders($db, ['INBOX', 'INBOX'], ['INBOX.Sent', 'Sent'], ['INBOX.Work', 'Work'], ['INBOX.Work.Sub', 'Work.Sub']);
  $db->sync_jmailboxes();
  my ($of) = state_of($db);
  is($of->{'INBOX.Work'}{parentId}, undef, 'prefix "INBOX.": INBOX.Work is at the top, as before');
  is($of->{'INBOX.Sent'}{role}, 'sent', '... INBOX.Sent is the sent mailbox');
  is($of->{'INBOX.Work.Sub'}{parentId}, $of->{'INBOX.Work'}{jmailboxid}, '... and INBOX.Work.Sub is in Work');
}

{
  # what the old code left: INBOX/Rechnungen's mailbox at the top
  my $db = new_db();
  add_mailbox($db, jmailboxid => 'jinbox', role => 'inbox', name => 'Inbox');
  add_mailbox($db, jmailboxid => 'jrech', name => 'Rechnungen');
  add_mailbox($db, jmailboxid => 'jsub', name => 'JMAP-made', parentId => 'jinbox');
  add_folders($db, ['INBOX', 'INBOX', 'jinbox'], ['INBOX/Rechnungen', 'INBOX/Rechnungen', 'jrech'],
              ['INBOX/JMAP-made', 'INBOX/JMAP-made', 'jsub'], ['INBOX/Neu', 'INBOX/Neu']);
  $db->sync_jmailboxes();
  my ($of, $count) = state_of($db);
  is($of->{'INBOX/Rechnungen'}{jmailboxid}, 'jrech', 'a mailbox put at the top keeps its id');
  is($of->{'INBOX/Rechnungen'}{parentId}, 'jinbox', '... and moves into the inbox');
  is($of->{'INBOX/JMAP-made'}{parentId}, 'jinbox', 'one made in the inbox stays there');
  is($of->{'INBOX/Neu'}{parentId}, 'jinbox', 'a new folder goes in the inbox, though its mailbox is not called INBOX');
  is($count, 4, '... and no mailbox "INBOX" is made up for it');

  $db->begin();
  my $modseq = $db->dgetfield('jmailboxes', { jmailboxid => 'jrech' }, 'jmodseq');
  $db->commit();
  $db->sync_jmailboxes();
  $db->begin();
  is($db->dgetfield('jmailboxes', { jmailboxid => 'jrech' }, 'jmodseq'), $modseq, 'the next sync changes nothing');
  $db->commit();
}

{
  # "INBOX/Rechnungen" and "Rechnungen" beside the inbox, given one mailbox
  # by the old code, with the mail of both
  my $db = new_db();
  add_mailbox($db, jmailboxid => 'jinbox', role => 'inbox', name => 'INBOX');
  add_mailbox($db, jmailboxid => 'jrech', name => 'Rechnungen');
  add_folders($db, ['INBOX', 'INBOX', 'jinbox'], ['INBOX/Rechnungen', 'INBOX/Rechnungen', 'jrech'],
              ['Rechnungen', 'Rechnungen', 'jrech']);
  $db->begin();
  my %fid = map { $_->{imapname} => $_->{ifolderid} } @{$db->dget('ifolders')};
  $db->dinsert('imessages', { ifolderid => $fid{'INBOX/Rechnungen'}, uid => 1, msgid => 'Min', labels => '["INBOX/Rechnungen"]', flags => '[]' });
  $db->dinsert('imessages', { ifolderid => $fid{Rechnungen}, uid => 1, msgid => 'Mtop', labels => '["Rechnungen"]', flags => '[]' });
  $db->commit();
  $db->sync_jmailboxes();
  my ($of, $count, $todo) = state_of($db);
  is($of->{Rechnungen}{jmailboxid}, 'jrech', 'the folder at the mailbox\'s place keeps it');
  is($of->{Rechnungen}{parentId}, undef, '... at the top');
  isnt($of->{'INBOX/Rechnungen'}{jmailboxid}, 'jrech', 'the other one gets a mailbox of its own');
  is($of->{'INBOX/Rechnungen'}{parentId}, 'jinbox', '... in the inbox');
  is($count, 3, '... so there are three');
  is_deeply($todo, ['Min'], '... and its mail is filed again, into it');
}

{
  # prefix "INBOX.": a mailbox made in the inbox through JMAP is the folder
  # INBOX.Work, at the top for IMAP; it is not moved out of the inbox
  my $db = new_db(prefix => 'INBOX.', sep => '.');
  add_mailbox($db, jmailboxid => 'jinbox', role => 'inbox', name => 'INBOX');
  add_mailbox($db, jmailboxid => 'jwork', name => 'Work', parentId => 'jinbox');
  add_folders($db, ['INBOX', 'INBOX', 'jinbox'], ['INBOX.Work', 'Work', 'jwork']);
  $db->sync_jmailboxes();
  my ($of) = state_of($db);
  is($of->{'INBOX.Work'}{parentId}, 'jinbox', 'a mailbox is never moved out of the folder above');
}

# --- Mailbox/set on a mailbox in the inbox ---------------------------------------

{
  my @calls;
  {
    package FakeBackend;
    sub new               { bless { calls => $_[1] }, $_[0] }
    sub connection_lost   { 0 }
    sub create_mailbox    { push @{$_[0]{calls}}, ['create', $_[1]]; ['create', 'ok', { uidvalidity => 5, uidnext => 1, highestmodseq => 1 }] }
    sub rename_mailbox    { push @{$_[0]{calls}}, ['rename', $_[1], $_[2]]; ['rename', 'ok'] }
    sub subscribe_mailbox { ['subscribe', 'ok'] }
  }
  my $db = new_db();
  $db->{change_cb} = sub {};
  $db->{backend} = FakeBackend->new(\@calls);
  add_folders($db, ['INBOX', 'INBOX'], ['INBOX/Rechnungen', 'INBOX/Rechnungen']);
  $db->sync_jmailboxes();
  my ($of) = state_of($db);
  my $inbox = $of->{INBOX}{jmailboxid};

  my ($changed, $notchanged) = $db->update_mailboxes({ $of->{'INBOX/Rechnungen'}{jmailboxid} => { name => 'Steuer' } }, sub { shift });
  ok(!%$notchanged, 'renaming a mailbox in the inbox works');
  is_deeply(\@calls, [['rename', 'INBOX/Rechnungen', 'INBOX/Steuer']], '... and leaves its folder in INBOX');

  @calls = ();
  my ($created) = $db->create_mailboxes({ a => { name => 'Neu', parentId => $inbox } }, sub { shift });
  ok($created->{a}{id}, 'a mailbox made in the inbox');
  is_deeply(\@calls, [['create', 'INBOX/Neu']], '... is the folder INBOX/Neu');
  $db->sync_jmailboxes();
  ($of) = state_of($db);
  is($of->{'INBOX/Neu'}{parentId}, $inbox, '... and stays in the inbox after a sync');
}

done_testing;
