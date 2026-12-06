#!/usr/bin/perl
# Email/query answers from, to, cc, bcc and subject from the message rows,
# never with an IMAP SEARCH: on a server without a full-text index that read
# every message in every folder (85 s for 8,000), and a client gave up after
# 30 s.  Matching follows RFC 8621 S4.4.1: case-insensitive, quoted text a
# phrase, other tokens all present; encoded words decoded first.
use strict;
use warnings;
use utf8;
use Test::More;
use JSON ();
use File::Temp qw(tempdir);
use lib '.';

$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;
require JMAP::API;

{
  no warnings qw(redefine once);
  *JMAP::ImapDB::imap_search = sub { die "imap_search called for @_[1 .. $#_]\n" };
}

my $db = JMAP::ImapDB->new('hdr');
my $api = JMAP::API->new($db);
$db->begin(); $db->dmake('jmailboxes', { jmailboxid => $_, name => $_, active => 1 }) for qw(inbox trash); $db->commit();

my %msg = (
  m1 => { msgsubject => 'Pangolin: Neue Version verfügbar', msgfrom => '"Pangolin Team" <noreply@pangolin.net>',
          msgto => 'Sebastian <s@example.org>', in => ['inbox'] },
  m2 => { msgsubject => 'Grüße aus München', msgfrom => '=?UTF-8?Q?J=C3=BCrgen_M=C3=BCller?= <jm@example.org>',
          msgto => 's@example.org', msgcc => 'Pangolin Support <support@pangolin.net>', in => ['inbox'] },
  m3 => { msgsubject => 'Re: pangolin setup', msgfrom => 'Anna <anna@example.org>', msgto => 's@example.org',
          msgbcc => 'archiv@example.org', in => ['trash'] },
  m4 => { msgsubject => 'Rechnung', msgfrom => 'shop@example.com', msgto => 's@example.org', in => ['inbox'] },
  m5 => { msgsubject => undef, msgfrom => undef, msgto => undef, in => ['inbox'] },
);
my $n = 0;
for my $id (sort keys %msg) {
  my %row = %{ $msg{$id} };
  my $in = delete $row{in};
  $db->begin();
  $db->add_message({ %row, msgid => $id, thrid => "T$id", internaldate => 1700000000 + $n++,
                     keywords => {}, isDraft => 0, isUnread => 1 }, $in);
  $db->commit();
}

sub ids {
  my ($filter) = @_;
  my ($r) = $api->api_Email_query({ accountId => 'hdr', filter => $filter,
                                    sort => [{ property => 'receivedAt', isAscending => JSON::true }] });
  return $r->[0] eq 'Email/query' ? join(',', @{ $r->[1]{ids} }) : "error: " . JSON->new->canonical->encode($r->[1]);
}

is(ids({ subject => 'pangolin' }), 'm1,m3', 'subject: any case, without asking the IMAP server');
is(ids({ subject => 'PANGOLIN' }), 'm1,m3', 'subject: the condition in upper case');
is(ids({ subject => 'neue pangolin' }), 'm1', 'subject: tokens all present, in any order');
is(ids({ subject => '"neue pangolin"' }), '', 'subject: a quoted phrase in that order only');
is(ids({ subject => '"Pangolin: Neue"' }), 'm1', 'subject: a quoted phrase as written');
is(ids({ subject => 'pango*' }), 'm1,m3', 'subject: a token with a trailing * as a prefix');
is(ids({ subject => 'grüße' }), 'm2', 'subject: non-ASCII');
is(ids({ subject => 'GRÜSSE' }), 'm2', 'subject: case folding (ß is ss)');
is(ids({ subject => 'rechnung' }), 'm4', 'subject: a single word');
is(ids({ subject => 'nothing like it' }), '', 'subject: nothing matches');

is(ids({ from => 'pangolin.net' }), 'm1', 'from: the address');
is(ids({ from => 'pangolin team' }), 'm1', 'from: the display name');
is(ids({ from => 'müller' }), 'm2', 'from: an encoded word, decoded');
is(ids({ to => 'sebastian' }), 'm1', 'to');
is(ids({ cc => 'support' }), 'm2', 'cc');
is(ids({ bcc => 'archiv' }), 'm3', 'bcc');

is(ids({ operator => 'AND', conditions => [{ subject => 'pangolin' }, { inMailboxOtherThan => ['trash'] }] }),
   'm1', 'subject ANDed with inMailboxOtherThan (what Bulwark sends)');
is(ids({ operator => 'OR', conditions => [{ subject => 'rechnung' }, { from => 'anna' }] }),
   'm3,m4', 'OR of two header conditions');
is(ids({ operator => 'NOT', conditions => [{ subject => 'pangolin' }] }),
   'm2,m4,m5', 'NOT: a message without a subject has none of it');
is(ids({ subject => 'pangolin', from => 'anna' }), 'm3', 'two header fields in one condition');

is_deeply([JMAP::API::_search_needles(q{a "b c" d* 'e f' "g\"h"})], ['a', 'b c', 'd', 'e f', 'g"h'],
          'needles: tokens, both quotes, escapes, prefix star');
is_deeply([JMAP::API::_search_needles('*')], ['*'], 'needles: a lone star is looked for as written');
is_deeply([JMAP::API::_search_needles(q{don't})], [q{don't}], 'needles: an apostrophe inside a word');

done_testing();
