#!/usr/bin/perl
# The SieveScript methods (RFC 9661) against a ManageSieve server kept in
# memory: the backend's sieve_cmd is replaced, everything above it is real
# (JMAP::API::Sieve, the mirror in jsievescripts, JMAP::ImapDB's sync).
# The calls are the ones Bulwark makes (webmail lib/jmap/client.ts).
use strict;
use warnings;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use Digest::SHA ();
use JSON ();
use lib '.';

$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;
require JMAP::API;
require JMAP::Capabilities;

my $db = JMAP::ImapDB->new('sv');
my $api = JMAP::API->new($db);

# --- the server ---
my %srv;
sub reset_server {
  %srv = (
    scripts => {},     # name (octets) => content
    active  => undef,
    caps    => { IMPLEMENTATION => 'Dovecot Pigeonhole', SIEVE => 'fileinto mailboxid vacation enotify',
                 NOTIFY => 'mailto', SASL => 'PLAIN', VERSION => '1.0' },
    calls   => [],
    down    => 0,
  );
}
reset_server();
my $OK = { ok => 1, status => 'OK' };
sub no_ { my ($code, $msg) = @_; return { ok => 0, status => 'NO', (defined $code ? (code => $code) : ()), (defined $msg ? (message => $msg) : ()) } }
my %CMD = (
  capabilities => sub { +{ %{ $srv{caps} } } },
  listscripts  => sub { [ map { { name => $_, active => (($srv{active} // '') eq $_ ? 1 : 0) } } sort keys %{ $srv{scripts} } ] },
  getscript    => sub { $srv{scripts}{ $_[0] } },
  putscript    => sub {
    my ($name, $content) = @_;
    return no_(undef, 'line 1: error: unknown command \'bogus\'.') if $content =~ /bogus/;
    return no_('QUOTA/MAXSIZE', 'Script is too large') if length $content > 1000;
    return no_('QUOTA/MAXSCRIPTS', 'Too many scripts') if !exists $srv{scripts}{$name} && keys %{ $srv{scripts} } >= 5;
    $srv{scripts}{$name} = $content;
    return $OK;
  },
  checkscript  => sub { $_[0] =~ /bogus/ ? no_(undef, 'line 1: error: unknown command \'bogus\'.') : $OK },
  setactive    => sub {
    my ($name) = @_;
    if ($name eq '') { $srv{active} = undef; return $OK }
    return no_('NONEXISTENT') unless exists $srv{scripts}{$name};
    $srv{active} = $name;
    return $OK;
  },
  deletescript => sub {
    my ($name) = @_;
    return no_('NONEXISTENT') unless exists $srv{scripts}{$name};
    return no_('ACTIVE', 'You may not delete an active script') if ($srv{active} // '') eq $name;
    delete $srv{scripts}{$name};
    return $OK;
  },
  renamescript => sub {
    my ($old, $new) = @_;
    return no_('NONEXISTENT') unless exists $srv{scripts}{$old};
    return no_('ALREADYEXISTS') if exists $srv{scripts}{$new};
    $srv{scripts}{$new} = delete $srv{scripts}{$old};
    $srv{active} = $new if ($srv{active} // '') eq $old;
    return $OK;
  },
);
{
  no warnings qw(redefine once);
  *JMAP::ImapDB::backend_cmd = sub {
    my ($self, $cmd, @args) = @_;
    return 1 if $cmd eq 'sieve_available';
    die "no backend in this test\n" unless $cmd eq 'sieve_cmd';
    my ($c, @a) = @args;
    push @{ $srv{calls} }, $c;
    die "ManageSieve: cannot connect to mail.example.com:4190: Connection refused\n" if $srv{down};
    my $h = $CMD{$c} or die "unknown command $c\n";
    return $h->(@a);
  };
}

my @warnings;
local $SIG{__WARN__} = sub { push @warnings, $_[0] unless $_[0] =~ /^JMAP (?:CMD|REQUEST)|took [\d.]+$/ };

my @USING = ('urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:sieve');
sub call {
  my ($method, $args, %o) = @_;
  my $r = $api->handle_request({ using => \@USING, methodCalls => [[$method, { accountId => 'sv', %$args }, 't']] });
  my @resp = grep { $_->[2] eq 't' } @{ $r->{methodResponses} };
  ok(!$db->in_transaction(), "$method: no transaction left open");
  return wantarray ? @resp : $resp[0];
}
sub upload { my ($content) = @_; return $db->put_file('sv', 'application/sieve', $content)->{blobId} }
sub blob   { my ($id) = @_; my ($type, $content) = $db->get_blob($id); return $content }
sub get_all { my $r = call('SieveScript/get', { ids => undef }); return { map { $_->{name} => $_ } @{ $r->[1]{list} } } }

# --- an account without an IMAP server has no Sieve ---
my $r = call('SieveScript/get', { ids => undef });
is_deeply([ $r->[0], $r->[1]{type} ], ['error', 'accountNotSupportedByMethod'], 'no IMAP server: no Sieve');
is_deeply($srv{calls}, [], '... and no server is asked');

$db->begin();
$db->dinsert('iserver', { username => 'ken', imapHost => 'mail.example.com', imapPort => 993, imapSSL => 2 });
$db->commit();

# --- the capability needs a ManageSieve server a login has worked on ---
$db->begin();
my $iserver = $db->dgetone('iserver');
$db->commit();
ok(!JMAP::Capabilities::imap_account_capabilities($iserver)->{'urn:ietf:params:jmap:sieve'}, 'never reached: no capability');

# a server that is down: the first SieveScript call tries, fails, warns once
$srv{down} = 1;
$r = call('SieveScript/get', { ids => undef });
is_deeply([ $r->[0], $r->[1]{type} ], ['error', 'accountNotSupportedByMethod'], 'server down: no Sieve yet');
is(scalar(grep { /sieve: sync failed, next try in 300s/ } @warnings), 1, '... with one warning') or diag @warnings;
@warnings = ();
$srv{calls} = [];
$r = call('SieveScript/get', { ids => undef });
is_deeply($srv{calls}, [], 'then it is not tried again on every call');
$srv{down} = 0;
delete $db->{_sieve_retry_at};

# preexisting scripts, as SOGo or Roundcube left them
$srv{scripts} = { sogo => "require \"fileinto\";\r\nfileinto \"Junk\";\r\n", 'Müll' => "discard;\r\n" };
$srv{scripts}{"M\xc3\xbcll"} = delete $srv{scripts}{'Müll'};   # names are octets on the wire
$srv{active} = 'sogo';

$r = call('SieveScript/get', { ids => undef });
is($r->[0], 'SieveScript/get', 'the first call probes and syncs');
is_deeply([ sort map { $_->{name} } @{ $r->[1]{list} } ], ['Müll', 'sogo'], 'the server\'s scripts, names as characters');
my $all = { map { $_->{name} => $_ } @{ $r->[1]{list} } };
ok($all->{sogo}{isActive} && !$all->{'Müll'}{isActive}, 'which is active');
is(blob($all->{sogo}{blobId}), $srv{scripts}{sogo}, 'blobId downloads the content');
like($all->{sogo}{blobId}, qr/\As-[0-9a-f]{40}\z/, 'blobId is the content hash');
is_deeply(\@warnings, [], 'no warnings');

$db->begin();
$iserver = $db->dgetone('iserver');
$db->commit();
my $cap = JMAP::Capabilities::imap_account_capabilities($iserver)->{'urn:ietf:params:jmap:sieve'};
ok($cap, 'reached once: the capability');
ok(!(grep { $_ eq 'mailboxid' } @{ $cap->{sieveExtensions} }), '... without mailboxid');
is_deeply($cap->{notificationMethods}, ['mailto'], '... with the notification methods');

# Bulwark's poll: ids [], properties [id]
my $poll = call('SieveScript/get', { ids => [], properties => ['id'] });
is_deeply($poll->[1]{list}, [], 'the poll: no objects');
my $state0 = $poll->[1]{state};
ok(defined $state0, '... a state');

# properties
$r = call('SieveScript/get', { ids => [ $all->{sogo}{id}, 'nope' ], properties => ['name'] });
is_deeply($r->[1]{list}, [ { id => $all->{sogo}{id}, name => 'sogo' } ], 'properties: id and those asked for');
is_deeply($r->[1]{notFound}, ['nope'], 'notFound');
$r = call('SieveScript/get', { ids => undef, properties => ['content'] });
is_deeply([ $r->[0], $r->[1]{type} ], ['error', 'invalidArguments'], 'an unknown property is invalidArguments');

# --- create and activate, the way Bulwark saves its filters ---
my $filters = qq{require ["fileinto"];\r\n# Bulwark\r\nif header :contains "subject" "Newsletter" {\r\n  fileinto "INBOX/Newsletter";\r\n}\r\n};
my $blob = upload($filters);
$r = call('SieveScript/set', { create => { 'new-script' => { name => 'filters', blobId => $blob } },
                               onSuccessActivateScript => '#new-script' });
is($r->[0], 'SieveScript/set', 'create');
my $created = $r->[1]{created}{'new-script'};
ok($created && $created->{id}, '... created, with an id') or diag explain $r;
is_deeply($created->{isActive}, JSON::true, '... reported active (S2.4)');
like($created->{blobId}, qr/\As-[0-9a-f]{40}\z/, '... and the server\'s blobId');
is_deeply($r->[1]{updated}, { $all->{sogo}{id} => { isActive => JSON::false } }, 'the script it replaced: reported inactive');
is($srv{scripts}{filters}, $filters, 'the server has it');
is($srv{active}, 'filters', '... active');
is($r->[1]{oldState}, $state0, 'oldState is the state before');
isnt($r->[1]{newState}, $state0, 'newState is a new state');
my $fid = $created->{id};

my $c = call('SieveScript/changes', { sinceState => $state0 });
is_deeply([ $c->[1]{created}, [ sort @{ $c->[1]{updated} } ], $c->[1]{destroyed} ],
          [ [$fid], [ $all->{sogo}{id} ], [] ], '/changes: the create and the deactivation');
is($c->[1]{newState}, $r->[1]{newState}, '... up to the new state');

# createdIds
my $full = $api->handle_request({ using => \@USING, methodCalls => [
  ['SieveScript/set', { accountId => 'sv', create => { x => { name => 'second', blobId => upload("keep;\r\n") } } }, 'a'],
  ['SieveScript/get', { accountId => 'sv', ids => ['#x'], properties => ['name'] }, 'b'],
] });
is($full->{methodResponses}[1][1]{list}[0]{name}, 'second', 'a creation reference names the new script');

# name rules
$r = call('SieveScript/set', { create => {
  dup     => { name => 'filters', blobId => upload("keep;\r\n") },
  ctl     => { name => "a\nb", blobId => upload("keep;\r\n") },
  noblob  => { name => 'x1', blobId => 'f-999999' },
  empty   => { name => 'x2', blobId => upload('') },
  bogus   => { name => 'x3', blobId => upload("bogus;\r\n") },
  big     => { name => 'x4', blobId => upload('#' x 2000) },
  active  => { name => 'x5', blobId => upload("keep;\r\n"), isActive => JSON::true },
  unknown => { name => 'x6', blobId => upload("keep;\r\n"), content => 'x' },
} });
my $nc = $r->[1]{notCreated};
is_deeply($nc->{dup}, { type => 'alreadyExists', existingId => $fid }, 'a taken name: alreadyExists with existingId');
is_deeply([ $nc->{ctl}{type}, $nc->{ctl}{properties} ], ['invalidProperties', ['name']], 'a control character in the name');
is_deeply([ $nc->{noblob}{type}, $nc->{noblob}{properties} ], ['invalidProperties', ['blobId']], 'a blob that is not there');
is($nc->{empty}{type}, 'invalidSieve', 'an empty script');
is($nc->{bogus}{type}, 'invalidSieve', 'a script the server refuses');
like($nc->{bogus}{description}, qr/line 1/, '... with the server\'s line number');
is($nc->{big}{type}, 'tooLarge', 'too large');
is_deeply([ $nc->{active}{type}, $nc->{active}{properties} ], ['invalidProperties', ['isActive']], 'isActive is server-set');
is_deeply($nc->{unknown}{properties}, ['content'], 'an unknown property');
ok(!$r->[1]{created}, 'nothing created');
ok(!exists $srv{scripts}{x3}, '... and nothing stored');

# a name the server chooses
$r = call('SieveScript/set', { create => { n => { name => undef, blobId => upload("keep;\r\n") } } });
like($r->[1]{created}{n}{name}, qr/\Ascript-\d{8}T\d{6}\z/, 'no name: the server names it, and says so');

# over quota (the server takes 5)
$r = call('SieveScript/set', { create => { q => { name => 'sixth', blobId => upload("keep;\r\n") } } });
is($r->[1]{notCreated}{q}{type}, 'overQuota', 'one script too many: overQuota');

# --- update: content, as Bulwark does, then a rename ---
my $before = call('SieveScript/get', { ids => [] })->[1]{state};
my $filters2 = $filters =~ s/Newsletter"/Werbung"/r;
my $blob2 = upload($filters2);
$r = call('SieveScript/set', { update => { $fid => { blobId => $blob2 } }, onSuccessActivateScript => $fid });
is_deeply($r->[1]{updated}{$fid}, { blobId => 's-' . Digest::SHA::sha1_hex($filters2) }, 'update: the server\'s blobId reported');
is($srv{scripts}{filters}, $filters2, '... stored');
is(blob(get_all()->{filters}{blobId}), $filters2, '... and served');
is($srv{active}, 'filters', 'activating the active script changes nothing');

$r = call('SieveScript/set', { update => { $fid => { name => 'Bulwark Filter' } } });
ok(exists $r->[1]{updated}{$fid}, 'rename');
is($srv{active}, 'Bulwark Filter', '... on the server, still active');
is(get_all()->{'Bulwark Filter'}{id}, $fid, '... the id stays');

$r = call('SieveScript/set', { update => { $fid => { name => 'second' } } });
is($r->[1]{notUpdated}{$fid}{type}, 'alreadyExists', 'rename onto a taken name: alreadyExists');
$r = call('SieveScript/set', { update => { $fid => { blobId => upload("bogus;\r\n"), name => 'other' } } });
is($r->[1]{notUpdated}{$fid}{type}, 'invalidSieve', 'a bad script and a new name: invalidSieve');
ok(exists $srv{scripts}{'Bulwark Filter'} && !exists $srv{scripts}{other}, '... and the name did not change either');
$r = call('SieveScript/set', { update => { $fid => { isActive => JSON::false } } });
is_deeply($r->[1]{notUpdated}{$fid}{properties}, ['isActive'], 'isActive cannot be patched');
$r = call('SieveScript/set', { update => { $fid => { isActive => JSON::true, id => $fid } } });
ok(exists $r->[1]{updated}{$fid}, '... except to what it is; id too');
$r = call('SieveScript/set', { update => { nope => { name => 'x' } } });
is($r->[1]{notUpdated}{nope}{type}, 'notFound', 'update of an unknown id: notFound');

# --- destroy: not the active one (S2.4) ---
$r = call('SieveScript/set', { destroy => [$fid] });
is($r->[1]{notDestroyed}{$fid}{type}, 'sieveIsActive', 'the active script: sieveIsActive');
# Bulwark's deactivate, then destroy in a second call
$r = call('SieveScript/set', { onSuccessDeactivateScript => JSON::true });
is_deeply($r->[1]{updated}, { $fid => { isActive => JSON::false } }, 'deactivate: reported');
is($srv{active}, undef, '... no script active on the server');
$r = call('SieveScript/set', { destroy => [$fid] });
is_deeply($r->[1]{destroyed}, [$fid], 'then destroy');
ok(!exists $srv{scripts}{'Bulwark Filter'}, '... gone from the server');
$r = call('SieveScript/get', { ids => [$fid] });
is_deeply($r->[1]{notFound}, [$fid], '... and from the mirror');

# activation is only on success; an unknown id is ignored
my $sid = get_all()->{sogo}{id};
$r = call('SieveScript/set', { destroy => ['nope'], onSuccessActivateScript => $sid });
ok($r->[1]{notDestroyed}{nope} && !$r->[1]{updated}, 'a failure: no activation');
is($srv{active}, undef, '... on the server either');
$r = call('SieveScript/set', { onSuccessActivateScript => 'nope' });
is($r->[0], 'SieveScript/set', 'an unknown id to activate is ignored (S2.4)');
$r = call('SieveScript/set', { onSuccessActivateScript => $sid, onSuccessDeactivateScript => JSON::true });
is_deeply($r->[1]{updated}, { $sid => { isActive => JSON::true } }, 'deactivate and activate: the activation wins (deactivation first)');
is($srv{active}, 'sogo', '... on the server');

# --- changes another client makes are picked up by the sync ---
my $s1 = call('SieveScript/get', { ids => [] })->[1]{state};
$srv{scripts}{roundcube} = "keep;\r\n";
$srv{scripts}{sogo} = "discard;\r\n";
delete $srv{scripts}{second};
$db->begin(); $db->dupdate('iserver', { lastsievesync => 0 }); $db->commit();   # make it due
$c = call('SieveScript/changes', { sinceState => $s1 });
is(scalar @{ $c->[1]{created} }, 1, 'a script another client made: created');
is_deeply($c->[1]{updated}, [$sid], 'one it changed: updated');
is(scalar @{ $c->[1]{destroyed} }, 1, 'one it deleted: destroyed');
$r = call('SieveScript/get', { ids => [], properties => ['id'] });
is($r->[1]{state}, $c->[1]{newState}, '/get and /changes agree on the state');

# not synced again within a minute
$srv{calls} = [];
call('SieveScript/get', { ids => [] });
is_deeply($srv{calls}, [], 'a poll within a minute asks the server nothing');

# --- query and queryChanges ---
my $q = call('SieveScript/query', { sort => [ { property => 'isActive', isAscending => JSON::false }, { property => 'name' } ] });
my %names = map { $_->{id} => $_->{name} } values %{ get_all() };
is($names{ $q->[1]{ids}[0] }, 'sogo', 'query: the active one first');
is($q->[1]{total}, undef, 'no total unless asked');
$q = call('SieveScript/query', { filter => { name => 'round' }, calculateTotal => JSON::true });
is_deeply([ map { $names{$_} } @{ $q->[1]{ids} } ], ['roundcube'], 'filter by name');
is($q->[1]{total}, 1, 'total');
$q = call('SieveScript/query', { filter => { isActive => JSON::false } });
ok(!(grep { $names{$_} eq 'sogo' } @{ $q->[1]{ids} }), 'filter by isActive');
$q = call('SieveScript/query', { sort => [ { property => 'blobId' } ] });
is($q->[1]{type}, 'unsupportedSort', 'an unsupported sort');
$q = call('SieveScript/query', { filter => { content => 'x' } });
is($q->[1]{type}, 'unsupportedFilter', 'an unsupported filter');
$q = call('SieveScript/query', { filter => { isActive => 'yes' } });
is($q->[1]{type}, 'invalidArguments', 'a filter value of the wrong type');

$q = call('SieveScript/query', { sort => [ { property => 'name' } ] });
my $qs = $q->[1]{queryState};
my $rc_id = (grep { $names{$_} eq 'roundcube' } keys %names)[0];
call('SieveScript/set', { update => { $rc_id => { name => 'aaa' } } });
my $qc = call('SieveScript/queryChanges', { sinceQueryState => $qs, sort => [ { property => 'name' } ] });
is($qc->[0], 'SieveScript/queryChanges', 'queryChanges');
is_deeply($qc->[1]{removed}, [$rc_id], '... the renamed script is removed');
is_deeply($qc->[1]{added}, [ { id => $rc_id, index => 0 } ], '... and added where it now sorts');
$qc = call('SieveScript/queryChanges', { sinceQueryState => '999999', sort => [ { property => 'name' } ] });
is($qc->[1]{type}, 'cannotCalculateChanges', 'from a state never seen: cannotCalculateChanges');

# --- validate ---
$r = call('SieveScript/validate', { blobId => upload("keep;\r\n") });
is_deeply([ $r->[0], $r->[1]{error} ], ['SieveScript/validate', undef], 'validate: a good script');
$r = call('SieveScript/validate', { blobId => upload("bogus;\r\n") });
is($r->[1]{error}{type}, 'invalidSieve', 'validate: a bad one');
like($r->[1]{error}{description}, qr/line 1/, '... where');
$r = call('SieveScript/validate', { blobId => 'f-999999' });
is_deeply([ $r->[0], $r->[1]{type} ], ['error', 'invalidArguments'], 'validate: no such blob');

# --- a server that went away: a write fails, the mirror stays ---
$srv{down} = 1;
@warnings = ();
$r = call('SieveScript/set', { create => { d => { name => 'down', blobId => upload("keep;\r\n") } } });
is($r->[1]{notCreated}{d}{type}, 'serverFail', 'server down: the create is serverFail');
like($r->[1]{notCreated}{d}{description}, qr/Connection refused/, '... saying why');
$r = call('SieveScript/get', { ids => undef });
is($r->[0], 'SieveScript/get', 'reads are served from the mirror');
$srv{down} = 0;
@warnings = ();

# --- the session: from the parent's account details too ---
my $caps = JMAP::Capabilities::imap_account_capabilities({ sieveFeatures => $iserver->{sieveFeatures} });
ok($caps->{'urn:ietf:params:jmap:sieve'}, 'the parent\'s account details give the capability');
is(JMAP::Sieve::session_capability(JMAP::Capabilities::sieve_features($iserver))->{implementation},
   'Dovecot Pigeonhole', '... and the session\'s implementation');

is_deeply(\@warnings, [], 'no stray warnings') or diag @warnings;

# --- schema v20 adds Sieve to an older database
$db->begin();
$db->dbh->do('DROP TABLE jsievescripts');
$db->dbh->do('ALTER TABLE account DROP COLUMN jstateSieveScript');
$db->dbh->do("ALTER TABLE iserver DROP COLUMN $_") for qw(sieveFeatures lastsievesync);
$db->dbh->do('PRAGMA user_version = 19');
$db->commit();
my $again = JMAP::ImapDB->new('sv');
$again->begin();
my ($v) = $again->dbh->selectrow_array('PRAGMA user_version');
my %has = map { my $t = $_; ($t => { map { $_->[1] => 1 } @{ $again->dbh->selectall_arrayref("PRAGMA table_info($t)") } }) }
          qw(jsievescripts account iserver);
my $user = $again->get_user();
$again->commit();
is($v, 20, 'migrated to v20');
ok($has{jsievescripts}{jsieveid} && $has{jsievescripts}{content}, 'jsievescripts is there');
ok($has{account}{jstateSieveScript}, 'account.jstateSieveScript');
is($user->{jstateSieveScript}, 1, '... starting at 1');
ok($has{iserver}{sieveFeatures} && $has{iserver}{lastsievesync}, 'iserver keeps the features and the last sync');

done_testing;
