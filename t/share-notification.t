#!/usr/bin/perl
# RFC 9670 S3 ShareNotification under urn:ietf:params:jmap:principals.  The
# proxy advertised the capability for Principal but had none of these
# methods, so a client asking for notifications got unknownMethod (Bulwark:
# "Failed to load share notifications").  The proxy creates none, so every
# answer is the empty one, with the arguments still checked.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON ();
use lib '.';

$ENV{JMAP_DATADIR} = tempdir(CLEANUP => 1);
require JMAP::ImapDB;
require JMAP::API;
require JMAP::Dispatch;

my $db = JMAP::ImapDB->new('sn');
my $api = JMAP::API->new($db);

sub call {
  my ($method, $args, $using) = @_;
  $using //= ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:principals'];
  my $r = $api->handle_request({ using => $using, methodCalls => [[$method, { accountId => 'sn', %$args }, 'c']] });
  my ($resp) = grep { ref $_ eq 'ARRAY' && $_->[2] eq 'c' } @{ ref $r eq 'HASH' ? $r->{methodResponses} : $r || [] };
  return $resp;
}
sub error_type { my ($r) = @_; return $r->[0] eq 'error' ? $r->[1]{type} : "no error: $r->[0]" }

is_deeply([JMAP::Dispatch::method_capabilities('ShareNotification/get')], ['urn:ietf:params:jmap:principals'],
          'ShareNotification is under the principals capability');
is(error_type(call('ShareNotification/get', { ids => undef }, ['urn:ietf:params:jmap:core'])), 'unknownMethod',
   'not without the principals capability in using');

my $r = call('ShareNotification/get', { ids => undef });
is($r->[0], 'ShareNotification/get', '/get answers');
is_deeply($r->[1]{list}, [], '/get: there are none');
my $state = $r->[1]{state};
ok(defined $state && length $state, '/get: a state');
is_deeply(call('ShareNotification/get', { ids => ['x1'] })->[1]{notFound}, ['x1'], '/get: an id is not found');
is(error_type(call('ShareNotification/get', { properties => ['bogus'] })), 'invalidArguments', '/get: an unknown property');

$r = call('ShareNotification/changes', { sinceState => $state });
is_deeply([@{ $r->[1] }{qw(oldState newState)}, map { scalar @{ $r->[1]{$_} } } qw(created updated destroyed)],
          [$state, $state, 0, 0, 0], '/changes from the current state: nothing');
is(error_type(call('ShareNotification/changes', { sinceState => 'other' })), 'cannotCalculateChanges',
   '/changes from a state never given');

$r = call('ShareNotification/query', { filter => { objectType => 'Calendar', after => '2026-01-01T00:00:00Z' },
                                       sort => [{ property => 'created', isAscending => JSON::false }],
                                       calculateTotal => JSON::true });
is($r->[0], 'ShareNotification/query', '/query with the filter and sort the RFC defines');
is_deeply([$r->[1]{ids}, $r->[1]{total}, $r->[1]{position}], [[], 0, 0], '/query: none');
my $qstate = $r->[1]{queryState};
is(error_type(call('ShareNotification/query', { filter => { name => 'x' } })), 'unsupportedFilter', '/query: an unknown condition');
is(error_type(call('ShareNotification/query', { sort => [{ property => 'name' }] })), 'unsupportedSort', '/query: only created sorts');
is(error_type(call('ShareNotification/query', { anchor => 'x1' })), 'anchorNotFound', '/query: an anchor that is not there');

$r = call('ShareNotification/queryChanges', { sinceQueryState => $qstate, calculateTotal => JSON::true });
is_deeply([$r->[1]{removed}, $r->[1]{added}, $r->[1]{total}], [[], [], 0], '/queryChanges from the current state: nothing');
is(error_type(call('ShareNotification/queryChanges', { sinceQueryState => 'other' })), 'cannotCalculateChanges',
   '/queryChanges from a state never given');

$r = call('ShareNotification/set', { create => { n1 => { name => 'x' } }, update => { x1 => { name => 'y' } }, destroy => ['x2'] });
is($r->[0], 'ShareNotification/set', '/set answers');
is($r->[1]{notCreated}{n1}{type}, 'forbidden', '/set: a create is forbidden (S3.3)');
is($r->[1]{notUpdated}{x1}{type}, 'forbidden', '/set: an update is forbidden (S3.3)');
is($r->[1]{notDestroyed}{x2}{type}, 'notFound', '/set: destroying one that is not there');
is($r->[1]{newState}, $state, '/set: the state does not change');
is(error_type(call('ShareNotification/set', { ifInState => 'other', destroy => ['x2'] })), 'stateMismatch',
   '/set: ifInState that is not the state');

ok(!$db->in_transaction(), 'no transaction left open');

done_testing();
