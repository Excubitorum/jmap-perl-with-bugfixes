package JMAP::API;
use strict;
use warnings;
use JSON;

# RFC 9670 S3 ShareNotifications.  The urn:ietf:params:jmap:principals
# capability, which the proxy advertises for Principal, "represents support
# for the Principal and ShareNotification data types" (S1.5.1); without
# these methods a client asking for notifications got unknownMethod (Bulwark:
# "Failed to load share notifications").
#
# The proxy creates none: a ShareNotification records that another user
# changed this user's rights, and an IMAP, CalDAV or WebDAV server does not
# tell the proxy that (the server only SHOULD create them, S3).  So there are
# never any, the state never changes, and every method answers that, with
# the arguments still checked as RFC 8620 asks.

my $SN_STATE = 'none';

my %SN_PROPS = map { $_ => 1 } qw(id created changedBy objectType objectAccountId objectId
                                  oldRights newRights name);
my %SN_FILTER = map { $_ => 1 } qw(after before objectType objectAccountId);

sub _sn_init {
  my ($Self, $args) = @_;
  my ($user, $accountid) = $Self->_api_init($args);
  return (undef, $Self->_transError(['error', {type => 'accountNotFound'}])) unless defined $accountid;
  $Self->commit();
  return ($accountid);
}

# S3.4.2: "created" MUST be supported for sorting, and is the only one
sub _sn_bad_sort {
  my ($args) = @_;
  return ['error', {type => 'invalidArguments', description => 'sort must be a list'}]
    if defined $args->{sort} && ref $args->{sort} ne 'ARRAY';
  for my $c (@{ $args->{sort} || [] }) {
    return ['error', {type => 'invalidArguments', description => 'a Comparator is an object'}]
      unless ref $c eq 'HASH';
    return ['error', {type => 'unsupportedSort', description => 'ShareNotifications sort by created only'}]
      unless ($c->{property} // '') eq 'created';
  }
  return;
}

sub api_ShareNotification_get {
  my ($Self, $args) = @_;
  my ($accountid, @e) = $Self->_sn_init($args);
  return @e unless defined $accountid;
  if (my @bad = grep { !$SN_PROPS{$_} } @{ $args->{properties} || [] }) {
    return ['error', {type => 'invalidArguments', description => "Unknown properties: @bad"}];
  }
  return ['ShareNotification/get', {
    accountId => $accountid,
    state     => $SN_STATE,
    list      => [],
    notFound  => [ map { "$_" } @{ $args->{ids} || [] } ],
  }];
}

sub api_ShareNotification_changes {
  my ($Self, $args) = @_;
  my ($accountid, @e) = $Self->_sn_init($args);
  return @e unless defined $accountid;
  return ['error', {type => 'invalidArguments', description => 'maxChanges must be positive'}]
    if defined $args->{maxChanges} && !($args->{maxChanges} =~ /\A\d+\z/ && $args->{maxChanges} > 0);
  return ['error', {type => 'cannotCalculateChanges', newState => $SN_STATE}]
    unless ($args->{sinceState} // '') eq $SN_STATE;
  return ['ShareNotification/changes', {
    accountId      => $accountid,
    oldState       => $SN_STATE,
    newState       => $SN_STATE,
    hasMoreChanges => JSON::false,
    created        => [],
    updated        => [],
    destroyed      => [],
  }];
}

# S3.3: only destroy; a create or an update is forbidden
sub api_ShareNotification_set {
  my ($Self, $args) = @_;
  my ($accountid, @e) = $Self->_sn_init($args);
  return @e unless defined $accountid;
  return ['error', {type => 'stateMismatch'}]
    if defined $args->{ifInState} && $args->{ifInState} ne $SN_STATE;
  my %create  = %{ $args->{create}  || {} };
  my %update  = %{ $args->{update}  || {} };
  my @destroy = @{ $args->{destroy} || [] };
  return ['ShareNotification/set', {
    accountId    => $accountid,
    oldState     => $SN_STATE,
    newState     => $SN_STATE,
    created      => undef,
    updated      => undef,
    destroyed    => undef,
    notCreated   => %create  ? { map { $_ => { type => 'forbidden' } } keys %create } : undef,
    notUpdated   => %update  ? { map { $_ => { type => 'forbidden' } } keys %update } : undef,
    notDestroyed => @destroy ? { map { ("$_" => { type => 'notFound' }) } @destroy } : undef,
  }];
}

sub api_ShareNotification_query {
  my ($Self, $args) = @_;
  my ($accountid, @e) = $Self->_sn_init($args);
  return @e unless defined $accountid;
  my @fe = $Self->_check_filter($args->{filter}, \%SN_FILTER);
  return @fe if @fe;
  if (my $bad = _sn_bad_sort($args)) { return $bad }
  return ['error', {type => 'anchorNotFound'}] if defined $args->{anchor};
  return ['ShareNotification/query', {
    accountId           => $accountid,
    queryState          => $SN_STATE,
    canCalculateChanges => JSON::true,
    position            => 0,
    total               => 0,
    ids                 => [],
  }];
}

sub api_ShareNotification_queryChanges {
  my ($Self, $args) = @_;
  my ($accountid, @e) = $Self->_sn_init($args);
  return @e unless defined $accountid;
  my @fe = $Self->_check_filter($args->{filter}, \%SN_FILTER);
  return @fe if @fe;
  if (my $bad = _sn_bad_sort($args)) { return $bad }
  return ['error', {type => 'cannotCalculateChanges', newQueryState => $SN_STATE}]
    unless ($args->{sinceQueryState} // '') eq $SN_STATE;
  return ['ShareNotification/queryChanges', {
    accountId     => $accountid,
    oldQueryState => $SN_STATE,
    newQueryState => $SN_STATE,
    removed       => [],
    added         => [],
    total         => 0,
  }];
}

1;
