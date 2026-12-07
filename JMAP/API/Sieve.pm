package JMAP::API;
use strict;
use warnings;
use Digest::SHA ();
use Encode ();
use JSON;
use JMAP::QueryChanges;
use JMAP::Sieve;

# JMAP Sieve (RFC 9661): the SieveScript methods, over the account's
# ManageSieve server (RFC 5804).  Reads come from the mirror in
# jsievescripts, synced when it is more than $SIEVE_MAXAGE seconds old;
# writes go to the server, then to the mirror (JMAP::ImapDB::sieve_*).  An
# account whose server has no ManageSieve has no Sieve: every method is
# accountNotSupportedByMethod, as the session does not list the capability
# for it.

our $SIEVE_MAXAGE = 60;

# The account's ManageSieve features, the mirror synced if due; undef for
# an account without Sieve (or another backend).
sub _sieve_ready {
  my $Self = shift;
  my $db = $Self->{db};
  return undef unless $db->can('sieve_features');
  my $f = $db->sieve_features(1) or return undef;
  $db->sieve_sync_if_due($SIEVE_MAXAGE);
  return $f;
}

# The error to answer before anything else, or ()
sub _sieve_precheck {
  my ($Self, $args) = @_;
  return ['error', { type => 'accountNotFound' }]
    if defined $args->{accountId} && $args->{accountId} ne $Self->{db}->accountid();
  return ['error', { type => 'accountNotSupportedByMethod' }] unless $Self->_sieve_ready();
  return ();
}

# A mirror row as a SieveScript (names are octets in the mirror)
sub _sieve_object {
  my ($row) = @_;
  return {
    id       => "$row->{jsieveid}",
    name     => _db_text($row->{name}),
    blobId   => "s-$row->{sha1}",
    isActive => $row->{isActive} ? JSON::true : JSON::false,
  };
}

sub _sieve_rows {
  my $Self = shift;
  $Self->begin();
  my $rows = $Self->{db}->dget('jsievescripts', { active => 1 });
  my $user = $Self->{db}->get_user();
  $Self->commit();
  # an account row get_user has only just made lacks the column's default
  return ($rows, '' . ($user->{jstateSieveScript} // 1));
}

sub api_SieveScript_get {
  my ($Self, $args) = @_;
  my @e = $Self->_sieve_precheck($args);
  return @e if @e;
  my ($rows, $state) = $Self->_sieve_rows();

  my %byid = map { $_->{jsieveid} => $_ } @$rows;
  my (@list, @notFound);
  if (defined $args->{ids}) {
    my %seen;
    for my $id (@{ $args->{ids} }) {
      my $real = $Self->idmap($id) // $id;
      next if $seen{$real}++;
      $byid{$real} ? push(@list, _sieve_object($byid{$real})) : push(@notFound, $id);
    }
  }
  else {
    @list = map { _sieve_object($_) } sort { $a->{jsieveid} cmp $b->{jsieveid} } @$rows;
  }
  if (ref $args->{properties} eq 'ARRAY') {
    my %want = (id => 1, map { $_ => 1 } @{ $args->{properties} });
    for my $item (@list) {
      delete $item->{$_} for grep { !$want{$_} } keys %$item;
    }
  }
  return ['SieveScript/get', {
    accountId => $Self->{db}->accountid(),
    state     => $state,
    list      => \@list,
    notFound  => \@notFound,
  }];
}

sub api_SieveScript_changes {
  my ($Self, $args) = @_;
  my @e = $Self->_sieve_precheck($args);
  return @e if @e;
  return $Self->_table_changes($args,
    method => 'SieveScript/changes',
    table  => 'jsievescripts',
    key    => 'jsieveid',
    state  => sub { '' . ($_[0]{jstateSieveScript} // 1) },
  );
}

# --- query ---

# The first problem with a filter's values (the condition names were
# checked by handle_request), as an invalidArguments error, or ()
sub _sieve_filter_error {
  my ($filter) = @_;
  return () unless ref $filter eq 'HASH';
  if (exists $filter->{operator}) {
    for my $c (@{ $filter->{conditions} || [] }) {
      my @e = _sieve_filter_error($c);
      return @e if @e;
    }
    return ();
  }
  my $why = JMAP::Sieve::condition_problem($filter) or return ();
  return ['error', { type => 'invalidArguments', arguments => ['filter'], description => $why }];
}

sub _sieve_sort_error {
  my ($sort) = @_;
  for my $c (@{ $sort || [] }) {
    return ['error', { type => 'unsupportedSort', sort => $c }]
      unless ref $c eq 'HASH' && $JMAP::Sieve::SORT_PROPERTIES{ $c->{property} // '' };
  }
  return ();
}

# The ids of the scripts matching the query, in its order
sub _sieve_query_ids {
  my ($rows, $args) = @_;
  my @scripts = map { { id => "$_->{jsieveid}", name => _db_text($_->{name}), isActive => $_->{isActive} } } @$rows;
  @scripts = grep { my $s = $_; _filter_matches($args->{filter}, sub { JMAP::Sieve::condition_matches($s, $_[0]) }) } @scripts
    if defined $args->{filter};
  return [ map { $_->{id} } @{ JMAP::Sieve::sort_scripts(\@scripts, $args->{sort}) } ];
}

sub api_SieveScript_query {
  my ($Self, $args) = @_;
  for my $e ([ _sieve_sort_error($args->{sort}) ], [ _sieve_filter_error($args->{filter}) ]) {
    return @$e if @$e;
  }
  my @e = $Self->_sieve_precheck($args);
  return @e if @e;
  my ($rows, $state) = $Self->_sieve_rows();
  my $ids = _sieve_query_ids($rows, $args);
  $Self->{db}->save_query('SieveScript', { filter => $args->{filter}, sort => $args->{sort} }, $state, $ids);

  my ($start, $end) = $Self->_apply_window([ map { { id => $_ } } @$ids ], $args, sub { $_[0]{id} });
  return ['error', { type => 'anchorNotFound' }] unless defined $start;
  return ['SieveScript/query', {
    accountId           => $Self->{db}->accountid(),
    queryState          => $state,
    canCalculateChanges => JSON::true,
    position            => $start + 0,
    total               => scalar(@$ids),
    ids                 => [ @$ids[$start .. $end] ],
  }];
}

sub api_SieveScript_queryChanges {
  my ($Self, $args) = @_;
  for my $e ([ _sieve_sort_error($args->{sort}) ], [ _sieve_filter_error($args->{filter}) ]) {
    return @$e if @$e;
  }
  my @e = $Self->_sieve_precheck($args);
  return @e if @e;
  my $since = $args->{sinceQueryState};
  return ['error', { type => 'invalidArguments', arguments => ['sinceQueryState'] }]
    unless defined $since && $since =~ /\A[0-9]+\z/;

  $Self->begin();
  my $user = $Self->{db}->get_user();
  my $all  = $Self->{db}->dget('jsievescripts', {});
  $Self->commit();
  my $state = '' . ($user->{jstateSieveScript} // 1);
  return ['error', { type => 'cannotCalculateChanges', newQueryState => $state }]
    if $user->{jdeletedmodseq} && $since <= $user->{jdeletedmodseq};

  my $params = { filter => $args->{filter}, sort => $args->{sort} };
  my $old = $Self->{db}->load_query('SieveScript', $params, $since);
  return ['error', { type => 'cannotCalculateChanges', newQueryState => $state }] unless defined $old;

  my $new = _sieve_query_ids([ grep { $_->{active} } @$all ], $args);
  # name and isActive are mutable: every script changed since is reported
  my %changed = map { $_->{jsieveid} => 1 } grep { ($_->{jmodseq} // 0) > $since } @$all;
  my ($removed, $added) = JMAP::QueryChanges::diff($old, $new, \%changed);
  if (defined $args->{upToId}) {
    my ($cut) = grep { $new->[$_] eq $args->{upToId} } 0 .. $#$new;
    $added = [ grep { $_->{index} <= $cut } @$added ] if defined $cut;
  }
  return ['error', { type => 'tooManyChanges' }]
    if $args->{maxChanges} && @$removed + @$added > $args->{maxChanges};
  $Self->{db}->save_query('SieveScript', $params, $state, $new);

  return ['SieveScript/queryChanges', {
    accountId     => $Self->{db}->accountid(),
    oldQueryState => "$since",
    newQueryState => $state,
    total         => scalar(@$new),
    removed       => [ map { "$_" } @$removed ],
    added         => $added,
  }];
}

# --- set ---

# The content of the blob a create or update names, or a SetError
sub _sieve_blob_content {
  my ($Self, $blobId) = @_;
  return (undef, { type => 'invalidProperties', properties => ['blobId'] })
    unless defined $blobId && !ref $blobId && length $blobId;
  my $real = $Self->idmap($blobId) // $blobId;
  my ($type, $content) = eval { $Self->{db}->get_blob($real) };
  $Self->{db}->reset() if $Self->{db}->in_transaction();
  return (undef, { type => 'invalidProperties', properties => ['blobId'], description => "blob $blobId not found" })
    unless defined $content;
  if (my $why = JMAP::Sieve::content_problem($content)) {
    return (undef, { type => 'invalidSieve', description => $why });
  }
  return ($content, undef);
}

# A name for a script created without one: "script-<date>", unique
sub _sieve_default_name {
  my ($taken) = @_;
  my @t = gmtime();
  my $base = sprintf('script-%04d%02d%02dT%02d%02d%02d', $t[5] + 1900, $t[4] + 1, @t[3, 2, 1, 0]);
  my $name = $base;
  my $n = 0;
  $name = "$base-" . ++$n while $taken->{$name};
  return $name;
}

# A ManageSieve command that may die (the server went away): its answer,
# or a refusal standing for the failure
sub _sieve_try {
  my ($Self, $method, @args) = @_;
  my $r = eval { $Self->{db}->$method(@args) };
  return $r if $r;
  my $err = $@ || "no answer\n";
  warn "SieveScript/set: $method: $err";
  return { ok => 0, failed => 1, message => JMAP::Dispatch::brief_error($err) };
}

sub _sieve_set_error {
  my ($r, $what) = @_;
  return { type => 'serverFail', description => $r->{message} } if $r->{failed};
  return JMAP::Sieve::refusal_error($r, $what);
}

# In the mirror, as one transaction
sub _sieve_mirror {
  my ($Self, $method, @args) = @_;
  $Self->begin();
  my $res = $Self->{db}->$method(@args);
  $Self->commit();
  return $res;
}

my %SIEVE_CLIENT_PROPS = map { $_ => 1 } qw(name blobId);

sub api_SieveScript_set {
  my ($Self, $args) = @_;
  my @e = $Self->_sieve_precheck($args);
  return @e if @e;
  my $features = $Self->{db}->sieve_features();
  my ($rows, $oldState) = $Self->_sieve_rows();

  # the scripts as they stand, kept up to date as the call goes on
  my %script = map { $_->{jsieveid} => { name => $_->{name}, sha1 => $_->{sha1}, isActive => $_->{isActive} } } @$rows;
  my $byname = sub { my ($n) = @_; my ($id) = grep { $script{$_}{name} eq $n } keys %script; $id };

  my (%created, %notCreated, %updated, %notUpdated, @destroyed, %notDestroyed);

  # RFC 8620 S5.3: creates, then updates, then destroys
  for my $cid (sort keys %{ $args->{create} || {} }) {
    my $obj = $args->{create}{$cid};
    unless (ref $obj eq 'HASH') {
      $notCreated{$cid} = { type => 'invalidProperties', description => 'a SieveScript must be an object' };
      next;
    }
    # isActive is server-set: only its default may be given
    my @bad = grep { !$SIEVE_CLIENT_PROPS{$_} && !($_ eq 'isActive' && ref $obj->{isActive} && !$obj->{isActive}) } sort keys %$obj;
    if (@bad) {
      $notCreated{$cid} = { type => 'invalidProperties', properties => \@bad };
      next;
    }
    my $name = $obj->{name};
    my $defaulted = !defined $name;
    $name = _sieve_default_name({ map { _db_text($_->{name}) => 1 } values %script }) if $defaulted;
    if (my $why = JMAP::Sieve::name_problem($name)) {
      $notCreated{$cid} = { type => 'invalidProperties', properties => ['name'], description => $why };
      next;
    }
    my ($content, $err) = $Self->_sieve_blob_content($obj->{blobId});
    if ($err) { $notCreated{$cid} = $err; next }
    my $octets = Encode::encode_utf8($name);
    if (my $existing = $byname->($octets)) {
      $notCreated{$cid} = { type => 'alreadyExists', existingId => "$existing" };
      next;
    }
    my $r = $Self->_sieve_try('sieve_cmd', 'putscript', $octets, $content);
    unless ($r->{ok}) {
      $notCreated{$cid} = _sieve_set_error($r, 'script');
      next;
    }
    my $id = $Self->_sieve_mirror('sieve_mirror_create', $octets, $content, 0);
    my $sha1 = Digest::SHA::sha1_hex($content);
    $script{$id} = { name => $octets, sha1 => $sha1, isActive => 0 };
    $Self->setid($cid, $id);
    $created{$cid} = {
      id       => "$id",
      blobId   => "s-$sha1",
      isActive => JSON::false,
      ($defaulted ? (name => $name) : ()),
    };
  }

  for my $key (sort keys %{ $args->{update} || {} }) {
    my $patch = $args->{update}{$key};
    my $id = $Self->idmap($key) // $key;
    my $cur = $script{$id};
    unless ($cur) {
      $notUpdated{$key} = { type => 'notFound' };
      next;
    }
    unless (ref $patch eq 'HASH') {
      $notUpdated{$key} = { type => 'invalidPatch' };
      next;
    }
    # id and isActive may be given, at their current values only
    my @bad = grep {
      !$SIEVE_CLIENT_PROPS{$_}
      && !($_ eq 'id' && defined $patch->{id} && $patch->{id} eq $id)
      && !($_ eq 'isActive' && ref $patch->{isActive} && !!$patch->{isActive} == !!$cur->{isActive})
    } sort keys %$patch;
    if (@bad) {
      $notUpdated{$key} = { type => 'invalidProperties', properties => \@bad };
      next;
    }
    my ($newname, $content);
    if (exists $patch->{name}) {
      if (my $why = JMAP::Sieve::name_problem($patch->{name})) {
        $notUpdated{$key} = { type => 'invalidProperties', properties => ['name'], description => $why };
        next;
      }
      $newname = Encode::encode_utf8($patch->{name});
      undef $newname if $newname eq $cur->{name};
    }
    if (exists $patch->{blobId}) {
      my $err;
      ($content, $err) = $Self->_sieve_blob_content($patch->{blobId});
      if ($err) { $notUpdated{$key} = $err; next }
    }
    if (defined $newname and my $other = $byname->($newname)) {
      $notUpdated{$key} = { type => 'alreadyExists', existingId => "$other" };
      next;
    }
    # the content first: a script the server will not take changes nothing
    my $sha1 = defined $content ? Digest::SHA::sha1_hex($content) : $cur->{sha1};
    if (defined $content && $sha1 ne $cur->{sha1}) {
      my $r = $Self->_sieve_try('sieve_cmd', 'putscript', $cur->{name}, $content);
      unless ($r->{ok}) {
        $notUpdated{$key} = _sieve_set_error($r, 'script');
        next;
      }
      $Self->_sieve_mirror('sieve_mirror_update', $id, content => $content);
      $cur->{sha1} = $sha1;
    }
    if (defined $newname) {
      my $r = $Self->_sieve_try('sieve_rename', $cur->{name}, $newname, $features);
      unless ($r->{ok}) {
        $notUpdated{$key} = _sieve_set_error($r, 'name');
        next;
      }
      $Self->_sieve_mirror('sieve_mirror_update', $id, name => $newname);
      $cur->{name} = $newname;
    }
    # the blobId is the server's, not the one the client gave
    $updated{$id} = exists $patch->{blobId} && $patch->{blobId} ne "s-$cur->{sha1}"
      ? { blobId => "s-$cur->{sha1}" } : undef;
  }

  for my $key (@{ $args->{destroy} || [] }) {
    my $id = $Self->idmap($key) // $key;
    my $cur = $script{$id};
    unless ($cur) {
      $notDestroyed{$key} = { type => 'notFound' };
      next;
    }
    # RFC 9661 S2.4: deactivated first, by another SieveScript/set
    if ($cur->{isActive}) {
      $notDestroyed{$key} = { type => 'sieveIsActive' };
      next;
    }
    my $r = $Self->_sieve_try('sieve_cmd', 'deletescript', $cur->{name});
    # one the server no longer has is gone all the same
    unless ($r->{ok} || ($r->{code} // '') eq 'NONEXISTENT') {
      $notDestroyed{$key} = _sieve_set_error($r, 'script');
      next;
    }
    $Self->_sieve_mirror('sieve_mirror_destroy', $id);
    delete $script{$id};
    delete $updated{$id};
    push @destroyed, "$id";
  }

  # RFC 9661 S2.4: only if everything else worked; deactivation first.  An
  # unknown id to activate is ignored.  Every script whose isActive changed
  # is reported, in created or updated.
  unless (%notCreated || %notUpdated || %notDestroyed) {
    my %cid_of = reverse map { $_ => $created{$_}{id} } keys %created;
    my $report = sub {
      my ($id, $active) = @_;
      if (my $cid = $cid_of{$id}) { $created{$cid}{isActive} = $active ? JSON::true : JSON::false }
      else { ($updated{$id} //= {})->{isActive} = $active ? JSON::true : JSON::false }
    };
    my ($was) = grep { $script{$_}{isActive} } sort keys %script;
    my $want = defined $args->{onSuccessActivateScript} ? $Self->idmap($args->{onSuccessActivateScript}) : undef;
    $want = undef unless defined $want && $script{$want};
    my $deactivate = $args->{onSuccessDeactivateScript} && defined $was && !(defined $want && $want eq $was);
    if (defined $want && !(defined $was && $want eq $was)) {
      # SETACTIVE of another script deactivates the old one in the same step
      my $r = $Self->_sieve_try('sieve_cmd', 'setactive', $script{$want}{name});
      if ($r->{ok}) {
        if (defined $was) {
          $Self->_sieve_mirror('sieve_mirror_update', $was, isActive => 0);
          $script{$was}{isActive} = 0;
          $report->($was, 0);
        }
        $Self->_sieve_mirror('sieve_mirror_update', $want, isActive => 1);
        $script{$want}{isActive} = 1;
        $report->($want, 1);
      }
      else {
        warn "SieveScript/set: activating $want failed: " . ($r->{message} // $r->{code} // '?') . "\n";
      }
    }
    elsif ($deactivate) {
      my $r = $Self->_sieve_try('sieve_cmd', 'setactive', '');
      if ($r->{ok}) {
        $Self->_sieve_mirror('sieve_mirror_update', $was, isActive => 0);
        $script{$was}{isActive} = 0;
        $report->($was, 0);
      }
      else {
        warn "SieveScript/set: deactivating failed: " . ($r->{message} // $r->{code} // '?') . "\n";
      }
    }
  }

  my (undef, $newState) = $Self->_sieve_rows();
  return ['SieveScript/set', {
    accountId    => $Self->{db}->accountid(),
    oldState     => $oldState,
    newState     => $newState,
    created      => _nullempty(\%created),
    notCreated   => _nullempty(\%notCreated),
    updated      => _nullempty(\%updated),
    notUpdated   => _nullempty(\%notUpdated),
    destroyed    => _nullempty(\@destroyed),
    notDestroyed => _nullempty(\%notDestroyed),
  }];
}

sub api_SieveScript_validate {
  my ($Self, $args) = @_;
  my @e = $Self->_sieve_precheck($args);
  return @e if @e;
  my ($content, $err) = $Self->_sieve_blob_content($args->{blobId});
  return ['error', { type => 'invalidArguments', arguments => ['blobId'], description => $err->{description} }]
    if $err && $err->{type} ne 'invalidSieve';
  unless ($err) {
    # a server that cannot be asked fails the method (serverFail)
    my $r = $Self->{db}->sieve_check($content, $Self->{db}->sieve_features());
    $err = JMAP::Sieve::refusal_error($r, 'script') unless $r->{ok};
  }
  return ['SieveScript/validate', {
    accountId => $Self->{db}->accountid(),
    error     => $err,
  }];
}

1;
