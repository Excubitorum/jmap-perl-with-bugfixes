package JMAP::Metadata;
use strict;
use warnings;
use feature qw(fc);

# JMAP Object Metadata (draft-ietf-jmap-metadata-05) for Mailbox, the pure
# part: which namespaces exist and are supported, what a /set may write and
# what it leaves, the /get subselectors and the /query conditions.  No I/O,
# no DB; t/metadata.t covers it.
#
# The proxy keeps the metadata itself (jmailboxes.metadata), not on the IMAP
# server: shared metadata only (no privateMetadata), vendor (domain-name)
# namespaces only (no registered name exists yet, S8.2.6).

use B ();
use JSON ();
use JSON::XS ();

my $json = JSON::XS->new->utf8->canonical;

# What one Mailbox's metadata and an account's metadata may take, as JSON
# octets (S5: the metric is the server's).  Stalwart's defaults are 8 KB per
# namespace and 64 KB per mailbox; Bulwark keeps a plugin's value to 4 KB.
our $MAX_BYTES_PER_OBJECT  = 65536;
our $MAX_BYTES_PER_ACCOUNT = 1048576;

our $CAPABILITY = 'urn:ietf:params:jmap:metadata';

# The account capability (S1.2.1): Mailbox, vendor namespaces, shared only.
sub account_capability {
  return {
    dataTypes => {
      Mailbox => {
        namespaces               => [],
        supportsVendorNamespaces => JSON::true,
        supportsPrivate          => JSON::false,
        maxDepth                 => undef,
      },
    },
  };
}

# S2.1: 'registered' (letters, digits, '-' and '_', no dot), 'vendor' (a
# lowercase domain name in A-label form, at least one dot), or undef for a
# string that is no namespace identifier at all.
sub namespace_kind {
  my ($ns) = @_;
  return undef unless defined $ns && !ref $ns && length $ns;
  return 'registered' if $ns =~ /\A[a-z0-9_-]+\z/;
  return undef if length $ns > 253;
  my @labels = split /\./, $ns, -1;
  return undef unless @labels >= 2;
  for my $label (@labels) {
    return undef unless $label =~ /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/;
  }
  return 'vendor';
}

# S2.1: supported here are vendor namespaces; no registered one is listed.
sub is_supported { return (namespace_kind($_[0]) // '') eq 'vendor' }

sub is_binary {
  my ($v) = @_;
  return ref $v eq 'HASH' && defined $v->{'@type'} && !ref $v->{'@type'} && $v->{'@type'} eq 'Binary';
}

sub _is_base64 {
  my ($s) = @_;
  return 0 if !defined $s || ref $s || length($s) % 4;
  return $s =~ m{\A[A-Za-z0-9+/]*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\z} ? 1 : 0;
}

# S2.1.1: true if a Binary value anywhere in $v is malformed.
sub has_bad_binary {
  my ($v) = @_;
  if (ref $v eq 'HASH') {
    return !(keys %$v == 2 && _is_base64($v->{base64})) if is_binary($v);
    for my $member (values %$v) { return 1 if has_bad_binary($member) }
  }
  elsif (ref $v eq 'ARRAY') {
    for my $item (@$v) { return 1 if has_bad_binary($item) }
  }
  return 0;
}

sub clone {
  my ($v) = @_;
  return $v unless ref $v;
  return $json->decode($json->encode($v));
}

# S2.1.2: two values are equal when their canonical JSON is.
sub equal {
  my ($x, $y) = @_;
  return $json->encode([$x]) eq $json->encode([$y]);
}

# The metadata as stored (canonical JSON, NULL for none) and back.
sub encode {
  my ($m) = @_;
  return undef unless ref $m eq 'HASH' && %$m;
  return $json->encode($m);
}

sub decode {
  my ($s) = @_;
  return {} unless defined $s && length $s;
  my $m = eval { $json->decode($s) };
  return ref $m eq 'HASH' ? $m : {};
}

sub byte_size {
  my ($m) = @_;
  return 0 unless ref $m eq 'HASH' && %$m;
  return length $json->encode($m);
}

# A JSON Pointer segment (RFC 6901): ~1 is "/", ~0 is "~", and a "~" must be
# one of the two.
sub _unescape {
  my ($s) = @_;
  return $s =~ s{~1}{/}gr =~ s{~0}{~}gr;
}

sub path_well_formed {
  my ($path) = @_;
  return 0 unless defined $path && !ref $path && length $path;
  return $path =~ /~(?![01])/ ? 0 : 1;
}

# The segments of a path below "metadata/": namespace first.
sub _segments {
  my ($path) = @_;
  return map { _unescape($_) } split m{/}, $path, -1;
}

my $SETERR = sub {
  my ($type, @props) = @_;
  return (undef, { type => $type, @props ? (properties => [sort @props]) : () });
};

# S3.2: the metadata after one Foo/set update.  $stored is the current value
# ({} for none); $props holds only the update's metadata and privateMetadata
# keys: "metadata" (a whole new value), "metadata/<ns>[/<member>...]" (a
# patch) and the privateMetadata ones.  $using is whether the request lists
# the capability.  Returns the new value, or (undef, SetError), checked in
# the order S3.2 gives: patch errors the request alone shows, then the
# privateMetadata rule (2), unsupported namespaces (3), patch errors of the
# current value, and malformed Binary values (5).  There is no maxDepth (4).
sub apply_update {
  my ($stored, $props, $using) = @_;
  $stored = {} unless ref $stored eq 'HASH';
  my @keys = sort keys %$props;
  return {} unless @keys;    # (nothing asked)

  # "For other requests ... Foo/set MUST reject any write to them"
  return $SETERR->('invalidProperties', @keys) unless $using;

  # One path the prefix of another; a "~" not followed by 0 or 1.
  for my $k (@keys) {
    return $SETERR->('invalidPatch') unless path_well_formed($k);
    for my $other (@keys) {
      return $SETERR->('invalidPatch') if $other ne $k && index($other, "$k/") == 0;
    }
  }

  # 2: no privateMetadata here
  if (my @private = grep { m{\AprivateMetadata(?:/|\z)} } @keys) {
    return $SETERR->('invalidProperties', @private);
  }

  my %new = %{ clone($stored) };

  # 3: every namespace written must be supported, but data in one that is
  # not can still be removed, or kept unchanged by a whole new value (S2.1.2)
  my @bad;
  if (exists $props->{metadata}) {
    my $full = $props->{metadata} // {};    # "In an update, null is equivalent to {}"
    if (ref $full ne 'HASH') {
      push @bad, 'metadata';
    }
    else {
      for my $ns (sort keys %$full) {
        next if is_supported($ns) && ref $full->{$ns} eq 'HASH';
        next if exists $stored->{$ns} && equal($full->{$ns}, $stored->{$ns});
        push @bad, 'metadata';
        last;
      }
    }
  }
  for my $k (grep { m{\Ametadata/} } @keys) {
    my (undef, $ns, @rest) = _segments($k);
    next if is_supported($ns) && (@rest || !defined $props->{$k} || ref $props->{$k} eq 'HASH');
    # removing a whole namespace that is no longer supported; a key that is
    # no namespace identifier at all is always refused
    next if !@rest && !defined $props->{$k} && defined namespace_kind($ns);
    push @bad, $k;
  }
  return $SETERR->('invalidProperties', @bad) if @bad;

  %new = %{ clone($props->{metadata} // {}) } if exists $props->{metadata};

  # Patches below a namespace: the parent must exist, and be an object (not
  # an array, a scalar or a Binary value).  No two paths overlap, so applying
  # them one by one is applying them to the current value.
  for my $k (grep { m{\Ametadata/} } @keys) {
    my (undef, $ns, @rest) = _segments($k);
    my $value = $props->{$k};
    if (!@rest) {
      if (defined $value) { $new{$ns} = clone($value) }
      else                { delete $new{$ns} }
      next;
    }
    my $last = pop @rest;
    my $target = $new{$ns};
    for my $seg (@rest) {
      return $SETERR->('invalidPatch') unless ref $target eq 'HASH' && !is_binary($target) && exists $target->{$seg};
      $target = $target->{$seg};
    }
    return $SETERR->('invalidPatch') unless ref $target eq 'HASH' && !is_binary($target);
    if (defined $value) { $target->{$last} = clone($value) }
    else                { delete $target->{$last} }
  }

  # 5: a Binary value must be exactly @type and padded base64
  for my $ns (sort keys %new) {
    next if exists $stored->{$ns} && equal($new{$ns}, $stored->{$ns});
    return $SETERR->('invalidProperties', 'metadata') if has_bad_binary($new{$ns});
  }

  return \%new;
}

# S3.2: a create's metadata is a whole object, never null.  Returns the
# value, or (undef, SetError).
sub create_value {
  my ($value, $using) = @_;
  return $SETERR->('invalidProperties', 'metadata') unless $using && ref $value eq 'HASH';
  for my $ns (keys %$value) {
    return $SETERR->('invalidProperties', 'metadata')
      unless is_supported($ns) && ref $value->{$ns} eq 'HASH' && !has_bad_binary($value->{$ns});
  }
  return clone($value);
}

# S3.1: what a /get's properties ask for.  Returns ($error, $selection):
# $error is set when an entry starting "metadata/" or "privateMetadata/" is
# not that prefix plus a namespace identifier; $selection is undef (no
# metadata), 'all', or a hash of the namespaces asked for.  With no
# properties, metadata is a default property only when the request lists
# the capability.
sub get_selection {
  my ($properties, $using) = @_;
  return (undef, $using ? 'all' : undef) unless ref $properties eq 'ARRAY';
  my ($all, %ns);
  for my $p (@$properties) {
    next unless defined $p && !ref $p;
    $all = 1 if $p eq 'metadata';
    if ($p =~ m{\A(metadata|privateMetadata)/(.*)\z}s) {
      my ($root, $name) = ($1, $2);
      return ("invalid property $p") unless defined namespace_kind($name);
      $ns{$name} = 1 if $root eq 'metadata';
    }
  }
  return (undef, 'all') if $all;
  return (undef, %ns ? \%ns : undef);
}

# Whether a /get property entry is one of the metadata ones (handled by
# get_selection), so the general check of property names lets it through.
sub is_get_property {
  my ($p) = @_;
  return defined $p && !ref $p && $p =~ m{\A(?:metadata|privateMetadata)(?:/|\z)} ? 1 : 0;
}

# The metadata a /get returns for $selection ('all' or a hash of namespaces).
sub select_value {
  my ($metadata, $selection) = @_;
  $metadata = {} unless ref $metadata eq 'HASH';
  return clone($metadata) if !ref $selection;
  return { map { exists $metadata->{$_} ? ($_ => clone($metadata->{$_})) : () } sort keys %$selection };
}

# The /query conditions (S3.6) this server has; privateMetadata* ones are
# unsupportedFilter (supportsPrivate is false).
our @FILTER_CONDITIONS = qw(metadataExists metadataTextContains metadataTextEquals);

# Whether a filter tree uses a metadata condition.
sub filter_uses {
  my ($filter) = @_;
  return 0 unless ref $filter eq 'HASH';
  if (exists $filter->{operator}) {
    for my $c (@{ ref $filter->{conditions} eq 'ARRAY' ? $filter->{conditions} : [] }) {
      return 1 if filter_uses($c);
    }
    return 0;
  }
  return grep({ exists $filter->{$_} } @FILTER_CONDITIONS) ? 1 : 0;
}

# A description of the first malformed metadata condition in a filter tree
# (S3.6: "MUST be rejected with an invalidArguments error"), or undef.
sub filter_problem {
  my ($filter) = @_;
  return undef unless ref $filter eq 'HASH';
  if (exists $filter->{operator}) {
    for my $c (@{ ref $filter->{conditions} eq 'ARRAY' ? $filter->{conditions} : [] }) {
      my $why = filter_problem($c);
      return $why if $why;
    }
    return undef;
  }
  if (exists $filter->{metadataExists}) {
    return 'metadataExists must be a path' unless path_well_formed($filter->{metadataExists});
  }
  for my $cond (qw(metadataTextContains metadataTextEquals)) {
    next unless exists $filter->{$cond};
    my $m = $filter->{$cond};
    return "$cond must be a MetadataTextMatch"
      unless ref $m eq 'HASH' && path_well_formed($m->{path}) && defined $m->{value} && !ref $m->{value};
  }
  return undef;
}

# The value at a path (namespace, then members), as (1, $value) or ().
sub lookup {
  my ($metadata, $path) = @_;
  return () unless ref $metadata eq 'HASH' && path_well_formed($path);
  my ($ns, @rest) = _segments($path);
  return () unless exists $metadata->{$ns};
  my $v = $metadata->{$ns};
  for my $seg (@rest) {
    return () unless ref $v eq 'HASH' && !is_binary($v) && exists $v->{$seg};
    $v = $v->{$seg};
  }
  return (1, $v);
}

# Whether a decoded JSON value is a string (S3.6: the text conditions match
# strings only, not the number 1 for "1").  JSON::XS gives a string the
# string flag alone; a number has a numeric one, also once it was compared as
# a string.
sub _is_string {
  my ($v) = @_;
  return 0 if !defined $v || ref $v;
  my $flags = B::svref_2object(\$v)->FLAGS;
  return ($flags & B::SVf_POK) && !($flags & (B::SVf_IOK | B::SVf_NOK)) ? 1 : 0;
}

# Whether the metadata conditions of one FilterCondition hold.
sub condition_matches {
  my ($metadata, $cond) = @_;
  if (exists $cond->{metadataExists}) {
    my $path = $cond->{metadataExists};
    my ($found, $v) = lookup($metadata, $path);
    return 0 unless $found;
    # a namespace on its own only when it is not {}
    return 0 if $path !~ m{/} && !(ref $v eq 'HASH' && %$v);
  }
  if (my $m = $cond->{metadataTextContains}) {
    my ($found, $v) = lookup($metadata, $m->{path});
    return 0 unless $found && _is_string($v);
    return 0 unless index(fc($v), fc($m->{value})) >= 0;
  }
  if (my $m = $cond->{metadataTextEquals}) {
    my ($found, $v) = lookup($metadata, $m->{path});
    return 0 unless $found && _is_string($v) && $v eq $m->{value};
  }
  return 1;
}

1;
