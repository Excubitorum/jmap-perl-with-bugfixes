#!/usr/bin/perl -c

use strict;
use warnings;

package JMAP::Sieve;

# JMAP Sieve (RFC 9661) over ManageSieve (RFC 5804): what is pure about it.
# The capability objects from what the server said about itself, the
# script name rules, a ManageSieve refusal as a SetError, and the
# SieveScript/query filter and sort.  No I/O, no DB; t/sieve.t covers it.
# The scripts themselves are mirrored in jsievescripts (JMAP::DB) and
# synced by JMAP::ImapDB::sieve_sync; JMAP/API/Sieve.pm has the methods.

use Encode ();
use JSON ();
use JMAP::Collation;

our $CAPABILITY = 'urn:ietf:params:jmap:sieve';

# RFC 9661 S1.2.1: at least 512 octets, for ManageSieve
our $MAX_NAME_OCTETS = 512;

# Extensions the server has that are not passed on to clients:
# - mailboxid (RFC 9042) names a fileinto target by the IMAP server's
#   MAILBOXID, which a Mailbox id of this proxy is not: a client offered it
#   writes ':mailboxid "<proxy id>"', and the server files into the wrong
#   mailbox or none.
our %HIDDEN_EXTENSIONS = map { $_ => 1 } qw(mailboxid);

# What iserver.sieveFeatures keeps: the server's ManageSieve capabilities
# (JMAP::Sync::ManageSieve::capabilities, names upper-cased), as read after
# login.
sub features_from_capabilities {
  my ($c) = @_;
  $c ||= {};
  my $num = sub { defined $_[0] && $_[0] =~ /\A[0-9]{1,9}\z/ ? $_[0] + 0 : undef };
  return {
    implementation => (defined $c->{IMPLEMENTATION} && length $c->{IMPLEMENTATION}
                       ? "$c->{IMPLEMENTATION}" : 'ManageSieve'),
    extensions     => [ split ' ', $c->{SIEVE} // '' ],
    notify         => defined $c->{NOTIFY} ? [ split ' ', $c->{NOTIFY} ] : undef,
    maxRedirects   => $num->($c->{MAXREDIRECTS}),
    version        => $c->{VERSION},
  };
}

my $CANON = JSON->new->canonical->utf8;
sub encode_features { return $CANON->encode($_[0]) }

# The features iserver.sieveFeatures holds, or undef for none (never
# probed, or a value that does not parse)
sub decode_features {
  my ($json) = @_;
  return undef unless defined $json && length $json;
  my $f = eval { $CANON->decode($json) };
  return ref $f eq 'HASH' && ref $f->{extensions} eq 'ARRAY' ? $f : undef;
}

# The accountCapabilities value (RFC 9661 S1.2.1).  ManageSieve says
# nothing of the largest script or how many there may be, so both are
# null; the server refuses what it will not take (tooLarge, overQuota).
sub account_capability {
  my ($f) = @_;
  my @ext = grep { !$HIDDEN_EXTENSIONS{$_} } @{ $f->{extensions} || [] };
  my %has = map { $_ => 1 } @ext;
  return {
    maxSizeScriptName   => $MAX_NAME_OCTETS,
    maxSizeScript       => undef,
    maxNumberScripts    => undef,
    maxNumberRedirects  => $f->{maxRedirects},
    sieveExtensions     => \@ext,
    # "null if the extension is not supported"
    notificationMethods => $has{enotify} ? [ @{ $f->{notify} || [] } ] : undef,
    # ManageSieve does not say which list types the server knows
    externalLists       => $has{extlists} ? [] : undef,
  };
}

# The Session's capabilities value (RFC 9661 S1.2.1)
sub session_capability {
  my ($f) = @_;
  return { implementation => ($f && $f->{implementation}) // 'ManageSieve' };
}

# Why $name (characters) cannot be a script's name, or undef.  RFC 9661
# S2.1: at least one character, at most maxSizeScriptName octets in UTF-8,
# none of U+0000-001F, U+007F-009F, U+2028, U+2029.  A "/" is let through:
# the server decides about it (Dovecot refuses it), and its refusal is
# passed on.
sub name_problem {
  my ($name) = @_;
  return 'name must be a string' if !defined $name || ref $name;
  return 'name must not be empty' unless length $name;
  return 'name contains a control character or a line or paragraph separator'
    if $name =~ /[\x00-\x1f\x7f-\x9f\x{2028}\x{2029}]/;
  return "name is longer than $MAX_NAME_OCTETS octets"
    if length(Encode::encode_utf8($name)) > $MAX_NAME_OCTETS;
  return undef;
}

# Why $content (octets) cannot be a script (RFC 9661 S2.2: UTF-8 of at
# least one character), or undef.  Whether it is Sieve the server decides.
sub content_problem {
  my ($content) = @_;
  return 'the script is empty' unless defined $content && length $content;
  my $copy = $content;
  return 'the script is not UTF-8'
    unless eval { Encode::decode('UTF-8', $copy, Encode::FB_CROAK); 1 };
  return undef;
}

# The SetError for a ManageSieve refusal ({ code, message }, see
# JMAP::Sync::ManageSieve) of a command that stored $what ('script' for
# PUTSCRIPT and CHECKSCRIPT, where a refusal without a code is the script's
# fault: RFC 5804 S2.6 has no code for a syntax error).
sub refusal_error {
  my ($r, $what) = @_;
  my $code = $r->{code} // '';
  my $msg  = $r->{message};
  my $err;
  if    ($code eq 'QUOTA/MAXSIZE')                     { $err = { type => 'tooLarge' } }
  elsif ($code eq 'QUOTA' || $code =~ m{\AQUOTA/})     { $err = { type => 'overQuota' } }
  elsif ($code eq 'ALREADYEXISTS')                     { $err = { type => 'alreadyExists' } }
  elsif ($code eq 'NONEXISTENT')                       { $err = { type => 'notFound' } }
  elsif ($code eq 'ACTIVE')                            { $err = { type => 'sieveIsActive' } }
  elsif ($code eq 'TRYLATER')                          { $err = { type => 'serverUnavailable' } }
  elsif (($what // '') eq 'script')                    { $err = { type => 'invalidSieve' } }
  else                                                 { $err = { type => 'forbidden' } }
  $err->{description} = _text($msg) if defined $msg && length $msg;
  return $err;
}

# the server's human-readable text is UTF-8 (RFC 5804 S4)
sub _text {
  my ($s) = @_;
  return $s if utf8::is_utf8($s);
  return eval { Encode::decode('UTF-8', my $c = $s, Encode::FB_CROAK) } // $s;
}

# --- SieveScript/query (RFC 9661 S2.5) ---

our @FILTER_CONDITIONS = qw(name isActive);
our %SORT_PROPERTIES = map { $_ => 1 } qw(name isActive);

# Whether $script ({ name (characters), isActive }) matches one
# FilterCondition: name "contains the given string", isActive is equal.
sub condition_matches {
  my ($script, $cond) = @_;
  if (exists $cond->{name}) {
    return 0 unless defined $cond->{name} && index($script->{name} // '', $cond->{name}) >= 0;
  }
  if (exists $cond->{isActive}) {
    return 0 unless !!$script->{isActive} == !!$cond->{isActive};
  }
  return 1;
}

# Why a FilterCondition's values are wrong, or undef
sub condition_problem {
  my ($cond) = @_;
  return 'name must be a string' if exists $cond->{name} && (!defined $cond->{name} || ref $cond->{name});
  return 'isActive must be a boolean'
    if exists $cond->{isActive} && !(ref $cond->{isActive} && ref($cond->{isActive}) =~ /Boolean/);
  return undef;
}

# $scripts sorted by @$sort (Comparators), ties broken by id so that
# paging is stable
sub sort_scripts {
  my ($scripts, $sort) = @_;
  my %keys;
  return [ sort {
    my $res = 0;
    for my $cmp (@{ $sort || [] }) {
      $res = $cmp->{property} eq 'isActive'
        ? ($a->{isActive} ? 1 : 0) <=> ($b->{isActive} ? 1 : 0)
        : JMAP::Collation::compare($cmp->{collation}, $a->{name} // '', $b->{name} // '', \%keys);
      $res = -$res if defined $cmp->{isAscending} && !$cmp->{isAscending};
      last if $res;
    }
    $res || $a->{id} cmp $b->{id};
  } @$scripts ];
}

1;
