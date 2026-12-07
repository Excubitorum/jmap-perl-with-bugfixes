#!/usr/bin/perl -c

use strict;
use warnings;

package JMAP::Sync::ManageSieve;

# A blocking ManageSieve client (RFC 5804): the protocol only, no DB.  It
# talks over a socket it is given (JMAP::Sync::Common opens one with the
# IMAP connection's timeouts) and is handed the TLS upgrade as a callback,
# so t/managesieve.t can drive it against a fake server on a socketpair.
#
# Names and script content are octets (a UTF-8 name as its bytes).  A
# command the server refuses answers { ok => 0, status, code, message };
# anything else going wrong (a dropped connection, a BYE, a reply that does
# not parse) dies, and the connection is not used again.

use Encode ();
use MIME::Base64 qw(encode_base64);

# A reply literal larger than this is refused (RFC 9661 S5: the server's
# data is untrusted too).
our $MAX_LITERAL = 16 * 1024 * 1024;

sub new {
  my ($class, %o) = @_;
  my $Self = bless { sock => ($o{socket} || die "ManageSieve: no socket\n"), buf => '' },
                   ref($class) || $class;
  my $r = $Self->_response();
  die "ManageSieve: server refused the connection" . _because($r) . "\n" unless $r->{ok};
  $Self->{caps} = _capabilities($r->{lines});
  return $Self;
}

# { NAME => value }: the names upper-cased, a capability without a value ''
sub capabilities { return $_[0]{caps} }

sub is_closed { return $_[0]{closed} ? 1 : 0 }

# RFC 5804 S2.2.  $upgrade->($socket) returns the TLS socket; the server
# then sends its capabilities again, which replace the first
# ones (a server may offer more, e.g. SASL mechanisms, once encrypted).
sub starttls {
  my ($Self, $upgrade) = @_;
  $Self->_send("STARTTLS\r\n");
  my $r = $Self->_response();
  die "ManageSieve: STARTTLS refused" . _because($r) . "\n" unless $r->{ok};
  # anything already sent after the OK was sent in the clear, by someone
  die "ManageSieve: unexpected data before the TLS handshake\n" if length $Self->{buf};
  # the callback returns the TLS socket, or undef or dies with the reason
  my $tls = eval { $upgrade->($Self->{sock}) };
  unless ($tls) {
    $Self->{closed} = 1;
    my $why = ($@ // '') =~ s/\s+\z//r;
    die "ManageSieve: TLS handshake failed" . (length $why ? ": $why" : '') . "\n";
  }
  $Self->{sock} = $tls;
  my $c = $Self->_response();
  die "ManageSieve: no capabilities after STARTTLS" . _because($c) . "\n" unless $c->{ok};
  $Self->{caps} = _capabilities($c->{lines});
  return 1;
}

# SASL PLAIN with an initial response (RFC 5804 S2.1, RFC 4616), then the
# capabilities again: what the server lists may depend on the user.
sub authenticate {
  my ($Self, $user, $pass) = @_;
  my %mechs = map { uc($_) => 1 } split ' ', $Self->{caps}{SASL} // '';
  die "ManageSieve: the server offers no PLAIN login (SASL: " . join(' ', sort keys %mechs) . ")\n"
    unless $mechs{PLAIN};
  my $ir = encode_base64(join("\0", '', _bytes($user // ''), _bytes($pass // '')), '');
  $Self->_send(qq{AUTHENTICATE "PLAIN" "$ir"\r\n});
  my $r = $Self->_response();
  die "ManageSieve: login failed" . _because($r) . "\n" unless $r->{ok};
  $Self->capability();
  return 1;
}

sub capability {
  my $Self = shift;
  my $r = $Self->_command('CAPABILITY');
  die "ManageSieve: CAPABILITY failed" . _because($r) . "\n" unless $r->{ok};
  return $Self->{caps} = _capabilities($r->{lines});
}

# [ { name, active } ], in the server's order
sub listscripts {
  my $Self = shift;
  my $r = $Self->_command('LISTSCRIPTS');
  die "ManageSieve: LISTSCRIPTS failed" . _because($r) . "\n" unless $r->{ok};
  my @list;
  for my $l (@{ $r->{lines} }) {
    next unless @$l && $l->[0]{type} eq 'string';
    push @list, {
      name   => $l->[0]{value},
      active => (@$l > 1 && $l->[1]{type} eq 'atom' && uc($l->[1]{value}) eq 'ACTIVE') ? 1 : 0,
    };
  }
  return \@list;
}

# The script's content, or undef when the server has none by that name
sub getscript {
  my ($Self, $name) = @_;
  my $r = $Self->_command('GETSCRIPT', \$name);
  return undef unless $r->{ok};
  my ($l) = grep { @$_ && $_->[0]{type} eq 'string' } @{ $r->{lines} };
  die "ManageSieve: GETSCRIPT answered no script\n" unless $l;
  return $l->[0]{value};
}

sub putscript    { my ($Self, $name, $content) = @_; return $Self->_command('PUTSCRIPT', \$name, \$content) }
sub checkscript  { my ($Self, $content) = @_;        return $Self->_command('CHECKSCRIPT', \$content) }
sub setactive    { my ($Self, $name) = @_;           return $Self->_command('SETACTIVE', \$name) }
sub deletescript { my ($Self, $name) = @_;           return $Self->_command('DELETESCRIPT', \$name) }
sub renamescript { my ($Self, $old, $new) = @_;      return $Self->_command('RENAMESCRIPT', \$old, \$new) }

sub havespace {
  my ($Self, $name, $size) = @_;
  die "ManageSieve: bad size\n" unless defined $size && $size =~ /\A[0-9]+\z/;
  return $Self->_command('HAVESPACE', \$name, $size);
}

sub noop {
  my $Self = shift;
  return 0 if $Self->{closed};
  my $r = eval { $Self->_command('NOOP') };
  return $r && $r->{ok} ? 1 : 0;
}

sub logout {
  my $Self = shift;
  return if $Self->{closed};
  eval { $Self->_send("LOGOUT\r\n"); $Self->_response() };
  $Self->{closed} = 1;
  close $Self->{sock};
}

# --- the wire ---

# $cmd and its arguments: a plain value is sent as it is (an atom, a
# number), a reference as a string -- quoted when it can be, else a literal.
sub _command {
  my ($Self, $cmd, @args) = @_;
  my $line = $cmd;
  $line .= ' ' . (ref $_ ? _string(${$_}) : $_) for @args;
  $Self->_send("$line\r\n");
  my $r = $Self->_response();
  die "ManageSieve: the server closed the connection" . _because($r) . "\n" if $r->{status} eq 'BYE';
  return $r;
}

sub _bytes {
  my ($s) = @_;
  return utf8::is_utf8($s) ? Encode::encode_utf8($s) : $s;
}

# RFC 5804 S4: quoted (at most 1024 octets, no CR or LF; " and \ escaped)
# or a non-synchronizing literal, which every client may send
sub _string {
  my $s = _bytes($_[0] // '');
  return '"' . ($s =~ s/(["\\])/\\$1/gr) . '"' if length($s) <= 1024 && $s !~ /[\r\n\0]/;
  return '{' . length($s) . "+}\r\n" . $s;
}

sub _because {
  my ($r) = @_;
  my @why;
  push @why, "($r->{code})" if defined $r->{code};
  push @why, $r->{message} if defined $r->{message} && length $r->{message};
  return @why ? ': ' . join(' ', @why) : '';
}

sub _send {
  my ($Self, $data) = @_;
  die "ManageSieve: the connection is closed\n" if $Self->{closed};
  local $SIG{PIPE} = 'IGNORE';
  my $off = 0;
  while ($off < length $data) {
    my $n = syswrite($Self->{sock}, $data, length($data) - $off, $off);
    unless ($n) {
      next if !defined $n && $!{EINTR};
      $Self->{closed} = 1;
      die "ManageSieve: write failed: " . ($! || 'nothing written') . "\n";
    }
    $off += $n;
  }
}

sub _fill {
  my $Self = shift;
  die "ManageSieve: reply too large\n" if length($Self->{buf}) > $MAX_LITERAL + 65536;
  for (;;) {
    my $n = sysread($Self->{sock}, my $chunk, 65536);
    if ($n) { $Self->{buf} .= $chunk; return }
    next if !defined $n && $!{EINTR};
    $Self->{closed} = 1;
    die "ManageSieve: the server closed the connection\n" if defined $n;
    die "ManageSieve: the server did not answer in time\n" if $!{EAGAIN} || $!{EWOULDBLOCK} || $!{ETIMEDOUT};
    die "ManageSieve: read failed: $!\n";
  }
}

# One line of a reply, as tokens { type => atom|string|list, value }; a
# list (a response code in parentheses) has the tokens inside as its value.
# A literal ({n}, CRLF, n octets) is a string, and may span lines.
sub _line {
  my $Self = shift;
  my @stack = ([]);
  my $b = \$Self->{buf};
  for (;;) {
    if ($$b =~ s/\A +//) {
      next;
    }
    if ($$b =~ s/\A\r?\n//) {
      die "ManageSieve: unbalanced parentheses in a reply\n" if @stack > 1;
      return $stack[0];
    }
    if ($$b =~ s/\A"((?:[^"\\\r\n]|\\.)*)"//) {
      (my $v = $1) =~ s/\\(.)/$1/g;
      push @{ $stack[-1] }, { type => 'string', value => $v };
      next;
    }
    if ($$b =~ /\A\{([0-9]+)\+?\}\r?\n/) {
      my ($len, $head) = ($1, $+[0]);
      die "ManageSieve: a literal of $len octets is too large\n" if $len > $MAX_LITERAL;
      if (length($$b) >= $head + $len) {
        push @{ $stack[-1] }, { type => 'string', value => substr($$b, $head, $len) };
        substr($$b, 0, $head + $len, '');
        next;
      }
      $Self->_fill();
      next;
    }
    if ($$b =~ s/\A\(//) {
      push @stack, [];
      next;
    }
    if ($$b =~ s/\A\)//) {
      die "ManageSieve: unbalanced parentheses in a reply\n" if @stack < 2;
      my $list = pop @stack;
      push @{ $stack[-1] }, { type => 'list', value => $list };
      next;
    }
    # an atom ends before a space, a parenthesis or the end of the line;
    # without one of those in the buffer yet, more may follow
    if ($$b =~ s/\A([^\s"(){}]+)(?=[ ()\r\n])//) {
      push @{ $stack[-1] }, { type => 'atom', value => $1 };
      next;
    }
    # nothing matched: a complete line that does not parse, or more to read
    die "ManageSieve: cannot parse the reply: " . substr($$b =~ s/[\r\n].*//sr, 0, 80) . "\n"
      if $$b =~ /\n/;
    $Self->_fill();
  }
}

# The lines up to and including OK, NO or BYE (RFC 5804 S1.3), as
# { ok, status, code, codeargs, message, lines }
sub _response {
  my $Self = shift;
  my @lines;
  for (;;) {
    my $l = $Self->_line();
    if (@$l && $l->[0]{type} eq 'atom' && $l->[0]{value} =~ /\A(OK|NO|BYE)\z/i) {
      my %r = (status => uc $1, lines => \@lines);
      $r{ok} = $r{status} eq 'OK' ? 1 : 0;
      my @rest = @$l[1 .. $#$l];
      if (@rest && $rest[0]{type} eq 'list') {
        my @code = @{ (shift @rest)->{value} };
        if (@code && $code[0]{type} eq 'atom') {
          $r{code} = uc((shift @code)->{value});
          $r{codeargs} = [ map { $_->{value} } @code ];
        }
      }
      $r{message} = $rest[0]{value} if @rest && $rest[0]{type} eq 'string';
      $Self->{closed} = 1 if $r{status} eq 'BYE';
      return \%r;
    }
    push @lines, $l;
    die "ManageSieve: reply too long\n" if @lines > 100_000;
  }
}

sub _capabilities {
  my ($lines) = @_;
  my %caps;
  for my $l (@$lines) {
    next unless @$l && $l->[0]{type} ne 'list';
    $caps{ uc $l->[0]{value} } = (@$l > 1 && $l->[1]{type} ne 'list') ? $l->[1]{value} : '';
  }
  return \%caps;
}

1;
