#!/usr/bin/perl -c

use strict;
use warnings;

package JMAP::Sync::IMAPSocket;

# Sockets for Mail::IMAPTalk that can't wait forever. With UseBlocking it reads
# without select(), so its own Timeout never applies and a connection that goes
# quiet blocks the worker for good. A timeout on the socket ends the read instead,
# and because it counts from the last data, a slow download isn't cut off.

use Errno qw(ETIMEDOUT);
use IO::Socket::IP;
use IO::Socket::SSL;
use Socket qw(SOL_SOCKET SO_RCVTIMEO SO_SNDTIMEO);

# Returns a connected socket, or undef with the reason in $@.
sub connect_to {
  my ($usessl, $timeout, %opts) = @_;
  my $class = $usessl ? 'JMAP::Sync::IMAPSocket::SSL' : 'JMAP::Sync::IMAPSocket::Plain';
  my $socket = $class->new(%opts, Timeout => $timeout) or return undef;
  $socket->blocking(1);
  my $limit = pack('l!l!', $timeout, 0);
  foreach my $opt (SO_RCVTIMEO, SO_SNDTIMEO) {
    setsockopt($socket, SOL_SOCKET, $opt, $limit) or die "setsockopt: $!\n";
  }
  return $socket;
}

# A socket for Mail::IMAPTalk, connected the way an account's imapSSL says:
# 1 plain, 2 TLS from the first byte (imaps, port 993), 3 plain and then
# STARTTLS (port 143, RFC 9051 S6.2.1).  %opts are IO::Socket::IP's, plus
# SSL_* options for the TLS handshake.  Returns the socket and whether the
# server's greeting is still to be read (STARTTLS reads it itself), or an
# empty list with the reason in $@.
sub connect_imap {
  my ($security, $timeout, %opts) = @_;
  $security ||= 1;
  my %ssl = map { $_ => delete $opts{$_} } grep { /^SSL_/ } keys %opts;
  if ($security != 3) {
    my $socket = connect_to($security == 2, $timeout, %opts, ($security == 2 ? %ssl : ()))
      or return;
    return ($socket, 1);
  }
  my $socket = connect_to(0, $timeout, %opts) or return;
  starttls($socket, $opts{PeerHost}, $timeout, %ssl) or return;
  return ($socket, 0);
}

# Seconds a settings check waits for the server: someone is waiting for it
our $PROBE_TIMEOUT = 30;

# A Mail::IMAPTalk that has read the greeting and not logged in, for checking
# an account's settings before they are stored; undef with the reason in $@.
sub probe {
  my ($security, %opts) = @_;
  require Mail::IMAPTalk;
  my ($socket, $greeting) = connect_imap($security, $PROBE_TIMEOUT, %opts) or return undef;
  return Mail::IMAPTalk->new(Socket => $socket, ExpectGreeting => $greeting, UseBlocking => 1);
}

# Turns a fresh plain connection into a TLS one: reads the greeting, asks for
# STARTTLS and makes the handshake, with the certificate checked as for imaps.
# Whatever goes wrong, nothing but the STARTTLS command has been sent in the
# clear: no fallback to a plain login.  True, or false with the reason in $@.
sub starttls {
  my ($socket, $host, $timeout, %ssl) = @_;
  my $greeting = _read_line($socket);
  return _fail('no greeting from the server') unless defined $greeting;
  # PREAUTH skips the login, and with it the only state STARTTLS is allowed
  # in (RFC 9051 S6.2.1): taking it would leave the connection unencrypted.
  return _fail("unexpected greeting: $greeting") unless $greeting =~ /^\* OK\b/i;
  defined $socket->syswrite("S1 STARTTLS\r\n") or return _fail("cannot send STARTTLS: $!");
  my $reply;
  do { $reply = _read_line($socket) } while defined $reply && $reply =~ /^\* /;
  return _fail('no answer to STARTTLS') unless defined $reply;
  return _fail("the server refused STARTTLS: $reply") unless $reply =~ /^S1 OK\b/i;
  my $is_ip = $host =~ /\A[0-9.]+\z/ || $host =~ /:/;
  JMAP::Sync::IMAPSocket::SSL->start_SSL($socket,
    ($is_ip ? () : (SSL_hostname => $host)),
    SSL_verifycn_name   => $host,
    SSL_verifycn_scheme => 'default',
    Timeout             => $timeout,
    %ssl,
  ) or return _fail('TLS after STARTTLS failed: ' . (IO::Socket::SSL::errstr() || 'unknown error'));
  return 1;
}

# One line from the server without its CRLF, or undef.  Byte by byte, so
# nothing past the line is read: after STARTTLS's OK the next bytes are TLS.
sub _read_line {
  my $socket = shift;
  my $line = '';
  while (length($line) < 65536) {
    my $got = $socket->sysread(my $byte, 1);
    return undef unless $got;
    return $line =~ s/\r?\n\z//r if ($line .= $byte) =~ /\n\z/;
  }
  return undef;
}

sub _fail { $@ = shift; return }

# A receive timeout shows up as EAGAIN, and Mail::IMAPTalk 4.07 answers EAGAIN by
# reading again, forever. As ETIMEDOUT it fails the read like a closed connection.
sub _read_result {
  my $bytes = shift;
  $! = ETIMEDOUT if !defined $bytes and $!{EAGAIN};
  return $bytes;
}

package JMAP::Sync::IMAPSocket::Plain;
use base qw(IO::Socket::IP);

sub sysread {
  my $Self = shift;
  return JMAP::Sync::IMAPSocket::_read_result($Self->SUPER::sysread(@_));
}

package JMAP::Sync::IMAPSocket::SSL;
use base qw(IO::Socket::SSL);

sub sysread {
  my $Self = shift;
  return JMAP::Sync::IMAPSocket::_read_result($Self->SUPER::sysread(@_));
}

1;
