#!/usr/bin/perl

use strict;
use warnings;
use Test::More;

use lib '.';

use File::Temp qw(tempdir);
use IO::Socket::INET;
use IO::Socket::SSL;
use IO::Socket::SSL::Utils;
use POSIX ();

my $dir;
BEGIN { $dir = tempdir(CLEANUP => 1); $ENV{JMAP_DATADIR} = $dir }

use JMAP::Sync::Standard;
use JMAP::Sync::IMAPSocket;

# imapSSL 3 is STARTTLS on port 143 (RFC 9051 S6.2.1): it used to open TLS
# straight away, which no such server answers, so an account set up the way
# its provider documents it could not even be saved.

alarm 60;

delete $ENV{IGNORE_INVALID_CERT};
$JMAP::Sync::Common::IMAP_TIMEOUT = 1;
$JMAP::Sync::IMAPSocket::PROBE_TIMEOUT = 1;
$SIG{__WARN__} = sub { };

my ($ca, $ca_key) = CERT_create(CA => 1, subject => { CN => 'Test CA' });
my ($cert, $key) = CERT_create(
  subject         => { CN => '127.0.0.1' },
  subjectAltNames => [[IP => '127.0.0.1']],
  issuer          => [$ca, $ca_key],
  purpose         => 'server',
);

# Writes each command it gets to $log as "<1 if over TLS, else 0> <line>".
# $how{greeting} is the greeting, $how{starttls} the answer to STARTTLS (no
# answer at all when undef).
sub fake_imap {
  my ($log, %how) = @_;
  my $listen = IO::Socket::INET->new(Listen => 5, LocalAddr => '127.0.0.1', LocalPort => 0, ReuseAddr => 1)
    or die "listen: $!";
  my $pid = fork() // die "fork: $!";
  return ($pid, $listen->sockport) if $pid;

  alarm 60;
  open my $out, '>>', $log or die "$log: $!";
  $out->autoflush(1);
  while (my $client = $listen->accept) {
    my $tls = 0;
    print $client "$how{greeting}\r\n";
    while (defined(my $line = <$client>)) {
      $line =~ s/\r?\n\z//;
      print $out "$tls $line\n";
      my ($tag, $cmd) = split ' ', $line;
      if (lc $cmd eq 'starttls') {
        next unless defined $how{starttls};
        print $client "$tag $how{starttls}\r\n";
        next unless $how{starttls} =~ /^OK/;
        IO::Socket::SSL->start_SSL($client, SSL_server => 1, SSL_cert => $cert, SSL_key => $key)
          or last;
        $tls = 1;
        next;
      }
      print $client "* CAPABILITY IMAP4rev1\r\n" if lc $cmd eq 'capability';
      print $client "$tag OK done\r\n";
    }
  }
  POSIX::_exit(0);
}

my $n = 0;
sub server {
  my %how = (greeting => '* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready', starttls => 'OK begin TLS', @_);
  my $log = "$dir/log" . ++$n;
  my ($pid, $port) = fake_imap($log, %how);
  my $read = sub {
    open my $in, '<', $log or return [];
    return [map { chomp; $_ } <$in>];
  };
  return ($pid, $port, $read);
}

# Only once the client has hung up: a TLS connection whose server is gone
# gets SIGPIPE when it logs out
sub stop { kill 'KILL', $_[0]; waitpid($_[0], 0) }

sub account {
  my $port = shift;
  return JMAP::Sync::Standard->new({
    imapHost => '127.0.0.1',
    imapPort => $port,
    imapSSL  => 3,
    username => 'user',
    password => 'secret',
  });
}

# Trust the test CA the way a deployment trusts its system store
sub trusting_ca (&) {
  my $code = shift;
  no warnings 'redefine';
  local *JMAP::Sync::Standard::_imap_extra = sub { (SSL_ca => [$ca]) };
  return $code->();
}

sub logins { [grep { /^\d \S+ login /i } @{$_[0]}] }

{
  my ($pid, $port, $read) = server();
  my $sync = account($port);
  ok((trusting_ca { $sync->connect_imap() }), 'STARTTLS: connects and logs in');
  my $log = $read->();
  is($log->[0], '0 S1 STARTTLS', 'STARTTLS is the first command, in the clear');
  my $logins = logins($log);
  is(scalar @$logins, 1, 'one login');
  like($logins->[0], qr/^1 /, 'and it goes over TLS');
  is_deeply([grep { /^0 / } @$log], ['0 S1 STARTTLS'], 'nothing else is sent in the clear');
  ok($sync->{imap}->capability(), 'the connection works after the login');
  undef $sync;
  stop($pid);
}

{
  my ($pid, $port, $read) = server();
  my $sync = account($port);
  ok(!eval { $sync->connect_imap(); 1 }, 'a certificate nobody vouches for is refused');
  like($@, qr/TLS after STARTTLS failed/, 'and says why');
  is_deeply(logins($read->()), [], 'the password never leaves');
  stop($pid);
}

{
  my ($pid, $port, $read) = server();
  local $ENV{IGNORE_INVALID_CERT} = 1;
  my $sync = account($port);
  ok($sync->connect_imap(), 'IGNORE_INVALID_CERT takes any certificate, as for imaps');
  like(logins($read->())->[0] // '', qr/^1 /, 'and still logs in over TLS');
  undef $sync;
  stop($pid);
}

{
  my ($pid, $port, $read) = server(greeting => '* OK ready', starttls => 'BAD unknown command');
  my $sync = account($port);
  ok(!eval { trusting_ca { $sync->connect_imap() }; 1 }, 'a server without STARTTLS is refused');
  like($@, qr/the server refused STARTTLS: S1 BAD/, 'and says why');
  is_deeply(logins($read->()), [], 'no fallback to a plain login');
  stop($pid);
}

{
  my ($pid, $port, $read) = server(greeting => '* PREAUTH logged in');
  my $sync = account($port);
  ok(!eval { trusting_ca { $sync->connect_imap() }; 1 }, 'a PREAUTH greeting is refused');
  like($@, qr/unexpected greeting: \* PREAUTH/, 'and says why');
  is_deeply($read->(), [], 'nothing is sent to it');
  stop($pid);
}

{
  my ($pid, $port, $read) = server(starttls => undef);
  my $sync = account($port);
  ok(!eval { trusting_ca { $sync->connect_imap() }; 1 }, 'a server that never answers STARTTLS times out');
  like($@, qr/no answer to STARTTLS/, 'and says why');
  stop($pid);
}

# The check before settings are stored goes the same way
{
  my ($pid, $port, $read) = server();
  my $imap = JMAP::Sync::IMAPSocket::probe(3, PeerHost => '127.0.0.1', PeerPort => $port, SSL_ca => [$ca]);
  ok($imap, 'probe: connects with STARTTLS');
  ok($imap && $imap->login('user', 'secret'), 'probe: and the login works');
  my $logins = logins($read->());
  like($logins->[0] // '', qr/^1 /, 'probe: over TLS');
  # The fake serves one connection at a time
  $imap->logout() if $imap;
  undef $imap;
  ok(!JMAP::Sync::IMAPSocket::probe(3, PeerHost => '127.0.0.1', PeerPort => $port),
     'probe: an untrusted certificate fails the check');
  like($@, qr/TLS after STARTTLS failed/, 'probe: and says why');
  stop($pid);
}

done_testing();
