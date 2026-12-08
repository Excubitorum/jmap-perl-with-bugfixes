#!/usr/bin/perl -c

use strict;
use warnings;

package JMAP::Sync::Standard;
use base qw(JMAP::Sync::Common);

use Mail::IMAPTalk;
use Email::Sender::Transport::SMTP;
use Sys::Hostname;

sub _imap_class { 'Mail::IMAPTalk' }

# The account's imapSSL (1 plain, 2 SSL, 3 STARTTLS); none stored is plain
sub _imap_security { $_[0]{auth}{imapSSL} || 1 }

sub _imap_extra {
  $ENV{IGNORE_INVALID_CERT}
    ? (SSL_verify_mode => 0, verify_hostname => 0)
    : ();
}

sub _smtp_transport {
  my ($Self, $helo) = @_;
  my $smtpSSL = $Self->{auth}{smtpSSL} || 1;
  Email::Sender::Transport::SMTP->new({
    helo          => $helo,
    host          => $Self->{auth}{smtpHost},
    port          => $Self->{auth}{smtpPort},
    ($smtpSSL == 2 ? (ssl => 'ssl') : ()),
    ($smtpSSL == 3 ? (ssl => 'starttls') : ()),
    sasl_username => $Self->{auth}{username},
    sasl_password => $Self->{auth}{password},
  });
}

1;
