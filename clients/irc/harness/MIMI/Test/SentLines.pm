# Sent-line and service-reply assertions shared by the IRC pack tests.
#
# assert_sent_lines(\@actual, \@expected) compares exact IRC command lines,
# without CR-LF. mimid_line, squery_line and privmsg_line build the three
# service forms. service_reply_texts(\@lines) returns the trailing text of
# each NOTICE from *mimid.

package MIMI::Test::SentLines;

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(
    assert_sent_lines
    mimid_line
    squery_line
    privmsg_line
    service_reply_texts
);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

sub _one_line {
    my ($command) = @_;
    die "a service command is not empty\n" if $command eq '';
    die "a service command is one IRC line\n" if $command =~ /[\r\n]/;
    return $command;
}

sub mimid_line {
    my ($command) = @_;
    return 'MIMID ' . _one_line($command);
}

sub squery_line {
    my ($command) = @_;
    return 'SQUERY *mimid :' . _one_line($command);
}

sub privmsg_line {
    my ($command) = @_;
    return 'PRIVMSG *mimid :' . _one_line($command);
}

sub assert_sent_lines {
    my ($actual, $expected) = @_;
    die "sent-line assertions take two array references\n"
        unless ref($actual) eq 'ARRAY' && ref($expected) eq 'ARRAY';
    if (@$actual != @$expected) {
        die "sent line count differs: expected " . scalar(@$expected)
            . ", got " . scalar(@$actual) . "\n";
    }
    for my $index (0 .. $#$expected) {
        next if $actual->[$index] eq $expected->[$index];
        die "sent line " . ($index + 1) . " differs: expected '"
            . $expected->[$index] . "', got '" . $actual->[$index] . "'\n";
    }
    return 1;
}

sub service_reply_texts {
    my ($lines) = @_;
    die "service_reply_texts takes an array reference\n"
        unless ref($lines) eq 'ARRAY';
    my @replies;
    for my $line (@$lines) {
        $line =~ s/^\@\S+ //;
        next unless $line =~ /^:(\S+) NOTICE \S+ :(.*)$/;
        my ($source, $text) = ($1, $2);
        next unless $source eq '*mimid' || index($source, '*mimid!') == 0;
        push @replies, $text;
    }
    return @replies;
}

1;