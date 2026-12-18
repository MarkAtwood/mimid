# Offline stub of the Irssi Perl API used by mimi.pl.
#
# It is deliberately small: the pack test loads the real mimi.pl, calls
# the command and signal handlers irssi would call, and inspects the
# lines passed to send_raw and the windows print writes to.  It is not a
# mock of an IRC connection and does no I/O.

package Irssi;

use strict;
use warnings;
use Exporter 'import';

our @EXPORT = qw(
    MSGLEVEL_CRAP
    MSGLEVEL_MSGS
    MSGLEVEL_PUBLIC
    MSGLEVEL_NOTICES
    MSGLEVEL_CLIENTCRAP
    MSGLEVEL_CLIENTERROR
);

use constant {
    MSGLEVEL_CRAP        => 0x000001,
    MSGLEVEL_MSGS        => 0x000002,
    MSGLEVEL_PUBLIC      => 0x000004,
    MSGLEVEL_NOTICES     => 0x000008,
    MSGLEVEL_CLIENTCRAP  => 0x004000,
    MSGLEVEL_CLIENTERROR => 0x008000,
};

our @SENT;
our @PRINTS;
our %COMMANDS;
our %SIGNALS;
our $SIGNAL_STOPPED = 0;

our $ACTIVE_SERVER;
our $ACTIVE_WINDOW;
our %WINDOWS;
our %REFNUMS;

package Irssi::Server;

use strict;
use warnings;

sub new {
    my ($class) = @_;
    return bless { name => 'mimid-test' }, $class;
}

sub send_raw {
    my ($self, $line) = @_;
    push @Irssi::SENT, $line;
    return 1;
}

package Irssi::Window;

use strict;
use warnings;

sub new {
    my ($class, %args) = @_;
    return bless {
        name    => defined $args{name} ? $args{name} : '',
        refnum  => defined $args{refnum} ? $args{refnum} : 0,
        prints  => [],
    }, $class;
}

sub print {
    my ($self, $text, $level) = @_;
    push @Irssi::PRINTS, {
        window => $self->{name},
        text   => $text,
        level  => $level,
    };
    push @{ $self->{prints} }, $text;
    return 1;
}

package Irssi;

sub _init {
    @SENT = ();
    @PRINTS = ();
    %COMMANDS = ();
    %SIGNALS = ();
    $SIGNAL_STOPPED = 0;
    %WINDOWS = ();
    %REFNUMS = ();
    $ACTIVE_WINDOW = Irssi::Window->new(name => 'status', refnum => 1);
    $REFNUMS{1} = $ACTIVE_WINDOW;
    $ACTIVE_SERVER = Irssi::Server->new();
    return 1;
}

# Keep registrations; clear only what a subtest captures.
sub _reset {
    @SENT = ();
    @PRINTS = ();
    $SIGNAL_STOPPED = 0;
    return 1;
}

sub _add_window {
    my ($name) = @_;
    my $window = Irssi::Window->new(name => $name);
    $WINDOWS{ lc $name } = $window;
    return $window;
}

sub active_server { return $ACTIVE_SERVER; }
sub active_win { return $ACTIVE_WINDOW; }

sub window_find_refnum {
    my ($refnum) = @_;
    return $REFNUMS{$refnum};
}

sub window_find_item {
    my ($name) = @_;
    return $WINDOWS{ lc $name };
}

sub command_bind {
    my ($name, $handler) = @_;
    $COMMANDS{$name} = $handler;
    return 1;
}

sub signal_add {
    my ($name, $handler) = @_;
    push @{ $SIGNALS{$name} }, $handler;
    return 1;
}

sub signal_add_first {
    my ($name, $handler) = @_;
    unshift @{ $SIGNALS{$name} }, $handler;
    return 1;
}

sub signal_stop {
    $SIGNAL_STOPPED++;
    return 1;
}

sub print {
    my ($text, $level) = @_;
    push @PRINTS, {
        window => '<Irssi>',
        text   => $text,
        level  => $level,
    };
    return 1;
}

1;