#!/usr/bin/env perl
# Offline test for the real irssi/mimi.pl.
#
# Loads the script against t/lib/Irssi.pm, then checks the generated
# table, exact sent MIMID/SQUERY/PRIVMSG lines, service-reply extraction
# and routing, and the refusal of excluded verbs.  No network, no irssi.

use strict;
use warnings;
use Test::More;
use FindBin;
use File::Spec;

use lib File::Spec->catdir($FindBin::Bin, 'lib');
use lib File::Spec->catdir($FindBin::Bin, '..', '..', 'harness');

use Irssi ();
use MIMI::Test::SentLines qw(
    assert_sent_lines
    mimid_line
    squery_line
    privmsg_line
    service_reply_texts
);

Irssi::_init();

my $script = File::Spec->catfile($FindBin::Bin, '..', 'mimi.pl');
my $loaded = do $script;
BAIL_OUT("cannot load the real $script: " . ($@ || $! || 'unknown error'))
    unless defined $loaded;

ok(
    scalar(keys %MIMI::Commands::COMMANDS) > 0,
    'mimi.pl loaded the generated %MIMI::Commands::COMMANDS table'
);
for my $verb (qw(leave unplug verify rooms)) {
    ok(
        exists $MIMI::Commands::COMMANDS{$verb},
        "generated table contains the common verb $verb"
    );
}
for my $verb (qw(password passwords media-secret call start-call call-signal rekey users dcc xdcc)) {
    ok(
        !exists $MIMI::Commands::COMMANDS{$verb},
        "generated table excludes $verb"
    );
}

ok(exists $Irssi::COMMANDS{mimi}, 'the script registered /mimi');
is(ref $Irssi::COMMANDS{mimi}, 'CODE', '/mimi handler is callable');
my $notice_handlers = $Irssi::SIGNALS{'event notice'} || [];
ok(@$notice_handlers > 0, 'the script registered a service NOTICE handler');
my $mimi = $Irssi::COMMANDS{mimi};
my $notice = $notice_handlers->[0];

sub check_sent {
    my ($expected, $name) = @_;
    my $ok = eval { assert_sent_lines(\@Irssi::SENT, $expected); 1 };
    ok($ok, $name);
    diag($@) unless $ok;
    return;
}

subtest 'common verbs are raw MIMID on the active server' => sub {
    Irssi::_reset();
    my $server = Irssi::active_server();
    $mimi->('leave #mimi', $server, undef);
    $mimi->('unplug mimi://mimid.example/r/room', undef, undef);
    $mimi->('verify alice code 123456', $server, undef);
    $mimi->('rooms', $server, undef);
    $mimi->('ROOMS', $server, undef);
    $mimi->('help', $server, undef);
    check_sent(
        [
            mimid_line('leave #mimi'),
            mimid_line('unplug mimi://mimid.example/r/room'),
            mimid_line('verify alice code 123456'),
            mimid_line('rooms'),
            mimid_line('rooms'),
            mimid_line('help'),
        ],
        'exact MIMID lines; an undef callback server uses the active server'
    );
};

subtest 'the SQUERY and PRIVMSG service forms use *mimid' => sub {
    Irssi::_reset();
    my $server = Irssi::active_server();
    $mimi->('squery rooms', $server, undef);
    $mimi->('squery unplug #mimi', undef, undef);
    $mimi->('privmsg verify alice code 123456', $server, undef);
    check_sent(
        [
            squery_line('rooms'),
            squery_line('unplug #mimi'),
            privmsg_line('verify alice code 123456'),
        ],
        'exact SQUERY and PRIVMSG service lines'
    );
};

subtest 'local help sends nothing' => sub {
    Irssi::_reset();
    my $server = Irssi::active_server();
    $mimi->('', $server, undef);
    check_sent([], '/mimi alone sends nothing');
    my ($listing_index) = grep {
        $Irssi::PRINTS[$_]{text} =~ /common verbs:/
    } 0 .. $#Irssi::PRINTS;
    ok(defined $listing_index, 'bare /mimi prints a common-verb listing');
    like(
        $Irssi::PRINTS[$listing_index]{text},
        qr{common verbs:.*leave.*rooms},
        'the listing includes the common verbs'
    );

    Irssi::_reset();
    $mimi->('help rooms', $server, undef);
    check_sent([], '/mimi help <verb> sends nothing');
    like(
        $Irssi::PRINTS[0]{text},
        qr{rooms.*List your rooms},
        'local help shows generated usage and summary'
    );

    Irssi::_reset();
    $mimi->('help password', $server, undef);
    check_sent([], 'help for an excluded verb sends nothing');
    like(
        $Irssi::PRINTS[0]{text},
        qr{not an available MIMI verb},
        'help names the exclusion'
    );
};

subtest 'unknown, secret, media, operator and transport verbs are not sent' => sub {
    my $server = Irssi::active_server();
    my @cases = (
        ['password add laptop', 'secret'],
        ['passwords', 'secret'],
        ['media-secret', 'secret'],
        ['call #mimi https://call.example/x', 'media'],
        ['start-call #mimi', 'media'],
        ['call-signal call offer sdp', 'media'],
        ['rekey call', 'media'],
        ['users list', 'operator'],
        ['dcc #mimi msgid', 'transport-only'],
        ['xdcc list', 'transport-only'],
        ['no-such-verb argument', 'unknown'],
        ['raw rooms', 'no raw bypass in /mimi'],
    );
    for my $case (@cases) {
        my ($command, $class) = @$case;
        Irssi::_reset();
        $mimi->($command, $server, undef);
        check_sent([], "$class verb is refused without sending: $command");
        like(
            $Irssi::PRINTS[0]{text},
            qr{not an available MIMI verb},
            "refusal is reported for $command"
        );
    }

    for my $command ('squery password add laptop', 'privmsg call #mimi https://call.example/x') {
        Irssi::_reset();
        $mimi->($command, $server, undef);
        check_sent([], "service forms enforce the same allowlist: $command");
    }
};

subtest 'a command cannot span IRC lines' => sub {
    Irssi::_reset();
    $mimi->("burn #mimi hello\r\nPRIVMSG #evil :x", Irssi::active_server(), undef);
    check_sent([], 'CRLF in the arguments is refused');
    like(
        $Irssi::PRINTS[0]{text},
        qr{spans IRC lines},
        'the refusal says why'
    );
};

my @raw_notices = (
    '@time=2026-12-18T00:00:00.000Z :*mimid!mimid@mimid NOTICE alice :rooms: #one',
    ':alice!a@example NOTICE alice :an ordinary notice',
    ':*mimid!mimid@mimid NOTICE alice :status: idle',
);
my @service_texts = service_reply_texts(\@raw_notices);
is_deeply(
    \@service_texts,
    ['rooms: #one', 'status: idle'],
    'service_reply_texts extracts only *mimid NOTICE text'
);

subtest 'service NOTICEs are routed predictably' => sub {
    Irssi::_reset();
    delete $Irssi::WINDOWS{'*mimid'};
    my $server = Irssi::active_server();
    # Irssi's low-level "event notice" signal gives the raw parameters,
    # "alice :rooms: #one", not the text alone.
    for my $text (@service_texts) {
        $notice->($server, "alice :$text", '*mimid', 'mimid@mimid', 'alice');
    }
    is(scalar @Irssi::PRINTS, 2, 'each service NOTICE is printed once');
    is($Irssi::PRINTS[0]{window}, 'status', 'without a query window it goes to status');
    is(
        $Irssi::PRINTS[0]{text},
        '*mimid: rooms: #one',
        'the status line names the service'
    );
    is($Irssi::PRINTS[1]{text}, '*mimid: status: idle', 'the second reply is routed too');
    is($Irssi::SIGNAL_STOPPED, 2, 'default duplicate rendering is stopped per reply');
    check_sent([], 'handling a NOTICE sends nothing');

    Irssi::_reset();
    Irssi::_add_window('*mimid');
    $notice->($server, 'alice :rooms: #one', '*mimid', 'mimid@mimid', 'alice');
    is(scalar @Irssi::PRINTS, 1, 'the query window gets one line');
    is($Irssi::PRINTS[0]{window}, '*mimid', 'an open *mimid window is preferred');
    is($Irssi::PRINTS[0]{text}, 'rooms: #one', 'the query line needs no prefix');
};

subtest 'an ordinary NOTICE is left alone' => sub {
    Irssi::_reset();
    $notice->(
        Irssi::active_server(),
        'alice :an ordinary notice',
        'alice',
        'a@example',
        'alice',
    );
    is(scalar @Irssi::PRINTS, 0, 'an ordinary NOTICE is not printed by the pack');
    is($Irssi::SIGNAL_STOPPED, 0, 'an ordinary NOTICE is not stopped');
    check_sent([], 'an ordinary NOTICE sends nothing');
};

subtest 'a CTCP service reply is left to the CTCP handler' => sub {
    Irssi::_reset();
    $notice->(
        Irssi::active_server(),
        "alice :\x01VERSION mimid 1.0\x01",
        '*mimid',
        'mimid@mimid',
        'alice',
    );
    is(scalar @Irssi::PRINTS, 0, 'a CTCP service reply is not printed as text');
    is($Irssi::SIGNAL_STOPPED, 0, 'a CTCP service reply is not stopped');
    check_sent([], 'a CTCP service reply sends nothing');
};

done_testing();
