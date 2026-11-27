# infra-map secret mask: reads probe output on stdin and prints it masked on stdout.
# Runs on the target: Perl 5.26 core modules only, reads only stdin, writes no file.
#
# Environment:
#   IM_SALT       salt of the fingerprints, never printed (required)
#   IM_RULES      one rule per line: kind TAB id TAB regex with a named capture s (required)
#   IM_NONCE      16 hex digits; marker lines "@@IM1 <nonce> <verb> <fields>" pass unchanged
#   IM_TAG        stream tag such as S0; when set, output is in wire format
#   IM_MODE       start mode, full or named; begin markers switch it
#   IM_NO_DIGEST  1: hash with a sha256sum child instead of Digest::SHA
#
# Per line, in order: marker lines; key blocks (also base64 runs and an END with no BEGIN);
# rules in table order; in full mode the random-token rule. A value already of the form
# SECRET:<12 hex> or REDACTED stays as it is. State across lines: key blocks, continuation
# lines, YAML block scalars and name/value pairs; marker lines reset it.
use strict;

binmode STDIN;
binmode STDOUT;

my $SALT = $ENV{IM_SALT};
die "mask: IM_SALT is empty\n" unless defined $SALT && length $SALT;
my $NONCE = defined $ENV{IM_NONCE} ? $ENV{IM_NONCE} : '';
my $TAG = defined $ENV{IM_TAG} ? $ENV{IM_TAG} : '';
my $MODE = $ENV{IM_MODE} || 'full';
die "mask: bad IM_MODE\n" unless $MODE eq 'full' || $MODE eq 'named';
die "mask: bad IM_TAG\n" unless $TAG eq '' || $TAG =~ /\AS[0-9]+\z/;
die "mask: bad IM_NONCE\n" unless $NONCE eq '' || $NONCE =~ /\A[0-9a-f]{16}\z/;
my $PIECE = 3900;
my $JOIN_MAX = 64;

# Masking rules, plus the state kinds: block (YAML block scalar), pair, value and heredoc
# (its capture s is the terminator of a here-document whose body is masked).
# (?m) lets ^ and $ anchor each physical line of a joined continuation.
my (@RULES, @BLOCK, @PAIR, @VALUE, @HEREDOC);
for my $rule (split /\n/, defined $ENV{IM_RULES} ? $ENV{IM_RULES} : '') {
    next if $rule eq '';
    my ($kind, $id, $re) = split /\t/, $rule, 3;
    die "mask: malformed rule\n" unless defined $re && length $re;
    my $qr = eval { qr/(?am)$re/ };
    die "mask: rule $id does not compile\n" unless $qr;
    my $list = $kind eq 'block' ? \@BLOCK : $kind eq 'pair' ? \@PAIR
        : $kind eq 'value' ? \@VALUE : $kind eq 'heredoc' ? \@HEREDOC : \@RULES;
    push @$list, [$kind eq 'blank', $qr];
}
die "mask: no rules\n" unless @RULES;

my $ID = '[a-z0-9_]+\.[a-z0-9_]+';
my $MARKER = '\A\@\@IM1 ' . quotemeta($NONCE) . ' (?:stream S[0-9]+ (?:host|container:'
    . '[A-Za-z0-9][\w.-]*)|begin ' . $ID . ' (full|named)|end ' . $ID
    . ' [a-z]+ [0-9]+ [0-9]+ [a-z-]+|done S[0-9]+)\z';
$MARKER = qr/$MARKER/;
# Bounded forms; the boundary checks follow the literals so Perl can search for them fast.
my $W = '[0-9A-Za-z_]';
my $PROT = qr/SECRET:[0-9a-f]{12}(?!$W)|REDACTED(?<!${W}REDACTED)(?!$W)/;
my $BEGIN = qr/-----BEGIN[ A-Z0-9_-]*PRIVATE KEY(?: BLOCK)?-----/;
my $END = qr/-----END[ A-Z0-9_-]*PRIVATE KEY(?: BLOCK)?-----/;
my $VPN = 'key|tls-auth|tls-crypt|tls-crypt-v2|secret|auth-user-pass|pkcs12';
my $RUN = qr{([.~]?)([A-Za-z0-9+/_=-]{24,})};

# Hashing: Digest::SHA when it loads, else one sha256sum child per new secret, fed on stdin.
my $DIGEST = !$ENV{IM_NO_DIGEST} && eval { require Digest::SHA; 1 };
my %FP;

sub sha_hex {
    my ($data) = @_;
    return Digest::SHA::sha256_hex($data) if $DIGEST;
    require IPC::Open2;
    my ($out, $in);
    my $pid = IPC::Open2::open2($out, $in, 'sha256sum');
    binmode $in;
    binmode $out;
    print {$in} $data;
    close $in;
    my $sum = <$out>;
    close $out;
    waitpid $pid, 0;
    die "mask: sha256sum failed\n" unless defined $sum && $sum =~ /\A([0-9a-f]{64})/;
    return $1;
}

sub fp {
    my ($secret) = @_;
    %FP = () if keys %FP > 200000;
    $FP{$secret} = substr(sha_hex($SALT . $secret), 0, 12) unless exists $FP{$secret};
    return 'SECRET:' . $FP{$secret};
}

sub keep_or_fp {
    my ($body) = @_;
    return $body =~ /\A(?:$PROT)\z/ ? $body : fp($body);
}

# One rule over a text: the capture s of each match becomes a fingerprint or REDACTED.
# A capture that overlaps a SECRET or REDACTED form is left alone: the first mask wins.
sub apply_rule {
    my ($text, $blank, $re) = @_;
    my @prot;
    if (index($text, 'SECRET:') >= 0 || index($text, 'REDACTED') >= 0) {
        while ($text =~ /$PROT/g) { push @prot, $-[0], $+[0] }
    }
    my ($out, $pos, $k) = ('', 0, 0);
    while ($text =~ /$re/g) {
        my $i = 1;
        $i++ while $i < @- && !defined $-[$i];
        next if $i >= @-;
        my ($from, $to) = ($-[$i], $+[$i]);
        next if $from == $to || $from < $pos;
        # Captures move left to right, so one pointer walks the protected spans.
        $k += 2 while $k < @prot && $prot[$k + 1] <= $from;
        next if $k < @prot && $prot[$k] < $to;
        my $secret = substr($text, $from, $to - $from);
        $out .= substr($text, $pos, $from - $pos) . ($blank ? 'REDACTED' : fp($secret));
        $pos = $to;
    }
    return $pos ? $out . substr($text, $pos) : $text;
}

# Apply a function to the parts of a text outside SECRET and REDACTED forms.
sub on_gaps {
    my ($text, $f) = @_;
    my @p = split /($PROT)/, $text, -1;
    for (my $k = 0; $k < @p; $k += 2) { $p[$k] = $f->($p[$k]) if length $p[$k] }
    return join '', @p;
}

sub entropy {
    my ($w) = @_;
    my (%n, $h);
    $n{$_}++ for split //, $w;
    for (values %n) { my $p = $_ / length $w; $h -= $p * log $p }
    return $h / log 2;
}

sub tokenish {
    my ($w) = @_;
    return length($w) >= 24 && $w =~ /[0-9]/ && $w =~ /[A-Za-z]/ && entropy($w) >= 4.0;
}

# A path (holds / and no =, starts with / or follows . or ~) is tested segment by segment.
sub run_word {
    my ($pre, $w) = @_;
    if (index($w, '/') >= 0 && index($w, '=') < 0 && ($pre ne '' || $w =~ m{\A/})) {
        return $pre . join '/', map { tokenish($_) ? fp($_) : $_ } split m{/}, $w, -1;
    }
    return $pre . (tokenish($w) ? fp($w) : $w);
}

sub randomize {
    my ($text) = @_;
    $text = on_gaps($text, sub { my $g = shift; $g =~ s/$RUN/run_word($1, $2)/ge; $g });
    return on_gaps($text, sub {
        my $g = shift;
        $g =~ s/(?<![0-9A-Fa-f])([0-9A-Fa-f]{32,})(?![0-9A-Fa-f])/fp($1)/ge;
        $g;
    });
}

sub mask_text {
    my ($text) = @_;
    $text =~ s/$BEGIN([\s\S]*?)$END/keep_or_fp($1)/ge;
    # Inline key blocks on one line; a short body is a label, such as a plist <key>.
    $text =~ s{<($VPN)>([\s\S]{32,}?)</\1>}{
        my ($t, $b) = ($1, $2);
        "<$t>" . keep_or_fp($b) . "</$t>"
    }ge;
    $text = apply_rule($text, @$_) for @RULES;
    $text = randomize($text) if $MODE eq 'full';
    return $text;
}

sub out_line {
    my ($text, $nl) = @_;
    if ($TAG eq '') {
        print $text, ($nl ? "\n" : '');
        return;
    }
    my $at = 0;
    while (length($text) - $at > $PIECE) {
        print $TAG, "+\t", substr($text, $at, $PIECE), "\n";
        $at += $PIECE;
    }
    print $TAG, ".\t", substr($text, $at), "\n";
}

my @pend;        # physical lines [text, newline] of one logical line
my $blk;         # the key block being read
my @run;         # held base64-like lines [text, newline, short]: maybe a key without BEGIN
my $armor = 0;   # inside a public PEM block such as a certificate
my $yaml;        # a YAML block scalar being read, after a credential key
my $pair = 0;    # lines left in which value rows apply, after a credential name line
my $heredoc;     # here-document bodies being read: {queue => [[term, tabs]], body}
my $HDOC_MAX = 200;    # lines; a false start, such as a << shift, cannot hide a probe
my $HDOC = qr/(?<!<)<<(?!<)(-?)[ \t]*((?:[^\s;&|<>()'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+)/;

# Key body lines: 64 to 76 base64 characters, not all hex; a short line may end the body.
my $LONG = qr{\A(?=[^\r]*[g-zG-Z+/])[A-Za-z0-9+/]{64,76}={0,2}\r?\z};
my $SHORT = qr{\A[A-Za-z0-9+/]{1,75}={0,2}\r?\z};

sub flush_pend {
    return unless @pend;
    my $nl = $pend[-1][1];
    my $raw = join "\n", map { $_->[0] } @pend;
    @pend = ();
    my $text = mask_text($raw);
    if ($pair > 0) {
        $pair--;
        for my $r (@VALUE) {
            my $new = apply_rule($text, @$r);
            if ($new ne $text) { $text = $new; $pair = 0; last }
        }
    }
    $pair = 3 if grep { $raw =~ $_->[1] } @PAIR;
    my @lines = split /\n/, $text, -1;
    out_line($_, 1) for @lines[0 .. $#lines - 1];
    out_line($lines[-1], $nl);
    if (grep { $raw =~ $_->[1] } @BLOCK) {
        $raw =~ /\A([ \t]*)/;
        $yaml = {indent => length $1, body => []};
    }
    for my $r (@HEREDOC) {
        next unless $raw =~ $r->[1];
        my $i = 1;
        $i++ while $i < @- && !defined $-[$i];
        # Every here-document from the matched one on: bodies follow in that order.
        my $rest = substr($raw, rindex($raw, '<<', $-[$i]));
        my @queue;
        while ($rest =~ /$HDOC/g) { push @queue, [unquote($2), $1 eq '-' ? 1 : 0] }
        $heredoc = {queue => \@queue, body => []} if @queue;
        last;
    }
}

# The shell's terminator: the word with its quotes and backslashes removed.
sub unquote {
    my ($w) = @_;
    my $out = '';
    while ($w =~ /\G(?:'([^']*)'|"((?:[^"\\]|\\.)*)"|\\(.)|([^'"\\]))/gs) {
        if (defined $1) { $out .= $1 }
        elsif (defined $2) { (my $d = $2) =~ s/\\(.)/$1/gs; $out .= $d }
        else { $out .= defined $3 ? $3 : $4 }
    }
    return $out;
}

# A here-document body becomes one SECRET line; the terminator line passes.
sub flush_heredoc_body {
    my @b = @{$heredoc->{body}};
    $heredoc->{body} = [];
    return unless @b;
    out_line(@b == 1 && $b[0] =~ /\A(?:$PROT)\z/ ? $b[0] : fp(join "\n", @b), 1);
}

sub close_heredoc {
    return unless $heredoc;
    flush_heredoc_body();
    $heredoc = undef;
}

# Body lines up to each terminator in turn; after HDOC_MAX lines the state ends.
sub heredoc_line {
    my ($line, $nl) = @_;
    my ($term, $tabs) = @{$heredoc->{queue}[0]};
    my $bare = no_cr($line);
    $bare =~ s/\A\t+// if $tabs;
    if ($bare eq $term) {
        flush_heredoc_body();
        out_line($line, $nl);
        shift @{$heredoc->{queue}};
        $heredoc = undef unless @{$heredoc->{queue}};
        return 1;
    }
    if (@{$heredoc->{body}} >= $HDOC_MAX) {
        close_heredoc();
        return 0;
    }
    push @{$heredoc->{body}}, no_cr($line);
    return 1;
}

sub emit_raw {
    my ($line, $nl) = @_;
    @pend = ([$line, $nl]);
    flush_pend();
}

sub no_cr {
    my ($s) = @_;
    $s =~ s/\r\z//;
    return $s;
}

# Held base64-like lines: two or more long lines are one key body, else plain lines.
# Inside public armour (a certificate) they stay plain unless an orphan private END follows.
# A short last line joins the body only before an END line (see orphan_end).
sub resolve_run {
    return unless @run;
    my @r = @run;
    @run = ();
    my $tail = $r[-1][2] ? pop @r : undef;
    if (@r >= 2 && !$armor) {
        emit_raw(fp(join "\n", map { no_cr($_->[0]) } @r), $r[-1][1]);
    } else {
        emit_raw($_->[0], $_->[1]) for @r;
    }
    emit_raw($tail->[0], $tail->[1]) if $tail;
}

# An END line with no BEGIN: the held lines and the text before END are key material.
sub orphan_end {
    my ($line, $nl) = @_;
    $line =~ $END;
    my ($before, $after) = (no_cr(substr($line, 0, $-[0])), substr($line, $+[0]));
    my @body = map { no_cr($_->[0]) } @run;
    @run = ();
    push @body, $before if $before ne '';
    emit_raw(fp(join "\n", @body) . $after, $nl);
}

sub close_yaml {
    my $y = $yaml;
    $yaml = undef;
    return unless $y && @{$y->{body}};
    my @b = @{$y->{body}};
    if (@b == 1 && $b[0] =~ /\A[ \t]*(?:$PROT)\z/) {    # masked already
        out_line($b[0], 1);
        return;
    }
    out_line((' ' x ($y->{indent} + 2)) . fp(join "\n", @b), 1);
}

# True when the line belongs to the YAML block scalar being read: blank or more indented.
sub yaml_takes {
    my ($line) = @_;
    $line =~ /\A([ \t]*)/;
    if ($line =~ /\A[ \t]*\r?\z/ || length($1) > $yaml->{indent}) {
        push @{$yaml->{body}}, no_cr($line);
        return 1;
    }
    close_yaml();
    return 0;
}

sub block_start {
    my ($line) = @_;
    if ($line =~ /\A\s*<($VPN)>\s*\z/) {
        return {close => qr{</\Q$1\E>}, pre => "<$1>", post => "</$1>", body => []};
    }
    if ($line =~ /\APrivate-Lines:\s*([0-9]{1,5})\s*\z/ && $1 > 0) {
        return {left => $1, pre => 'Private-Lines: ', post => '', body => []};
    }
    if ($line =~ $BEGIN) {
        my ($pre, $after) = (substr($line, 0, $-[0]), no_cr(substr($line, $+[0])));
        return undef if $after =~ $END;
        return {close => $END, pre => $pre, post => '', body => [$after ne '' ? $after : ()]};
    }
    return undef;
}

sub close_block {
    my ($after, $nl) = @_;
    my $b = $blk;
    $blk = undef;
    emit_raw($b->{pre} . fp(join "\n", @{$b->{body}}) . $b->{post} . $after, $nl);
}

sub block_line {
    my ($line, $nl) = @_;
    if (exists $blk->{left}) {
        push @{$blk->{body}}, no_cr($line);
        close_block('', $nl) if --$blk->{left} == 0;
        return;
    }
    if ($line =~ $blk->{close}) {
        my ($before, $after) = (no_cr(substr($line, 0, $-[0])), substr($line, $+[0]));
        push @{$blk->{body}}, $before if $before ne '';
        close_block($after, $nl);
        return;
    }
    push @{$blk->{body}}, no_cr($line);
}

sub reset_state {
    close_block('', 1) if $blk;
    resolve_run();
    flush_pend();
    close_yaml();
    close_heredoc();
    ($pair, $armor) = (0, 0);
}

while (defined(my $line = <STDIN>)) {
    my $nl = $line =~ s/\n\z// ? 1 : 0;
    if ($NONCE ne '' && $line =~ $MARKER) {
        my $mode = $1;
        reset_state();
        out_line($line, $nl);
        $MODE = $mode if defined $mode;
        next;
    }
    next if $heredoc && heredoc_line($line, $nl);
    next if $yaml && yaml_takes($line);
    if ($blk) {
        block_line($line, $nl);
        next;
    }
    if (my $b = block_start($line)) {
        resolve_run();
        flush_pend();
        $blk = $b;
        next;
    }
    # Public armour ends at any END line, a blank line or a marker.
    my $ending = $line =~ /-----END / || $line =~ /\A\s*\z/;
    if (!@pend) {
        if ($line =~ $LONG) {
            resolve_run() if @run && $run[-1][2];
            push @run, [$line, $nl, 0];
            next;
        }
        if ($line =~ $SHORT) {
            resolve_run() if @run && $run[-1][2];
            push @run, [$line, $nl, 1];
            next;
        }
    }
    if ($line =~ $END && $line !~ $BEGIN) {
        $armor = 0;
        flush_pend();
        orphan_end($line, $nl);
        next;
    }
    resolve_run();
    $armor = 0 if $ending;
    $armor = 1 if $line =~ /-----BEGIN (?![^-]*PRIVATE)[A-Z0-9 ]+-----/;
    push @pend, [$line, $nl];
    next if $nl && @pend < $JOIN_MAX && $line =~ /(?<!\\)(?:\\\\)*\\\r?\z/;
    flush_pend();
}
reset_state();
