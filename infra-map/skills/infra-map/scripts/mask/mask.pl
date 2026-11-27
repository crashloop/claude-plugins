# infra-map secret mask: reads probe output on stdin and prints it masked on stdout.
# Runs on the target: Perl 5.26 core modules only, reads only stdin, writes no file.
#
# Environment:
#   IM_SALT_FD    fd that holds the salt of the fingerprints, read once (required); the
#                 salt itself is never in the environment (IM_SALT there is refused)
#   IM_RULES      one rule per line: kind TAB id TAB regex with a named capture s (required)
#   IM_NONCE      16 hex digits; marker lines "@@IM1 <nonce> <verb> <fields>" pass unchanged
#   IM_TAG        stream tag such as S0; when set, output is in wire format
#   IM_MODE       start mode, full or named; begin markers switch it
#   IM_NO_DIGEST  1: hash with a sha256sum child instead of Digest::SHA
#
# Per line, in order: marker lines; key blocks (also base64 runs and an END with no BEGIN);
# the stdin rule; rules in table order; in full mode the random-token rule. A value already
# of the form SECRET:<12 hex> or REDACTED stays as it is. State across lines: key blocks,
# continuation lines, YAML block scalars, name/value pairs and here-documents; marker lines
# reset it.
#
# The stdin rule reads a logical line as shell: pipelines of commands, groups, and the
# command lines inside quotes and substitutions. Where a pipeline holds a command that reads
# a password on stdin (rows of kind consumer), the arguments of the feeders before it (kind
# feeder) and the here-strings up to it are masked, and the line's here-documents are read as
# secret bodies. Kind wrapper rows are skipped to reach the command word; after a kind
# carrier command, such as ssh, a consumer may sit at any word.
use strict;

binmode STDIN;
binmode STDOUT;

# The salt arrives on a pipe, so no other process can read it from /proc/<pid>/environ.
die "mask: IM_SALT must not be in the environment\n" if exists $ENV{IM_SALT};
my $SALT_FD = defined $ENV{IM_SALT_FD} ? $ENV{IM_SALT_FD} : '';
die "mask: bad IM_SALT_FD\n" unless $SALT_FD =~ /\A[0-9]{1,4}\z/ && $SALT_FD > 2;
require IO::Handle;
my $SALT_IN = IO::Handle->new_from_fd($SALT_FD, 'r') or die "mask: no salt on its fd\n";
binmode $SALT_IN;
my $SALT = do { local $/; <$SALT_IN> };
close $SALT_IN;
die "mask: the salt is empty\n" unless defined $SALT && length $SALT;
my $NONCE = defined $ENV{IM_NONCE} ? $ENV{IM_NONCE} : '';
my $TAG = defined $ENV{IM_TAG} ? $ENV{IM_TAG} : '';
my $MODE = $ENV{IM_MODE} || 'full';
die "mask: bad IM_MODE\n" unless $MODE eq 'full' || $MODE eq 'named';
die "mask: bad IM_TAG\n" unless $TAG eq '' || $TAG =~ /\AS[0-9]+\z/;
die "mask: bad IM_NONCE\n" unless $NONCE eq '' || $NONCE =~ /\A[0-9a-f]{16}\z/;
my $PIECE = 3900;
my $JOIN_MAX = 64;

# Masking rules, plus the state kinds (block: YAML block scalar; pair and value) and the
# stdin rule's data (consumer, feeder, wrapper, carrier), matched on a command, not a line.
# (?m) lets ^ and $ anchor each physical line of a joined continuation.
my (@RULES, @BLOCK, @PAIR, @VALUE, @CONSUMER, @FEEDER, @WRAPPER, @CARRIER);
my %LIST = (block => \@BLOCK, pair => \@PAIR, value => \@VALUE, consumer => \@CONSUMER,
    feeder => \@FEEDER, wrapper => \@WRAPPER, carrier => \@CARRIER);
my $loaded = 0;
for my $rule (split /\n/, defined $ENV{IM_RULES} ? $ENV{IM_RULES} : '') {
    next if $rule eq '';
    my ($kind, $id, $re) = split /\t/, $rule, 3;
    die "mask: malformed rule\n" unless defined $re && length $re;
    my $qr = eval { qr/(?am)$re/ };
    die "mask: rule $id does not compile\n" unless $qr;
    push @{$LIST{$kind} || \@RULES}, [$kind eq 'blank', $qr];
    $loaded++;
}
die "mask: no rules\n" unless $loaded;

my $ID = '[a-z0-9_]+\.[a-z0-9_]+';
my $MARKER = '\A\@\@IM1 ' . quotemeta($NONCE) . ' (?:stream S[0-9]+ (?:host|container:'
    . '[A-Za-z0-9][\w.-]*)|begin (' . $ID . ') (full|named)|end ' . $ID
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
    my ($out, $pos, $k, @prot, $listed) = ('', 0, 0);
    while ($text =~ /$re/g) {
        my $i = 1;
        $i++ while $i < @- && !defined $-[$i];
        next if $i >= @-;
        my ($from, $to) = ($-[$i], $+[$i]);
        next if $from == $to || $from < $pos;
        # Listed at the rule's first match, on a copy: most rules never match a line.
        if (!$listed++ && (index($text, 'SECRET:') >= 0 || index($text, 'REDACTED') >= 0)) {
            my $scan = $text;
            while ($scan =~ /$PROT/g) { push @prot, $-[0], $+[0] }
        }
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

# The stdin rule. One shell word: bare text, quotes, substitutions; unclosed, it runs on.
my $WORD = qr/(?:[^\s;&|<>()'"\\`\$]++|\\(?:[\s\S]|\z)|'[^']*+(?:'|\z)
    |"(?:[^"\\]++|\\(?:[\s\S]|\z))*+(?:"|\z)
    |\$\((?:[^()]++|\((?:[^()]++|\([^()]*+\))*+\))*+(?:\)|\z)|`[^`]*+(?:`|\z)|\$)++/x;
# The parts of a word that hold a command line, each with its closing mark.
my $PART = qr/\G(?:'([^']*+)('?)|"((?:[^"\\]++|\\(?:[\s\S]|\z))*+)("?)
    |\$\(((?:[^()]++|\((?:[^()]++|\([^()]*+\))*+\))*+)(\)?)|`([^`]*+)(`?)
    |\\(?:[\s\S]|\z)|[^'"\\`\$]++|\$)/x;
my $HWORD = qr/(?:[^\s;&|<>()'"\\]++|\\.|'[^']*+'|"(?:[^"\\]++|\\.)*+")++/;
my $NEST_MAX = 3;      # levels of quoting read as command lines
my $GROUP_MAX = 40;    # levels of ( ) and { } kept as groups
my $TRY_MAX = 24;      # words tried as a command after a carrier or a line prefix
our ($T, $OFF, $DEPTH, $OPEN);    # the text being read, its offset, depth, and see scan_text
my (@SPANS, @HQ);      # spans to mask; here-documents to read as [offset, terminator, tabs]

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

# Tokens [type, from, to, ..]: W word (then: holds | or <<), P pipe, S separator, O and C
# group, R redirect, HS here-string, H here-document (then its terminator and tab flag).
sub lex {
    my (@k, $redir);
    my $len = length $T;
    pos($T) = 0;
    while (1) {
        $T =~ /\G(?:[ \t\r]++|\\\r?\n)++/gc;
        my $from = pos($T) || 0;
        last if $from >= $len;
        if ($T =~ /\G$WORD/gc) {
            my $to = pos($T);
            my $w = substr($T, $from, $to - $from);
            # Digits before a redirection are its descriptor, not a word.
            if ($w =~ /[^0-9]/ || substr($T, $to, 1) !~ /[<>]/) {
                my $type = $w eq '{' ? 'O' : $w eq '}' ? 'C' : 'W';
                push @k, [$type, $from, $to, index($w, '|') >= 0 || index($w, '<<') >= 0];
                next;
            }
        }
        # Operators are read from a 3 character window: a regex with a literal after \G[0-9]*
        # on the line itself would search the whole line at every token.
        my $at = pos($T);
        my $op = substr($T, $at, 3);
        my ($type, $to) = ('', $at + 1);
        if ($op eq '<<<') {
            ($type, $to, $redir) = ('HS', $at + 3, 1);
        } elsif ($op =~ /\A<</ && $T =~ /\G<<-?[ \t]*+$HWORD/gc) {
            $to = pos($T);
            substr($T, $at, $to - $at) =~ /\A<<(-?)[ \t]*(.*)/s;
            push @k, ['H', $from, $to, unquote($2), $1 eq '-' ? 1 : 0];
            $redir = 1;
            next;
        } elsif ($op =~ /\A(?:>>|>&|<&|<>|>\||[<>]|&>>?)/) {
            ($type, $to) = ('R', $at + $+[0]);
        } elsif ($op =~ /\A(?:\|\||&&|;;|[;&\n])/) {
            ($type, $to) = ('S', $at + $+[0]);
        } elsif ($op =~ /\A\|&?/) {
            ($type, $to) = ('P', $at + $+[0]);
        } elsif ($op =~ /\A[()]/) {
            $type = $op =~ /\A\(/ ? 'O' : 'C';
        }
        push @k, [$type, $from, $to] if $type;
        pos($T) = $to;
    }
    return (\@k, $redir);
}

# A list of pipelines of commands {w: words, hs: here-string words, sub: groups, psub:
# process substitutions, end}.
sub parse {
    my ($k, $i, $depth, $inside) = @_;
    my (@list, @pipe);
    my ($cmd, $want) = ({w => [], hs => []}, '');
    while ($$i < @$k) {
        my $t = $k->[$$i++];
        my $type = $t->[0];
        last if $type eq 'C';
        # A compound command (if, while, for, case) is a group up to its closing word.
        if ($type eq 'W' && !$want && !@{$cmd->{w}} && $t->[2] - $t->[1] < 7) {
            my $word = word_text($t);
            last if $word =~ /\A(?:fi|done|esac)\z/;
            my $opens = $word =~ /\A(?:if|while|until|for|case|select)\z/;
            if ($opens && !$inside && $depth < $GROUP_MAX) {
                $$i--;
                push @{$cmd->{sub}}, parse($k, $i, $depth + 1, 1);
                $cmd->{end} = $k->[$$i - 1][2];
                next;
            }
        }
        $inside = 0;
        if ($type eq 'P' || $type eq 'S') {
            push @pipe, $cmd;
            ($cmd, $want) = ({w => [], hs => []}, '');
            if ($type eq 'S') { push @list, [@pipe]; @pipe = () }
            next;
        }
        if ($type eq 'W') {
            push @{$cmd->{$want ? 'hs' : 'w'}}, $t if $want ne 'R';
            $want = '';
        } elsif ($type eq 'O') {
            # After a redirect operator the group is a process substitution.
            my $slot = $want eq 'R' ? 'psub' : 'sub';
            push @{$cmd->{$slot}}, parse($k, $i, $depth + 1) if $depth < $GROUP_MAX;
            $want = '';
        } elsif ($type ne 'H') {
            $want = $type;
        }
        $cmd->{end} = $k->[$$i - 1][2];
    }
    push @pipe, $cmd;
    push @list, [@pipe];
    return \@list;
}

sub word_text {
    my ($k) = @_;
    return substr($T, $k->[1], $k->[2] - $k->[1]);
}

# The command as the rows see it: the word without quotes (and without its folders when it
# is the command word or sits in a bin folder), then the rest of the command.
sub norm {
    my ($c, $k, $strict) = @_;
    my $base = word_text($k);
    $base =~ tr/'"\\//d;
    $base =~ s{\A.*/}{}s if $strict || $base =~ m{bin/[^/]*\z};
    my $rest = substr($T, $k->[2], $c->{end} - $k->[2]);
    $rest =~ s/\\\r?\n/ /g;
    return ($base . $rest, length $base);
}

# The end of the first match of a list of rows, else 0.
sub hit {
    my ($rows, $text) = @_;
    for my $r (@$rows) { return $+[0] || 1 if $text =~ $r->[1] }
    return 0;
}

# The quoted and substituted parts of a word, read as command lines: true if one holds a
# consumer. Here-document bodies follow a substitution or a quote left open.
sub nested {
    my ($k) = @_;
    return $k->[4] if defined $k->[4];
    $k->[4] = 0;
    return 0 if $DEPTH >= $NEST_MAX;
    my $w = word_text($k);
    my @in;
    while ($w =~ /$PART/g) {
        for my $g (1, 3, 5, 7) {
            next unless defined $-[$g] && $+[$g] > $-[$g];
            push @in, [$-[$g], $+[$g], $OPEN && ($g >= 5 || $+[$g + 1] == $-[$g + 1])];
        }
    }
    for my $p (@in) {
        my ($from, $to, $open) = @$p;
        my $at = $OFF + $k->[1] + $from;
        $k->[4] = 1 if scan_text(substr($w, $from, $to - $from), $at, $DEPTH + 1, $open);
    }
    return $k->[4];
}

# True when the command reads a password on stdin. Leading assignments and wrappers are
# skipped; after a carrier, or when $loose (a line prefix may hide the command), later
# words are tried too.
sub consumer {
    my ($c, $loose) = @_;
    my $w = $c->{w};
    my ($i, $carrier) = (0, 0);
    $i++ while $i < @$w && substr($T, $w->[$i][1], 80) =~ /\A\w+\+?=/;
    for (1 .. 8) {
        last if $i >= @$w;
        my ($n, $base) = norm($c, $w->[$i], 1);
        return 1 if hit(\@CONSUMER, $n);
        $carrier = hit(\@CARRIER, $n) and last;
        my $len = hit(\@WRAPPER, $n) or last;
        my $at = $w->[$i][2] + $len - $base;
        $i++;
        $i++ while $i < @$w && $w->[$i][1] < $at;
    }
    return 0 unless $carrier || $loose;
    my $j = $loose ? 1 : $i + 1;
    my $stop = $j + $TRY_MAX;
    for (; $j < @$w && $j < $stop; $j++) {
        my $k = $w->[$j];
        return 1 if hit(\@CONSUMER, (norm($c, $k, 0))[0]);
        return 1 if $carrier && word_text($k) =~ /['"`]|\$\(/ && nested($k);
    }
    return 0;
}

# The span of a word to mask: inside the quotes when the whole word is one quoted string.
sub span {
    my ($k) = @_;
    my ($from, $to) = ($OFF + $k->[1], $OFF + $k->[2]);
    my $w = word_text($k);
    ($from, $to) = ($from + 1, $to - 1)
        if $w =~ /\A'[^']*+'\z/ || $w =~ /\A"(?:[^"\\]++|\\[\s\S])*+"\z/;
    return [$from, $to];
}

# Mask what a command sends to a consumer: its here-strings, its process substitutions
# and, when $args (it stands before the consumer), every word after a feeder word.
sub feed {
    my ($c, $args) = @_;
    push @SPANS, map { span($_) } @{$c->{hs}};
    my $w = $c->{w};
    for my $i ($args ? 0 .. $#$w : ()) {
        my $base = word_text($w->[$i]);
        $base =~ tr/'"\\//d;
        $base =~ s{\A.*/}{}s;
        next unless hit(\@FEEDER, $base);
        push @SPANS, map { span($_) } @$w[$i + 1 .. $#$w];
        last;
    }
    for my $list (@{$c->{psub} || []}, $args ? @{$c->{sub} || []} : ()) {
        for my $pipe (@$list) { feed($_, 1) for @$pipe }
    }
}

# Find the consumers of each pipeline and mask what feeds the last one; true if any.
sub scan_list {
    my ($list, $first) = @_;
    my $found = 0;
    for my $pipe (@$list) {
        my $last = -1;
        for my $n (0 .. $#$pipe) {
            my $c = $pipe->[$n];
            my $is = 0;
            for my $k (@{$c->{w}}) { nested($k) if $k->[3] }
            for my $sub (@{$c->{sub} || []}, @{$c->{psub} || []}) {
                $is = 1 if scan_list($sub, $first);
            }
            next unless @{$c->{w}} || $is;
            $is ||= consumer($c, $$first);
            $$first = 0;
            $last = $n if $is;
        }
        next if $last < 0;
        $found = 1;
        feed($pipe->[$_], $_ < $last) for 0 .. $last;
    }
    return $found;
}

# Read a text as a command line. $open: its here-documents have bodies on the next lines.
sub scan_text {
    my ($text, $off, $depth, $open) = @_;
    local ($T, $OFF, $DEPTH, $OPEN) = ($text, $off, $depth, $open);
    my ($k, $redir) = lex();
    # A line prefix (a prompt, cron fields) may hide a command that takes a redirection.
    my ($i, $found, $first) = (0, 0, $redir ? 1 : 0);
    while ($i < @$k) { $found = 1 if scan_list(parse($k, \$i, 0), \$first) }
    if ($found && $open && $redir) {
        push @HQ, map { [$off + $_->[1], $_->[3], $_->[4]] } grep { $_->[0] eq 'H' } @$k;
    }
    return $found;
}

sub stdin_rule {
    my ($text) = @_;
    @SPANS = ();
    @HQ = ();
    return $text unless @CONSUMER;
    return $text if index($text, '|') < 0 && index($text, '<<') < 0 && index($text, '<(') < 0;
    scan_text($text, 0, 0, 1);
    my ($out, $pos) = ('', 0);
    # A span inside another, from a nested command line, is dropped: the outer one wins.
    for my $s (sort { $a->[0] <=> $b->[0] || $b->[1] <=> $a->[1] } @SPANS) {
        my ($from, $to) = @$s;
        next if $from < $pos || $from == $to;
        $out .= substr($text, $pos, $from - $pos) . keep_or_fp(substr($text, $from, $to - $from));
        $pos = $to;
    }
    return $out . substr($text, $pos);
}

sub mask_text {
    my ($text) = @_;
    $text =~ s/$BEGIN([\s\S]*?)$END/keep_or_fp($1)/ge;
    # Inline key blocks on one line; a short body is a label, such as a plist <key>.
    $text =~ s{<($VPN)>([\s\S]{32,}?)</\1>}{
        my ($t, $b) = ($1, $2);
        "<$t>" . keep_or_fp($b) . "</$t>"
    }ge;
    $text = stdin_rule($text);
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
        put_record($TAG . "+\t" . substr($text, $at, $PIECE) . "\n");
        $at += $PIECE;
    }
    put_record($TAG . ".\t" . substr($text, $at) . "\n");
}

# Wire records leave in writes of whole records, at most PIPE_BUF (4096) bytes each, so
# streams that share one pipe never interleave inside a record.
my $WIRE = '';

sub put_record {
    my ($record) = @_;
    flush_wire() if length($WIRE) + length($record) > 4096;
    $WIRE .= $record;
}

sub flush_wire {
    while (length $WIRE) {
        my $n = syswrite STDOUT, $WIRE;
        if (!defined $n) {
            next if $!{EINTR};
            die "mask: write failed\n";
        }
        substr($WIRE, 0, $n) = '';
    }
}

my @pend;        # physical lines [text, newline] of one logical line
my $blk;         # the key block being read
my @run;         # held base64-like lines [text, newline, short]: maybe a key without BEGIN
my $armor = 0;   # inside a public PEM block such as a certificate
my $yaml;        # a YAML block scalar being read, after a credential key
my $pair = 0;    # lines left in which value rows apply, after a credential name line
my $heredoc;     # here-document bodies being read: {queue => [[term, tabs]], body}
my $HDOC_MAX = 200;    # body lines masked as one SECRET line; bounds the memory held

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
    # The stdin rule found a consumer: the line's here-document bodies follow, in order.
    my @queue = map { [@$_[1, 2]] } sort { $a->[0] <=> $b->[0] } @HQ;
    $heredoc = {queue => \@queue, body => []} if @queue;
}

# The held body lines become one SECRET line; lines that are all masked already pass.
sub flush_heredoc_body {
    my @b = @{$heredoc->{body}};
    $heredoc->{body} = [];
    return unless @b;
    if (grep { $_ !~ /\A(?:$PROT)\z/ } @b) {
        out_line(fp(join "\n", @b), 1);
    } else {
        out_line($_, 1) for @b;
    }
}

sub close_heredoc {
    return unless $heredoc;
    flush_heredoc_body();
    $heredoc = undef;
}

# Body lines up to each terminator in turn. Only a terminator or a marker ends the state:
# a stop after N lines would let the rest of a long body, such as an SQL script, leave.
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
    push @{$heredoc->{body}}, no_cr($line);
    flush_heredoc_body() if @{$heredoc->{body}} >= $HDOC_MAX;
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

my $PROBE = '';  # the section's probe id, from its begin marker
# Probes that print whole files, each after a `## file PATH` line of their own (no file
# line can start with `#`): a here-document still being read ends with its own file.
my %FILE_PARTS = ('base.histories' => 1);

while (defined(my $line = <STDIN>)) {
    my $nl = $line =~ s/\n\z// ? 1 : 0;
    if ($NONCE ne '' && $line =~ $MARKER) {
        my ($probe, $mode) = ($1, $2);
        reset_state();
        out_line($line, $nl);
        $MODE = $mode if defined $mode;
        $PROBE = defined $probe ? $probe : '';
        next;
    }
    close_heredoc() if $heredoc && $FILE_PARTS{$PROBE} && $line =~ m{\A## file /};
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
flush_wire();
