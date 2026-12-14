#!/usr/bin/perl
# File inventory: one TSV row per entry with owner, mode, size and statx times (incl. birth).
# Writes to stdout; the caller compresses. Reads metadata only, never file contents.
# Usage: perl filelist.pl ROOT FSTYPE[,FSTYPE...]   (descends only into mounts of those types)
# Optional: PRUNE (paths, one per line), a docker daemon.json whose data-root is pruned too,
# then more paths to prune; a pruned path is left out with all under it.
use strict;
use warnings;
use POSIX qw(strftime);
use Fcntl qw(O_RDONLY O_NONBLOCK O_NOFOLLOW);

my ($root, $types, $prune, $docker, @more) = @ARGV;
die "usage: $0 ROOT FSTYPES\n" unless defined $types;
my %ok_type = map { $_ => 1 } split /,/, $types;
my @prune = grep { length } map { s{/+\z}{}r } split(/\n/, $prune // ''), @more;
# daemon.json counts only as a regular file of at most 64 KB, checked before and after the
# open: a link to a device, a FIFO or a huge file would hang or fill memory.
my $DJ_MAX = 65536;
if (defined $docker && lstat $docker && -f _ && -s _ <= $DJ_MAX
    && sysopen my $dj, $docker, O_RDONLY | O_NONBLOCK | O_NOFOLLOW) {
    my $json = '';
    read $dj, $json, $DJ_MAX if -f $dj && -s _ <= $DJ_MAX;
    close $dj;
    my $dr = $json =~ /"data-root"\s*:\s*"([^"]+)"/ ? $1 =~ s{/+\z}{}r : '';
    push @prune, $dr if length $dr;
}

sub pruned {
    my $p = shift;
    for (@prune) { return 1 if $p eq $_ || index($p, "$_/") == 0 }
    return 0;
}

# Mount points whose filesystem type is not allowed get pruned (proc, sysfs, tmpfs, ...).
my %skip;
open my $mi, '<', '/proc/self/mountinfo' or die "mountinfo: $!\n";
while (<$mi>) {
    my ($pre, $post) = split / - /, $_, 2;
    my $mp = (split ' ', $pre)[4];
    $mp =~ s/\\([0-7]{3})/chr oct $1/ge;
    $skip{$mp} = 1 unless $ok_type{(split ' ', $post)[0]};
}
close $mi;

# ponytail: raw statx(2) via syscall; coreutils 8.28 and findutils 4.7 cannot read birth time.
my ($SYS_STATX, $AT_FDCWD, $NOFOLLOW, $STATX_ALL, $STATX_BTIME) =
    (332, -100, 0x100, 0xfff, 0x800);    # x86_64 only
my $TPL = 'L L Q L L L S x2 Q Q Q Q' . ' q L x4' x 4;

sub ts {
    my ($s, $ns) = @_;
    return strftime('%Y-%m-%dT%H:%M:%S', gmtime $s) . sprintf('.%09dZ', $ns);
}

my @TYPE = ([0140000, 's'], [0120000, 'l'], [0100000, 'f'], [0060000, 'b'],
            [0040000, 'd'], [0020000, 'c'], [0010000, 'p']);

sub perm {
    my $m = shift;
    my @c = split //, 'rwxrwxrwx';
    my $p = join '', map { $m & (1 << (8 - $_)) ? $c[$_] : '-' } 0 .. 8;
    substr($p, 2, 1) = $m & 04000 ? ($m & 0100 ? 's' : 'S') : substr($p, 2, 1);
    substr($p, 5, 1) = $m & 02000 ? ($m & 0010 ? 's' : 'S') : substr($p, 5, 1);
    substr($p, 8, 1) = $m & 01000 ? ($m & 0001 ? 't' : 'T') : substr($p, 8, 1);
    return $p;
}

# Owners stay numeric: a name lookup can reach a directory service.
sub esc { my $s = shift; $s =~ s/([\\\t\n\r])/sprintf '\\x%02x', ord $1/ge; $s; }

my ($n, $err) = (0, 0);
my $buf = "\0" x 256;
print join("\t", qw(type perm mode uid gid size inode nlink
                    birth modify change access path link_target)), "\n";

my @stack = ($root);
while (defined(my $path = pop @stack)) {
    next if pruned($path);
    if (syscall($SYS_STATX, $AT_FDCWD, $path, $NOFOLLOW, $STATX_ALL, $buf) != 0) {
        next if $!{ENOENT};    # removed since its folder was read: nothing to list
        warn "statx $path: $!\n"; $err++; next;
    }
    my ($mask, undef, undef, $nlink, $uid, $gid, $mode, $ino, $size, undef, undef,
        $as, $ans, $bs, $bns, $cs, $cns, $ms, $mns) = unpack $TPL, $buf;
    my ($type) = map { $_->[1] } grep { ($mode & 0170000) == $_->[0] } @TYPE;
    $type //= '?';
    my $link = $type eq 'l' ? (readlink($path) // '') : '';
    print join("\t", $type, perm($mode), sprintf('%04o', $mode & 07777), $uid,
               $gid, $size, $ino, $nlink,
               ($mask & $STATX_BTIME) ? ts($bs, $bns) : '',
               ts($ms, $mns), ts($cs, $cns), ts($as, $ans), esc($path), esc($link)), "\n";
    $n++;
    next unless $type eq 'd';
    next if $skip{$path} && $path ne $root;
    opendir my $dh, $path or do { next if $!{ENOENT}; warn "opendir $path: $!\n"; $err++; next };
    my $pre = $path eq '/' ? '' : $path;
    push @stack, map { "$pre/$_" } sort { $b cmp $a } grep { $_ ne '.' && $_ ne '..' } readdir $dh;
    closedir $dh;
}
# Trailer: a missing END line means the stream was cut short.
print "# END entries=$n errors=$err\n";
