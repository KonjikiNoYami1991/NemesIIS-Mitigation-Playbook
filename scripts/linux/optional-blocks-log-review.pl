#!/usr/bin/env perl
# Read-only access-log review for the OPTIONAL blocks 3 and 4 (apache/nemesiis-v4-*.conf).
#
#   before enabling:  perl optional-blocks-log-review.pl pre  [--top N] LOG [LOG ...]
#   after enabling:   perl optional-blocks-log-review.pl post --since3 "YYYY-MM-DD HH:MM:SS"
#                          [--since4 "YYYY-MM-DD HH:MM:SS"] [--top N] LOG [LOG ...]
#
# "pre": requests whose request line matches block 3 or 4, split into requests already answered
#        with 403/400 (enabling the block changes nothing for them) and requests that passed
#        (they would become NEW blocks). For the second group: where the pattern is (path or
#        query), status codes, log files, query parameter names and top paths.
# "post": requests answered with 403 that match block 3/4 since each block was enabled (time as
#        written in the log, normally the server's time zone), by client: an address that also has
#        several successful requests is flagged as a possible real user.
#
# Assumes Apache "common"/"combined" log formats (the User-Agent column needs "combined").
# .gz files are read with zcat. Only the request line is inspected: bodies are not logged.
# The output contains client addresses, paths and query strings: review it locally, never commit it.
use strict; use warnings;

my %re = (
  "block 3" => qr{(%(25)?c2%(25)?a0|%(25)?u00a0|\\xc2\\xa0|(?<!%[89a-f][0-9a-f])(?<!%25[89a-f][0-9a-f])%(25)?9[34]|(?<!\\x[89a-f][0-9a-f])\\x9[34])}i,
  "block 4" => qr{%(25)?(22|u0022)(%(25)?(0[9a-d]|20)|\+)}i,
);
my @blocks = ("block 3", "block 4");
my %mon = (Jan=>1,Feb=>2,Mar=>3,Apr=>4,May=>5,Jun=>6,Jul=>7,Aug=>8,Sep=>9,Oct=>10,Nov=>11,Dec=>12);

my $mode = shift // ""; my $top = 10; my %since;
die "Usage: $0 pre|post [options] LOG [LOG ...]   (see the header of this file)\n" unless $mode =~ /^(pre|post)$/;
while (@ARGV && $ARGV[0] =~ /^--/) {
  my $o = shift;
  if    ($o eq "--top")    { $top = shift }
  elsif ($o eq "--since3") { $since{"block 3"} = shift }
  elsif ($o eq "--since4") { $since{"block 4"} = shift }
  else { die "Unknown option $o\n" }
}
die "post mode needs --since3 and/or --since4\n" if $mode eq "post" && !%since;
for (values %since) { die "Bad time '$_' (expected YYYY-MM-DD HH:MM:SS)\n" unless /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/ }
die "No log files given\n" unless @ARGV;

my $tty = -t STDOUT;
my ($B, $G, $Y, $N) = $tty ? ("\e[1m", "\e[32m", "\e[33m", "\e[0m") : ("", "", "", "");
sub dec { my $s = shift // ""; $s =~ s/\+/ /g; $s =~ s/%([0-9a-f]{2})/chr hex $1/gie; $s =~ s/[^\x20-\x7e]/?/g; length($s) > 80 ? substr($s, 0, 80)."..." : $s }
sub top { my ($t, $h, $n) = @_; my @k = sort { $h->{$b} <=> $h->{$a} || $a cmp $b } keys %$h; return unless @k;
  print "  -- $t\n"; printf "     %7d  %s\n", $h->{$_}, length($_) > 90 ? substr($_, 0, 90)."..." : $_ for @k[0 .. ($n < @k ? $n : @k) - 1];
  printf "     (%d distinct values)\n", scalar @k if @k > $n }
sub lines { my $f = shift; my $h; if ($f =~ /\.gz$/) { open($h, "-|", "zcat", "--", $f) or return } else { open($h, "<", $f) or return } return $h }

my ($read, $files) = (0, 0);
my (%tot, %rej, %new, %where, %st, %file, %par, %path);           # pre
my (%hit, %ok, %hip, %ua, %ppath, %ex);                           # post
my $from = (sort values %since)[0];
for my $f (@ARGV) {
  my $h = lines($f) or do { warn "cannot read $f\n"; next }; $files++;
  (my $fn = $f) =~ s#.*/##;
  while (my $l = <$h>) {
    $read++;
    my @p = split /"/, $l; my $req = $p[1] // "";
    my ($s) = ($p[2] // "") =~ /^\s*(\d{3})/; $s //= "?";
    my ($u, $q) = $req =~ /^\S+\s+([^?\s]*)(?:\?(\S*))?/; $u //= "";
    if ($mode eq "pre") {
      for my $k (@blocks) {
        next unless $req =~ $re{$k}; $tot{$k}++;
        if ($s eq "403" || $s eq "400") { $rej{$k}++; next }
        $new{$k}++; $st{$k}{$s}++; $file{$k}{$fn}++; $path{$k}{$u}++;
        if ($u =~ $re{$k}) { $where{$k}{"path"}++ }
        else { $where{$k}{"query"}++;
          for my $kv (split /&/, $q // "") { my ($pn, $v) = split /=/, $kv, 2; $par{$k}{$pn // ""}++ if defined $v && $v =~ $re{$k} } }
      }
    } else {
      my ($d, $m, $y, $t) = $p[0] =~ m#\[(\d+)/(\w+)/(\d+):(\d+:\d+:\d+)# or next;
      my $ts = sprintf("%04d-%02d-%02d %s", $y, $mon{$m} // 0, $d, $t); next if $ts lt $from;
      my ($ip) = $p[0] =~ /^(\S+)/; $ip //= "?";
      $ok{$ip}++ if $s =~ /^[23]/;
      next unless $s eq "403";
      for my $k (@blocks) {
        next unless $since{$k} && $ts ge $since{$k} && $req =~ $re{$k};
        $hit{$k}++; $hip{$k}{$ip}++; $ppath{$k}{"$fn  $u"}++;
        $ua{$k}{$ip} //= substr($p[5] // "-", 0, 40);
        push @{$ex{$k}}, "$ts  $ip  ".dec($u).(defined $q ? "?".dec($q) : "") if @{$ex{$k} // []} < 5;
      }
    }
  }
}
printf "Lines read: %d   Files: %d\n", $read, $files;
if ($mode eq "pre") {
  for my $k (@blocks) {
    printf "\n${B}== %s: %d matching requests${N}\n", $k, $tot{$k} // 0;
    printf "  ${G}%7d already answered 403/400 (no change)${N}\n", $rej{$k} // 0;
    printf "  %s%7d passed (would become NEW blocks)${N}\n", ($new{$k} ? $Y : $G), $new{$k} // 0;
    next unless $new{$k};
    top("where the pattern is", $where{$k}, 2);
    top("status codes", $st{$k}, 8);
    top("log files", $file{$k}, 8);
    top("query parameters containing it", $par{$k} // {}, $top);
    top("paths", $path{$k}, $top);
  }
  print "\nHints: 404s and known scanner paths are noise. Search-like parameters (q, search, text) answered\n",
        "with 200 point to real users. Response sizes in the log are after compression: do not compare them.\n";
} else {
  for my $k (@blocks) {
    next unless $since{$k};
    printf "\n${B}== %s (enabled since %s): %d requests blocked${N}\n", $k, $since{$k}, $hit{$k} // 0;
    next unless $hit{$k};
    print "  -- client (blocked | other successful requests | User-Agent)\n";
    my $hh = $hip{$k}; my @ips = sort { $hh->{$b} <=> $hh->{$a} || $a cmp $b } keys %$hh;
    for my $ip (@ips[0 .. ($top < @ips ? $top : @ips) - 1]) {
      my $o = $ok{$ip} // 0;
      printf "     %-40s %5d | %6d | %-40s %s\n", $ip, $hh->{$ip}, $o, $ua{$k}{$ip}, $o >= 3 ? "${Y}<- browses normally: possible real user${N}" : "";
    }
    top("log file + path", $ppath{$k}, 8);
    print "  -- decoded examples\n"; print "     $_\n" for @{$ex{$k}};
  }
  print "\nHints: your own scanners and internal monitoring may also \"browse normally\": exclude them by hand.\n";
}
