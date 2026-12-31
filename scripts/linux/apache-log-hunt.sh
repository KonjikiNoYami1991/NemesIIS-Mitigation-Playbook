#!/usr/bin/env bash
# Read-only retrospective hunt in Apache access logs for NemesIIS-related request patterns.
# Usage: apache-log-hunt.sh [--summary] LOGFILE [LOGFILE ...]   (.gz too; "-" = standard input)
#
# A match is an ATTEMPT CANDIDATE, not proof of exploitation or of code execution.
# A missing match does not prove absence: logs may be rotated, incomplete, or record
# the request line in a different (decoded) form. Matching lines contain client
# addresses and URLs: review them locally and NEVER commit the output.
set -euo pipefail

summary=0
if [[ "${1:-}" == "--summary" ]]; then summary=1; shift; fi
if [[ $# -lt 1 ]]; then echo "Usage: apache-log-hunt.sh [--summary] LOGFILE [LOGFILE ...]" >&2; exit 2; fi
command -v perl >/dev/null 2>&1 || { echo "perl is required" >&2; exit 2; }

# Each file is read once. Patterns are kept aligned with apache/nemesiis-v4-candidate.conf.
# shellcheck disable=SC2016
SUMMARY=$summary exec perl -e '
use strict; use warnings;
my @p = (
  ["unicode_e2_80",     "blocked by block 1",  qr{%(25)?e2%(25)?80%(25)?(8[0-9ab]|9[cd]|a[89f])}i],
  ["unicode_other",     "blocked by block 1",  qr{%(25)?(e2%(25)?81%(25)?9f|e1%(25)?9a%(25)?80|e3%(25)?80%(25)?80|c2%(25)?85|ef%(25)?bc%(25)?(8[29c]|9[0-9]))}i],
  ["percent_u",         "blocked by block 1",  qr{%(25)?u(0085|1680|200[0-9ab]|201[cd]|202[89f]|205f|3000|ff0[29c]|ff1[0-9])}i],
  ["raw_utf8",          "blocked by block 1",  qr{(\xe2\x80[\x80-\x8b\x9c\x9d\xa8\xa9\xaf]|\xe2\x81\x9f|\xe1\x9a\x80|\xe3\x80\x80|\xc2\x85|\xef\xbc[\x82\x89\x8c\x90-\x99])}],
  # The Apache access log writes high bytes as literal "\xNN" text:
  ["raw_utf8_logged",   "blocked by block 1",  qr{\\x(e2\\x80\\x(8[0-9ab]|9[cd]|a[89f])|e2\\x81\\x9f|e1\\x9a\\x80|e3\\x80\\x80|c2\\x85|ef\\xbc\\x(8[29c]|9[0-9]))}i],
  ["nul_or_newline",    "blocked by block 1",  qr{"\S+\s+([^\s"]*%(25)?(00|u0000)|[^?\s"]*%(25)?(0[ad]|u000[ad]))}i],
  ["dot_only_segment",  "blocked by block 1b", qr{"\S+\s+[^?\s"]*(/|\\\\|%(25)?(2f|5c))(\.|%(25)?(2e|20)){3,}(/|\\\\|%(25)?(2f|5c)|\?|\s)}i],
  ["cookieless_dotdot", "blocked by block 2",  qr{"\S+\s+[^?\s"]*(/|\\\\|%(25)?(2f|5c))(\(|%(25)?28)[a-z](\(|%(25)?28)[^?\s"]*(/|\\\\|%(25)?(2f|5c))(\.|%(25)?2e){2,}(/|\\\\|%(25)?(2f|5c)|\?|\s|")}i],
  ["dotdot_query",      "blocked by block 2b", qr{"\S+\s+[^?\s"]*(/|\\\\|%(25)?(2f|5c))(\.|%(25)?2e){2}\?}i],
  ["control_in_path",   "blocked by block 1c", qr{"\S+\s+[^?\s"]*(%(0[1-9a-f]|1[0-9a-f]|7f)|\\x7f)}i],
  ["dot_nbsp_segment",  "blocked by block 1c", qr{"\S+\s+[^?\s"]*(/|\\\\|%(25)?(2f|5c))(\.|%(25)?(2e|20))*(%(25)?(c2%(25)?a0|u00a0)|\\xc2\\xa0)(\.|%(25)?(2e|20|c2%(25)?a0|u00a0)|\\xc2\\xa0)*(/|\\\\|%(25)?(2f|5c)|\?|\s)}i],
  ["utf8_twice",        "can be legitimate",   qr{"\S+\s+[^?\s"]*(%c3%[89ab][0-9a-f]|\\xc3\\x[89ab][0-9a-f])(%c2%[89ab][0-9a-f]|\\xc2\\x[89ab][0-9a-f])}i],
  # Suspicious for the Microsoft fix (0patch), but normal sites use them too: counted, never blocked.
  ["short_name",        "can be legitimate",   qr{"\S+\s+[^?\s"]*/[^/?\s"~]{1,6}(~|%7e)[0-9](\.[^/?\s".]{0,3})?(/|\?|\s)}i],
  ["dot_space_end",     "can be legitimate",   qr{"\S+\s+[^?\s"]*[^/?\s".](\.|%20|%2e)(/|\?|\s)}i],
  ["cookieless_token",  "can be legitimate",   qr{/(\(|%(25)?28)[A-Z](\(|%(25)?28)[^)%\s"]*(\)|%(25)?29){2}/}i],
  ["winsxs_aspx",       "attack path",         qr{winsxs[^\s"]*\.aspx}i],
  ["short_name_config", "attack path",         qr{web~1\.con}i],
  ["webshell_name",     "published name",      qr{/(default_jsbg\.ashx|win_upd\.aspx|sh\.aspx|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx)\b}i],
  # User agents reported by Field Effect, SecurityScorecard, Lupovis and Folio Defence (the log format must record User-Agent, e.g. combined):
  ["scanner_agent",     "published name",      qr{nemesiis-(go|scan|cve|local-guard|audit|poc|killworld|key)|\(NemesIIS\)|iis-scan/1\.0}i],
);
my $summary = $ENV{SUMMARY}; my (%sum, %pass); my $unread = 0;
my ($B,$Y,$G,$N) = -t STDOUT ? ("\e[1m","\e[33m","\e[32m","\e[0m") : ("") x 4;
sub table { my ($n, $ok, $lines) = @_;
  printf "  %-19s %9s %9s  %s\n", "pattern", "matches", "answered*", "meaning";
  for my $p (@p) { my $c = $n->{$p->[0]} || 0;
    printf "  %s%-19s %9d %9d%s  %s\n", $c ? $Y : "", $p->[0], $c, $ok->{$p->[0]} || 0, $c ? $N : "", $p->[1]; }
  print "  lines read: $lines\n"; }
for my $f (@ARGV) {
  my $fh;
  if ($f eq "-") { $fh = *STDIN }
  elsif (!-r $f || -d $f) { print STDERR "WARN: cannot read $f (recorded as NOT SEARCHED)\n"; $unread++; next }
  elsif ($f =~ /\.gz$/) { open($fh, "-|", "gzip", "-dc", "--", $f) or do { $unread++; next } }
  else { open($fh, "<", $f) or do { $unread++; next } }
  binmode $fh; my (%n, %ok, %ex); my $lines = 0;
  while (my $l = <$fh>) { $lines++;
    my $answered = $l =~ /" [23]\d\d(\s|$)/;
    for my $p (@p) { next unless $l =~ $p->[2]; my $k = $p->[0];
      $n{$k}++; $sum{$k}++; if ($answered) { $ok{$k}++; $pass{$k}++ }
      push @{$ex{$k}}, $l if !$summary && @{$ex{$k} || []} < 20; } }
  close $fh unless $f eq "-";
  $sum{lines} += $lines;
  print "\n${B}=== ", $f eq "-" ? "standard input" : $f, "$N\n"; table(\%n, \%ok, $lines);
  for my $p (@p) { next unless $ex{$p->[0]}; print "  -- $p->[0] (first ", scalar @{$ex{$p->[0]}}, ")\n";
    for (@{$ex{$p->[0]}}) { chomp; s/[^\x20-\x7e]/?/g; print "     ", substr($_, 0, 300), "\n" } }
}
if (@ARGV > 1) { print "\n${B}=== All files$N\n"; table(\%sum, \%pass, $sum{lines} || 0); }
my @t = gmtime; printf "\n  * answered with 2xx or 3xx: look at these first.\n# completed %04d-%02d-%02dT%02d:%02d:%02dZ, files not searched: %d\n",
  $t[5]+1900, $t[4]+1, @t[3,2,1,0], $unread;
print "# Candidates only: correlate with the backend logs and the host triage.\n";
' -- "$@"
