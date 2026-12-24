#!/usr/bin/env python3
"""Lab-only test harness for the NemesIIS Apache compensating filters.

Sends raw HTTP/1.1 request lines (so encodings and raw bytes reach Apache unchanged)
and prints the status code of each test case. It does NOT contain an exploit: test
cases only carry the encoded characters that the filters are meant to recognise,
inside harmless paths and query strings.

Default target is a disposable local Apache on 127.0.0.1:8080. Any other host is
refused unless --authorized is passed; run it only against systems you administer,
and never as broad fuzzing against production.

Usage:
  python3 -I lab-test-nemesiis-rule.py [--host 127.0.0.1] [--port 8080] [--authorized]
                                       [--tls [--insecure]] [--host-header vhost.example.com]
                                       [--v40 | --v41 | --v42] [--expect-block-optional]
                                       [--expect-block-structural] [--failures-only]
                                       [--profile FILE]
  --v40: the tested file is V4.0 (no block 2 / block 5 of V4.1): their cases are expected to pass.
  --v41: the tested file is V4.1 (no block 2b, shorter header list of V4.2).
  --v42: the tested file is V4.2 (no block 1c).
  --profile: JSON written by apache-analyze.sh or NemesIIS-Check.ps1 ("-" = standard input). Hosts,
             ports, rule version and enabled optional blocks come from it. Never commit that file.
Exit code: 0 if every case matched its expectation, 1 otherwise.
"""
import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone

# (identifier, request target as bytes, expected) - expected: "block" or "pass"
BASE_CASES = [
    ("benign-root", b"/", "pass"),
    ("benign-query", b"/page.aspx?q=hello%20world&id=42", "pass"),
    ("benign-utf8-accent", b"/search?q=caff%C3%A8", "pass"),
    ("benign-percent-25", b"/download?name=100%25", "pass"),
    ("benign-ellipsis-u2026", b"/q?t=%E2%80%A6", "pass"),
    ("benign-dash-u2013", b"/q?t=%E2%80%93", "pass"),
    ("u2028-enc", b"/a%E2%80%A8b", "block"),
    ("u2029-enc-lower", b"/a%e2%80%a9b", "block"),
    ("u2028-double", b"/a%25E2%2580%25A8", "block"),
    ("u2028-mixed", b"/a%25e2%80%a8", "block"),
    ("u2028-percent-u-path", b"/a%u2028", "block"),
    ("u2028-percent-u-query", b"/a.aspx?x=%u2028", "block"),
    ("u2028-percent-u-double", b"/a%25u2028", "block"),
    ("u2028-raw", b"/a\xe2\x80\xa8b", "block"),
    ("u201c-enc-query", b"/p.aspx?x=%E2%80%9C", "block"),
    ("u201d-double", b"/p%25e2%2580%259d", "block"),
    ("u201c-percent-u-double", b"/p%25u201c", "block"),
    ("u201d-raw", b"/p\xe2\x80\x9d", "block"),
    ("uff02-enc", b"/p%EF%BC%82", "block"),
    ("uff02-percent-u-double", b"/p%25uff02", "block"),
    ("uff02-raw", b"/p\xef\xbc\x82", "block"),
    ("u0085-enc", b"/p%C2%85", "block"),
    ("u0085-percent-u-double", b"/p%25u0085", "block"),
    ("u0085-raw", b"/p\xc2\x85", "block"),
    ("u2000-enc", b"/p%E2%80%80", "block"),
    ("u200b-enc", b"/p%E2%80%8B", "block"),
    ("u202f-enc", b"/p%E2%80%AF", "block"),
    ("u205f-enc", b"/p%E2%81%9F", "block"),
    ("u1680-enc", b"/p%E1%9A%80", "block"),
    ("u3000-enc", b"/p%E3%80%80", "block"),
    ("uff09-enc", b"/p%EF%BC%89", "block"),
    ("uff0c-enc", b"/p%EF%BC%8C", "block"),
    ("uff15-fullwidth-digit", b"/p%EF%BC%95", "block"),
    ("nul-query", b"/p.aspx?x=%00", "block"),  # %00 in the PATH is rejected by Apache core with 404
    ("nul-query-double", b"/p.aspx?x=%2500", "block"),
    ("lf-path", b"/p%0a.aspx", "block"),
    ("cr-path-double", b"/p%250D.aspx", "block"),
    ("benign-lf-in-query", b"/form.aspx?note=line1%0D%0Aline2", "pass"),
    ("benign-percent-0-digit", b"/q?t=%30%31", "pass"),
]

# V4.1 block 2: cookieless token followed by a dot-dot segment (CVE-2026-105519 shape).
COOKIELESS_CASES = [
    ("cookieless-dotdot", b"/(S(abc))/x/..?a=b", "block"),
    ("cookieless-x-dotdot", b"/(X(1))/a/.../b.aspx", "block"),
    ("cookieless-lower-token", b"/(s(abc))/x/..?a=b", "block"),
    ("cookieless-dotdot-slash", b"/(S(abc))/x/../y.aspx", "block"),
    ("cookieless-enc-parens", b"/%28X%281%29%29/admin/..?x=1", "block"),
    ("cookieless-enc-dots", b"/(X(1))/admin/%2e%2e?x=1", "block"),
    ("cookieless-raw-backslash", b"/(X(1))\\admin\\..?x=1", "block"),
    ("cookieless-5c-separators", b"/(X(1))%5cadmin%5c..?x=1", "block"),
    ("cookieless-double-encoded", b"/%2528S%2528a%2529%2529/b/%252e%252e?x=1", "block"),
]

COOKIELESS_PASS_CASES = [
    ("benign-cookieless-token", b"/(S(abcdefghijklmnopqrstuvwx))/default.aspx", "pass"),
    ("benign-plain-dotdot", b"/docs/../x", "pass"),
    ("benign-parens-dotdot", b"/app/(1)/../x", "pass"),
    ("benign-cookieless-dotdot-query", b"/(X(1))/a.aspx?u=/../", "pass"),
]

# V4.3.1 block 1c: control characters in the path, dot-only segments padded with U+00A0.
PATH_CONTROL_CASES = [
    ("control-01", b"/a%01b.aspx", "block"),
    ("control-tab", b"/a%09b.aspx", "block"),
    ("control-1f", b"/a%1Fb.aspx", "block"),
    ("control-7f", b"/a%7fb.aspx", "block"),
    ("dotdot-tab", b"/a/..%09/b.aspx", "block"),
]
PATH_NBSP_CASES = [
    ("nbsp-dotdot", b"/a/..%C2%A0/b.aspx", "block"),
    ("nbsp-dotdot-5c", b"/a%5C..%C2%A0%5Cb.aspx", "block"),
    ("nbsp-dotdot-end-query", b"/a/..%c2%a0?x=1", "block"),
    ("nbsp-dotdot-double", b"/a/%252e%252e%25C2%25A0/b.aspx", "block"),
    ("nbsp-dotdot-raw", b"/a/..\xc2\xa0/b.aspx", "block"),
    ("nbsp-dot-space", b"/a/.%C2%A0.%20/b.aspx", "block"),
]
PATH_PASS_CASES = [
    ("benign-tab-in-query", b"/q?t=a%09b", "pass"),
    ("benign-copyright-path", b"/a%C2%A9b.pdf", "pass"),
    ("benign-space-double", b"/a%2520b.pdf", "pass"),
    ("benign-accent-path", b"/citt%C3%A0/", "pass"),
    ("benign-space-end", b"/a%20/b.pdf", "pass"),
    ("benign-tilde-user", b"/~user1/", "pass"),
    ("benign-percent-digits", b"/5%2510%2515.pdf", "pass"),
    # UTF-8 names converted twice: an en dash, an ellipsis and an accented letter.
    ("benign-twice-en-dash", b"/Report%C3%A2%C2%80%C2%93final.pdf", "pass"),
    ("benign-twice-en-dash-raw", b"/Report\xc3\xa2\xc2\x80\xc2\x93final.pdf", "pass"),
    ("benign-twice-ellipsis", b"/Notes%C3%A2%C2%80%C2%A6.txt", "pass"),
    ("benign-twice-accent", b"/caff%C3%83%C2%A8/menu.pdf", "pass"),
]
# Legitimate too, but optional block 3 denies every U+00A0.
PATH_NBSP_NAME_CASES = [
    ("u00a0-twice-accent-end", b"/citt%C3%83%C2%A0/map.pdf", "block"),
    ("u00a0-twice-accent-last", b"/citt%C3%83%C2%A0", "block"),
    ("u00a0-name-end", b"/Notes%C2%A0/a.pdf", "block"),
    ("u00a0-name-end-raw", b"/Notes\xc2\xa0/a.pdf", "block"),
]

# V4.1 block 5: command headers reported after compromise. (identifier, extra headers, expected)
HEADER_CASES = [
    ("header-x-c", b"X-C: test\r\n", "block"),
    ("header-x-cmd-lowercase", b"x-cmd: test\r\n", "block"),
    ("header-x-nt", b"X-NT: 1\r\n", "block"),
    ("header-x-marker", b"X-Marker: test\r\n", "block"),
]

# V4.2 block 2b: path ending with ".." right before "?", without a cookieless token.
DOTDOT_QUERY_CASES = [
    ("dotdot-query-5c", b"/admin%5c..?x=1", "block"),
    ("dotdot-query-raw-backslash", b"/admin\\..?x=1", "block"),
    ("dotdot-query-slash", b"/admin/x/..?x=1", "block"),
    ("dotdot-query-enc-dots", b"/admin%5c%2e%2e?x=1", "block"),
    ("dotdot-query-double", b"/admin%255c%252e%252e?x=1", "block"),
    ("dotdot-query-empty", b"/admin%5c..?", "block"),
]

DOTDOT_QUERY_PASS_CASES = [
    ("benign-dotdot-middle-query", b"/docs/../x?a=1", "pass"),
    ("benign-name-ending-dots", b"/docs/file..?a=1", "pass"),
    ("benign-dotdot-in-query", b"/x?u=/..?b", "pass"),
]

# V4.2 block 5: more command headers from the same source.
HEADER_V42_CASES = [
    ("header-x-op", b"X-Op: test\r\n", "block"),
    ("header-x-exe", b"X-Exe: test\r\n", "block"),
    ("header-x-args", b"X-Args: test\r\n", "block"),
    ("header-x-whoami", b"X-Whoami: 1\r\n", "block"),
    ("header-x-nemesiis", b"X-NemesIIS: 0a1b\r\n", "block"),
]

HEADER_PASS_CASES = [
    ("benign-header-x-cmd-empty", b"X-Cmd: \r\n", "pass"),
    ("benign-similar-headers", b"X-Cmdline: a\r\nX-Correlation-Id: 1\r\n", "pass"),
    ("benign-similar-headers-v42", b"X-Operation: a\r\nX-Request-Id: 1\r\n", "pass"),
]

OPTIONAL_CASES = [
    ("u00a0-enc", b"/q?t=a%C2%A0b", "block"),
    ("u00a0-query-end", b"/q?t=a%C2%A0", "block"),
    ("u00a0-inside-path", b"/a%C2%A0b.pdf", "block"),
    ("cp1252-quote-93", b"/q?t=%93x%94", "block"),
    ("cp1252-quote-double", b"/q?t=%2593", "block"),
    ("u00a0-iis-u", b"/q?t=a%u00a0b", "block"),
    ("u00a0-raw", b"/q?t=a\xc2\xa0b", "block"),
    ("cp1252-quote-raw", b"/q?t=\x93x\x94", "block"),
]

STRUCTURAL_CASES = [
    ("quote-then-space", b"/p.aspx?x=%22%20a", "block"),
    ("quote-then-plus-double", b"/p.aspx?x=%2522+a", "block"),
    ("quote-u0022-then-tab", b"/p.aspx?x=%u0022%09", "block"),
    ("quote-then-lf-query", b"/p.aspx?x=%22%0Aa", "block"),
    ("quote-then-space-path", b"/a%22%20b/p.aspx", "block"),
]

ALWAYS_PASS_CASES = [
    ("benign-quote-no-space", b"/q?t=%22abc%22", "pass"),
    ("benign-en-dash-u2013-dbl", b"/q?t=%25E2%2580%2593", "pass"),
    ("benign-nbsp-free-latin1", b"/q?t=citt%C3%A0", "pass"),
    ("benign-en-dash-u2013", b"/q?t=a%E2%80%93b", "pass"),
    ("benign-en-dash-u2013-raw", b"/q?t=a\xe2\x80\x93b", "pass"),
    ("benign-right-quote-u2019", b"/q?t=l%E2%80%99acqua", "pass"),
    ("benign-quoted-phrase-end", b"/q?t=%22via%22&p=1", "pass"),
    ("benign-single-quote-space", b"/q?t=d%27%20acqua", "pass"),
]


URL_RE = re.compile(r"(https?)://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?(?:/[A-Za-z0-9._~/-]*)?")


def read_profile(name: str):
    """Return (targets, filter version, optional blocks). Every value is untrusted input."""
    if name == "-":
        raw = sys.stdin.buffer.read()
    else:
        with open(name, "rb") as handle:
            raw = handle.read()
    data = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema") != "nemesiis-profile/1":
        raise ValueError("not a nemesiis-profile/1 file")
    targets = []
    for item in data.get("targets") or []:
        match = URL_RE.fullmatch(str(item.get("url", "")))
        if match and ".." in match[0]:
            match = None
        port = int(match[3] or (443 if match[1] == "https" else 80)) if match else 0
        if not 0 < port < 65536:
            print(f"Ignored, not a valid target: {item.get('url')!r}", file=sys.stderr)
            continue
        target = (match[2], port, match[1] == "https")
        if target not in targets:
            targets.append(target)
    rules = data.get("filter") or {}
    return targets, str(rules.get("version") or ""), [str(o) for o in rules.get("optional") or []]


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def send(host: str, port: int, target: bytes, host_header: str, use_tls: bool,
         insecure: bool, extra_headers: bytes = b"", timeout: float = 5.0):
    """Return (status, server_header)."""
    request = b"GET " + target + b" HTTP/1.1\r\nHost: " + host_header.encode("ascii") + \
        b"\r\nUser-Agent: nemesiis-lab-test\r\n" + extra_headers + b"Connection: close\r\n\r\n"
    raw = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        raw = ctx.wrap_socket(raw, server_hostname=host_header.split(":")[0])
    with raw as sock:
        sock.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace").split("\r\n")
    parts = head[0].split(" ")
    server = next((h.split(":", 1)[1].strip() for h in head[1:] if h.lower().startswith("server:")), "-")
    return (parts[1] if len(parts) > 1 else "?"), server


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host-header", help="Host header / SNI name (default: --host)")
    ap.add_argument("--tls", action="store_true", help="use HTTPS")
    ap.add_argument("--insecure", action="store_true", help="with --tls: do not verify the certificate")
    ap.add_argument("--authorized", action="store_true",
                    help="required for any target that is not a loopback address")
    ap.add_argument("--profile", metavar="FILE", help="read the targets and settings from an analysis profile")
    ap.add_argument("--v40", action="store_true",
                    help="the tested file is V4.0: block 2 and block 5 cases are expected to pass")
    ap.add_argument("--v41", action="store_true",
                    help="the tested file is V4.1: the cases added in V4.2 are expected to pass")
    ap.add_argument("--v42", action="store_true",
                    help="the tested file is V4.2: the block 1c cases are expected to pass")
    ap.add_argument("--failures-only", action="store_true", help="print only unexpected results and the totals")
    ap.add_argument("--expect-block-optional", action="store_true",
                    help="optional Block 3 is enabled in the tested configuration")
    ap.add_argument("--expect-block-structural", action="store_true",
                    help="optional Block 4 is enabled in the tested configuration")
    args = ap.parse_args()

    if args.profile:
        try:
            profile_targets, version, optional = read_profile(args.profile)
        except (OSError, ValueError, AttributeError) as exc:
            print(f"Cannot use the profile: {exc}", file=sys.stderr)
            return 2
        args.v40 = args.v40 or version in ("4", "4.0")
        args.v41 = args.v41 or version == "4.1"
        args.v42 = args.v42 or version == "4.2"
        args.expect_block_optional = args.expect_block_optional or "3" in optional
        args.expect_block_structural = args.expect_block_structural or "4" in optional
        targets = [(host, port, host, tls) for host, port, tls in profile_targets]
    else:
        targets = [(args.host, args.port, args.host_header or args.host, args.tls)]
    if not targets:
        print("No targets to test.", file=sys.stderr)
        return 2
    remote = [f"{host}:{port}" for host, port, _, _ in targets if not is_loopback(host)]
    if remote and not args.authorized:
        print("Refusing non-loopback targets without --authorized: " + ", ".join(remote), file=sys.stderr)
        return 2
    results = [run_target(args, *target) for target in targets]
    if len(results) > 1:
        print("\nAll targets")
        for (host, port, _, _), failed in zip(targets, results):
            print(f"  {'FAIL' if failed else 'OK  '} {host}:{port}  unexpected={failed}")
    return 1 if any(results) else 0


def run_target(args, host: str, port: int, host_header: str, tls: bool) -> int:
    """Run every case against one target and return the number of unexpected results."""
    old41 = args.v40 or args.v41
    old42 = old41 or args.v42
    # Without block 1c, block 3 still denies every U+00A0.
    nbsp_old = old42 and not args.expect_block_optional

    def url(cases, passes=False, keep=()):
        return [(i, t, "pass" if passes and i not in keep else e, b"") for i, t, e in cases]

    def hdr(cases, passes=False):
        return [(i, b"/", "pass" if passes else e, h) for i, h, e in cases]

    # (section title, [(identifier, target, expected, extra headers)])
    sections = [
        ("Blocks 1 and 1b: characters, encodings, dot-only segments", url(BASE_CASES)),
        ("Block 1c: control characters, dots + U+00A0 in the path",
         url(PATH_CONTROL_CASES, old42) + url(PATH_NBSP_CASES, nbsp_old) + url(PATH_PASS_CASES)),
        # In V4.0 "cookieless-x-dotdot" is still blocked by block 1b ("..." segment).
        ("Block 2: cookieless token + '..'",
         url(COOKIELESS_CASES, args.v40, ("cookieless-x-dotdot",)) + url(COOKIELESS_PASS_CASES)),
        ("Block 2b: '..' right before '?'", url(DOTDOT_QUERY_CASES, old41) + url(DOTDOT_QUERY_PASS_CASES)),
        ("Block 5: command headers",
         hdr(HEADER_CASES, args.v40) + hdr(HEADER_V42_CASES, old41) + hdr(HEADER_PASS_CASES)),
        ("Block 3 (optional)", url(OPTIONAL_CASES + PATH_NBSP_NAME_CASES, not args.expect_block_optional)),
        ("Block 4 (optional)", url(STRUCTURAL_CASES, not args.expect_block_structural)),
        ("Legitimate requests that look similar", url(ALWAYS_PASS_CASES)),
    ]

    green, red, bold, reset = ("\033[32m", "\033[31m", "\033[1m", "\033[0m") if sys.stdout.isatty() else ("",) * 4
    print(f"{bold}NemesIIS filter test{reset}")
    print(f"  target  {host}:{port}  host={host_header}  tls={'yes' if tls else 'no'}")
    print(f"  start   {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    try:
        send(host, port, b"/", host_header, tls, args.insecure)
    except OSError as exc:
        print(f"\n  {red}NO ANSWER{reset} {exc.__class__.__name__}: {exc}\n  Nothing was tested: check name, port, "
              "firewall and certificate (--insecure only in a lab).")
        return 1
    failures, total, unreachable, totals = [], 0, 0, []
    for title, cases in sections:
        bad = 0
        if not args.failures_only:
            print(f"\n{bold}{title}{reset}\n  {'':4} {'case':30} {'status':>7}  {'expected':8} server")
        for ident, target, expected, extra in cases:
            try:
                status, server = send(host, port, target, host_header, tls, args.insecure, extra)
            except OSError as exc:
                status, server = exc.__class__.__name__, "-"
                unreachable += 1
            # 403: rule match. 400: Apache core rejected the request line before the rules
            # (e.g. an invalid %u escape in the path); both stop the request at the proxy.
            outcome = "block" if status in ("403", "400") else "pass"
            # No HTTP status means no evidence: never count it as a pass.
            ok = outcome == expected and status.isdigit()
            note = "  (core 400, not the rule)" if status == "400" else ""
            line = f"{ident:30} {status:>7}  {expected:8} {server}{note}"
            if not ok:
                bad += 1
                failures.append(line)
            if not args.failures_only:
                print(f"  {green + 'OK  ' if ok else red + 'FAIL'}{reset} {line}")
        total += len(cases)
        totals.append((title, len(cases) - bad, len(cases)))

    print(f"\n{bold}Summary{reset}")
    for title, good, count in totals:
        print(f"  {green + 'OK  ' if good == count else red + 'FAIL'}{reset} {good:3}/{count:<3} {title}")
    if failures:
        print(f"\n{bold}Unexpected results{reset}")
        for line in failures:
            print(f"  {red}FAIL{reset} {line}")
    if unreachable:
        print(f"\n  {unreachable} request(s) got no HTTP answer: they prove nothing about the filter.")
    print(f"\n# end {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} failures={len(failures)}/{total}")
    print("# The Server header is a hint, not proof: attribute every 403 with proxy and backend logs (UTC).")
    return len(failures)


if __name__ == "__main__":
    sys.exit(main())
