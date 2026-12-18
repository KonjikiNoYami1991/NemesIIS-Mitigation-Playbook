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
                                       [--v40] [--expect-block-optional] [--expect-block-structural]
  --v40: the tested file is V4.0 (no block 2 / block 5 of V4.1): their cases are expected to pass.
Exit code: 0 if every case matched its expectation, 1 otherwise.
"""
import argparse
import ipaddress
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

# V4.1 block 5: command headers reported after compromise. (identifier, extra headers, expected)
HEADER_CASES = [
    ("header-x-c", b"X-C: test\r\n", "block"),
    ("header-x-cmd-lowercase", b"x-cmd: test\r\n", "block"),
    ("header-x-nt", b"X-NT: 1\r\n", "block"),
    ("header-x-marker", b"X-Marker: test\r\n", "block"),
]

HEADER_PASS_CASES = [
    ("benign-header-x-cmd-empty", b"X-Cmd: \r\n", "pass"),
    ("benign-similar-headers", b"X-Cmdline: a\r\nX-Correlation-Id: 1\r\n", "pass"),
]

OPTIONAL_CASES = [
    ("u00a0-enc", b"/q?t=a%C2%A0b", "block"),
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
    ap.add_argument("--v40", action="store_true",
                    help="the tested file is V4.0: block 2 and block 5 cases are expected to pass")
    ap.add_argument("--expect-block-optional", action="store_true",
                    help="optional Block 3 is enabled in the tested configuration")
    ap.add_argument("--expect-block-structural", action="store_true",
                    help="optional Block 4 is enabled in the tested configuration")
    args = ap.parse_args()

    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback and not args.authorized:
        print("Refusing non-loopback target without --authorized.", file=sys.stderr)
        return 2

    # (identifier, target, expected, extra headers)
    cases = [(i, t, e, b"") for i, t, e in BASE_CASES]
    # In V4.0 "cookieless-x-dotdot" is still blocked by block 1b ("..." segment).
    cases += [(i, t, "pass" if args.v40 and i != "cookieless-x-dotdot" else e, b"") for i, t, e in COOKIELESS_CASES]
    cases += [(i, t, e, b"") for i, t, e in COOKIELESS_PASS_CASES]
    cases += [(i, b"/", "pass" if args.v40 else e, h) for i, h, e in HEADER_CASES]
    cases += [(i, b"/", e, h) for i, h, e in HEADER_PASS_CASES]
    cases += [(i, t, e if args.expect_block_optional else "pass", b"") for i, t, e in OPTIONAL_CASES]
    cases += [(i, t, e if args.expect_block_structural else "pass", b"") for i, t, e in STRUCTURAL_CASES]
    cases += [(i, t, e, b"") for i, t, e in ALWAYS_PASS_CASES]

    host_header = args.host_header or args.host
    print(f"# start {datetime.now(timezone.utc).isoformat()} target={args.host}:{args.port} "
          f"host={host_header} tls={args.tls}")
    failures = 0
    for ident, target, expected, extra in cases:
        try:
            status, server = send(args.host, args.port, target, host_header, args.tls, args.insecure, extra)
        except OSError as exc:
            status, server = f"error:{exc.__class__.__name__}", "-"
        # 403: rule match. 400: Apache core rejected the request line before mod_rewrite
        # (e.g. an invalid %u escape in the path); both stop the request at the proxy.
        outcome = "block" if status in ("403", "400") else "pass"
        ok = outcome == expected
        failures += not ok
        note = " (core 400, not the rule)" if status == "400" else ""
        print(f"{'OK  ' if ok else 'FAIL'} {ident:28} status={status:6} expected={expected:5} server={server}{note}")
    print(f"# end {datetime.now(timezone.utc).isoformat()} failures={failures}/{len(cases)}")
    print("# The Server header is a hint, not proof: attribute every 403 with proxy and backend logs (UTC).")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
