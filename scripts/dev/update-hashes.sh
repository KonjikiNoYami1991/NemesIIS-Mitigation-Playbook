#!/usr/bin/env bash
# Maintainer tool: refreshes the SHA-256 values used to run the checks from memory.
#   update-hashes.sh          rewrite them      update-hashes.sh --check    only verify, exit 1 if stale
# Order matters: scripts -> table in nemesiis-check.sh -> one-line commands in the documents.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -I - "${1:-}" <<'P'
import hashlib, pathlib, re, sys
check = sys.argv[1] == "--check"; stale = []
sha = lambda data: hashlib.sha256(data).hexdigest()
def put(path, text):
    old = pathlib.Path(path).read_bytes()
    if old != text.encode():
        stale.append(path)
        if not check: pathlib.Path(path).write_bytes(text.encode())
launcher = "scripts/linux/nemesiis-check.sh"; windows = "scripts/windows/NemesIIS-Check.ps1"
text = pathlib.Path(launcher).read_bytes().decode()
def child(m):
    data = pathlib.Path(m[1]).read_bytes()
    # The shell drops trailing newlines and adds one back: the file must end with exactly one.
    assert data.endswith(b"\n") and not data.endswith(b"\n\n") and b"\0" not in data, m[1]
    return f"{m[1]}){m[2]}echo {sha(data)}"
text = re.sub(r"((?:scripts|apache)/[\w./-]+)\)(\s+)echo [0-9a-f]{64}", child, text)
put(launcher, text)
win = pathlib.Path(windows).read_bytes()
assert win.isascii() and b"\r" not in win, "the Windows script must be ASCII with LF line endings"
for doc in ("README.md", "README.it.md", "docs/23-run-without-download.md"):
    t = pathlib.Path(doc).read_bytes().decode()
    t = re.sub(r"(?m)^S=[0-9a-f]{64}", "S=" + sha(text.encode()), t)
    t = re.sub(r"\$h='[0-9a-f]{64}'", "$h='" + sha(win) + "'", t)
    put(doc, t)
print(("stale: " if stale else "up to date ") + ", ".join(stale))
sys.exit(1 if check and stale else 0)
P
