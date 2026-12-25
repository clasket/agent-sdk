#!/usr/bin/env bash
# Verify that https://clasket.com matches the signed Clasket web release log.
# Dependencies: bash, curl, openssl, python3, and shasum or sha256sum.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
SITE="${CLASKET_SITE:-https://clasket.com}"
RELEASES="$DIR/releases.json"
SIG="$DIR/releases.json.sig"
PUB="$DIR/release-signing-key.pub"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "OK: $*"; }

command -v curl >/dev/null || fail "curl is required"
command -v openssl >/dev/null || fail "openssl is required"
command -v python3 >/dev/null || fail "python3 is required"

if command -v sha256sum >/dev/null; then
  sha256_file() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null; then
  sha256_file() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  fail "sha256sum or shasum is required"
fi

[ -f "$RELEASES" ] || fail "missing $RELEASES"
[ -f "$SIG" ] || fail "missing $SIG"
[ -f "$PUB" ] || fail "missing $PUB"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. Verify the Ed25519 signature over the exact bytes of releases.json.
openssl base64 -d -A -in "$SIG" -out "$TMP/releases.sig" \
  || fail "could not decode releases.json.sig"
openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$RELEASES" -sigfile "$TMP/releases.sig" >/dev/null \
  || fail "releases.json signature is not valid"
ok "releases.json signature verified with release-signing-key.pub"

FP="$(openssl pkey -pubin -in "$PUB" -outform DER | openssl dgst -sha256 | awk '{print $NF}')"
echo "Signing key SHA-256 fingerprint (DER SubjectPublicKeyInfo): $FP"

# 2. Read the latest release entry.
python3 - "$RELEASES" "$TMP/expected.env" << 'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
latest = doc.get("latest")
entries = [r for r in doc.get("releases", []) if r.get("version") == latest]
if len(entries) != 1:
    sys.stderr.write("latest release entry not found uniquely\n")
    sys.exit(1)
r = entries[0]
fields = [
    "version", "buildSha", "bundleSha256", "buildManifestSha256",
    "cspSha256", "swJsSha256", "indexHtmlSha256", "appHtmlSha256", "agentsHtmlSha256",
]
with open(sys.argv[2], "w") as f:
    for k in fields:
        v = r.get(k)
        if not isinstance(v, str) or not v:
            sys.stderr.write("missing field %s\n" % k)
            sys.exit(1)
        if "'" in v or "\n" in v:
            sys.stderr.write("unsafe field %s\n" % k)
            sys.exit(1)
        f.write("%s='%s'\n" % (k, v))
PY
# shellcheck disable=SC1090
. "$TMP/expected.env"
echo "Latest logged release: $version ($buildSha)"

fetch() {
  local url="$1" out="$2" hdr="$3"
  local code
  code="$(curl -fsSL --compressed -D "$hdr" -o "$out" -w '%{http_code}' "$url")" \
    || fail "fetch failed: $url"
  [ "$code" = "200" ] || fail "$url returned HTTP $code"
}

# curl --compressed can change body bytes if the server gzips. Do not decompress
# differently from the stored artifact: request identity encoding.
fetch_raw() {
  local url="$1" out="$2" hdr="$3"
  local code
  code="$(curl -fsSL -H 'Accept-Encoding: identity' -D "$hdr" -o "$out" -w '%{http_code}' "$url")" \
    || fail "fetch failed: $url"
  [ "$code" = "200" ] || fail "$url returned HTTP $code"
}

fetch_raw "$SITE/build-manifest.json" "$TMP/build-manifest.json" "$TMP/hdr_manifest"
fetch_raw "$SITE/" "$TMP/index.html" "$TMP/hdr_root"
fetch_raw "$SITE/app" "$TMP/app.html" "$TMP/hdr_app"
fetch_raw "$SITE/agents" "$TMP/agents.html" "$TMP/hdr_agents"
fetch_raw "$SITE/sw.js" "$TMP/sw.js" "$TMP/hdr_sw"

status=0
check() {
  local label="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    ok "$label $actual"
  else
    echo "MISMATCH: $label" >&2
    echo "  expected $expected" >&2
    echo "  actual   $actual" >&2
    status=1
  fi
}

check "build-manifest.json" "$buildManifestSha256" "$(sha256_file "$TMP/build-manifest.json")"
check "/ (index.html)" "$indexHtmlSha256" "$(sha256_file "$TMP/index.html")"
check "/app (app.html)" "$appHtmlSha256" "$(sha256_file "$TMP/app.html")"
check "/agents (agents.html)" "$agentsHtmlSha256" "$(sha256_file "$TMP/agents.html")"
check "/sw.js" "$swJsSha256" "$(sha256_file "$TMP/sw.js")"

python3 - "$TMP/build-manifest.json" "$version" "$buildSha" "$bundleSha256" << 'PY' || status=1
import json, sys
m = json.load(open(sys.argv[1]))
bad = False
for key, expected in (("version", sys.argv[2]), ("buildSha", sys.argv[3]), ("bundleSha256", sys.argv[4])):
    actual = m.get(key)
    if actual == expected:
        print("OK: manifest %s %s" % (key, actual))
    else:
        sys.stderr.write("MISMATCH: manifest %s\n  expected %s\n  actual   %s\n" % (key, expected, actual))
        bad = True
sys.exit(1 if bad else 0)
PY

python3 - "$TMP/hdr_root" "$TMP/csp.txt" << 'PY'
import sys
csp = None
with open(sys.argv[1], "rb") as f:
    for line in f:
        if line.lower().startswith(b"content-security-policy:"):
            csp = line.split(b":", 1)[1].strip()
            break
if csp is None:
    sys.stderr.write("Content-Security-Policy header missing on /\n")
    sys.exit(1)
open(sys.argv[2], "wb").write(csp)
PY
check "Content-Security-Policy" "$cspSha256" "$(sha256_file "$TMP/csp.txt")"

if [ "$status" -ne 0 ]; then
  echo "RESULT: live $SITE does NOT match signed release $version" >&2
  exit 1
fi
echo "RESULT: live $SITE matches signed release $version"
exit 0
