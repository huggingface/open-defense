#!/usr/bin/env bash
# Open Defense at Home: reproducible SETUP helper for Linux (x86_64/arm64) and macOS (arm64/x86_64).
# Installs the 5 pinned open-source audit tools into ./bin/, offline OSV databases into ./osv-db/,
# and optionally llama.cpp (pinned tag b13331) for offline local-model summarization.
# Every downloaded binary archive is verified against a SHA-256 hash pinned directly in this script
# (never trusting an upstream checksum file from the same release). A mismatch stops the install.
#
# Usage:
#   ./tools/setup.sh --check               # Read-only status check (no downloads)
#   ./tools/setup.sh                       # Install 5 pinned tools + offline OSV DBs
#   ./tools/setup.sh --with-local-model    # Also install llama.cpp b13331 binary
# Environment: OD_PYTHON=/path/to/python3.12 picks the interpreter for the Semgrep venv (default python3;
# Semgrep 1.189.0 and its hash-locked dependencies need Python 3.10 to 3.14).
set -euo pipefail
umask 077

GITLEAKS_VER="8.30.1"
OSV_VER="2.7.1"
JQ_VER="1.8.2"
OSQUERY_VER="5.24.1"
SEMGREP_VER="1.189.0"
LLAMA_TAG="b13331"

# Pinned SHA-256 hashes for every release binary archive (Linux amd64/arm64 & macOS arm64/amd64)
pinned_sha256() {
  case "$1" in
    gitleaks_8.30.1_linux_x64.tar.gz)        echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;;
    gitleaks_8.30.1_linux_arm64.tar.gz)      echo "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;;
    gitleaks_8.30.1_darwin_arm64.tar.gz)     echo "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5" ;;
    gitleaks_8.30.1_darwin_x64.tar.gz)       echo "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709" ;;
    osv-scanner_linux_amd64)                 echo "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8" ;;
    osv-scanner_linux_arm64)                 echo "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81" ;;
    osv-scanner_darwin_arm64)                echo "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3" ;;
    osv-scanner_darwin_amd64)                echo "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b" ;;
    jq-linux-amd64)                          echo "b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f" ;;
    jq-linux-arm64)                          echo "8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309" ;;
    jq-macos-arm64)                          echo "2d75340ba57a4b4b4c8708a21c2dc8e958a48aaa8bba13b27f77f6e4c0eca07e" ;;
    jq-macos-amd64)                          echo "e94b266e3c26690550006abe63152b782280f4e14374accdf04cbde844f00bc0" ;;
    osquery-5.24.1_1.linux_x86_64.tar.gz)    echo "31435ee69c43449eba612d0f3df3f2bccfe59805ab9a14fadc550bdc34814f2e" ;;
    osquery-5.24.1_1.linux_aarch64.tar.gz)   echo "121246c1c0f798dde5218d308f56e112d44f2b81fb28d215ebc5ed932a8c9bed" ;;
    osquery-5.24.1_1.macos_arm64.tar.gz)     echo "318c722ac8a968e8bbdce2c325542e61a8bb1448dbaa374e4fe2f4048d357b3d" ;;
    osqueryd-macos-bare-5.24.1.tar.gz)       echo "33b5ef57e24bb4af048ace9254562fdf125d396c77d3ccbfdca66ed99be1e903" ;;
    llama-b13331-bin-ubuntu-x64.tar.gz)      echo "08fc96b1721f3ab3126757ed58be1ffee2761411e1b2e439040fad1b5098e3cf" ;;
    llama-b13331-bin-macos-arm64.tar.gz)     echo "70f1232461e26b002b1fe414e355fb4e5da89aac935632df3f035c683294881b" ;;
    *) echo "" ;;
  esac
}

MODE="install"
WITH_LOCAL_MODEL=0
for arg in "$@"; do
  case "$arg" in
    --check) MODE="check" ;;
    --with-local-model) WITH_LOCAL_MODEL=1 ;;
    -h|--help)
      sed -n '2,13p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"
case "$OS_RAW" in
  Linux)  OS="linux" ;;
  Darwin) OS="darwin" ;;
  *) echo "Unsupported OS: $OS_RAW" >&2; exit 1 ;;
esac
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH_RAW" >&2; exit 1 ;;
esac

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

verify_pinned_sha256() {
  local file="$1" name="$2"
  local expected actual
  expected="$(pinned_sha256 "$name")"
  if [ -z "$expected" ]; then
    echo "ERROR: no pinned SHA-256 recorded in setup.sh for $name" >&2
    exit 1
  fi
  actual="$(sha256_file "$file")"
  if [ "$actual" != "$expected" ]; then
    echo "ERROR: SHA-256 mismatch for $name (expected $expected, got $actual). Aborting install." >&2
    exit 1
  fi
  echo "OK pinned-sha256 $name"
}

if [ "$MODE" = "check" ]; then
  echo "Platform: ${OS}/${ARCH}"
  for b in ./bin/gitleaks ./bin/osv-scanner ./bin/jq ./bin/osqueryi ./bin/semgrep-venv/bin/semgrep; do
    if [ -x "$b" ]; then
      echo "INSTALLED  $b"
    else
      echo "MISSING    $b"
    fi
  done
  if [ -n "$(ls ./osv-db/osv-scalibr/*/all.zip 2>/dev/null || true)" ]; then
    echo "INSTALLED  ./osv-db"
  else
    echo "MISSING    ./osv-db"
  fi
  if [ -x ./bin/llama/llama-server ] || command -v llama-server >/dev/null 2>&1; then
    echo "INSTALLED  llama-server (optional local model runtime)"
  else
    echo "OPTIONAL   llama-server (install with --with-local-model for local LLM summarization)"
  fi
  exit 0
fi

# Python for the Semgrep venv: checked before any download so a wrong interpreter fails fast.
OD_PYTHON="${OD_PYTHON:-python3}"
PY_MIN="3.10"; PY_MAX="3.14"
if ! command -v "$OD_PYTHON" >/dev/null 2>&1; then
  echo "ERROR: Python interpreter '$OD_PYTHON' not found. Set OD_PYTHON to a Python ${PY_MIN}-${PY_MAX} interpreter (e.g. OD_PYTHON=python3.12)." >&2
  exit 1
fi
if ! "$OD_PYTHON" -c 'import sys; sys.exit(0 if (3, 10) <= sys.version_info[:2] <= (3, 14) else 1)' 2>/dev/null; then
  echo "ERROR: Semgrep ${SEMGREP_VER} needs Python ${PY_MIN} to ${PY_MAX}; '$OD_PYTHON' is $("$OD_PYTHON" -V 2>&1 || echo unknown). Set OD_PYTHON to a supported interpreter (e.g. OD_PYTHON=python3.12) and re-run." >&2
  exit 1
fi

mkdir -p ./bin ./osv-db
chmod 700 ./bin ./osv-db
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "=== Installing Open Defense pinned tools for ${OS}/${ARCH} ==="

# 1. Gitleaks v8.30.1
GL_ARCH="$ARCH"; [ "$ARCH" = "amd64" ] && GL_ARCH="x64"
GL_ARCHIVE="gitleaks_${GITLEAKS_VER}_${OS}_${GL_ARCH}.tar.gz"
curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}/${GL_ARCHIVE}" -o "$TMP/${GL_ARCHIVE}"
verify_pinned_sha256 "$TMP/${GL_ARCHIVE}" "${GL_ARCHIVE}"
tar -xzf "$TMP/${GL_ARCHIVE}" -C "$TMP" gitleaks
install -m 755 "$TMP/gitleaks" ./bin/gitleaks

# 2. OSV-Scanner v2.7.1
OSV_BIN="osv-scanner_${OS}_${ARCH}"
curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_VER}/${OSV_BIN}" -o "$TMP/${OSV_BIN}"
verify_pinned_sha256 "$TMP/${OSV_BIN}" "${OSV_BIN}"
install -m 755 "$TMP/${OSV_BIN}" ./bin/osv-scanner

# 3. jq 1.8.2
JQ_OS="$OS"; [ "$OS" = "darwin" ] && JQ_OS="macos"
JQ_BIN="jq-${JQ_OS}-${ARCH}"
curl -fsSL "https://github.com/jqlang/jq/releases/download/jq-${JQ_VER}/${JQ_BIN}" -o "$TMP/${JQ_BIN}"
verify_pinned_sha256 "$TMP/${JQ_BIN}" "${JQ_BIN}"
install -m 755 "$TMP/${JQ_BIN}" ./bin/jq

# 4. osquery 5.24.1
if [ "$OS" = "linux" ]; then
  OSQ_ARCH="x86_64"; [ "$ARCH" = "arm64" ] && OSQ_ARCH="aarch64"
  OSQ_ARCHIVE="osquery-${OSQUERY_VER}_1.linux_${OSQ_ARCH}.tar.gz"
elif [ "$OS" = "darwin" ] && [ "$ARCH" = "arm64" ]; then
  OSQ_ARCHIVE="osquery-${OSQUERY_VER}_1.macos_arm64.tar.gz"
else
  OSQ_ARCHIVE="osqueryd-macos-bare-${OSQUERY_VER}.tar.gz"
fi
curl -fsSL "https://github.com/osquery/osquery/releases/download/${OSQUERY_VER}/${OSQ_ARCHIVE}" -o "$TMP/${OSQ_ARCHIVE}"
verify_pinned_sha256 "$TMP/${OSQ_ARCHIVE}" "${OSQ_ARCHIVE}"
rm -rf ./bin/osq && mkdir -p ./bin/osq
tar -xzf "$TMP/${OSQ_ARCHIVE}" -C ./bin/osq
OSQD_PATH="$(find "$PWD/bin/osq" -type f -name osqueryd | head -n 1)"
if [ -z "$OSQD_PATH" ]; then
  echo "ERROR: osqueryd binary not found after extracting ${OSQ_ARCHIVE}" >&2
  exit 1
fi
ln -sf "$OSQD_PATH" "$PWD/bin/osqueryi"
echo "OK symlink ./bin/osqueryi -> $OSQD_PATH"

# 5. Semgrep CE v1.189.0 in dedicated venv (hash-locked pip + dependencies) + verify tools/rules.yml
"$OD_PYTHON" -m venv ./bin/semgrep-venv
./bin/semgrep-venv/bin/pip install --quiet --require-hashes -r ./tools/pip-requirements.txt
./bin/semgrep-venv/bin/pip install --quiet --require-hashes -r ./tools/semgrep-requirements.txt
if [ -f ./tools/rules.yml.sha256 ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    (cd ./tools && sha256sum -c rules.yml.sha256)
  else
    (cd ./tools && shasum -a 256 -c rules.yml.sha256)
  fi
fi

# 6. Offline OSV databases (~250-500 MB). OSV-Scanner v2 reads them from
#    $OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip (any other layout
#    makes every offline scan fail with "no offline version of the OSV database").
for eco in PyPI npm Go Debian crates.io; do
  echo "Downloading offline OSV DB: $eco"
  mkdir -p "./osv-db/osv-scalibr/${eco}"
  curl -fsSL "https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip" -o "./osv-db/osv-scalibr/${eco}/all.zip"
done

# 7. Optional local model runtime: llama.cpp pinned tag b13331
if [ "$WITH_LOCAL_MODEL" -eq 1 ]; then
  LLAMA_ARCHIVE=""
  if [ "$OS" = "linux" ] && [ "$ARCH" = "amd64" ]; then
    LLAMA_ARCHIVE="llama-${LLAMA_TAG}-bin-ubuntu-x64.tar.gz"
  elif [ "$OS" = "darwin" ] && [ "$ARCH" = "arm64" ]; then
    LLAMA_ARCHIVE="llama-${LLAMA_TAG}-bin-macos-arm64.tar.gz"
  fi
  if [ -n "$LLAMA_ARCHIVE" ]; then
    curl -fsSL "https://github.com/ggml-org/llama.cpp/releases/download/${LLAMA_TAG}/${LLAMA_ARCHIVE}" -o "$TMP/${LLAMA_ARCHIVE}"
    verify_pinned_sha256 "$TMP/${LLAMA_ARCHIVE}" "${LLAMA_ARCHIVE}"
    rm -rf ./bin/llama && mkdir -p ./bin/llama
    tar -xzf "$TMP/${LLAMA_ARCHIVE}" -C ./bin/llama --strip-components=1
    echo "OK installed llama.cpp ${LLAMA_TAG} into ./bin/llama/"
  else
    echo "NOTE: no prebuilt llama.cpp ${LLAMA_TAG} tarball for ${OS}/${ARCH}; install via Homebrew (brew install llama.cpp) or build tag ${LLAMA_TAG} from source."
  fi
  cat <<'EOF'

Local model launch example (bind loopback only, never 0.0.0.0):
  ./bin/llama/llama-server -m /path/to/Devstral-Small-2-24B-Instruct-2512-IQ4_XS.gguf \
    --host 127.0.0.1 --port 8081 -c 8192
Hardware guide:
  - 8 GB RAM:  8B Q4 (~5 GB disk, plain-language summary only; never severity judgment)
  - 16-24 GB:  Devstral-Small-2-24B IQ4_XS (~13 GB) or gpt-oss-20b MXFP4 (~12 GB)
EOF
fi

echo "=== Setup complete. Run ./tools/setup.sh --check to verify. ==="
