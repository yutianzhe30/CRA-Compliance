#!/usr/bin/env bash
set -euo pipefail

# Hardened wolfSSL + libcurl build script (Linux / macOS)
# Produces:
#   ${WORK_ROOT}/install/bin/curl
#   ${WORK_ROOT}/install/lib/libwolfssl.*
#   ${WORK_ROOT}/build-manifest.json

WOLFSSL_TAG="${WOLFSSL_TAG:-v5.9.6-stable}"
CURL_VERSION="${CURL_VERSION:-8.24.0}"
CRA_TLS13_ONLY="${CRA_TLS13_ONLY:-0}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_ROOT="${WORK_ROOT:-${REPO_ROOT}/build/wolfssl-curl}"
SRC_DIR="${WORK_ROOT}/src"
INSTALL_DIR="${WORK_ROOT}/install"
JOBS="${JOBS:-$(command -v nproc >/dev/null 2>&1 && nproc || echo 2)}"

mkdir -p "${SRC_DIR}" "${INSTALL_DIR}"

WOLFSSL_URL="https://github.com/wolfSSL/wolfssl/archive/refs/tags/${WOLFSSL_TAG}.tar.gz"
CURL_URL="https://curl.se/download/curl-${CURL_VERSION}.tar.gz"

WOLFSSL_ARCHIVE="${SRC_DIR}/wolfssl-${WOLFSSL_TAG}.tar.gz"
CURL_ARCHIVE="${SRC_DIR}/curl-${CURL_VERSION}.tar.gz"

echo "==> Fetching wolfSSL ${WOLFSSL_TAG}"
curl -fsSL -o "${WOLFSSL_ARCHIVE}" "${WOLFSSL_URL}"
rm -rf "${SRC_DIR}/wolfssl-src"
mkdir -p "${SRC_DIR}/wolfssl-src"
tar -xzf "${WOLFSSL_ARCHIVE}" -C "${SRC_DIR}/wolfssl-src" --strip-components=1

WOLFSSL_FLAGS=(
  "--prefix=${INSTALL_DIR}"
  "--enable-curl"
  "--enable-tls13"
  "--disable-oldtls"
  "--disable-arc4"
  "--disable-des3"
  "--enable-secure-renegotiation"
  "--disable-examples"
  "--disable-crypttests"
)

if [[ "${CRA_TLS13_ONLY}" == "1" ]]; then
  WOLFSSL_FLAGS+=("--disable-tlsv12")
fi

echo "==> Building wolfSSL (${WOLFSSL_TAG}) with: ${WOLFSSL_FLAGS[*]}"
(
  cd "${SRC_DIR}/wolfssl-src"
  ./autogen.sh
  ./configure "${WOLFSSL_FLAGS[@]}"
  make -j"${JOBS}"
  make install
)

echo "==> Fetching curl ${CURL_VERSION}"
curl -fsSL -o "${CURL_ARCHIVE}" "${CURL_URL}"
rm -rf "${SRC_DIR}/curl-src"
mkdir -p "${SRC_DIR}/curl-src"
tar -xzf "${CURL_ARCHIVE}" -C "${SRC_DIR}/curl-src" --strip-components=1

# Note: In libcurl, --disable-http also disables https because both share one handler.
# We keep http/https compiled in and disable legacy/unused protocols; callers must
# enforce HTTPS-only at runtime via CURLOPT_PROTOCOLS_STR="https" or --proto =https.
CURL_FLAGS=(
  "--prefix=${INSTALL_DIR}"
  "--with-wolfssl=${INSTALL_DIR}"
  "--without-ssl"
  "--disable-ftp"
  "--disable-ftps"
  "--disable-telnet"
  "--disable-dict"
  "--disable-gopher"
  "--disable-gophers"
  "--disable-ldap"
  "--disable-ldaps"
  "--disable-imap"
  "--disable-imaps"
  "--disable-pop3"
  "--disable-pop3s"
  "--disable-smtp"
  "--disable-smtps"
  "--disable-tftp"
  "--disable-rtsp"
  "--disable-smb"
  "--disable-smbs"
  "--disable-manual"
)

echo "==> Building curl (${CURL_VERSION}) with wolfSSL"
(
  cd "${SRC_DIR}/curl-src"
  PKG_CONFIG_PATH="${INSTALL_DIR}/lib/pkgconfig" \
  LDFLAGS="-Wl,-rpath,${INSTALL_DIR}/lib" \
  ./configure "${CURL_FLAGS[@]}"
  make -j"${JOBS}"
  make install
)

echo "==> Verifying linked TLS backend"
"${INSTALL_DIR}/bin/curl" --version

echo "==> Writing build-manifest.json"
MANIFEST_PATH="${WORK_ROOT}/build-manifest.json"
WOLFSSL_TAG="${WOLFSSL_TAG}" \
WOLFSSL_URL="${WOLFSSL_URL}" \
WOLFSSL_ARCHIVE="${WOLFSSL_ARCHIVE}" \
WOLFSSL_FLAGS_STR="${WOLFSSL_FLAGS[*]}" \
CURL_VERSION="${CURL_VERSION}" \
CURL_URL="${CURL_URL}" \
CURL_ARCHIVE="${CURL_ARCHIVE}" \
CURL_FLAGS_STR="${CURL_FLAGS[*]}" \
CRA_TLS13_ONLY="${CRA_TLS13_ONLY}" \
INSTALL_DIR="${INSTALL_DIR}" \
MANIFEST_PATH="${MANIFEST_PATH}" \
python3 - <<'PY'
import datetime
import hashlib
import json
import os
import pathlib
import subprocess

install_dir = pathlib.Path(os.environ["INSTALL_DIR"])
curl_bin = install_dir / "bin" / "curl"
wolfssl_archive = pathlib.Path(os.environ["WOLFSSL_ARCHIVE"])
curl_archive = pathlib.Path(os.environ["CURL_ARCHIVE"])
manifest_path = pathlib.Path(os.environ["MANIFEST_PATH"])

def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

version_out = subprocess.check_output([str(curl_bin), "--version"], text=True).strip()

manifest = {
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "profile": {
        "tls13_only": os.environ["CRA_TLS13_ONLY"] == "1",
    },
    "components": [
        {
            "name": "wolfssl",
            "version": os.environ["WOLFSSL_TAG"],
            "source_url": os.environ["WOLFSSL_URL"],
            "source_sha256": sha256(wolfssl_archive),
            "configure_flags": os.environ["WOLFSSL_FLAGS_STR"].split(),
        },
        {
            "name": "curl",
            "version": os.environ["CURL_VERSION"],
            "source_url": os.environ["CURL_URL"],
            "source_sha256": sha256(curl_archive),
            "configure_flags": os.environ["CURL_FLAGS_STR"].split(),
        },
    ],
    "artifact": {
        "curl_binary": str(curl_bin),
        "curl_sha256": sha256(curl_bin),
        "curl_version_output": version_out,
    },
}

manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Wrote {manifest_path}")
PY

echo "==> Build complete: ${INSTALL_DIR}/bin/curl"
