# `wolfSSL` + `libcurl` Hardened Build & CRA Checker

This project is the first hands-on target in `CRA-Compliance`:

1. Build `wolfSSL` and `libcurl` together with legacy TLS and unnecessary protocols disabled.
2. Emit a `build-manifest.json` recording pinned upstream versions, configure flags, and binary SHA-256 for traceability.
3. Run a Python compliance checker (`checker/cra_curl_check.py`) that spins up local **HTTP** and **TLS** test servers to verify how the compiled `curl` binary behaves against weak protocols, weak ciphers, plaintext HTTP, and invalid certificates.

> **Licensing Note:** Upstream `wolfSSL` open-source tarballs are released under **GPLv3** (commercial licensing is also available from wolfSSL). Check license compatibility before redistributing linked binaries.

## Files

- `build.sh` — Reproducible Linux/macOS Autotools build script (`wolfSSL v5.9.6-stable` + `curl 8.24.0` by default).
- `build.ps1` — CMake-based Windows PowerShell build script (requires CMake, a C compiler/generator such as MSVC or Ninja, and network access).
- `checker/cra_curl_check.py` — Local HTTP/TLS test server and CRA transport-security checker CLI.
- `checker/test_cra_curl_check.py` — Automated `unittest` suite exercising the checker logic and real `curl` behavior.
- `checker/requirements.txt` — Minimal Python dependency (`cryptography>=36.0.0`).
- `.github/workflows/build-wolfssl-curl.yml` — CI pipeline building `wolfSSL` + `libcurl` on `ubuntu-latest`, emitting `build-manifest.json`, running `cra_curl_check.py`, and uploading artifacts.

## Building Locally

### Linux / macOS (`build.sh`)

Required build tools: `curl`, `tar`, `autoconf`, `automake`, `libtool`, `make`, `gcc`, `pkg-config`, `python3`.

```bash
# Default hardened build (TLS 1.2 + TLS 1.3; legacy TLS, RC4, 3DES, and legacy URI schemes disabled)
bash handson-project/wolfssl-curl/build.sh

# Strict TLS 1.3-only build (adds --disable-tlsv12 to wolfSSL)
CRA_TLS13_ONLY=1 bash handson-project/wolfssl-curl/build.sh
```

By default, artifacts are installed under `build/wolfssl-curl/install/` and `build/wolfssl-curl/build-manifest.json` is written alongside them.

### Windows (`build.ps1`)

```powershell
powershell -ExecutionPolicy Bypass -File handson-project/wolfssl-curl/build.ps1
```

Pass `-Tls13Only` for a TLS 1.3-only wolfSSL configuration.

## Important Note on HTTP vs. HTTPS in `libcurl`

In `curl` / `libcurl`, HTTP and HTTPS share the same handler. Configuring `curl` with `--disable-http` disables **both** `http://` and `https://`. Because of that:

- Our build disables legacy schemes (`ftp`, `ftps`, `telnet`, `dict`, `gopher`, `gophers`, `ldap`, `ldaps`, `imap`, `imaps`, `pop3`, `pop3s`, `smtp`, `smtps`, `tftp`, `rtsp`, `smb`, `smbs`) while keeping the HTTP/HTTPS handler compiled in.
- Applications linking `libcurl` must restrict schemes at runtime using `CURLOPT_PROTOCOLS_STR="https"` and `CURLOPT_REDIR_PROTOCOLS_STR="https"` (CLI equivalent: `--proto =https --proto-redir =https`).
- `cra_curl_check.py` tests **both** default plaintext `http://` reachability (warning if allowed) and `--proto =https` rejection (passing when blocked).

## Running the Python CRA Checker

```bash
pip install -r handson-project/wolfssl-curl/checker/requirements.txt

# Check any curl binary (omit --expect-backend to inspect system curl)
python handson-project/wolfssl-curl/checker/cra_curl_check.py \
  --curl ./build/wolfssl-curl/install/bin/curl \
  --expect-backend wolfSSL \
  --json-report cra-report.json \
  --strict
```

### What `cra_curl_check.py` Checks

| Check ID | Expected Behavior | Why It Matters |
| --- | --- | --- |
| `backend_check` | `curl --version` matches `--expect-backend` (if provided) | Confirms intended TLS library (`wolfSSL`) is actually linked |
| `protocol_surface` | Reports enabled protocols; warns on legacy schemes (`ftp`, `telnet`, `gopher`, `dict`, etc.) | Attack-surface reduction (Annex I, §2(j)) |
| `http_plaintext_default` | `WARN` if default CLI connects over plaintext `http://` (`PASS` if blocked) | Flags cleartext default risk |
| `http_blocked_with_proto_https` | `PASS` when `--proto =https` refuses plaintext `http://` | Confirms runtime HTTPS-only enforcement works |
| `tls12_modern_accepted` | `PASS` when TLS 1.2 + modern cipher succeeds against local trusted test CA | Sanity baseline so negative tests can't falsely pass |
| `tls13_modern_accepted` | `PASS` when TLS 1.3 succeeds (or `SKIP` if host OpenSSL lacks TLS 1.3) | Verifies modern TLS 1.3 readiness |
| `tls10_rejected` | `PASS` when TLS 1.0 server is refused (`SKIP` if host OpenSSL cannot serve TLS 1.0) | Legacy protocol deprecation (RFC 8996) |
| `tls11_rejected` | `PASS` when TLS 1.1 server is refused (`SKIP` if host OpenSSL cannot serve TLS 1.1) | Legacy protocol deprecation (RFC 8996) |
| `weak_cipher_*` | `PASS` for each legacy cipher (`RC4`, `3DES`, `NULL`, `EXPORT`, `aNULL`, static RSA/CBC) that curl rejects (`SKIP` if host OpenSSL cannot offer it) | Weak cipher resistance (RFC 9325) |
| `untrusted_cert_rejected` | `PASS` when self-signed cert without `--cacert` is rejected | Certificate trust validation |
| `expired_cert_rejected` | `PASS` when expired cert signed by trusted test CA is rejected | Certificate validity-period enforcement |
| `hostname_mismatch_rejected` | `PASS` when valid cert for `wrong.example.test` is rejected for `localhost` | Hostname verification |

### Exit Codes

- `0` — No `FAIL` results (and no `WARN` results when `--strict` is omitted).
- `1` — One or more `FAIL` checks (or `WARN` checks when `--strict` is passed).
- `2` — Runtime / CLI setup error (e.g., `curl` binary missing).

## Current Verification Status

- The Python checker (`cra_curl_check.py`) and its unit tests (`test_cra_curl_check.py`) are designed to run anywhere with Python 3.10+ and `cryptography`.
- The `wolfSSL` + `libcurl` build pipeline is configured in `.github/workflows/build-wolfssl-curl.yml` for GitHub Actions `ubuntu-latest` runners. Check the Actions tab after pushing to verify compilation results on Linux.
