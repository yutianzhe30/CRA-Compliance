# Starter Exercise 2: Applied Cryptography (`wolfSSL` + `libcurl` Integration)

## Objective

Build `libcurl` backed by a hardened `wolfSSL` library instead of writing custom cryptography, and prove automatically that legacy protocols, weak cipher suites, and invalid certificates are rejected while modern TLS still works.

## Task

1. Build `wolfSSL` + `libcurl` using [`handson-project/wolfssl-curl/build.sh`](../../handson-project/wolfssl-curl/build.sh) (Linux/macOS), [`build.ps1`](../../handson-project/wolfssl-curl/build.ps1) (Windows), or by triggering the GitHub Actions workflow [`.github/workflows/build-wolfssl-curl.yml`](../../.github/workflows/build-wolfssl-curl.yml).
2. Confirm the resulting binary links against `wolfSSL`:
   ```bash
   /path/to/curl --version
   ```
3. Run the Python CRA compliance checker against that binary:
   ```bash
   python handson-project/wolfssl-curl/checker/cra_curl_check.py \
     --curl /path/to/curl \
     --expect-backend wolfSSL \
     --json-report cra-report.json \
     --strict
   ```
4. Compare two configurations:
   - Default TLS 1.2 + 1.3 build (`CRA_TLS13_ONLY=0`): confirm TLS 1.2 and modern ciphers succeed while TLS 1.0/1.1 and weak ciphers fail.
   - Strict TLS 1.3-only build (`CRA_TLS13_ONLY=1`): observe how `--disable-tlsv12` changes which connections are accepted.
   - Note why plain `http://` triggers `WARN` in the default check while `--proto =https` passes: in `libcurl`, `--disable-http` also disables `https`, so HTTPS-only enforcement happens via `CURLOPT_PROTOCOLS_STR="https"` / `--proto =https`.

## Completion Check

You are done when all of the following are true:

- [ ] `curl --version` reports `wolfSSL` as its TLS backend (and does not silently fall back to OpenSSL/Schannel).
- [ ] `cra-report.json` shows `PASS` for `tls12_modern_accepted` (confirming valid HTTPS works) **and** `PASS` for `tls10_rejected`, `tls11_rejected`, `untrusted_cert_rejected`, `expired_cert_rejected`, and `hostname_mismatch_rejected`.
- [ ] Every offered `weak_cipher_*` check is either `PASS` (rejected) or explicitly explained as `SKIP` (host OpenSSL cannot offer that legacy cipher).
- [ ] You can point to `build-manifest.json` (or your build log) showing the exact `wolfSSL` and `curl` tags and configure flags used.
