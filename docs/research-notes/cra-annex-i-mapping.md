# CRA Annex I Mapping: `wolfSSL` + `libcurl`

> **Note:** This is an engineering working note, not legal advice. Always verify exact obligations against the official published EU Cyber Resilience Act (Regulation (EU) 2024/2847) and your product classification.

This table translates selected **CRA Annex I, Part I** (essential cybersecurity properties) and **Part II** (vulnerability handling) concepts into verifiable engineering controls for the `handson-project/wolfssl-curl/` target.

| CRA Concept (Annex I) | Engineering Control | Build / Config Mechanism | Automated Check (`cra_curl_check.py`) |
| --- | --- | --- | --- |
| **Secure by default configuration** (Part I, §2(b)) | Disable legacy TLS protocols and unnecessary legacy URI schemes at build time; enforce HTTPS-only at runtime in `libcurl` callers (since `curl --disable-http` also disables `https`). | `wolfSSL`: `--disable-oldtls --disable-arc4 --disable-des3 --enable-tls13`; `curl`: disable `ftp`, `telnet`, `gopher`, `dict`, etc.; caller: `CURLOPT_PROTOCOLS_STR="https"` / `--proto =https`. | `protocol_surface`, `http_plaintext_default`, `http_blocked_with_proto_https`, `tls10_rejected`, `tls11_rejected` |
| **Confidentiality of data in transit via state-of-the-art mechanisms** (Part I, §2(e)) | Require TLS 1.2+ with AEAD cipher suites (ECDHE + AES-GCM / ChaCha20-Poly1305) and valid certificate verification; reject weak/legacy suites. | `wolfSSL`: `--enable-curl --enable-tls13 --disable-oldtls --disable-arc4 --disable-des3`. | `weak_cipher_*`, `tls12_modern_accepted`, `tls13_modern_accepted`, `untrusted_cert_rejected`, `expired_cert_rejected`, `hostname_mismatch_rejected` |
| **Attack surface reduction** (Part I, §2(j)) | Compile only the transport backend and protocols the product actually needs. | `curl`: `--with-wolfssl --without-ssl` plus explicit `--disable-<proto>` flags. | `backend_wolfssl`, `protocol_surface` |
| **Vulnerability handling & SBOM readiness** (Part II, §1) | Record exact pinned upstream versions, commit/tag identifiers, and compiler flags for every build artifact. | GitHub Actions workflow emits `build-manifest.json` alongside the binary and checker report. | Inspect `build-manifest.json` + `--json-report cra-report.json` |

## Practical Distinction: Compile-Time vs. Runtime Enforcement

A `curl` binary can pass a negative TLS check for two different reasons:

1. **Compile-time removal (strongest):** `wolfSSL` was built with `--disable-oldtls`, `--disable-arc4`, and `--disable-des3`, so no runtime caller can accidentally negotiate SSLv3, TLS 1.0, TLS 1.1, RC4, or 3DES.
2. **Runtime enforcement (required for `http` vs. `https`):** In `libcurl`, `http` and `https` share one handler—passing `--disable-http` disables **both**. Application code using `libcurl` must therefore restrict allowed schemes via `CURLOPT_PROTOCOLS_STR="https"` and `CURLOPT_REDIR_PROTOCOLS_STR="https"` (CLI equivalent: `--proto =https --proto-redir =https`).

`cra_curl_check.py` reports `WARN` when plain `http://` is reachable with default CLI flags, and verifies separately that `--proto =https` blocks cleartext `http://`—making both facts explicit in the audit report.
