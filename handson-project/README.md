# Hands-on Projects

Small, focused tools and reproducible build pipelines to help source code (`src`) comply with EU CRA requirements.

## Projects

- [`wolfssl-curl/`](wolfssl-curl/README.md) — Hardened `wolfSSL` + `libcurl` build scripts (`build.sh`, `build.ps1`), GitHub Actions CI pipeline, and a Python CRA transport-compliance checker (`checker/cra_curl_check.py`) that starts local HTTP and TLS test servers and verifies how a target `curl` binary responds.

## Planned Next Tools

- `ai-io-guard/` — Deterministic offline test harness for Starter Exercise 3 (input boundaries, schema validation, output escaping, and secret redaction).
- SBOM / manifest helper linking `build-manifest.json` outputs into SPDX or CycloneDX summaries.
