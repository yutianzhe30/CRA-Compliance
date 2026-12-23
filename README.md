# CRA-Compliance Learning Repository

A practical, hands-on learning workspace covering **EU Cyber Resilience Act (CRA) compliance**, **applied cryptography**, and **defensive AI security**—focused on small tools, reproducible builds, and concrete verification checks you can run against real source code.

## Learning Objectives

By working through this repository, you will be able to:

1. Translate high-level CRA Annex I essential cybersecurity requirements into concrete technical documentation, build flags, and automated tests.
2. Build and verify an established cryptographic library integration (`wolfSSL` + `libcurl`) with legacy protocols and weak ciphers disabled by default.
3. Write automated defensive tests that check how an AI-assisted feature validates untrusted inputs and sanitizes outputs before passing them to downstream code or users.

## Repository Structure

```text
CRA-Compliance/
├── .github/workflows/
│   └── build-wolfssl-curl.yml         # CI pipeline: build wolfSSL + libcurl, record manifest, run CRA checker
├── docs/
│   ├── research-notes/                # Working notes & CRA Annex I technical mappings
│   ├── papers/                        # Scientific papers & standards reading list + paper draft template
│   └── exercises/                     # Three starter exercises with concrete completion checks
├── handson-project/
│   └── wolfssl-curl/                  # First target: wolfSSL + libcurl build scripts & Python CRA checker
└── external/
    └── sample/                        # External audit sample intake rules (metadata & licensing guide)
```

## Proposed Learning Order

Start in order if you are new to all three areas, or jump straight to the exercise that matches your current project:

| Order | Area | Goal | Starter Exercise |
| --- | --- | --- | --- |
| 1 | **CRA Security Documentation** | Turn regulatory obligations into a concise, auditable security dossier for one component. | [`docs/exercises/01-cra-security-docs.md`](docs/exercises/01-cra-security-docs.md) |
| 2 | **Applied Cryptography (`wolfSSL` + `libcurl`)** | Build a hardened TLS client stack and verify automatically that legacy TLS/ciphers and unapproved plaintext HTTP are rejected. | [`docs/exercises/02-applied-crypto-wolfssl.md`](docs/exercises/02-applied-crypto-wolfssl.md) |
| 3 | **Defensive AI Security (I/O Handling)** | Build a small test harness that exercises prompt/input boundaries and output encoding/validation without dangerous execution. | [`docs/exercises/03-defensive-ai-io-testing.md`](docs/exercises/03-defensive-ai-io-testing.md) |

## Quick Start: First Hands-On Target (`wolfSSL` + `libcurl` CRA Checker)

The first active tool in [`handson-project/wolfssl-curl/`](handson-project/wolfssl-curl/README.md) pairs a hardened `wolfSSL` + `libcurl` build pipeline with a Python compliance checker (`cra_curl_check.py`) that launches local HTTP and TLS test servers and verifies how a `curl` binary behaves:

```bash
# 1. Install the sole Python dependency
pip install -r handson-project/wolfssl-curl/checker/requirements.txt

# 2. Run the checker against any curl binary (for example, your wolfSSL build)
python handson-project/wolfssl-curl/checker/cra_curl_check.py \
  --curl /path/to/curl \
  --expect-backend wolfSSL \
  --json-report cra-report.json
```

See [`handson-project/wolfssl-curl/README.md`](handson-project/wolfssl-curl/README.md) for local build instructions (`build.sh` / `build.ps1`), CI workflow details, and how each check maps to CRA Annex I.

## How to Tell You Finished an Exercise

Every exercise file in [`docs/exercises/`](docs/exercises/) ends with a **Completion Check** section containing exact files, commands, or pass/fail criteria. A learner can pick any one starter exercise and verify completion without external sign-off.

## License

This repository is dedicated to the public domain under **CC0 1.0 Universal** (`LICENSE`). Verify licensing separately for any third-party materials placed under `external/sample/`.
