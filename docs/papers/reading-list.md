# Papers & Standards Reading List

A starting list of primary standards, technical reports, and research topics across CRA compliance, applied cryptography, and defensive AI security.

## 1. CRA & Secure Software Supply Chain

- **EU Cyber Resilience Act — Regulation (EU) 2024/2847** (Official Journal of the EU) — Primary focus: Annex I (Essential Requirements, Parts I & II) and Annex VII (Technical Documentation).
- **NIST SP 800-218 (SSDF)** — *Secure Software Development Framework*: concrete engineering practices that map well onto CRA vulnerability-handling workflows.
- **RFC 9116** — `security.txt` format for vulnerability disclosure contact metadata.
- **SPDX / CycloneDX specifications** — Machine-readable SBOM formats useful for pairing with `build-manifest.json`.

## 2. Applied Cryptography & TLS Hardening

- **RFC 8446** — *The Transport Layer Security (TLS) Protocol Version 1.3*.
- **RFC 8996** — *Deprecating TLS 1.0 and TLS 1.1*.
- **RFC 9325** — *Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS)* (cipher suites, certificate checks, downgrade defense).
- **wolfSSL Manual — Building with cURL** — Reference for `--enable-curl`, `--disable-oldtls`, and TLS 1.3 configuration flags.
- **Lazar et al. (2014)** — *"Why Does Cryptographic Software Fail? A Case Study and Open Problems"* (useful classic on misuse patterns in crypto library APIs).

## 3. Defensive AI Security (Input/Output Handling)

- **OWASP Top 10 for LLM Applications** — Reference taxonomy for prompt injection, insecure output handling, and data leakage risks.
- **NIST AI Risk Management Framework (AI RMF 1.0)** — Structure for measuring, testing, and documenting AI component risks.

## Paper / Draft Outline Template

When capturing notes for a paper you plan to write, copy this skeleton into a new file in `docs/papers/`:

```markdown
# <Working Title>

- **Status:** idea | reading | outline | draft
- **Core Problem:** One paragraph naming the concrete compliance or security gap.
- **Hypothesis / Contribution:** What measurable tool, benchmark, or method are you evaluating?
- **Evaluation Setup:** Target software, baseline vs. hardened build, test suite, metrics.
- **Threats to Validity:** What might a local synthetic server or small benchmark miss?
```
