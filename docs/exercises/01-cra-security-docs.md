# Starter Exercise 1: Software Security Documentation for CRA

## Objective

Produce a concise, reviewable security documentation page for one small software component (for example, the `wolfSSL` + `libcurl` build in `handson-project/wolfssl-curl/`), connecting regulatory expectations to concrete files and checks.

## Task

Create `docs/research-notes/component-security-dossier.md` covering these four sections:

1. **Component Scope & Trust Boundary:** What the component does, what untrusted inputs it accepts (URLs, server certificates, HTTP headers), and what is explicitly out of scope.
2. **Dependency Inventory:** Exact upstream names, versions, source URLs, and licenses (`wolfSSL`, `libcurl`, Python checker dependency `cryptography`).
3. **CRA Annex I Controls Table:** At least 5 concrete rows mapping a requirement (default-secure config, data-in-transit confidentiality, attack-surface reduction, certificate validation, vulnerability tracking) to an exact build flag or test check.
4. **Known Limitations & Reporting Contact:** One paragraph documenting what is *not* yet covered (for example, FIPS validation, runtime `libcurl` caller misuse, automated CVE scanning) and how a user would report a vulnerability.

## Completion Check

You are done when all of the following are true:

- [ ] `docs/research-notes/component-security-dossier.md` exists and contains all four sections above.
- [ ] Every listed dependency includes an exact version number and license (no `latest` or `TBD`).
- [ ] At least 5 rows in the controls table reference a real file path, build flag, or check ID in this repository (e.g., `tls10_rejected` in `handson-project/wolfssl-curl/checker/cra_curl_check.py`).
- [ ] Another reader can tell from the limitations section what the current build does **not** guarantee.
