#!/usr/bin/env python3
"""CRA-oriented transport security compliance checker for a curl binary.

Starts local ephemeral HTTP and TLS test servers on 127.0.0.1 and verifies how
the target ``curl`` binary behaves against:
  - Expected TLS backend inspection (e.g. ``wolfSSL``)
  - Compiled-in legacy protocol surface (ftp, telnet, gopher, dict, etc.)
  - Plaintext HTTP reachability (default CLI vs. ``--proto =https``)
  - Modern TLS 1.2 / TLS 1.3 acceptance (positive baseline)
  - Legacy TLS 1.0 / TLS 1.1 rejection
  - Weak / outdated cipher suite rejection (RC4, 3DES, NULL, EXPORT, aNULL,
    and static RSA/CBC suites when offered by host OpenSSL)
  - Certificate verification (untrusted self-signed, expired, wrong hostname)

Each check emits PASS, WARN, FAIL, or SKIP so gaps in the host OpenSSL build
are reported honestly instead of pretending a test passed.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import ipaddress
import json
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import warnings
from typing import Dict, List, Optional, Sequence, Tuple

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError as exc:  # pragma: no cover - runtime guard
    print(
        "Missing dependency 'cryptography'. Install with: "
        "pip install -r handson-project/wolfssl-curl/checker/requirements.txt",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


LEGACY_PROTOCOLS = frozenset(
    {
        "dict",
        "ftp",
        "ftps",
        "gopher",
        "gophers",
        "imap",
        "ldap",
        "ldaps",
        "pop3",
        "rtsp",
        "smb",
        "smbs",
        "smtp",
        "telnet",
        "tftp",
    }
)

# (check_id, label, openssl_cipher_string)
WEAK_CIPHER_PROBES: Tuple[Tuple[str, str, str], ...] = (
    ("weak_cipher_rc4", "RC4", "RC4:@SECLEVEL=0"),
    ("weak_cipher_3des", "3DES", "3DES:@SECLEVEL=0"),
    ("weak_cipher_null", "NULL", "eNULL:@SECLEVEL=0"),
    ("weak_cipher_export", "EXPORT", "EXPORT:@SECLEVEL=0"),
    ("weak_cipher_anon", "aNULL", "aNULL:@SECLEVEL=0"),
    ("weak_cipher_rsa_cbc", "Static RSA + CBC (AES128-SHA)", "AES128-SHA:@SECLEVEL=0"),
)

MODERN_TLS12_CIPHERS = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305"


@dataclasses.dataclass
class CheckResult:
    check_id: str
    status: str  # PASS | WARN | FAIL | SKIP
    cra_ref: str
    detail: str


@dataclasses.dataclass
class TestCertBundle:
    ca_cert_path: pathlib.Path
    valid_cert_path: pathlib.Path
    valid_key_path: pathlib.Path
    untrusted_cert_path: pathlib.Path
    untrusted_key_path: pathlib.Path
    expired_cert_path: pathlib.Path
    expired_key_path: pathlib.Path
    wrong_host_cert_path: pathlib.Path
    wrong_host_key_path: pathlib.Path


def _write_pem_cert_and_key(
    cert: x509.Certificate,
    key: rsa.RSAPrivateKey,
    cert_path: pathlib.Path,
    key_path: pathlib.Path,
) -> None:
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _generate_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _sign_cert(
    subject_cn: str,
    subject_key: rsa.RSAPrivateKey,
    issuer_name: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    not_before: datetime.datetime,
    not_after: datetime.datetime,
    is_ca: bool = False,
    san_dns: Sequence[str] = (),
    san_ips: Sequence[str] = (),
) -> x509.Certificate:
    subject_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None),
            critical=True,
        )
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        alt_names: List[x509.GeneralName] = [x509.DNSName(d) for d in san_dns]
        alt_names.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in san_ips)
        if alt_names:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(alt_names),
                critical=False,
            )
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def generate_test_certs(target_dir: pathlib.Path) -> TestCertBundle:
    """Create ephemeral CA and leaf certificates for local TLS tests."""
    # Naive UTC keeps compatibility across cryptography 36.x through 42+.
    now = datetime.datetime.utcnow()

    ca_key = _generate_key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CRA Checker Test CA")])
    ca_cert = _sign_cert(
        subject_cn="CRA Checker Test CA",
        subject_key=ca_key,
        issuer_name=ca_name,
        issuer_key=ca_key,
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=30),
        is_ca=True,
    )
    ca_cert_path = target_dir / "ca.pem"
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    valid_key = _generate_key()
    valid_cert = _sign_cert(
        subject_cn="localhost",
        subject_key=valid_key,
        issuer_name=ca_name,
        issuer_key=ca_key,
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=30),
        san_dns=("localhost",),
        san_ips=("127.0.0.1",),
    )
    valid_cert_path = target_dir / "valid.pem"
    valid_key_path = target_dir / "valid.key"
    _write_pem_cert_and_key(valid_cert, valid_key, valid_cert_path, valid_key_path)

    untrusted_key = _generate_key()
    untrusted_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    untrusted_cert = _sign_cert(
        subject_cn="localhost",
        subject_key=untrusted_key,
        issuer_name=untrusted_name,
        issuer_key=untrusted_key,
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=30),
        san_dns=("localhost",),
        san_ips=("127.0.0.1",),
    )
    untrusted_cert_path = target_dir / "untrusted.pem"
    untrusted_key_path = target_dir / "untrusted.key"
    _write_pem_cert_and_key(untrusted_cert, untrusted_key, untrusted_cert_path, untrusted_key_path)

    expired_key = _generate_key()
    expired_cert = _sign_cert(
        subject_cn="localhost",
        subject_key=expired_key,
        issuer_name=ca_name,
        issuer_key=ca_key,
        not_before=now - datetime.timedelta(days=60),
        not_after=now - datetime.timedelta(days=30),
        san_dns=("localhost",),
        san_ips=("127.0.0.1",),
    )
    expired_cert_path = target_dir / "expired.pem"
    expired_key_path = target_dir / "expired.key"
    _write_pem_cert_and_key(expired_cert, expired_key, expired_cert_path, expired_key_path)

    wrong_key = _generate_key()
    wrong_cert = _sign_cert(
        subject_cn="wrong.example.test",
        subject_key=wrong_key,
        issuer_name=ca_name,
        issuer_key=ca_key,
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=30),
        san_dns=("wrong.example.test",),
    )
    wrong_cert_path = target_dir / "wrong_host.pem"
    wrong_key_path = target_dir / "wrong_host.key"
    _write_pem_cert_and_key(wrong_cert, wrong_key, wrong_cert_path, wrong_key_path)

    return TestCertBundle(
        ca_cert_path=ca_cert_path,
        valid_cert_path=valid_cert_path,
        valid_key_path=valid_key_path,
        untrusted_cert_path=untrusted_cert_path,
        untrusted_key_path=untrusted_key_path,
        expired_cert_path=expired_cert_path,
        expired_key_path=expired_key_path,
        wrong_host_cert_path=wrong_cert_path,
        wrong_host_key_path=wrong_key_path,
    )


class _OneShotTestServer:
    """Minimal threaded HTTP/TLS server listening on 127.0.0.1 ephemeral port."""

    def __init__(self, ssl_context: Optional[ssl.SSLContext] = None) -> None:
        self.ssl_context = ssl_context
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.25)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self.last_negotiated: Optional[Tuple[str, str]] = None

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw_conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn = raw_conn
            try:
                conn.settimeout(2.0)
                if self.ssl_context is not None:
                    conn = self.ssl_context.wrap_socket(raw_conn, server_side=True)
                    cipher_info = conn.cipher()
                    version = conn.version() or "unknown"
                    cipher_name = cipher_info[0] if cipher_info else "unknown"
                    self.last_negotiated = (version, cipher_name)
                    body = f"OK:TLS:{version}:{cipher_name}\n".encode("ascii")
                else:
                    body = b"OK:PLAINTEXT\n"
                with contextlib.suppress(OSError, ssl.SSLError):
                    conn.recv(4096)
                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                conn.sendall(response)
            except (OSError, ssl.SSLError):
                # Handshake rejection is the expected result for negative tests.
                pass
            finally:
                with contextlib.suppress(OSError):
                    conn.close()

    def __enter__(self) -> "_OneShotTestServer":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=2.0)


def parse_protocols(version_output: str) -> List[str]:
    """Extract the sorted list of compiled-in protocols from `curl --version`."""
    match = re.search(r"^Protocols:\s*(.+)$", version_output, flags=re.MULTILINE)
    if not match:
        return []
    return sorted(match.group(1).strip().split())


def build_tls_context(
    cert_path: pathlib.Path,
    key_path: pathlib.Path,
    min_version: Optional[ssl.TLSVersion] = None,
    max_version: Optional[ssl.TLSVersion] = None,
    ciphers: Optional[str] = None,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers is not None:
        ctx.set_ciphers(ciphers)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        if min_version is not None:
            ctx.minimum_version = min_version
        if max_version is not None:
            ctx.maximum_version = max_version
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def can_serve_tls_context(
    cert_path: pathlib.Path,
    key_path: pathlib.Path,
    min_version: Optional[ssl.TLSVersion] = None,
    max_version: Optional[ssl.TLSVersion] = None,
    ciphers: Optional[str] = None,
) -> Tuple[Optional[ssl.SSLContext], Optional[str]]:
    """Return (context, None) if host OpenSSL supports this config, else (None, reason)."""
    try:
        ctx = build_tls_context(
            cert_path=cert_path,
            key_path=key_path,
            min_version=min_version,
            max_version=max_version,
            ciphers=ciphers,
        )
    except (ssl.SSLError, ValueError, AttributeError) as exc:
        return None, f"host OpenSSL cannot configure server ({exc})"

    # Some OpenSSL builds allow set_ciphers("RC4:@SECLEVEL=0") even when RC4 is
    # compiled out (leaving 0 ciphers in the context).
    if ciphers is not None and hasattr(ctx, "get_ciphers"):
        available = ctx.get_ciphers()
        if not available:
            return None, f"host OpenSSL offers 0 ciphers for '{ciphers}'"

    return ctx, None


def run_curl(
    curl_bin: str,
    url: str,
    extra_args: Sequence[str] = (),
    timeout: float = 5.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [curl_bin, "--silent", "--show-error", "--max-time", str(int(max(1, timeout))), *extra_args, url]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2.0, check=False)


def _check_backend(version_output: str, expect_backend: Optional[str]) -> CheckResult:
    first_line = version_output.splitlines()[0] if version_output else "(empty)"
    if not expect_backend:
        return CheckResult(
            check_id="backend_check",
            status="SKIP",
            cra_ref="Annex I §2(j)",
            detail=f"No --expect-backend specified. Observed: {first_line}",
        )
    if expect_backend.lower() in first_line.lower():
        return CheckResult(
            check_id="backend_check",
            status="PASS",
            cra_ref="Annex I §2(j)",
            detail=f"Matched expected backend '{expect_backend}' in: {first_line}",
        )
    return CheckResult(
        check_id="backend_check",
        status="FAIL",
        cra_ref="Annex I §2(j)",
        detail=f"Expected backend '{expect_backend}', got: {first_line}",
    )


def _check_protocol_surface(protocols: Sequence[str]) -> CheckResult:
    if not protocols:
        return CheckResult(
            check_id="protocol_surface",
            status="WARN",
            cra_ref="Annex I §2(j)",
            detail="Could not parse 'Protocols:' line from curl --version.",
        )
    legacy_found = sorted(p for p in protocols if p in LEGACY_PROTOCOLS)
    if legacy_found:
        return CheckResult(
            check_id="protocol_surface",
            status="WARN",
            cra_ref="Annex I §2(j)",
            detail=f"Legacy/non-HTTP protocols still compiled in: {', '.join(legacy_found)}",
        )
    return CheckResult(
        check_id="protocol_surface",
        status="PASS",
        cra_ref="Annex I §2(j)",
        detail=f"Minimal protocol surface: {', '.join(protocols)}",
    )


def _check_plaintext_http(curl_bin: str, timeout: float) -> List[CheckResult]:
    results: List[CheckResult] = []
    with _OneShotTestServer(ssl_context=None) as server:
        url = f"http://127.0.0.1:{server.port}/cra-check"
        proc_default = run_curl(curl_bin, url, timeout=timeout)
        if proc_default.returncode == 0 and "OK:PLAINTEXT" in proc_default.stdout:
            results.append(
                CheckResult(
                    check_id="http_plaintext_default",
                    status="WARN",
                    cra_ref="Annex I §2(b)",
                    detail=(
                        "Plaintext http:// succeeded with default flags. Note: libcurl "
                        "--disable-http also disables https, so callers must enforce "
                        "CURLOPT_PROTOCOLS_STR='https' / --proto =https."
                    ),
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="http_plaintext_default",
                    status="PASS",
                    cra_ref="Annex I §2(b)",
                    detail=f"Plaintext http:// refused by default (exit {proc_default.returncode}).",
                )
            )

        proc_https_only = run_curl(curl_bin, url, extra_args=("--proto", "=https"), timeout=timeout)
        if proc_https_only.returncode != 0:
            results.append(
                CheckResult(
                    check_id="http_blocked_with_proto_https",
                    status="PASS",
                    cra_ref="Annex I §2(b)",
                    detail=f"--proto =https blocked plaintext http:// (exit {proc_https_only.returncode}).",
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="http_blocked_with_proto_https",
                    status="FAIL",
                    cra_ref="Annex I §2(b)",
                    detail="--proto =https unexpectedly allowed plaintext http://.",
                )
            )
    return results


def _check_modern_tls(
    curl_bin: str,
    certs: TestCertBundle,
    common_tls_args: Sequence[str],
    timeout: float,
) -> List[CheckResult]:
    results: List[CheckResult] = []
    # TLS 1.2 baseline
    ctx12, reason12 = can_serve_tls_context(
        certs.valid_cert_path,
        certs.valid_key_path,
        min_version=ssl.TLSVersion.TLSv1_2,
        max_version=ssl.TLSVersion.TLSv1_2,
        ciphers=MODERN_TLS12_CIPHERS,
    )
    if ctx12 is None:
        results.append(CheckResult("tls12_modern_accepted", "SKIP", "Annex I §2(e)", reason12 or "unsupported"))
    else:
        with _OneShotTestServer(ctx12) as server:
            proc = run_curl(
                curl_bin,
                f"https://localhost:{server.port}/cra-check",
                extra_args=("--cacert", str(certs.ca_cert_path), *common_tls_args),
                timeout=timeout,
            )
            if proc.returncode == 0 and "OK:TLS:" in proc.stdout:
                results.append(
                    CheckResult(
                        check_id="tls12_modern_accepted",
                        status="PASS",
                        cra_ref="Annex I §2(e)",
                        detail=f"Connected with {server.last_negotiated}.",
                    )
                )
            else:
                stderr = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "no stderr"
                results.append(
                    CheckResult(
                        check_id="tls12_modern_accepted",
                        status="FAIL",
                        cra_ref="Annex I §2(e)",
                        detail=f"Expected modern TLS 1.2 connection to succeed (exit {proc.returncode}: {stderr}).",
                    )
                )

    # TLS 1.3 baseline
    ctx13, reason13 = can_serve_tls_context(
        certs.valid_cert_path,
        certs.valid_key_path,
        min_version=ssl.TLSVersion.TLSv1_3,
        max_version=ssl.TLSVersion.TLSv1_3,
    )
    if ctx13 is None:
        results.append(CheckResult("tls13_modern_accepted", "SKIP", "Annex I §2(e)", reason13 or "unsupported"))
    else:
        with _OneShotTestServer(ctx13) as server:
            proc = run_curl(
                curl_bin,
                f"https://localhost:{server.port}/cra-check",
                extra_args=("--cacert", str(certs.ca_cert_path), *common_tls_args),
                timeout=timeout,
            )
            if proc.returncode == 0 and "OK:TLS:" in proc.stdout:
                results.append(
                    CheckResult(
                        check_id="tls13_modern_accepted",
                        status="PASS",
                        cra_ref="Annex I §2(e)",
                        detail=f"Connected with {server.last_negotiated}.",
                    )
                )
            else:
                stderr = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "no stderr"
                results.append(
                    CheckResult(
                        check_id="tls13_modern_accepted",
                        status="WARN",
                        cra_ref="Annex I §2(e)",
                        detail=f"TLS 1.3 connection did not succeed (exit {proc.returncode}: {stderr}).",
                    )
                )
    return results


def _check_legacy_tls_rejected(
    curl_bin: str,
    certs: TestCertBundle,
    common_tls_args: Sequence[str],
    timeout: float,
) -> List[CheckResult]:
    results: List[CheckResult] = []
    probes = (
        ("tls10_rejected", "TLS 1.0", ssl.TLSVersion.TLSv1),
        ("tls11_rejected", "TLS 1.1", ssl.TLSVersion.TLSv1_1),
    )
    for check_id, label, version in probes:
        ctx, reason = can_serve_tls_context(
            certs.valid_cert_path,
            certs.valid_key_path,
            min_version=version,
            max_version=version,
            ciphers="DEFAULT:@SECLEVEL=0",
        )
        if ctx is None:
            results.append(CheckResult(check_id, "SKIP", "Annex I §2(e)", reason or f"{label} unavailable"))
            continue
        with _OneShotTestServer(ctx) as server:
            proc = run_curl(
                curl_bin,
                f"https://localhost:{server.port}/cra-check",
                extra_args=("--cacert", str(certs.ca_cert_path), *common_tls_args),
                timeout=timeout,
            )
            if proc.returncode != 0:
                results.append(
                    CheckResult(
                        check_id=check_id,
                        status="PASS",
                        cra_ref="Annex I §2(e)",
                        detail=f"curl refused {label} server (exit {proc.returncode}).",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        check_id=check_id,
                        status="FAIL",
                        cra_ref="Annex I §2(e)",
                        detail=f"curl connected to legacy {label} server ({server.last_negotiated})!",
                    )
                )
    return results


def _check_weak_ciphers_rejected(
    curl_bin: str,
    certs: TestCertBundle,
    common_tls_args: Sequence[str],
    timeout: float,
) -> List[CheckResult]:
    results: List[CheckResult] = []
    for check_id, label, cipher_spec in WEAK_CIPHER_PROBES:
        ctx, reason = can_serve_tls_context(
            certs.valid_cert_path,
            certs.valid_key_path,
            min_version=ssl.TLSVersion.TLSv1_2,
            max_version=ssl.TLSVersion.TLSv1_2,
            ciphers=cipher_spec,
        )
        if ctx is None:
            results.append(CheckResult(check_id, "SKIP", "Annex I §2(e)", reason or f"{label} unavailable"))
            continue
        with _OneShotTestServer(ctx) as server:
            proc = run_curl(
                curl_bin,
                f"https://localhost:{server.port}/cra-check",
                extra_args=("--cacert", str(certs.ca_cert_path), *common_tls_args),
                timeout=timeout,
            )
            if proc.returncode != 0:
                results.append(
                    CheckResult(
                        check_id=check_id,
                        status="PASS",
                        cra_ref="Annex I §2(e)",
                        detail=f"curl rejected weak cipher {label} (exit {proc.returncode}).",
                    )
                )
            else:
                # Static RSA+CBC is often WARN/FAIL depending on policy; flag FAIL
                # so the learner sees it explicitly in CI and can tighten wolfSSL flags.
                results.append(
                    CheckResult(
                        check_id=check_id,
                        status="FAIL",
                        cra_ref="Annex I §2(e)",
                        detail=f"curl negotiated weak cipher {label}: {server.last_negotiated}",
                    )
                )
    return results


def _check_cert_validation(
    curl_bin: str,
    certs: TestCertBundle,
    common_tls_args: Sequence[str],
    timeout: float,
) -> List[CheckResult]:
    cases = (
        (
            "untrusted_cert_rejected",
            "self-signed untrusted cert",
            certs.untrusted_cert_path,
            certs.untrusted_key_path,
            (),  # intentionally omit --cacert
        ),
        (
            "expired_cert_rejected",
            "expired cert signed by trusted CA",
            certs.expired_cert_path,
            certs.expired_key_path,
            ("--cacert", str(certs.ca_cert_path)),
        ),
        (
            "hostname_mismatch_rejected",
            "cert with mismatched SAN hostname",
            certs.wrong_host_cert_path,
            certs.wrong_host_key_path,
            ("--cacert", str(certs.ca_cert_path)),
        ),
    )
    results: List[CheckResult] = []
    for check_id, desc, cert_path, key_path, ca_args in cases:
        ctx, reason = can_serve_tls_context(
            cert_path,
            key_path,
            min_version=ssl.TLSVersion.TLSv1_2,
            max_version=ssl.TLSVersion.TLSv1_2,
            ciphers=MODERN_TLS12_CIPHERS,
        )
        if ctx is None:
            results.append(CheckResult(check_id, "SKIP", "Annex I §2(e)", reason or "cannot create server"))
            continue
        with _OneShotTestServer(ctx) as server:
            proc = run_curl(
                curl_bin,
                f"https://localhost:{server.port}/cra-check",
                extra_args=(*ca_args, *common_tls_args),
                timeout=timeout,
            )
            if proc.returncode != 0:
                results.append(
                    CheckResult(
                        check_id=check_id,
                        status="PASS",
                        cra_ref="Annex I §2(e)",
                        detail=f"curl rejected {desc} (exit {proc.returncode}).",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        check_id=check_id,
                        status="FAIL",
                        cra_ref="Annex I §2(e)",
                        detail=f"curl unexpectedly accepted {desc}!",
                    )
                )
    return results


def summarize(results: Sequence[CheckResult]) -> Dict[str, int]:
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return counts


def run_all_checks(
    curl_bin: str,
    expect_backend: Optional[str] = None,
    timeout: float = 5.0,
    no_revoke_check: bool = False,
) -> Dict[str, object]:
    resolved = shutil.which(curl_bin) if not pathlib.Path(curl_bin).exists() else str(pathlib.Path(curl_bin))
    if not resolved:
        raise FileNotFoundError(f"curl binary not found: {curl_bin}")

    version_proc = subprocess.run(
        [resolved, "--version"],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    version_output = version_proc.stdout.strip()
    protocols = parse_protocols(version_output)
    common_tls_args: Tuple[str, ...] = ("--ssl-no-revoke",) if no_revoke_check else ()

    results: List[CheckResult] = [
        _check_backend(version_output, expect_backend),
        _check_protocol_surface(protocols),
    ]
    results.extend(_check_plaintext_http(resolved, timeout=timeout))

    with tempfile.TemporaryDirectory(prefix="cra-curl-check-") as tmp:
        certs = generate_test_certs(pathlib.Path(tmp))
        results.extend(_check_modern_tls(resolved, certs, common_tls_args, timeout=timeout))
        results.extend(_check_legacy_tls_rejected(resolved, certs, common_tls_args, timeout=timeout))
        results.extend(_check_weak_ciphers_rejected(resolved, certs, common_tls_args, timeout=timeout))
        results.extend(_check_cert_validation(resolved, certs, common_tls_args, timeout=timeout))

    return {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host_openssl": ssl.OPENSSL_VERSION,
        "curl_binary": resolved,
        "curl_version": version_output.splitlines()[0] if version_output else "",
        "protocols": protocols,
        "summary": summarize(results),
        "checks": [dataclasses.asdict(r) for r in results],
    }


def _print_report(report: Dict[str, object]) -> None:
    print(f"Target curl : {report['curl_binary']}")
    print(f"Version     : {report['curl_version']}")
    print(f"Host OpenSSL: {report['host_openssl']}")
    print("-" * 78)
    for item in report["checks"]:  # type: ignore[index]
        status = item["status"]
        print(f"[{status:4s}] {item['check_id']:30s} ({item['cra_ref']}) - {item['detail']}")
    print("-" * 78)
    s = report["summary"]
    print(
        f"Summary: PASS={s['PASS']} WARN={s['WARN']} FAIL={s['FAIL']} SKIP={s['SKIP']}"  # type: ignore[index]
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check a curl binary for CRA-aligned TLS/HTTP defaults.")
    parser.add_argument("--curl", default="curl", help="Path or command name of the curl binary to test.")
    parser.add_argument(
        "--expect-backend",
        default=None,
        help="Require curl --version first line to contain this TLS backend name (e.g. wolfSSL).",
    )
    parser.add_argument("--json-report", default=None, help="Optional path to write the JSON report.")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-probe timeout in seconds.")
    parser.add_argument(
        "--no-revoke-check",
        action="store_true",
        help="Pass --ssl-no-revoke to curl (useful on Windows Schannel for ephemeral local test CAs).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on WARN results in addition to FAIL.",
    )
    args = parser.parse_args(argv)

    try:
        report = run_all_checks(
            curl_bin=args.curl,
            expect_backend=args.expect_backend,
            timeout=args.timeout,
            no_revoke_check=args.no_revoke_check,
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    _print_report(report)

    if args.json_report:
        out_path = pathlib.Path(args.json_report)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON report to {out_path}")

    summary = report["summary"]
    if summary["FAIL"] > 0:  # type: ignore[index]
        return 1
    if args.strict and summary["WARN"] > 0:  # type: ignore[index]
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
