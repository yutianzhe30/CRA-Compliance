#!/usr/bin/env python3
"""Unit and live-smoke tests for cra_curl_check.py."""

from __future__ import annotations

import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import cra_curl_check as checker  # noqa: E402


class TestCraCurlCheckHelpers(unittest.TestCase):
    def test_parse_protocols(self) -> None:
        sample = (
            "curl 8.24.0 (x86_64-pc-linux-gnu) libcurl/8.24.0 wolfSSL/5.9.6\n"
            "Release-Date: 2026-12-09\n"
            "Protocols: http https\n"
        )
        self.assertEqual(checker.parse_protocols(sample), ["http", "https"])

    def test_backend_check_match_and_mismatch(self) -> None:
        line = "curl 8.24.0 libcurl/8.24.0 wolfSSL/5.9.6"
        self.assertEqual(checker._check_backend(line, "wolfSSL").status, "PASS")
        self.assertEqual(checker._check_backend(line, "OpenSSL").status, "FAIL")
        self.assertEqual(checker._check_backend(line, None).status, "SKIP")

    def test_protocol_surface_minimal_vs_legacy(self) -> None:
        self.assertEqual(checker._check_protocol_surface(["http", "https"]).status, "PASS")
        res = checker._check_protocol_surface(["ftp", "http", "https", "telnet"])
        self.assertEqual(res.status, "WARN")
        self.assertIn("ftp", res.detail)
        self.assertIn("telnet", res.detail)

    def test_generate_test_certs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = checker.generate_test_certs(pathlib.Path(tmp))
            for path in (
                bundle.ca_cert_path,
                bundle.valid_cert_path,
                bundle.valid_key_path,
                bundle.untrusted_cert_path,
                bundle.expired_cert_path,
                bundle.wrong_host_cert_path,
            ):
                self.assertTrue(path.exists())
                self.assertGreater(path.stat().st_size, 100)


class TestCraCurlCheckLive(unittest.TestCase):
    def test_live_run_against_system_curl(self) -> None:
        curl_bin = shutil.which("curl")
        if not curl_bin:
            self.skipTest("system curl not installed")

        version_out = checker.subprocess.check_output([curl_bin, "--version"], text=True)
        use_no_revoke = "schannel" in version_out.lower()
        report = checker.run_all_checks(
            curl_bin=curl_bin,
            expect_backend=None,
            timeout=5.0,
            no_revoke_check=use_no_revoke,
        )
        checks_by_id = {c["check_id"]: c for c in report["checks"]}
        self.assertIn("http_plaintext_default", checks_by_id)
        self.assertEqual(checks_by_id["http_blocked_with_proto_https"]["status"], "PASS")
        self.assertEqual(checks_by_id["untrusted_cert_rejected"]["status"], "PASS")
        self.assertEqual(checks_by_id["expired_cert_rejected"]["status"], "PASS")
        self.assertEqual(checks_by_id["hostname_mismatch_rejected"]["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
