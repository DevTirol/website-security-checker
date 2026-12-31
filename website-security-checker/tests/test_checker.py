import unittest
from email.message import Message

from security_checker.checker import _cookie_findings, normalize_url


class NormalizeUrlTests(unittest.TestCase):
    def test_adds_https_when_scheme_is_missing(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com/")

    def test_removes_query_and_fragment(self):
        self.assertEqual(normalize_url("https://example.com/path?q=1#top"), "https://example.com/path")

    def test_rejects_non_web_scheme(self):
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com")

    def test_rejects_nonstandard_port(self):
        with self.assertRaises(ValueError):
            normalize_url("https://example.com:8080")


class CookieFindingTests(unittest.TestCase):
    def test_reports_missing_cookie_attributes(self):
        headers = Message()
        headers.add_header("Set-Cookie", "session=abc; Path=/")
        findings = _cookie_findings(headers)
        self.assertEqual(findings[0].status, "WARNING")
        self.assertIn("Secure", findings[0].details)
        self.assertIn("HttpOnly", findings[0].details)

    def test_passes_cookie_with_common_security_attributes(self):
        headers = Message()
        headers.add_header("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        findings = _cookie_findings(headers)
        self.assertEqual(findings[0].status, "PASS")


if __name__ == "__main__":
    unittest.main()
