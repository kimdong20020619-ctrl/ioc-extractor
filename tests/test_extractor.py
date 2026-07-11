# -*- coding: utf-8 -*-
"""ioc_extractor 단위 테스트 (stdlib unittest)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ioc_extractor import extract, refang, defang_ioc  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "sample_report.txt"


class RefangTests(unittest.TestCase):
    def test_refang(self):
        self.assertEqual(refang("hxxp://a[.]b[.]com"), "http://a.b.com")
        self.assertEqual(refang("user[at]mail[dot]com"), "user@mail.com")

    def test_defang(self):
        self.assertEqual(defang_ioc("http://evil.com"), "hxxp://evil[.]com")


class ExtractTests(unittest.TestCase):
    def test_types_from_sample(self):
        iocs = extract(SAMPLE.read_text(encoding="utf-8"))
        self.assertIn("203.0.113.66", iocs["ipv4"])
        self.assertIn("198.51.100.23", iocs["ipv4"])          # defang된 IP 복원
        self.assertTrue(any("malicious.example.com" in u for u in iocs["url"]))
        self.assertIn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                      iocs["sha256"])
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", iocs["md5"])
        self.assertIn("CVE-2026-12345", [c.upper() for c in iocs["cve"]])
        self.assertTrue(any("evil.example" in e for e in iocs["email"]))
        self.assertIn("bad-domain.example", iocs["domain"])

    def test_invalid_ip_rejected(self):
        iocs = extract("bad ip 999.1.1.1 and 10.0.0.5")
        self.assertNotIn("999.1.1.1", iocs["ipv4"])
        self.assertIn("10.0.0.5", iocs["ipv4"])

    def test_url_host_not_duplicated_as_domain(self):
        iocs = extract("visit http://only-in-url.example/path")
        self.assertTrue(any("only-in-url.example" in u for u in iocs["url"]))
        self.assertNotIn("only-in-url.example", iocs["domain"])

    def test_filename_not_treated_as_domain(self):
        # 실데이터(CISA 권고문)에서 발견된 오탐: 파일명(.exe 등)을 도메인으로 오인
        iocs = extract("dropper AnyDesk.exe and beacon.dll from evil.example")
        self.assertNotIn("AnyDesk.exe", iocs["domain"])
        self.assertNotIn("beacon.dll", iocs["domain"])
        self.assertIn("evil.example", iocs["domain"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
