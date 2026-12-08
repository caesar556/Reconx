"""Secret candidate classification and multi-extractor agreement."""

import unittest

from reconx.modules.web.js.secrets import (
    make_tool_finding,
    merge_secret_findings,
    scan_secrets,
)

STRONG = "Zx8Qm2Lp9Rt4Vw7Y"


class TestSecretClassification(unittest.TestCase):
    def _findings(self, text):
        return scan_secrets(text, source_file="app.js")["findings"]

    def test_hash_under_weak_key_is_not_a_secret(self):
        findings = self._findings(f'token = "{"ab12" * 10}"')
        self.assertEqual(findings, [])

    def test_url_value_is_not_a_secret(self):
        findings = self._findings('api_key = "https://example.com/key"')
        self.assertEqual(findings, [])

    def test_strong_key_is_promoted_with_reasons(self):
        findings = self._findings(f'password = "{STRONG}"')
        [finding] = [
            item for item in findings
            if item.get("kind") == "generic_credential"
        ]
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["context"]["matched_key"], "password")
        self.assertIn("key_weight=3", finding["context"]["reasons"])
        self.assertNotIn(STRONG, str(finding))

    def test_weak_key_name_is_demoted(self):
        value = "Zx8Qm2Lp9Rt4Vw7Yq1Wn"  # 20 chars: base confidence high
        findings = self._findings(f'token = "{value}"')
        [finding] = [
            item for item in findings
            if item.get("kind") == "generic_credential"
        ]
        self.assertEqual(finding["confidence"], "medium")
        self.assertIn("demoted: weak key name",
                      finding["context"]["reasons"])

    def test_public_identifiers_are_labelled_separately(self):
        findings = self._findings(
            'const gtm = "GTM-ABC123";'
            'const rc = "6L' + "A" * 38 + '";'
            'analytics.load("' + "a1B2" * 8 + '");'
        )
        public = {
            item["kind"] for item in findings
            if item.get("category") == "public_identifier"
        }
        self.assertEqual(
            public,
            {"google_tag_manager_id", "recaptcha_site_key",
             "segment_write_key"},
        )
        self.assertFalse([
            item for item in findings
            if item.get("category") == "credential"
        ])

    def test_native_and_jsluice_agreement_raises_confidence(self):
        native = scan_secrets(
            f'password = "{STRONG}"', source_file="app.js",
        )["findings"]
        external = make_tool_finding(
            "GenericSecret", STRONG, severity="medium",
            source_file="app.js",
        )
        merged = merge_secret_findings(native + [external])
        [finding] = [
            item for item in merged
            if item.get("kind") == "generic_credential"
        ]
        self.assertEqual(finding["confidence"], "high")
        self.assertIn("multi_extractor_agreement", finding["tags"])
        self.assertEqual(
            finding["context"]["extractors"], ["jsluice", "native"]
        )


if __name__ == "__main__":
    unittest.main()
