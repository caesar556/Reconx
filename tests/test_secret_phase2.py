"""Phase 2 secret detection: new provider formats, placeholder
negatives, overlap suppression, line/snippet provenance, redaction."""

import json
import unittest

from reconx.modules.web.js.secrets import scan_secrets
from tests.test_web_reporting import sample_kwargs
from reconx.modules.web.reporting import build_web_report

AWS_ID = "AKIA7K2P9X4M8QZ3W5N6"           # AKIA + 16
AWS_ID_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"    # documented placeholder shape
PYPI = "pypi-AgEIcHlwaS5vcmcAb3dEf7hIjKlMnOpQrStUv"
WHSEC = "whsec_Ab3dEf7hIjKlMnOpQrStUvWxYz012345"
SLACK_XAPP = ("xapp-1-A0123456789-123456789012-"
              "abcdef0123456789abcdef0123456789ab")
SLACK_HOOK = ("https://hooks.slack.com/services/T0123456789/"
              "B0123456789/AbCdEfGhIjKlMnOpQrStUvWx")
GOCSPX = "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"
YA29 = "ya29.Ab3dEf7hIjKlMnOpQrStUvWxYz012345"
TWILIO_SK = "SK" + "0123456789abcdef" * 2  # fake SK + 32 hex, built so scanners don't flag it
AWS_SECRET_VALUE = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789abcdEFGH"


def kinds(result):
    return [f["kind"] for f in result["findings"]]


class TestNewProviderPatterns(unittest.TestCase):
    def test_pypi_and_stripe_webhook(self):
        result = scan_secrets(
            f'const a = "{PYPI}"; const b = "{WHSEC}";'
        )
        self.assertIn("pypi_token", kinds(result))
        self.assertIn("stripe_webhook_secret", kinds(result))
        for raw in (PYPI, WHSEC):
            self.assertNotIn(raw, json.dumps(result))

    def test_slack_xapp_and_webhook_url(self):
        result = scan_secrets(
            f'const a = "{SLACK_XAPP}"; const b = "{SLACK_HOOK}";'
        )
        self.assertIn("slack_token", kinds(result))
        self.assertIn("slack_webhook_url", kinds(result))
        self.assertNotIn(SLACK_HOOK, json.dumps(result))
        self.assertNotIn(SLACK_XAPP, json.dumps(result))

    def test_google_oauth_formats(self):
        result = scan_secrets(
            f'const a = "{GOCSPX}"; const b = "{YA29}";'
        )
        self.assertIn("google_oauth_client_secret", kinds(result))
        self.assertIn("google_oauth_access_token", kinds(result))

    def test_encrypted_and_pgp_private_key_headers(self):
        result = scan_secrets(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n"
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        )
        self.assertEqual(kinds(result).count("private_key"), 2)

    def test_twilio_api_key_sid_is_public_identifier(self):
        result = scan_secrets(f'const sid = "{TWILIO_SK}";')
        self.assertIn("twilio_api_key_sid", kinds(result))
        finding = next(
            f for f in result["findings"]
            if f["kind"] == "twilio_api_key_sid")
        self.assertEqual(finding["category"], "public_identifier")
        self.assertEqual(finding["type"], "js.public_identifier")


class TestGenericAwsSecretKey(unittest.TestCase):
    def test_aws_secret_access_key_generic_detection(self):
        result = scan_secrets(
            f'aws_secret_access_key = "{AWS_SECRET_VALUE}";'
        )
        finding = next(
            f for f in result["findings"]
            if f["kind"] == "generic_credential")
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(
            finding["context"]["matched_key"],
            "aws_secret_access_key")
        self.assertNotIn(AWS_SECRET_VALUE, json.dumps(result))


class TestPlaceholdersAndOverlap(unittest.TestCase):
    def test_documented_example_aws_key_is_not_a_finding(self):
        result = scan_secrets(f'const k = "{AWS_ID_EXAMPLE}";')
        self.assertNotIn("aws_access_key_id", kinds(result))

    def test_api_key_assignment_yields_single_provider_finding(self):
        result = scan_secrets(f'api_key = "{AWS_ID}";')
        self.assertEqual(kinds(result), ["aws_access_key_id"])
        self.assertEqual(result["stats"]["secrets"], 1)


class TestLineAndSnippetProvenance(unittest.TestCase):
    def test_line_number_and_redacted_snippet_preserved(self):
        text = (
            "// header comment\n"
            "\n"
            f'const k = "{AWS_ID}";\n'
        )
        result = scan_secrets(text, source_file="app.js",
                              source_url="https://example.com/app.js")
        finding = result["findings"][0]
        self.assertEqual(finding["line_number"], 3)
        # Context values are clipped to strings by make_finding.
        self.assertEqual(finding["context"]["line"], "3")
        self.assertIn("const k", finding["context"]["snippet"])
        self.assertNotIn(AWS_ID, json.dumps(finding))
        self.assertEqual(finding["source_file"], "app.js")

    def test_report_sanitizes_secret_sections(self):
        raw = AWS_ID
        kwargs = sample_kwargs()
        kwargs["javascript"] = {
            **kwargs["javascript"],
            "secrets": [{
                "type": "js.secret", "kind": "aws_access_key_id",
                "category": "credential", "value": "AKIA**** [redacted]",
                "context": {"snippet": f'const k = "{raw}";'},
                "tags": ["aws"], "confidence": "high",
            }],
            "indicators": [{
                "type": "js.indicator", "kind": "private_ip",
                "value": "10.0.0.1",
                "context": {"snippet": f'token = "{raw}"'},
                "tags": ["network"], "confidence": "medium",
            }],
        }
        report = build_web_report(**kwargs)
        blob = json.dumps(report)
        self.assertNotIn(raw, blob)


if __name__ == "__main__":
    unittest.main()
