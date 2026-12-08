"""crt.sh error handling: malformed payloads, retries, classification."""

import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from reconx.modules import subdomains as sub_mod


class _FakeResponse:
    def __init__(self, body):
        self.body = body if isinstance(body, bytes) else body.encode()

    def read(self, size=-1):
        if size is None or size < 0:
            return self.body
        return self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _http_error(code, reason="error"):
    return urllib.error.HTTPError(
        "https://crt.sh/", code, reason, {}, io.BytesIO(b"")
    )


class TestCrtshFetchRobustness(unittest.TestCase):
    def _fetch(self, side_effect, **kwargs):
        sleeps = []
        with patch.object(
            sub_mod.urllib.request, "urlopen", side_effect=side_effect
        ):
            result = sub_mod.fetch_crtsh_subdomains(
                "example.com",
                timeout=1,
                retry_delay=1.0,
                sleep=sleeps.append,
                **kwargs,
            )
        return result, sleeps

    def test_null_certificate_fields_do_not_crash(self):
        payload = json.dumps([
            {"common_name": None, "name_value": None},
            {"common_name": "*.api.example.com",
             "name_value": "api.example.com\nwww.example.com"},
            {"common_name": "other.example.net", "name_value": ""},
            "not-a-dict",
        ])
        result, sleeps = self._fetch([_FakeResponse(payload)])
        self.assertEqual(
            result, {"api.example.com", "www.example.com"}
        )
        self.assertEqual(sleeps, [])

    def test_non_list_payload_is_classified(self):
        payload = json.dumps({"error": "rate limited"})
        with self.assertRaises(sub_mod.CrtshError) as caught:
            self._fetch([_FakeResponse(payload)])
        self.assertEqual(caught.exception.code, "CRTSH_BAD_PAYLOAD")

    def test_transient_http_error_is_retried_then_succeeds(self):
        payload = json.dumps([
            {"common_name": "a.example.com", "name_value": None},
        ])
        result, sleeps = self._fetch([
            _http_error(503, "unavailable"),
            _FakeResponse(payload),
        ])
        self.assertEqual(result, {"a.example.com"})
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 1.0)

    def test_permanent_http_error_is_not_retried(self):
        calls = {"count": 0}

        def open_url(*_args, **_kwargs):
            calls["count"] += 1
            raise _http_error(404, "not found")

        with patch.object(sub_mod.urllib.request, "urlopen",
                          side_effect=open_url):
            with self.assertRaises(sub_mod.CrtshError) as caught:
                sub_mod.fetch_crtsh_subdomains(
                    "example.com", timeout=1, retry_delay=0,
                    sleep=lambda _seconds: None,
                )
        self.assertEqual(caught.exception.code, "CRTSH_HTTP_404")
        self.assertEqual(calls["count"], 1)

    def test_retries_stop_after_attempts_and_last_error_wins(self):
        calls = {"count": 0}

        def open_url(*_args, **_kwargs):
            calls["count"] += 1
            raise _http_error(503, "unavailable")

        sleeps = []
        with patch.object(sub_mod.urllib.request, "urlopen",
                          side_effect=open_url):
            with self.assertRaises(sub_mod.CrtshError) as caught:
                sub_mod.fetch_crtsh_subdomains(
                    "example.com", timeout=1, attempts=3,
                    retry_delay=0.5, sleep=sleeps.append,
                )
        self.assertEqual(caught.exception.code, "CRTSH_HTTP_503")
        self.assertEqual(calls["count"], 3)
        self.assertEqual(sleeps, [0.5, 1.0])

    def test_html_error_page_is_classified_as_bad_json(self):
        with self.assertRaises(sub_mod.CrtshError) as caught:
            self._fetch(
                [_FakeResponse("<html>bad gateway</html>")], attempts=1
            )
        self.assertEqual(caught.exception.code, "CRTSH_BAD_JSON")

    def test_response_size_is_bounded(self):
        payload = json.dumps([{"common_name": "a.example.com"}])
        with self.assertRaises(sub_mod.CrtshError) as caught:
            self._fetch([_FakeResponse(payload)], max_bytes=5)
        self.assertEqual(
            caught.exception.code, "CRTSH_RESPONSE_TOO_LARGE"
        )

    def test_empty_target_is_rejected(self):
        with self.assertRaises(sub_mod.CrtshError) as caught:
            sub_mod.fetch_crtsh_subdomains("   ", timeout=1)
        self.assertEqual(caught.exception.code, "CRTSH_INVALID_TARGET")


if __name__ == "__main__":
    unittest.main()
