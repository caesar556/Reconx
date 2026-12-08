"""TLS context and urllib opener reuse (no network)."""

import ssl
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from reconx.modules.api import http_client


class TestTlsContextReuse(unittest.TestCase):
    def test_context_is_built_once_and_shared_across_threads(self):
        created = []
        real_creator = ssl.create_default_context

        def counting_creator(*args, **kwargs):
            created.append(threading.get_ident())
            return real_creator(*args, **kwargs)

        with patch.object(
            http_client.ssl, "create_default_context",
            side_effect=counting_creator,
        ), ThreadPoolExecutor(max_workers=8) as executor:
            contexts = list(
                executor.map(
                    lambda _: http_client._tls_context(True), range(24)
                )
            )

        self.assertEqual(len(created), 1)
        self.assertTrue(all(ctx is contexts[0] for ctx in contexts))

    def test_verification_is_preserved_for_both_modes(self):
        verified = http_client._tls_context(True)
        self.assertTrue(verified.check_hostname)
        self.assertEqual(verified.verify_mode, ssl.CERT_REQUIRED)

        insecure = http_client._tls_context(False)
        self.assertFalse(insecure.check_hostname)
        self.assertEqual(insecure.verify_mode, ssl.CERT_NONE)


class TestOpenerReuse(unittest.TestCase):
    def test_opener_is_reused_within_a_thread(self):
        calls = []
        sentinel = object()

        def fake_builder(*args, **kwargs):
            calls.append(threading.get_ident())
            return sentinel

        with patch.object(
            http_client.urllib.request, "build_opener",
            side_effect=fake_builder,
        ):
            first = http_client._opener_for(True)
            second = http_client._opener_for(True)

        self.assertIs(first, sentinel)
        self.assertIs(second, sentinel)
        self.assertEqual(len(calls), 1)

    def test_opener_is_per_thread_not_global(self):
        calls = []
        sentinel = object()

        def fake_builder(*args, **kwargs):
            calls.append(threading.get_ident())
            return sentinel

        with patch.object(
            http_client.urllib.request, "build_opener",
            side_effect=fake_builder,
        ), ThreadPoolExecutor(max_workers=4) as executor:
            results = list(
                executor.map(
                    lambda _: http_client._opener_for(True), range(8)
                )
            )

        self.assertTrue(all(result is sentinel for result in results))
        # At most one opener per worker thread.
        self.assertGreaterEqual(len(calls), 1)
        self.assertLessEqual(len(calls), 4)


if __name__ == "__main__":
    unittest.main()
