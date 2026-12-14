"""Exercise the local web API with every lookup replaced by a test double."""

import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import call, patch

from web_app import WebHandler


class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), WebHandler)
        cls.server.daemon_threads = True
        cls.port = cls.server.server_address[1]
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=5)

    def request(self, method, path, payload=None, raw=None, headers=None):
        request_headers = dict(headers or {})
        body = raw
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
        if body is not None:
            request_headers.setdefault("Content-Type", "application/json")
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def recon(self, payload, **kwargs):
        status, headers, body = self.request("POST", "/api/recon", payload, **kwargs)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        return status, json.loads(body)

    def test_health_and_capabilities(self):
        status, _, body = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"status": "ok", "app": "scopetrail"})
        status, _, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["app"], "ScopeTrail")
        self.assertEqual(data["module"], "Basic reconnaissance")
        self.assertCountEqual(data["capabilities"], ["dns", "whois"])

    @patch("recon_service.run_lookup")
    def test_successful_results_and_markdown(self, lookup):
        lookup.side_effect = lambda kind, target: {
            "status": "ok", "result": f"{kind} result for {target}"
        }
        status, data = self.recon({"target": "example.com", "dns": True, "whois": True})
        self.assertEqual(status, 200)
        self.assertEqual(data["target"], "example.com")
        self.assertTrue(data["generated_at"])
        for kind in ("dns", "whois"):
            self.assertEqual(data[kind]["status"], "ok")
            self.assertIn(f"{kind} result for example.com", data["markdown"])
        self.assertIn("example.com", data["markdown"])
        lookup.assert_has_calls([call("dns", "example.com"), call("whois", "example.com")], any_order=True)
        self.assertEqual(lookup.call_count, 2)

    @patch("recon_service.run_lookup")
    def test_partial_failure_keeps_successful_result(self, lookup):
        lookup.side_effect = lambda kind, target: (
            {"status": "ok", "result": "DNS answer"} if kind == "dns"
            else {"status": "error", "result": "WHOIS timed out"}
        )
        status, data = self.recon({"target": "example.com", "dns": True, "whois": True})
        self.assertEqual(status, 200)
        self.assertEqual(data["dns"], {"status": "ok", "result": "DNS answer"})
        self.assertEqual(data["whois"], {"status": "error", "result": "WHOIS timed out"})
        self.assertIn("DNS answer", data["markdown"])
        self.assertIn("WHOIS timed out", data["markdown"])

    @patch("recon_service.run_lookup", return_value={"status": "ok", "result": "Selected result"})
    def test_unselected_modes_do_not_run(self, lookup):
        for selected, skipped in (("dns", "whois"), ("whois", "dns")):
            with self.subTest(selected=selected):
                lookup.reset_mock()
                status, data = self.recon({"target": "example.com", selected: True, skipped: False})
                self.assertEqual(status, 200)
                self.assertEqual(data[selected]["status"], "ok")
                self.assertEqual(data[skipped]["status"], "skipped")
                lookup.assert_called_once_with(selected, "example.com")

    @patch("recon_service.run_lookup", return_value={"status": "ok", "result": "127.0.0.1"})
    def test_localhost_automatically_skips_whois(self, lookup):
        status, data = self.recon({"target": "localhost", "dns": True, "whois": True})
        self.assertEqual(status, 200)
        self.assertEqual(data["dns"]["status"], "ok")
        self.assertEqual(data["whois"]["status"], "skipped")
        lookup.assert_called_once_with("dns", "localhost")

    @patch("recon_service.run_lookup", return_value={"status": "ok", "result": "localhost"})
    def test_literal_ipv4_is_valid_for_dns(self, lookup):
        status, data = self.recon({"target": "127.0.0.1", "dns": True, "whois": False})
        self.assertEqual(status, 200)
        self.assertEqual(data["target"], "127.0.0.1")
        lookup.assert_called_once_with("dns", "127.0.0.1")

    @patch("recon_service.run_lookup")
    def test_invalid_targets_never_run_a_lookup(self, lookup):
        invalid_targets = (
            "", "https://example.com", "example.com/path", "example.com:443",
            "bad target", "example.com;whoami", "user@example.com",
            "a" * 254, None, 123, ["example.com"],
        )
        for target in invalid_targets:
            with self.subTest(target=target):
                status, data = self.recon({"target": target, "dns": True, "whois": True})
                self.assertEqual(status, 400)
                self.assertIsInstance(data.get("error"), str)
        lookup.assert_not_called()

    @patch("recon_service.run_lookup")
    def test_invalid_lookup_selections_never_run_a_lookup(self, lookup):
        selections = (
            {"dns": False, "whois": False},
            {"dns": "true", "whois": False},
            {"dns": True, "whois": 1},
            {"dns": None, "whois": True},
        )
        for selection in selections:
            with self.subTest(selection=selection):
                status, data = self.recon({"target": "example.com", **selection})
                self.assertEqual(status, 400)
                self.assertIsInstance(data.get("error"), str)
        lookup.assert_not_called()

    @patch("recon_service.run_lookup")
    def test_invalid_json_and_nonobject_payloads_never_run_a_lookup(self, lookup):
        for raw in (b"{", b"", b"null", b"[]", b'"example.com"', b"\xff"):
            with self.subTest(raw=raw):
                status, _, body = self.request("POST", "/api/recon", raw=raw)
                self.assertEqual(status, 400)
                self.assertIsInstance(json.loads(body).get("error"), str)
        lookup.assert_not_called()

    @patch("recon_service.run_lookup")
    def test_oversized_json_is_rejected_before_lookup(self, lookup):
        status, _, body = self.request("POST", "/api/recon", raw=b" " * 16385)
        self.assertEqual(status, 413)
        self.assertIsInstance(json.loads(body).get("error"), str)
        lookup.assert_not_called()

    @patch("recon_service.run_lookup")
    def test_nonlocal_host_is_rejected_before_lookup(self, lookup):
        status, _, _ = self.request("POST", "/api/recon",
            {"target": "localhost", "dns": True, "whois": False},
            headers={"Host": "untrusted.invalid"})
        self.assertIn(status, (400, 403))
        lookup.assert_not_called()

    @patch("recon_service.run_lookup")
    def test_external_origin_is_rejected_before_lookup(self, lookup):
        status, _, _ = self.request("POST", "/api/recon",
            {"target": "localhost", "dns": True, "whois": False},
            headers={"Origin": "https://untrusted.invalid"})
        self.assertIn(status, (400, 403))
        lookup.assert_not_called()

    def test_repository_and_local_data_paths_are_not_served(self):
        for path in (
            "/README.md", "/requirements.txt", "/web_app.py", "/recon_service.py",
            "/.git/config", "/.local/", "/../requirements.txt",
            "/%2e%2e/requirements.txt", "/static/../requirements.txt",
            "/C:/Windows/win.ini",
        ):
            with self.subTest(path=path):
                status, _, _ = self.request("GET", path)
                self.assertIn(status, (400, 403, 404))


if __name__ == "__main__":
    unittest.main()
