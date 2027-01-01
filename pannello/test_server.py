import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import pannello
from pannello import Board, Handler, Server


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.server = Server(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        patch = mock.patch("pannello.PORT", self.port)
        patch.start()
        self.addCleanup(patch.stop)

    def ask(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        sent = {"Host": f"localhost:{self.port}", **(headers or {})}
        conn.request(method, path, headers=sent)
        reply = conn.getresponse()
        body = reply.read()
        conn.close()
        return reply, body

    def test_stricter_headers(self):
        reply, _ = self.ask("GET", "/")
        self.assertEqual(reply.getheader("Referrer-Policy"), "no-referrer")
        self.assertEqual(reply.getheader("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertEqual(reply.getheader("Cross-Origin-Opener-Policy"), "same-origin")
        csp = reply.getheader("Content-Security-Policy")
        for rule in ("base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"):
            self.assertIn(rule, csp)

    def test_api_refuses_other_sites(self):
        with mock.patch("pannello.DEMO", True):
            for site in ("cross-site", "same-site", ""):
                reply, _ = self.ask("GET", "/api/eventi?scena=router", {"Sec-Fetch-Site": site})
                self.assertEqual(reply.status, 403, site)
            for site in ("same-origin", "none"):
                reply, _ = self.ask("GET", "/api/eventi?scena=router", {"Sec-Fetch-Site": site})
                self.assertEqual(reply.status, 200, site)
            reply, _ = self.ask("GET", "/api/eventi?scena=router")
            self.assertEqual(reply.status, 200)
            reply, _ = self.ask("GET", "/stile.css", {"Sec-Fetch-Site": "cross-site"})
            self.assertEqual(reply.status, 200)

    def test_board_failure_answers_failed_and_retries(self):
        with mock.patch("pannello.BOARD", Board()), mock.patch("pannello.DEMO", False):
            with mock.patch("pannello.read_board", side_effect=RuntimeError("boom")):
                reply, body = self.ask("GET", "/api/eventi")
            result = json.loads(body)
            self.assertEqual((reply.status, result["state"], result["events"]), (200, "failed", []))
            with mock.patch("pannello.read_board", return_value={"state": "disconnected"}) as read:
                reply, body = self.ask("GET", "/api/eventi")
            self.assertEqual(json.loads(body)["state"], "disconnected")
            self.assertEqual(read.call_count, 1)

    def test_missing_page_file_is_404(self):
        with tempfile.TemporaryDirectory() as empty, mock.patch("pannello.HERE", Path(empty)):
            reply, _ = self.ask("GET", "/stile.css")
        self.assertEqual(reply.status, 404)

    def test_build_id_follows_file_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            page = Path(folder) / "index.html"
            page.write_text("one", encoding="utf-8")
            files = {"/": ("index.html", "text/html; charset=utf-8")}
            with mock.patch("pannello.HERE", Path(folder)), mock.patch("pannello.FILES", files):
                with mock.patch.dict("pannello.BUILD", {"when": None}):
                    first = pannello.build_id()
                    page.write_text("two", encoding="utf-8")
                    self.assertEqual(pannello.build_id(), first)  # cached for a few seconds
                with mock.patch.dict("pannello.BUILD", {"when": None}):
                    changed = pannello.build_id()
                    self.assertNotEqual(changed, first)
                    page.write_text("one", encoding="utf-8")
                with mock.patch.dict("pannello.BUILD", {"when": None}):
                    self.assertEqual(pannello.build_id(), first)

    def test_every_api_answer_has_build(self):
        with mock.patch("pannello.DEMO", True):
            _, body = self.ask("GET", "/api/eventi?scena=router")
        self.assertTrue(json.loads(body)["build"])
        with mock.patch("pannello.BOARD", Board()), mock.patch("pannello.DEMO", False):
            with mock.patch("pannello.read_board", return_value={"state": "disconnected"}):
                _, body = self.ask("GET", "/api/eventi")
        self.assertTrue(json.loads(body)["build"])

    def test_server_name_hides_python(self):
        reply, _ = self.ask("GET", "/")
        self.assertEqual(reply.getheader("Server"), "pannello")

    def test_head_answers_like_get_without_body(self):
        get_reply, get_body = self.ask("GET", "/stile.css")
        head_reply, head_body = self.ask("HEAD", "/stile.css")
        self.assertEqual(head_reply.status, 200)
        self.assertEqual(head_body, b"")
        self.assertEqual(head_reply.getheader("Content-Length"), str(len(get_body)))
        self.assertEqual(head_reply.getheader("Content-Type"), get_reply.getheader("Content-Type"))


if __name__ == "__main__":
    unittest.main()
