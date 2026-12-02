from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import unittest

from chosenbbh.owned_web_probe import scan
from chosenbbh.owned_web_recheck import recheck


class Handler(BaseHTTPRequestHandler):
    requests = []

    def do_GET(self):
        self.requests.append(self.path)
        if self.path == "/":
            body = b'<a href="/redirect">Redirect</a><a href="http://example.invalid/out">Outside</a>'
            self.send_response(200)
        elif self.path == "/redirect":
            body = b""
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/out")
        else:
            body = b"unexpected"
            self.send_response(500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class OwnedWebProbeTest(unittest.TestCase):
    def test_hostile_link_queries_and_authorization_checks_stay_bounded(self):
        class QueryHandler(BaseHTTPRequestHandler):
            requests = 0

            def do_GET(self):
                type(self).requests += 1
                query = "&".join(f"p{index}=x" for index in range(5000))
                body = f'<a href="/search?{query}">large</a>'.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), QueryHandler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        authorization_checks = 0

        def authorized():
            nonlocal authorization_checks
            authorization_checks += 1
            return True

        try:
            report = scan(origin, allowed_origin=origin, max_requests=1,
                          authorization_check=authorized)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(report["requests"], 1)
        self.assertEqual(QueryHandler.requests, 1)
        self.assertLessEqual(authorization_checks, 5)

    def test_exact_origin_budget_and_no_redirect(self):
        Handler.requests = []
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        try:
            with self.assertRaises(ValueError):
                scan(origin, allowed_origin=origin + "/else")
            report = scan(origin, allowed_origin=origin, max_requests=2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(Handler.requests, ["/", "/redirect"])
        self.assertEqual(report["requests"], 2)
        self.assertEqual(report["service"], {
            "transport": "tcp", "application_protocol": "http",
            "host": "127.0.0.1", "port": server.server_port,
            "reachable": True, "http_status": 200,
        })
        self.assertEqual([item["status"] for item in report["observations"]], [200, 302])
        self.assertEqual(report["findings"], [])

    def test_inventory_separates_discovered_assets_and_json_endpoints(self):
        class InventoryHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = (b'<a href="/api/status?detail=small">API</a>'
                            b'<a href="/app.js">Script</a>')
                    content_type = "text/html; charset=utf-8"
                elif self.path.startswith("/api/status"):
                    body = b'{"ok": true}'
                    content_type = "application/json; charset=utf-8"
                elif self.path == "/app.js":
                    body = b"console.log('fixture')"
                    content_type = "application/javascript"
                else:
                    body = b"not found"
                    content_type = "text/plain"
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), InventoryHandler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        try:
            report = scan(origin, allowed_origin=origin)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual([(item["path"], item["content_type"])
                          for item in report["assets"]], [
            ("/", "text/html"),
            ("/api/status", "application/json"),
            ("/app.js", "application/javascript"),
        ])
        self.assertEqual(report["api_endpoints"], [{
            "path": "/api/status", "status": 200,
            "bytes": len(b'{"ok": true}'),
            "content_type": "application/json",
            "query_parameters": ["detail"],
        }])
        self.assertTrue(all(item["purpose"] == "discovery"
                            for item in report["observations"]
                            if item["path"] in {"/", "/app.js"}))

    def test_recheck_uses_the_saved_same_origin_path_and_parameter(self):
        class ReflectingHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = b'<a href="/product?id=1">Product</a>'
                elif self.path.startswith("/product?id="):
                    value = self.path.split("=", 1)[1].replace("%3C", "<").replace(
                        "%3E", ">").replace("%2F", "/")
                    body = f"<html>{value}</html>".encode()
                else:
                    body = b"not found"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), ReflectingHandler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        try:
            scanned = scan(origin, allowed_origin=origin)
            reflected = [row for row in scanned["findings"]
                         if row["kind"] == "possible_reflected_html_injection"]
            self.assertEqual([(row["path"], row["parameter"])
                              for row in reflected], [("/product", "id")])
            checked = recheck(origin, {**scanned, "findings": reflected},
                              allowed_origin=origin)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(checked["observations"], [{
            "kind": "possible_reflected_html_injection",
            "path": "/product",
            "parameter": "id",
            "state": "reproduced_signal",
        }])
        self.assertEqual(checked["service"]["port"], server.server_port)
        self.assertTrue(checked["service"]["reachable"])


if __name__ == "__main__":
    unittest.main()
