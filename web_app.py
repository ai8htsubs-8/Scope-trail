"""Standalone local browser interface for ScopeTrail basic reconnaissance."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from urllib.parse import urlsplit

from recon_service import ROOT, run_recon


STATIC_FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
                "/app.js": ("app.js", "text/javascript")}


class WebHandler(BaseHTTPRequestHandler):
    server_version = "ScopeTrailLocal/1.0"

    def respond(self, status, body, content_type="application/json"):
        if content_type == "application/json":
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def local_request(self):
        port = self.server.server_address[1]
        hosts = {f"localhost:{port}", f"127.0.0.1:{port}"}
        if self.headers.get("Host", "") not in hosts:
            self.respond(403, {"error": "ScopeTrail is available on localhost only."})
            return False
        origin = self.headers.get("Origin")
        if origin and origin not in {f"http://{host}" for host in hosts}:
            self.respond(403, {"error": "Use the local ScopeTrail page to make requests."})
            return False
        return True

    def do_GET(self):
        if not self.local_request():
            return
        path = urlsplit(self.path).path
        if path == "/api/health":
            self.respond(200, {"status": "ok", "app": "scopetrail"})
        elif path == "/api/status":
            self.respond(200, {"app": "ScopeTrail", "module": "Basic reconnaissance", "capabilities": ["dns", "whois"]})
        elif path in STATIC_FILES:
            name, content_type = STATIC_FILES[path]
            self.respond(200, (ROOT / "web" / name).read_bytes(), content_type)
        else:
            self.respond(404, {"error": "Not found."})

    def do_POST(self):
        if not self.local_request():
            return
        if urlsplit(self.path).path != "/api/recon":
            self.respond(404, {"error": "Not found."})
            return
        if self.headers.get_content_type() != "application/json":
            self.respond(415, {"error": "Send application/json input."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                self.respond(400, {"error": "Send a JSON object with a target hostname."})
                return
            if length > 16384:
                self.respond(413, {"error": "JSON requests must be no larger than 16 KB."})
                return
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            self.respond(200, run_recon(payload))
        except (ValueError, UnicodeDecodeError) as exc:
            self.respond(400, {"error": str(exc)})
        except Exception:
            self.respond(500, {"error": "The lookup could not complete. Check the local environment and try again."})


def main():
    parser = argparse.ArgumentParser(description="Run ScopeTrail basic reconnaissance in a local browser.")
    parser.add_argument("--port", type=int, default=8003)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), WebHandler)
    print(f"ScopeTrail is running at http://localhost:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
