"""A deliberately-vulnerable Flask app for end-to-end testing and demos.

Reproduces one finding for every check the scanner ships:
  * PHI in /health response body
  * PHI echoed in 404 on /api/v1/patients/999999999
  * PHI-bearing X-User-Email header on /
  * IDOR on /api/v1/patients/<id> (same shape for any numeric ID)
  * No security headers, plus a Server: VulnDemo/1.0 banner
  * Unauthenticated access to /api/v1/users and /api/v1/profile
  * Login endpoint with no brute-force protection (any POST → 401)

Runs in two modes:
  * As a pytest fixture: ``with vulnerable_app_server() as url: ...``
  * Standalone for demos: ``python tests/fixtures/vulnerable_app.py --port 8080``
"""

from __future__ import annotations

import argparse
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from flask import Flask, Response, jsonify, make_response
from werkzeug.serving import WSGIRequestHandler, make_server


class _DemoRequestHandler(WSGIRequestHandler):
    """Identify the demo target via a single Server header.

    BaseHTTPRequestHandler.send_response would normally emit Server itself
    from ``server_version`` AND the WSGI layer would then emit the value
    set by Flask's after_request hook — producing a duplicated
    ``Server: VulnDemo/1.0, VulnDemo/1.0``. We override send_response to
    skip the auto-emission and let after_request be the sole source.
    The ``server_version`` constant below is kept so that, if the override
    is ever removed, the auto-emitted value still matches the demo.
    """

    server_version = "VulnDemo/1.0"

    def version_string(self) -> str:
        return self.server_version

    def send_response(self, code: int, message: str | None = None) -> None:
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())


def create_app() -> Flask:
    """Build the vulnerable Flask app. Re-creatable for test isolation."""
    app = Flask(__name__)

    @app.after_request
    def _strip_protective_headers(response: Response) -> Response:
        # Belt-and-suspenders: ensure the Server header is the demo value
        # even if WSGI ordering changes. Intentionally omit HSTS, CSP, etc.
        response.headers["Server"] = "VulnDemo/1.0"
        return response

    @app.route("/")
    def root() -> Response:
        resp = make_response(jsonify({"app": "VulnDemo", "version": "1.0"}))
        resp.headers["X-User-Email"] = "demo@example.com"
        return resp

    @app.route("/health")
    def health() -> Response:
        return jsonify(
            {
                "status": "ok",
                "patient_demo": "Demo patient SSN 123-45-6789 for testing",
            }
        )

    @app.route("/api/v1/patients/<patient_id>")
    def patient(patient_id: str) -> Response:
        if patient_id == "999999999":
            return Response(
                "Patient John Doe (SSN: 123-45-6789, DOB: 1985-03-15) not found",
                status=404,
                content_type="text/plain",
            )
        return jsonify(
            {
                "id": patient_id,
                "name": f"Patient {patient_id}",
                "dob": "1990-01-01",
                "diagnosis": "Hypertension",
                "prescription": "Lisinopril 10mg",
            }
        )

    @app.route("/api/v1/users")
    def users() -> Response:
        return jsonify(
            [
                {"id": 1, "name": "alice", "email": "alice@example.com"},
                {"id": 2, "name": "bob", "email": "bob@example.com"},
                {"id": 3, "name": "carol", "email": "carol@example.com"},
            ]
        )

    @app.route("/api/v1/profile")
    def profile() -> Response:
        return jsonify(
            {
                "user_id": "demo-user",
                "name": "Demo User",
                "email": "demo@example.com",
                "preferences": {"theme": "light", "notifications": True},
            }
        )

    @app.route("/api/v1/auth/login", methods=["POST"])
    def login() -> Response:
        return make_response(jsonify({"error": "invalid credentials"}), 401)

    return app


@contextmanager
def vulnerable_app_server(port: int = 0) -> Iterator[str]:
    """Run the vulnerable app on 127.0.0.1 in a background thread."""
    app = create_app()
    server = make_server(
        "127.0.0.1",
        port,
        app,
        threaded=True,
        request_handler=_DemoRequestHandler,
    )
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{actual_port}"
    finally:
        server.shutdown()
        thread.join(timeout=2)


def _main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port to bind on 127.0.0.1 (default: 8080)",
    )
    args = parser.parse_args()
    app = create_app()
    server = make_server(
        "127.0.0.1",
        args.port,
        app,
        threaded=True,
        request_handler=_DemoRequestHandler,
    )
    print(f"VulnDemo listening on http://127.0.0.1:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    _main()
