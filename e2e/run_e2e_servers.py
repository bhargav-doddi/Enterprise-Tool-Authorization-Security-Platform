"""Isolated HTTPS E2E test server harness (API + production dist SPA proxy).

Strictly isolated from development/production databases:
- Uses an ephemeral SQLite DB inside e2e/.tmp/etasp_e2e.db (never backend/etasp_dev.db).
- Uses an ephemeral per-run SECRET_KEY and self-signed localhost TLS cert.
- Mirrors in-memory EmailService outbox messages to e2e/.tmp/outbox.jsonl for Playwright.
- Serves the built production bundle (frontend/dist) over HTTPS with SPA fallback.
"""

from datetime import datetime, timedelta, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import secrets
import signal
import ssl
import sys
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import uvicorn

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIST_DIR = ROOT_DIR / "frontend" / "dist"
E2E_TMP_DIR = Path(__file__).resolve().parent / ".tmp"
E2E_DB_PATH = E2E_TMP_DIR / "etasp_e2e.db"
OUTBOX_PATH = E2E_TMP_DIR / "outbox.jsonl"
CERT_PATH = E2E_TMP_DIR / "e2e_cert.pem"
KEY_PATH = E2E_TMP_DIR / "e2e_key.pem"

API_PORT = int(os.environ.get("ETASP_E2E_API_PORT", "18443"))
FE_PORT = int(os.environ.get("ETASP_E2E_FE_PORT", "18444"))


def _prepare_isolated_environment() -> None:
    E2E_TMP_DIR.mkdir(parents=True, exist_ok=True)
    for leftover in (E2E_DB_PATH, OUTBOX_PATH):
        if leftover.exists():
            leftover.unlink()
    OUTBOX_PATH.write_text("", encoding="utf-8")

    # Configure isolated backend env vars BEFORE importing backend modules
    os.environ["APP_ENV"] = "development"
    os.environ["DATABASE_URL"] = f"sqlite:///{E2E_DB_PATH.as_posix()}"
    os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
    os.environ["SEED_DEMO_USERS"] = "false"
    os.environ["EMAIL_BACKEND"] = "memory"
    os.environ["ALLOWED_EMAIL_DOMAINS"] = "company.com"
    os.environ["FRONTEND_BASE_URL"] = f"https://127.0.0.1:{FE_PORT}"
    os.environ["CORS_ORIGINS"] = f"https://127.0.0.1:{FE_PORT},https://localhost:{FE_PORT}"
    os.environ["REFRESH_COOKIE_SECURE"] = "true"
    os.environ["REFRESH_COOKIE_SAMESITE"] = "none"
    os.environ["RATE_LIMIT_BACKEND"] = "memory"
    os.environ["RATE_LIMIT_REQUESTS"] = "2000"
    os.environ["RATE_LIMIT_AUTH_REQUESTS"] = "2000"

    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))


def _ensure_self_signed_cert() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    KEY_PATH.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CERT_PATH.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _make_spa_proxy_handler(api_port: int):
    ssl_ctx = ssl._create_unverified_context()
    hop_by_hop = {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }

    class SpaAndApiProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            # Keep stdout quiet except errors
            return

        def _proxy_to_backend(self):
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if length > 0 else None

            fwd_headers = {}
            for k, v in self.headers.items():
                lk = k.lower()
                if lk in hop_by_hop or lk == "host":
                    continue
                if lk == "accept-encoding":
                    fwd_headers[k] = "identity"
                    continue
                fwd_headers[k] = v
            fwd_headers["Host"] = f"127.0.0.1:{FE_PORT}"
            fwd_headers["X-Forwarded-Proto"] = "https"

            conn = http.client.HTTPSConnection("127.0.0.1", api_port, context=ssl_ctx, timeout=15)
            try:
                conn.request(self.command, self.path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status)
                for h_name, h_val in resp.getheaders():
                    if h_name.lower() in hop_by_hop or h_name.lower() == "content-length":
                        continue
                    self.send_header(h_name, h_val)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if resp_body:
                    try:
                        self.wfile.write(resp_body)
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError):
                        pass
            finally:
                conn.close()

        def _serve_spa_or_asset(self):
            clean_path = self.path.split("?", 1)[0].split("#", 1)[0]
            rel = clean_path.lstrip("/")
            candidate = (FRONTEND_DIST_DIR / rel).resolve()
            dist_root = FRONTEND_DIST_DIR.resolve()

            # Serve built static files when present inside dist; otherwise SPA fallback to index.html
            if rel and str(candidate).startswith(str(dist_root)) and candidate.is_file():
                target = candidate
            elif clean_path.startswith("/assets/"):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            else:
                target = dist_root / "index.html"

            data = target.read_bytes()
            ctype, _ = mimetypes.guess_type(str(target))
            if target.name == "index.html":
                ctype = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            if self.path.startswith("/api/") or self.path == "/health":
                self._proxy_to_backend()
            else:
                self._serve_spa_or_asset()

        def do_HEAD(self):
            if self.path.startswith("/api/") or self.path == "/health":
                self._proxy_to_backend()
            else:
                self._serve_spa_or_asset()

        def do_POST(self):
            self._proxy_to_backend()

        def do_PUT(self):
            self._proxy_to_backend()

        def do_PATCH(self):
            self._proxy_to_backend()

        def do_DELETE(self):
            self._proxy_to_backend()

        def do_OPTIONS(self):
            self._proxy_to_backend()

    return SpaAndApiProxyHandler


def main() -> None:
    if not (FRONTEND_DIST_DIR / "index.html").is_file():
        raise RuntimeError(f"Built frontend bundle missing at {FRONTEND_DIST_DIR}; run 'npm run build' first.")

    _prepare_isolated_environment()
    _ensure_self_signed_cert()

    from app.core.database import Base, SessionLocal, engine
    from app.core.security import hash_password
    from app.main import app as fastapi_app
    from app.models.entities import Role, User, utcnow
    from app.services.email_service import email_service
    import seed

    Base.metadata.create_all(bind=engine)
    seed.seed_all()

    # Confirm normal seed_all() created zero demo users, then seed ONE isolated synthetic E2E Admin fixture
    iso_db = SessionLocal()
    try:
        if iso_db.query(User).count() != 0:
            raise RuntimeError("seed.seed_all() unexpectedly created user accounts.")
        admin_role = iso_db.query(Role).filter(Role.name == "Admin").first()
        if not admin_role:
            raise RuntimeError("Admin role missing in isolated E2E DB.")
        iso_db.add(
            User(
                username="e2e_fixture_admin",
                email="e2e.fixture.admin@company.com",
                full_name="E2E Fixture Administrator",
                hashed_password=hash_password("E2eFixtureAdmin!2026"),
                role_id=admin_role.id,
                is_active=True,
                account_status="active",
                email_verified=True,
                email_verified_at=utcnow(),
            )
        )
        iso_db.commit()
    finally:
        iso_db.close()

    # Hook outbox inside this isolated harness only so Playwright tests can read verification/invite/reset links
    outbox_lock = threading.Lock()
    orig_send = email_service.outbox.send

    def _recording_send(message):
        orig_send(message)
        entry = {
            "to_email": message.to_email,
            "template_type": message.template_type,
            "subject": message.subject,
            "text_body": message.text_body,
        }
        with outbox_lock:
            with OUTBOX_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")

    email_service.outbox.send = _recording_send

    # Start Frontend SPA + /api reverse proxy on HTTPS FE_PORT
    fe_server = ThreadingHTTPServer(("127.0.0.1", FE_PORT), _make_spa_proxy_handler(API_PORT))
    fe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    fe_ctx.load_cert_chain(certfile=str(CERT_PATH), keyfile=str(KEY_PATH))
    fe_server.socket = fe_ctx.wrap_socket(fe_server.socket, server_side=True)
    fe_thread = threading.Thread(target=fe_server.serve_forever, daemon=True)
    fe_thread.start()

    config = uvicorn.Config(
        fastapi_app,
        host="127.0.0.1",
        port=API_PORT,
        ssl_keyfile=str(KEY_PATH),
        ssl_certfile=str(CERT_PATH),
        log_level="warning",
        workers=1,
    )
    server = uvicorn.Server(config)

    def _handle_sig(*_):
        server.should_exit = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        server.run()
    finally:
        fe_server.shutdown()
        fe_server.server_close()
        engine.dispose()


if __name__ == "__main__":
    main()
