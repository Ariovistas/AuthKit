"""Re-creates the README screenshots from a running demo (scripts/demo.sh, left running).

Uses Qt WebEngine (Chromium) so no browser download is needed:
    python -m venv .venv && .venv/bin/pip install PyQt6 PyQt6-WebEngine
    QTWEBENGINE_CHROMIUM_FLAGS="--no-sandbox --disable-gpu" xvfb-run -a .venv/bin/python scripts/screenshots.py
Signs in with the published demo accounts only; the authenticator codes come from the demo seeds.
"""
import base64
import hashlib
import hmac
import struct
import sys
import time
import urllib.parse
from pathlib import Path

from PyQt6.QtCore import QTimer, QUrl
from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import QApplication

ISSUER = "http://localhost:9000"
RP = "http://127.0.0.1:8081"
OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
SEEDS = {"ada": "DEMOADAAUTHKITTOTPSEED2345672345", "max": "DEMOMAXAUTHKITTOTPSEED2345672345"}
PASSWORDS = {
    "alice": "tangerine kite under the bridge",
    "bob": "copper meadow walks at noon",
    "ada": "lantern harbor seven quiet owls",
    "max": "silver compass reads the old map",
}


def totp(seed: str) -> str:
    key = base64.b32decode(seed)
    counter = struct.pack(">Q", int(time.time()) // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def fill_and_submit(fields: dict, button: str = "button[type=submit], input[type=submit]") -> str:
    sets = "".join(
        f"document.querySelector('[name=\"{name}\"]').value = {value!r};" for name, value in fields.items())
    return sets + f"document.querySelector('{button}').click();"


def partner_authorize_url() -> str:
    verifier = "screenshot-verifier-" + "x" * 30
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "response_type": "code", "client_id": "partner-dashboard",
        "redirect_uri": "http://127.0.0.1:8083/callback", "scope": "openid profile notes.read",
        "state": "screenshot", "code_challenge": challenge, "code_challenge_method": "S256"})
    return f"{ISSUER}/oauth2/authorize?{query}"


def sign_in(login: str):
    steps = [("load", f"{ISSUER}/login"), ("js", fill_and_submit({"username": login, "password": PASSWORDS[login]}))]
    if login in SEEDS:
        steps.append(("js", lambda: fill_and_submit({"code": totp(SEEDS[login])})))
    return steps


# Each session is a separate browser profile (its own cookies).
SESSIONS = [
    ("anonymous", [("load", f"{ISSUER}/login"), ("shot", "01-sign-in", 1280, 760)]),
    ("alice", [
        ("load", f"{RP}/oauth2/authorization/authkit"),
        ("js", fill_and_submit({"username": "alice", "password": PASSWORDS["alice"]})),
        ("shot", "02-demo-app-signed-in", 1280, 820),
        ("load", f"{RP}/notes"), ("shot", "03-demo-app-calls-api", 1280, 640),
        ("load", f"{ISSUER}/account"), ("shot", "04-account-apps-and-sessions", 1280, 900),
    ]),
    ("bob", [
        ("load", f"{ISSUER}/login"),
        ("js", fill_and_submit({"username": "bob", "password": PASSWORDS["bob"]})),
        ("load", partner_authorize_url()), ("shot", "05-consent", 1280, 760),
    ]),
    ("ada", [
        ("load", f"{ISSUER}/login"),
        ("js", fill_and_submit({"username": "ada", "password": PASSWORDS["ada"]})),
        ("shot", "06-second-factor", 1280, 700),
        ("js", lambda: fill_and_submit({"code": totp(SEEDS["ada"])})),
        ("load", f"{ISSUER}/admin"), ("shot", "07-console-overview", 1360, 1100),
        ("load", f"{ISSUER}/admin/accounts"), ("shot", "08-console-accounts", 1360, 1000),
        ("load", f"{ISSUER}/admin/apps"), ("shot", "09-console-apps", 1360, 900),
        ("load", f"{ISSUER}/admin/keys"), ("shot", "10-console-signing-keys", 1360, 800),
        ("load", f"{ISSUER}/admin/approvals"), ("shot", "11-console-approvals", 1360, 800),
        ("load", f"{ISSUER}/admin/audit"), ("shot", "12-console-audit", 1360, 1100),
        ("load", f"{ISSUER}/account/security"), ("shot", "13-account-security", 1280, 900),
    ]),
]


class Runner:
    def __init__(self, app):
        self.app = app
        self.view = None
        self.queue = []
        self.session_index = -1
        self.failures = []

    def next_session(self):
        self.session_index += 1
        if self.session_index >= len(SESSIONS):
            self.app.quit()
            return
        name, steps = SESSIONS[self.session_index]
        profile = QWebEngineProfile(self.app)  # off the record, fresh cookies
        self.page = QWebEnginePage(profile, self.app)
        if self.view is not None:
            self.view.close()
        self.view = QWebEngineView()
        self.view.setPage(self.page)
        self.view.resize(1280, 800)
        self.view.show()
        self.page.loadFinished.connect(self.on_loaded)
        self.queue = list(steps)
        self.waiting = False
        self.step()

    def step(self):
        if not self.queue:
            self.next_session()
            return
        kind, *args = self.queue.pop(0)
        if kind == "load":
            self.waiting = True
            self.page.load(QUrl(args[0]))
        elif kind == "js":
            code = args[0]() if callable(args[0]) else args[0]
            self.waiting = True
            self.page.runJavaScript(code)
        elif kind == "shot":
            name, width, height = args
            self.view.resize(width, height)
            QTimer.singleShot(900, lambda: self.capture(name))

    def on_loaded(self, ok):
        if self.waiting:
            self.waiting = False
            QTimer.singleShot(400, self.step)

    def capture(self, name):
        path = OUT / f"{name}.png"
        self.view.grab().save(str(path))
        print("saved", path.relative_to(OUT.parent.parent), "at", self.page.url().toString())
        self.step()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication(sys.argv)
    runner = Runner(app)
    QTimer.singleShot(0, runner.next_session)
    QTimer.singleShot(180_000, app.quit)  # safety net
    app.exec()


if __name__ == "__main__":
    main()
