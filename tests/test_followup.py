"""The commit gate and an app's own follow-up after an APPROVED send (Gitea: a fetch POST, then a hidden form posted to
/-/fetch-redirect). The follow-up goes through once, inside the grace window; a new write is still held."""
from __future__ import annotations

import http.server
import threading
import time

import pytest

from decosa_cu.netguard import CommitGate

PAGE = """<html><body><h1>New issue</h1>
<button id="go" onclick="
  fetch('/create', {method: 'POST', body: '{}'}).then(r => r.json()).then(j => {
    const f = document.createElement('form'); f.method = 'post'; f.action = '/-/fetch-redirect';
    const i = document.createElement('input'); i.name = 'redirect'; i.value = j.redirect; f.appendChild(i);
    document.body.appendChild(f); f.submit(); });">Create issue</button>
<button id="pay" onclick="fetch('/pay', {method: 'POST', body: '{}'})">Pay</button>
</body></html>"""


class _H(http.server.BaseHTTPRequestHandler):
    posts: list = []
    delay = 0.0

    def do_GET(self):  # noqa: N802
        body = (PAGE if self.path == "/" else "<html><body><h1>Created item 1</h1></body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        _H.posts.append(self.path)
        if self.path == "/create":
            time.sleep(_H.delay)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"redirect": "/items/1"}')
        elif self.path == "/-/fetch-redirect":
            self.send_response(303)
            self.send_header("Location", "/items/1")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}/"
    s.shutdown()


@pytest.fixture(scope="module")
def browser():
    pw_mod = pytest.importorskip("playwright.sync_api")
    with pw_mod.sync_playwright() as pw:
        try:
            b = pw.chromium.launch(headless=True, args=["--disable-gpu", "--disable-dev-shm-usage"])
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"chromium not installed ({type(e).__name__})")
        yield b
        b.close()


GITEA_FOLLOWUP = [r"^/-/fetch-redirect$"]     # the app's follow-up POST path, declared (v0.1.1)


def _run(server, browser, *, release: bool, grace: float = 5.0, delay: float = 0.0):
    _H.posts.clear()
    _H.delay = delay
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"], followup_grace_s=grace,
                      followup_posts=GITEA_FOLLOWUP).attach(ctx)                          # mode "writes", DOM guard on
    page = ctx.new_page()
    page.goto(server)
    if release:
        gate.release({"approved_by": "tester", "target": "Create issue"}, page=page)
    page.click("#go")
    page.wait_for_timeout(1500 + int(delay * 1000))
    return ctx, gate, page


def test_approved_send_and_its_follow_up_redirect_go_through(server, browser):
    ctx, gate, page = _run(server, browser, release=True)
    assert _H.posts == ["/create", "/-/fetch-redirect"] and page.url.endswith("/items/1")
    kinds = [e["kind"] for e in gate.events]
    assert "released" in kinds and "released_followup" in kinds
    assert gate.released[0]["used_by"].startswith("POST") and gate.released[0]["followup"].startswith("POST")
    # a new write after the follow-up needs a new approval
    page.goto(server)
    page.click("#pay")
    page.wait_for_timeout(500)
    assert _H.posts == ["/create", "/-/fetch-redirect"] and gate.of_kind("commit_held")
    ctx.close()


def test_without_approval_nothing_leaves(server, browser):
    ctx, gate, page = _run(server, browser, release=False)
    assert _H.posts == [] and not page.url.endswith("/items/1") and gate.of_kind("commit_held")
    ctx.close()


def test_follow_up_after_the_grace_window_is_held(server, browser):
    ctx, gate, page = _run(server, browser, release=True, grace=0.3, delay=0.8)
    assert _H.posts == ["/create"] and not page.url.endswith("/items/1")
    ctx.close()


def test_follow_up_to_an_action_path_is_held():
    from decosa_cu import netguard as NG
    assert NG.ACTION_PATH.search("/checkout/pay") and NG.ACTION_PATH.search("/orders/1/confirm")
    assert not NG.ACTION_PATH.search("/-/fetch-redirect") and not NG.ACTION_PATH.search("/alex/website/issues/3")


def test_revoke_ends_the_follow_up_allowance(server, browser):
    """The engine revokes before its next action: a follow-up that arrives after that is a new write and is held."""
    _H.posts.clear()
    _H.delay = 0.8
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"], followup_grace_s=5.0).attach(ctx)
    page = ctx.new_page()
    page.goto(server)
    gate.release({"approved_by": "tester", "target": "Create issue"}, page=page)
    page.click("#go")
    page.wait_for_timeout(300)          # /create is out, its reply is still coming
    gate.revoke(page)                   # the next action begins
    page.wait_for_timeout(1500)
    assert _H.posts == ["/create"] and not page.url.endswith("/items/1")
    ctx.close()


def test_a_scoped_release_has_no_follow_up(server, browser):
    """release(only=...) opens exactly the matching request (ehr-drafts' draft save): no follow-up rides on it."""
    _H.posts.clear()
    _H.delay = 0.0
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"], followup_grace_s=5.0).attach(ctx)
    page = ctx.new_page()
    page.goto(server)
    gate.release({"approved_by": "tester", "target": "Create issue"}, page=page, only=r"/create$")
    page.click("#go")
    page.wait_for_timeout(1500)
    assert _H.posts == ["/create"] and not page.url.endswith("/items/1")
    ctx.close()
