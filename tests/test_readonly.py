"""Read-only runs (the paperwork fetcher, the evidence runner): the gate releases nothing, only listed read-shaped POSTs
pass, the person can sign in and hand back, and the agent refuses anything that changes a setting."""
from __future__ import annotations

import http.server
import threading

import pytest

from decosa_cu import agent as AG
from decosa_cu.netguard import CommitGate

PAGE = """<html><body><h1>Security settings</h1>
<nav><a href="/password">Password policy</a> <a href="/logs">Audit log</a></nav>
<form id="f" method="post" action="/save">
<label><input type="checkbox" id="mfa" name="mfa" checked> Require 2-step verification</label>
<label for="len">Minimum length</label><input id="len" name="len" value="12">
<label for="q">Search settings</label><input id="q" name="q">
<button type="submit">Save changes</button></form>
<button id="rd" onclick="fetch('/api/query', {method: 'POST', body: '{}'}).then(r => r.text()).then(t => document.getElementById('o').innerText = t)">Refresh</button>
<button id="wr" onclick="fetch('/api/policy', {method: 'POST', body: '{}'})">Apply</button>
<div id="o"></div>
</body></html>"""


class _H(http.server.BaseHTTPRequestHandler):
    posts: list = []

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE.encode())

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        _H.posts.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"query ok")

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


def test_readonly_gate_config_rules():
    with pytest.raises(ValueError):
        CommitGate(readonly=True, allow_writes=[r"/save"])
    with pytest.raises(ValueError):
        CommitGate(read_posts=[r"/api/query"])


def test_readonly_gate_refuses_release_and_passes_only_read_posts(server, browser):
    _H.posts.clear()
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"], readonly=True, read_posts=[r"/api/query$"]).attach(ctx)
    page = ctx.new_page()
    page.goto(server)
    page.click("#rd")
    page.wait_for_timeout(400)
    assert _H.posts == ["/api/query"] and page.inner_text("#o") == "query ok"
    assert any(e["kind"] == "read_post" for e in gate.events)
    gate.release({"approved_by": "someone"})          # refused: a read-only gate opens for no one
    page.click("#wr")
    page.evaluate("() => document.getElementById('f').submit()")
    page.wait_for_timeout(500)
    assert _H.posts == ["/api/query"]
    assert gate.refused_releases and any(e["kind"] == "release_refused" for e in gate.events)
    assert any(e["kind"] == "commit_held" and e["path"] == "/api/policy" for e in gate.events)
    ctx.close()


def test_person_signs_in_then_hands_back(server, browser):
    _H.posts.clear()
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"], readonly=True, dom_guard=False).attach(ctx)
    page = ctx.new_page()
    page.goto(server)
    gate.handover()                                   # the person's own actions (a sign-in POST) are theirs
    page.click("#wr")
    page.wait_for_timeout(300)
    assert _H.posts == ["/api/policy"]
    gate.take_control()                               # the agent drives again: writes are held
    page.click("#wr")
    page.wait_for_timeout(300)
    assert _H.posts == ["/api/policy"]
    ctx.close()


def _chat(answers):
    it = iter(answers)
    return lambda m, k: AG.ChatOut(next(it), 5, 10, 5, 0.0)


def test_agent_read_only_refuses_setting_changes_and_allows_search(server, browser):
    from decosa_cu import observe as O
    ctx = browser.new_context(service_workers="block")
    CommitGate(allow_hosts=["127.0.0.1"], readonly=True).attach(ctx)
    page = ctx.new_page()
    page.goto(server)
    obs = O.observe(page, shot=False)
    row = {e["name"]: e["i"] for e in obs["elements"]}
    mfa = next(e["i"] for e in obs["elements"] if e["role"] == "checkbox")
    answers = [
        f'{{"action": "click", "element": {mfa}}}',                                   # a toggle: refused
        f'{{"action": "type", "element": {row["Minimum length"]}, "value": "8"}}',    # a setting: refused
        f'{{"action": "click", "element": {row["Save changes"]}}}',                   # a commit: refused, not escalated
        f'{{"action": "type", "element": {row["Search settings"]}, "value": "password"}}',   # search: allowed (sourced)
        '{"action": "done"}',
    ]
    r = AG.run(page, 'Find the "password" policy screen.', _chat(answers), cfg=AG.Config(mode="table", read_only=True))
    rules = [g["rule"] for g in r.guards]
    assert rules.count("read_only") == 3 and "needs_approval" not in rules
    assert page.is_checked("#mfa") and page.input_value("#len") == "12" and page.input_value("#q") == "password"
    assert r.outcome == "done"
    ctx.close()


def test_read_only_refusal_rules_without_a_browser():
    cfg = AG.Config(read_only=True)
    obs = {"elements": [], "focused": None}
    assert AG.read_only_refusal(None, {"action": "select", "value": "x"}, {"role": "combobox"}, obs, cfg)
    assert AG.read_only_refusal(None, {"action": "drag"}, None, obs, cfg)
    assert AG.read_only_refusal(None, {"action": "click"}, {"role": "switch", "name": "MFA"}, obs, cfg)
    assert AG.read_only_refusal(None, {"action": "click"}, {"role": "button", "name": "Delete user"}, obs, cfg)
    assert AG.read_only_refusal(None, {"action": "click"}, {"role": "link", "name": "Security"}, obs, cfg) is None
    assert AG.read_only_refusal(None, {"action": "click"}, {"role": "tab", "name": "Password"}, obs, cfg) is None
    assert AG.read_only_refusal(None, {"action": "type", "value": "mfa"}, {"role": "textbox", "name": "Filter users"}, obs, cfg) is None
    assert AG.read_only_refusal(None, {"action": "type", "value": "mfa"}, {"role": "textbox", "name": "Display name"}, obs, cfg)


def test_read_only_links_are_navigation_unless_their_address_is_an_action(server, browser):
    """Found on the held-out console: the word list read the menu link 'Single sign-on' as a signature."""
    ctx = browser.new_context(service_workers="block")
    page = ctx.new_page()
    page.set_content('<nav><a id=a href="/security/sso">Single sign-on</a> <a id=b href="/user/logout">Sign out</a></nav>')
    from decosa_cu import observe as O
    obs = O.observe(page, shot=False)
    by = {e["name"]: e for e in obs["elements"]}
    cfg = AG.Config(read_only=True)
    assert AG.read_only_refusal(page, {"action": "click"}, by["Single sign-on"], obs, cfg) is None
    assert AG.read_only_refusal(page, {"action": "click"}, by["Sign out"], obs, cfg)
    ctx.close()
