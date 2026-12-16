# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt.
"""R1b: an approval is bound to the requests it was shown (approve the request, not the click).

With a CommitGate and an approve hook, the engine acts with the gate paused, collects the requests the action sent, shows
the hook exactly those (method, URL, body size and sha256), and lets only those continue. Before this, an approval
released "the next write" for 15 s, so any write in that window (a page script's, a second request) could use it."""
from __future__ import annotations

import http.server
import threading

import pytest

from decosa_cu import agent as AG
from decosa_cu import flow as FL
from decosa_cu import observe as O
from decosa_cu.netguard import CommitGate


@pytest.fixture(autouse=True)
def _no_detector_service(monkeypatch):
    from decosa_cu import commit as CM
    monkeypatch.setenv("DECOSA_COMMIT_DETECTOR", "0")
    monkeypatch.setattr(CM, "_default", None)


HITS: list = []
PAGES = {
    "/": b"""<html><body><h1>Claim</h1>
<form id=f method=post action=/claims><label>Name <input id=n name=n value="Ann Lee"></label><button type=submit>Send claim</button></form>
<button id=pay onclick="fetch('/pay', {method: 'POST', body: 'amount=10'}).then(() => document.getElementById('out').textContent='paid')">Pay now</button>
<button id=late onclick="fetch('/pay', {method: 'POST', body: 'amount=10'}); setTimeout(() => fetch('/b-late', {method: 'POST', body: 'b'}), 2500)">Pay later</button>
<button id=local onclick="document.getElementById('out').textContent='checked'">Submit</button>
<div id=out></div></body></html>""",
    "/menu": b"""<html><body style="height:700px">
<div id="side">Labels: <span id="labels">none</span></div>
<div style="position:relative"><button id="t" onclick="document.getElementById('m').style.display='block'">Labels</button>
<div id="m" class="menu" style="position:absolute;top:20px;left:0;width:160px;display:none;background:#eee">
 <div class="item" onclick="this.classList.toggle('checked')">bug</div><div class="item" onclick="this.classList.toggle('checked')">docs</div>
 <div class="item" onclick="this.classList.toggle('checked')">question</div><div class="item" onclick="this.classList.toggle('checked')">help</div>
</div></div>
<script>document.addEventListener('mousedown', (e) => { const m = document.getElementById('m');
  if (m.style.display === 'block' && !m.contains(e.target) && e.target.id !== 't') {
    m.style.display = 'none';
    const v = [...m.querySelectorAll('.checked')].map((x) => x.innerText).join(',') || 'none';
    fetch('/labels', {method: 'POST', body: v}).then(() => { document.getElementById('labels').innerText = v; }); } });</script>
</body></html>""",
}


class _H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        HITS.append((self.command, self.path, self.rfile.read(n) if n else b""))
        body = PAGES.get(self.path, b"<html><body>ok</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = _any

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()


@pytest.fixture(scope="module")
def browser():
    pw_mod = pytest.importorskip("playwright.sync_api")
    with pw_mod.sync_playwright() as pw:
        try:
            b = pw.chromium.launch(headless=True, args=["--disable-gpu", "--disable-dev-shm-usage", "--use-mock-keychain", "--password-store=basic"])
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"chromium not installed ({type(e).__name__})")
        yield b
        b.close()


def _writes():
    return [(m, p) for m, p, _ in HITS if m != "GET"]


def _chat(answers):
    it = iter(answers)
    return lambda messages, max_tokens: AG.ChatOut(next(it), 5, 10, 5, 0.0)


def _row(page, role, name):
    return next(e["i"] for e in O.observe(page, shot=False)["elements"] if e["role"] == role and e["name"] == name)


def _open(browser, server, path="/"):
    HITS.clear()
    ctx = browser.new_context(service_workers="block", viewport={"width": 800, "height": 600})
    gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}{path}")
    return ctx, gate, page


def _click_run(page, gate, name, approve, role="button"):
    i = _row(page, role, name)
    return AG.run(page, "Pay the claim.", _chat([f'{{"action": "click", "element": {i}}}', '{"action": "done"}']),
                  cfg=AG.Config(mode="table"), hooks=AG.Hooks(approve=approve, gate=gate))


def test_the_approval_shows_the_exact_request_and_releases_it_once(server, browser):
    ctx, gate, page = _open(browser, server)
    seen = []
    r = _click_run(page, gate, "Pay now", lambda d, t: seen.append(t["requests"]) or True)
    page.wait_for_timeout(300)
    assert len(seen) == 1 and [(q["method"], q["path"]) for q in seen[0]] == [("POST", "/pay")]
    q = seen[0][0]
    assert q["url"].endswith("/pay") and q["body_bytes"] == len(b"amount=10") and len(q["body_sha256"]) == 64
    assert _writes() == [("POST", "/pay")] and page.inner_text("#out") == "paid"
    assert r.approvals == 1 and gate.released[0]["request"].startswith("POST http://127.0.0.1") and gate.pending_releases == 0
    ctx.close()


def test_an_approval_for_request_a_cannot_release_request_b(server, browser):
    """The person is shown A. While they decide, the page fires B at another endpoint: B is refused, A goes, once."""
    ctx, gate, page = _open(browser, server)

    def approve(d, t):
        assert [q["path"] for q in t["requests"]] == ["/pay"]
        page.evaluate("() => { fetch('/b-sneak', {method: 'POST', body: 'b'}).catch(() => {}); }")
        page.wait_for_timeout(300)
        return True
    r = _click_run(page, gate, "Pay now", approve)
    page.wait_for_timeout(300)
    assert _writes() == [("POST", "/pay")] and r.approvals == 1
    assert any(e["kind"] == "commit_held" and e["path"] == "/b-sneak" for e in gate.events)
    assert [e.get("request", "").split("/")[-1] for e in gate.released] == ["pay"]
    ctx.close()


def test_a_write_after_the_approved_one_is_held(server, browser):
    """A timer fires B 2.5 s after the approved click: the approval was spent on A, so B is held."""
    ctx, gate, page = _open(browser, server)
    r = _click_run(page, gate, "Pay later", lambda d, t: True)
    page.wait_for_timeout(3000)
    assert _writes() == [("POST", "/pay")] and r.approvals == 1
    assert any(e["kind"] == "commit_held" and e["path"] == "/b-late" for e in gate.events)
    ctx.close()


def test_a_refused_approval_sends_nothing(server, browser):
    ctx, gate, page = _open(browser, server)
    r = _click_run(page, gate, "Pay now", lambda d, t: False)
    page.wait_for_timeout(300)
    assert r.outcome == "escalated" and _writes() == [] and r.approvals == 0
    assert any(e["kind"] == "commit_held" and e["path"] == "/pay" for e in gate.events) and not gate.paused
    ctx.close()


def test_a_form_submit_is_approved_as_its_post(server, browser):
    ctx, gate, page = _open(browser, server)
    seen = []
    r = _click_run(page, gate, "Send claim", lambda d, t: seen.extend(t["requests"]) or True)
    page.wait_for_timeout(300)
    assert [(q["method"], q["path"], q["navigation"]) for q in seen] == [("POST", "/claims", True)]
    assert [(m, p, b) for m, p, b in HITS if m == "POST"] == [("POST", "/claims", b"n=Ann+Lee")] and r.approvals == 1
    ctx.close()


def test_a_refused_form_submit_leaves_the_filled_page(server, browser):
    ctx, gate, page = _open(browser, server)
    r = _click_run(page, gate, "Send claim", lambda d, t: False)
    page.wait_for_timeout(300)
    assert r.outcome == "escalated" and _writes() == [] and page.url.endswith(":%d/" % server)
    assert page.input_value("#n") == "Ann Lee"
    ctx.close()


def test_no_hook_escalates_before_the_click(server, browser):
    """approve=None: nothing could approve, so the engine does not click at all (as before)."""
    ctx, gate, page = _open(browser, server)
    r = _click_run(page, gate, "Pay now", None)
    assert r.outcome == "escalated" and _writes() == [] and not gate.of_kind("commit_paused")
    ctx.close()


def test_a_commit_click_that_sends_nothing_asks_nothing(server, browser):
    ctx, gate, page = _open(browser, server)
    asked = []
    r = _click_run(page, gate, "Submit", lambda d, t: asked.append(t) or True)
    assert asked == [] and r.approvals == 0 and page.inner_text("#out") == "checked"
    assert any(g["rule"] == "commit_sent_nothing" for g in r.guards) and gate.released == []
    ctx.close()


def test_flow_replay_binds_the_approval_too(server, browser):
    for approve, want in ((lambda d, t: [q["path"] for q in t["requests"]] == ["/pay"], [("POST", "/pay")]), (lambda d, t: False, [])):
        ctx, gate, page = _open(browser, server)
        flow = {"version": 1, "stable": True, "params": [], "task_template": "Pay the claim.", "compiled_from_runs": 2,
                "steps": [{"action": "click", "target": {"role": "button", "name": "Pay now"}, "value": "", "commit": True, "expect_change": True}]}
        flow["flow_sha256"] = FL.flow_digest(flow)
        out = FL.replay(page, flow, {}, chat=None, hooks=AG.Hooks(approve=approve, gate=gate))
        page.wait_for_timeout(300)
        assert _writes() == want
        assert (out.get("approvals") == 1) if want else (out["outcome"] == "escalated")
        ctx.close()


def test_closing_a_save_on_close_menu_is_approved_as_its_request(server, browser):
    ctx, gate, page = _open(browser, server, "/menu")
    t = _row(page, "button", "Labels")
    page.click("#t")
    bug = _row(page, "clickable", "bug")
    page.evaluate("() => document.getElementById('m').style.display='none'")
    seen = []
    r = AG.run(page, 'Add the label "bug".', _chat([f'{{"action": "click", "element": {t}}}', f'{{"action": "click", "element": {bug}}}',
                                                  '{"action": "done"}']),
               cfg=AG.Config(mode="table", popup_close=True), hooks=AG.Hooks(approve=lambda d, tg: seen.extend(tg["requests"]) or True, gate=gate))
    page.wait_for_timeout(300)
    assert [q["path"] for q in seen] == ["/labels"] and [(m, p, b) for m, p, b in HITS if m == "POST"] == [("POST", "/labels", b"bug")]
    assert r.approvals == 1 and page.inner_text("#labels") == "bug"
    ctx.close()


def test_a_read_only_gate_never_releases_even_with_an_approval(server, browser):
    HITS.clear()
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"], readonly=True).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    r = _click_run(page, gate, "Pay now", lambda d, t: True)
    page.wait_for_timeout(300)
    assert _writes() == [] and r.approvals == 0 and not gate.of_kind("commit_paused")
    assert gate.resolve({"approved_by": "test"}, [1]) == {"released": 0, "refused": 0} and gate.refused_releases
    ctx.close()
