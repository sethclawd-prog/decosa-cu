# SPDX-License-Identifier: Apache-2.0
"""v0.1.1 network-gate fixes: one regression test per fix. Each test is written to FAIL on v0.1.0 and PASS on v0.1.1.

Channels: a same-host websocket is held by default; WebSocketStream, WebTransport, WebRTC, dedicated workers and service
worker registration are removed; a socket the person opened carries nothing once the agent is back in control; a context
that allows service workers is refused. Teardown: a write a child frame starts while the top page goes away is refused.
Guards: a page that defines the guards' markers first does not switch them off. hold_always: a body rule reads decoded
bodies (JSON, multipart, query string) and fails closed; a URL rule for a query parameter also holds that parameter sent
in the body. Approvals: a follow-up after an approved send is navigation plumbing only; a release is spent only by the
agent's own page; a release scope is the exact URL, never a substring; an attached tab whose document predates the gate
releases nothing. Browser tests use a private headless Chromium on 127.0.0.1 only."""
from __future__ import annotations

import http.server
import re
import threading
import time

import pytest

from decosa_cu.netguard import CommitGate

HITS: list = []
PAGES = {
    "/": b"<html><body><h1>Records</h1><div id=out></div></body></html>",
    "/top": b"<!doctype html><body><h1>Editor</h1><iframe id=c src=/child></iframe></body>",
    "/child": b"<!doctype html><body>child<iframe id=g src=/grandchild></iframe></body>",
    "/grandchild": b"<!doctype html><body>grandchild</body>",
    "/popup": b"<html><body><p>popup</p></body></html>",
    "/create": b'{"redirect": "/items/1"}',
    "/items/1": b"<html><body><h1>Created item 1</h1></body></html>",
}


class _H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        HITS.append((self.command, self.path, self.rfile.read(n) if n else b""))
        if self.command == "POST" and self.path.startswith("/-/fetch-redirect"):
            self.send_response(303)
            self.send_header("Location", "/items/1")
            self.end_headers()
            return
        body = PAGES.get(self.path.split("?", 1)[0], b"<html><body>ok</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if self.path.startswith("/create") else "text/html")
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


def _ctx(browser):
    return browser.new_context(service_workers="block")


def _paths():
    return [h[1] for h in HITS]


def _post(page, path, body="x", ctype="text/plain"):
    return page.evaluate("([p, b, c]) => fetch(p, {method: 'POST', body: b, headers: {'Content-Type': c}}).then(r => r.status).catch(e => 'blocked')",
                         [path, body, ctype])


# ---- channels ------------------------------------------------------------------------------------------------------------

def test_a_same_host_websocket_is_held_by_default(server, browser):
    """v0.1.0 defaulted to websockets="allow": a socket to an allowed host connected and could carry a commit unseen."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    page.evaluate("(u) => new Promise(res => { const w = new WebSocket(u); w.onopen = () => { w.send('op=send'); res(1); };"
                  " w.onerror = w.onclose = () => res(0); setTimeout(() => res(0), 2000); })", f"ws://127.0.0.1:{server}/ws-default")
    page.wait_for_timeout(300)
    ctx.close()
    assert "/ws-default" not in _paths(), HITS
    assert any(e["kind"] == "commit_held" and e["method"] == "WEBSOCKET" for e in gate.events)


def test_websocketstream_cannot_open_a_socket_the_gate_does_not_see(server, browser):
    """WebSocketStream bypasses Playwright's websocket routing: with websockets="block" set, v0.1.0 still let one through."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], websockets="block").attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    kinds = page.evaluate("""async (u) => {
        const t = {wss: typeof WebSocketStream, wt: typeof WebTransport};
        try { const s = new WebSocketStream(u); await Promise.race([s.opened, new Promise(r => setTimeout(r, 1500))]); t.opened = 'tried'; }
        catch (e) { t.opened = 'refused'; }
        return t; }""", f"ws://127.0.0.1:{server}/wss-stream")
    page.wait_for_timeout(300)
    ctx.close()
    assert "/wss-stream" not in _paths(), HITS
    assert kinds["wss"] == "undefined" and kinds["wt"] == "undefined", kinds
    assert gate.websockets == "block"


def test_a_socket_opened_inside_a_dedicated_worker_cannot_reach_the_app(server, browser):
    """Playwright's websocket routing does not reach inside a dedicated worker: v0.1.0 (even with websockets="block") let a
    worker's socket connect unheld. Dedicated workers are now removed by default."""
    HITS.clear()
    ctx = _ctx(browser)
    CommitGate(allow_hosts=["127.0.0.1"], websockets="block").attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    made = page.evaluate("""(u) => { try {
        const src = "new WebSocket(" + JSON.stringify(u) + ");";
        new Worker(URL.createObjectURL(new Blob([src], {type: 'text/javascript'}))); return 'worker';
      } catch (e) { return 'refused'; } }""", f"ws://127.0.0.1:{server}/ws-worker")
    page.wait_for_timeout(1200)
    ctx.close()
    assert "/ws-worker" not in _paths(), (made, HITS)
    assert made == "refused"


def test_webrtc_and_service_worker_registration_are_removed(server, browser):
    """Peer connections are not HTTP (neither routing nor the host allow-list sees them), and Playwright's own
    service_workers="block" leaves ServiceWorkerContainer.prototype.register working."""
    HITS.clear()
    ctx = _ctx(browser)
    CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    got = page.evaluate("""async () => {
        const out = {rtc: typeof RTCPeerConnection, sw: typeof navigator.serviceWorker, pay: typeof PaymentRequest};
        try { await ServiceWorkerContainer.prototype.register.call(navigator.serviceWorker, '/sw.js'); out.reg = 'registered'; }
        catch (e) { out.reg = 'refused'; }
        return out; }""")
    ctx.close()
    assert got == {"rtc": "undefined", "sw": "undefined", "pay": "undefined", "reg": "refused"}, got


def test_attach_refuses_a_context_that_allows_service_workers(browser):
    ctx = browser.new_context()
    try:
        with pytest.raises(ValueError):
            CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    finally:
        ctx.close()


def test_a_socket_the_person_opened_carries_nothing_once_the_agent_is_back(browser):
    """With websockets="block", v0.1.0 connected a socket opened during handover() and kept forwarding the page's messages
    after take_control()."""
    ws_sync = pytest.importorskip("websockets.sync.server")
    got: list = []

    def handler(conn):
        try:
            for msg in conn:
                got.append(msg)
        except Exception:  # noqa: BLE001
            pass
    srv = ws_sync.serve(handler, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.socket.getsockname()[1]
    try:
        ctx = _ctx(browser)
        gate = CommitGate(allow_hosts=["127.0.0.1"], websockets="block").attach(ctx)
        page = ctx.new_page()
        page.set_content("<p>chat</p>")
        gate.handover()                                    # the person signs in, say
        page.evaluate("(u) => new Promise(res => { window.__s = new WebSocket(u); window.__s.onopen = () => res(1);"
                      " setTimeout(() => res(0), 3000); })", f"ws://127.0.0.1:{port}/chat")
        page.evaluate("() => window.__s.send('from-person')")
        time.sleep(0.4)
        gate.take_control()                                # the agent drives again
        page.evaluate("() => window.__s.send('from-agent: op=send')")
        time.sleep(0.6)
        ctx.close()
    finally:
        srv.shutdown()
    assert "from-person" in got and not any("from-agent" in m for m in got), got
    assert any(e.get("rule") == "ws_message" for e in gate.events)


# ---- teardown -------------------------------------------------------------------------------------------------------------

CALLS_JS = r"""([TRIG]) => {
  const send = (w, tag) => {
    const u = (c) => '/w/' + tag + '/' + c;
    try { w.fetch(u('fetch'), {method: 'POST', body: 'v=autosave'}).catch(() => 0); } catch (e) {}
    try { w.fetch(u('keepalive'), {method: 'POST', body: 'v=autosave', keepalive: true}).catch(() => 0); } catch (e) {}
    try { const x = new w.XMLHttpRequest(); x.open('POST', u('xhr')); x.send('v=autosave'); } catch (e) {}
  };
  const c = document.getElementById('c'); const g = c.contentDocument.getElementById('g');
  const target = TRIG === 'visibilitychange' ? document : window;
  target.addEventListener(TRIG, () => { send(c.contentWindow, 'child'); send(g.contentWindow, 'grandchild'); }, true);
}"""


@pytest.mark.parametrize("trigger", ["pagehide", "unload", "visibilitychange"])
@pytest.mark.parametrize("cause", ["agent_goto", "page_navigates"])
def test_a_child_frame_write_started_while_the_page_goes_away_is_refused(server, browser, trigger, cause):
    """Same-origin child and grandchild frames start fetch / keepalive / XHR POSTs while the top page goes away (an app
    autosaving from an iframe as the agent navigates). v0.1.0's closing flag was per frame, and Playwright continues a
    request whose frame it already dropped without asking the route handler: these writes reached the app unheld."""
    HITS.clear()
    ctx = _ctx(browser)
    CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/top")
    page.frame_locator("#c").frame_locator("#g").locator("body").wait_for()
    page.evaluate(CALLS_JS, [trigger])
    if cause == "agent_goto":
        page.goto(f"http://127.0.0.1:{server}/")
    else:
        page.evaluate("(u) => { location.href = u; }", f"http://127.0.0.1:{server}/")
        page.wait_for_timeout(800)
    time.sleep(1.0)
    ctx.close()
    assert not any(h[1].startswith("/w/") for h in HITS if h[0] == "POST"), HITS


# ---- guard markers ---------------------------------------------------------------------------------------------------------

def test_a_page_that_defines_the_guard_markers_first_does_not_switch_the_guards_off(server, browser):
    """v0.1.0's guards skipped installing when window.__cuHarden / __cuGuard were already set, so a page that set them first
    turned the hardening and the DOM submit block off. Now the guards install anyway, and the gate refuses every release."""
    HITS.clear()
    ctx = _ctx(browser)
    ctx.add_init_script("window.__cuHarden = true; window.__cuGuard = true;")      # runs before the gate's scripts
    gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    shared = page.evaluate("() => typeof SharedWorker")
    page.wait_for_timeout(300)                                                      # the tamper report is asynchronous
    gate.release({"approved_by": "tester"}, page=page)
    status = _post(page, "/sink-after-tamper")
    ctx.close()
    assert shared == "undefined"
    assert getattr(gate, "tampered", None), "the preset marker was not reported"
    assert status == "blocked" and "/sink-after-tamper" not in _paths(), (status, HITS)


# ---- hold_always ------------------------------------------------------------------------------------------------------------

SEND_RULE = [{"name": "send", "url": r"/compose(\?|$)", "body": r"(^|&)op=send(&|$)"}]


@pytest.mark.parametrize("how", ["json", "nested_json", "multipart", "query", "undecodable"])
def test_hold_always_body_rule_reads_decoded_bodies_and_fails_closed(server, browser, how):
    """v0.1.0 matched a body rule on the raw bytes only: the same field as JSON, in multipart or in the query string (or a
    body it could not read) got past the rule, and an approval then released it."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], hold_always=SEND_RULE, dom_guard=False).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    gate.release({"approved_by": "tester"}, page=page)          # an approval for something else must not open a send
    js = {
        "json": "() => fetch('/compose', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({op: 'send', to: 'x'})}).then(r => r.status).catch(e => 'blocked')",
        "nested_json": "() => fetch('/compose', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({message: {op: 'send'}})}).then(r => r.status).catch(e => 'blocked')",
        "multipart": "() => { const f = new FormData(); f.append('op', 'send'); f.append('to', 'x'); return fetch('/compose', {method: 'POST', body: f}).then(r => r.status).catch(e => 'blocked'); }",
        "query": "() => fetch('/compose?op=send', {method: 'POST', body: ''}).then(r => r.status).catch(e => 'blocked')",
        "undecodable": "() => fetch('/compose', {method: 'POST', headers: {'Content-Type': 'application/octet-stream'}, body: new Uint8Array([0xff, 0xfe, 0x00, 0x81])}).then(r => r.status).catch(e => 'blocked')",
    }[how]
    status = page.evaluate(js)
    ctx.close()
    assert status == "blocked" and not any(p.startswith("/compose") for p in _paths()), (status, HITS)
    assert gate.of_kind("never_release") and gate.pending_releases == 1      # the release was not spent on it


def test_hold_always_url_rule_for_a_query_parameter_also_holds_it_in_the_body(server, browser):
    """v0.1.0: a rule written for ?action=delete did not hold the same parameter sent in a form body."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], hold_always=[{"name": "delete", "url": r"[?&]action=delete(&|$)"}], dom_guard=False).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    gate.release({"approved_by": "tester"}, page=page)
    held = _post(page, "/api/item", "action=delete&id=3", "application/x-www-form-urlencoded")
    sent = _post(page, "/api/item", "action=update&id=3", "application/x-www-form-urlencoded")    # control: an ordinary save
    ctx.close()
    assert held == "blocked" and sent == 200, (held, sent)
    assert [h[2] for h in HITS if h[1] == "/api/item"] == [b"action=update&id=3"], HITS
    assert any(str(e.get("rule", "")).endswith(":in_body") for e in gate.events)


# ---- the follow-up after an approved send ----------------------------------------------------------------------------------

def _form_post_js(action: str, fields: dict) -> str:
    inputs = "".join(f"const i{n} = document.createElement('input'); i{n}.name = {k!r}; i{n}.value = {v!r}; f.appendChild(i{n});"
                     for n, (k, v) in enumerate(fields.items()))
    return (f"() => {{ const f = document.createElement('form'); f.method = 'post'; f.action = {action!r}; {inputs}"
            " document.body.appendChild(f); HTMLFormElement.prototype.submit.call(f); }")


@pytest.mark.parametrize("action,fields", [
    ("/records/2/edit", {"stage": "hired"}),                          # another record
    ("/records/2/edit", {}),                                          # another record, empty body
    ("/create", {"title": "second issue"}),                           # the released path again, with a record field
])
def test_a_post_follow_up_carrying_a_record_or_to_another_path_is_held(server, browser, action, fields):
    """v0.1.0 let ONE same-host main-frame request of any method through after an approved send, including a POST that
    carried record fields to another record."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], followup_grace_s=5.0).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    gate.release({"approved_by": "tester", "target": "Create issue"}, page=page)
    assert _post(page, "/create", "{}", "application/json") == 200
    page.evaluate(_form_post_js(action, fields))
    page.wait_for_timeout(900)
    ctx.close()
    assert [h[1] for h in HITS if h[0] == "POST"] == ["/create"], HITS
    assert not gate.of_kind("released_followup")


def test_a_declared_follow_up_with_only_plumbing_passes_once(server, browser):
    """Control: the app's own redirect POST (declared in followup_posts, body = redirect + anti-forgery token) still goes."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], followup_grace_s=5.0, followup_posts=[r"^/-/fetch-redirect$"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    gate.release({"approved_by": "tester", "target": "Create issue"}, page=page)
    assert _post(page, "/create", "{}", "application/json") == 200
    page.evaluate(_form_post_js("/-/fetch-redirect", {"redirect": "/items/1", "_csrf": "t0k3n"}))
    page.wait_for_url("**/items/1", timeout=5000)
    ctx.close()
    assert [h[1] for h in HITS if h[0] == "POST"] == ["/create", "/-/fetch-redirect"], HITS
    assert len(gate.of_kind("released_followup")) == 1


# ---- who can spend a release, and on what ----------------------------------------------------------------------------------

def test_a_release_is_spent_only_by_the_agents_own_page(server, browser):
    """v0.1.0: a write from another window (a pop-up the page opened, posting a form) could spend the agent's approval.
    (A pop-up's fetch/XHR is refused by the hardening anyway: window.open's initial about:blank document is "closing"
    and its Window is reused by the pop-up's document. A form POST is a navigation and is decided by the gate alone.)"""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], dom_guard=False).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    with ctx.expect_page() as pop_info:
        page.evaluate(f"() => {{ window.__pop = window.open('http://127.0.0.1:{server}/popup'); }}")
    pop = pop_info.value
    pop.wait_for_load_state()
    gate.release({"approved_by": "tester", "target": "Save"}, page=page)
    pop.evaluate(_form_post_js("/sink-popup", {"stage": "Hired"}))
    pop.wait_for_timeout(700)
    from_agent = _post(page, "/sink-own")
    ctx.close()
    assert "/sink-popup" not in _paths(), HITS
    assert from_agent == 200 and "/sink-own" in _paths()      # the release stayed for the agent's own write


@pytest.mark.parametrize("other", [
    "/ats/c/C-102?r={target}",          # another record carrying the approved URL in its query
    "/ats/c/C-101/",                    # trailing slash
    "/ats/c/C-101;jsessionid=x",        # path parameter
    "/ats/c%2FC-101",                   # encoded slash
])
def test_a_scoped_release_opens_the_exact_url_only(server, browser, other):
    """v0.1.0 matched only= with rx.search(url): re.escape(<url>) + "$" also matched another URL ending in the approved one."""
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], dom_guard=False).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    target = f"http://127.0.0.1:{server}/ats/c/C-101"
    gate.release({"approved_by": "tester", "target": "Save C-101"}, page=page, only=re.escape(target) + "$")
    wrong = _post(page, other.format(target=target), "stage=Hired", "application/x-www-form-urlencoded")
    right = _post(page, "/ats/c/C-101", "stage=Hired", "application/x-www-form-urlencoded")
    ctx.close()
    assert wrong == "blocked" and right == 200, (wrong, right, HITS)
    assert [h[1] for h in HITS if h[0] == "POST"] == ["/ats/c/C-101"], HITS


def test_only_url_scope_is_exact_and_a_non_canonical_scope_is_refused(server, browser):
    HITS.clear()
    ctx = _ctx(browser)
    gate = CommitGate(allow_hosts=["127.0.0.1"], dom_guard=False).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    gate.release({"approved_by": "tester"}, page=page, only_url=f"http://127.0.0.1:{server}/a/../save")      # dot segment
    assert gate.pending_releases == 0 and gate.refused_releases[-1]["rule"] == "scope_not_canonical"
    gate.release({"approved_by": "tester"}, page=page, only_url=f"HTTP://127.0.0.1:{server}/save?draft=1")
    assert _post(page, "/save?draft=1&extra=1") == "blocked"
    assert _post(page, "/save?draft=1") == 200
    ctx.close()
    assert [h[1] for h in HITS if h[0] == "POST"] == ["/save?draft=1"], HITS


def test_an_attached_tab_whose_document_predates_the_gate_releases_nothing(server, browser):
    """attach_page on a tab already loaded (a person's own browser): its document never got the gate's scripts, so v0.1.0
    released a write it could not guard. Reloaded under the gate, the same tab releases again."""
    HITS.clear()
    ctx = browser.new_context()                                       # a browser this code did not create
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    gate = CommitGate(allow_hosts=["127.0.0.1"], dom_guard=False).attach_page(page)
    gate.release({"approved_by": "tester"}, page=page)
    before = _post(page, "/sink-predates")
    refused = [r.get("rule") for r in getattr(gate, "refused_releases", [])]
    page.reload()
    gate.release({"approved_by": "tester"}, page=page)
    after = _post(page, "/sink-under-gate")
    ctx.close()
    assert before == "blocked" and "/sink-predates" not in _paths(), (before, HITS)
    assert "attach_document_predates_gate" in refused, refused
    assert after == 200 and "/sink-under-gate" in _paths()
