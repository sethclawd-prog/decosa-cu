# SPDX-License-Identifier: Apache-2.0
"""The remote CDP transport (decosa_cu/remote.py): the unchanged engine drives a tab it doesn't own, through a one-tab
relay with the extension's method allow-list. No model: a scripted chat picks rows from the element table."""
from __future__ import annotations

import http.server
import json
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

from decosa_cu import agent as AG
from decosa_cu import policy as PL
from decosa_cu import remote as R

FORM = """<!doctype html><html><head><title>Claim</title></head><body><h1>Claim</h1>
<form method="post" action="/submit"><label for="n">Full name</label><input id="n" name="n">
<label for="c">City</label><select id="c" name="c"><option></option><option>Lisbon</option><option>Porto</option></select>
<button type="submit">Submit claim</button></form>
<iframe id="x" src="http://localhost:{port}/inner" width="300" height="80"></iframe></body></html>"""
INNER = "<!doctype html><html><body><button id='b' onclick=\"this.textContent='pressed'\">Inner button</button></body></html>"


class _H(http.server.BaseHTTPRequestHandler):
    writes: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = (INNER if self.path.startswith("/inner") else FORM.format(port=self.server.server_address[1])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=s3cr3t-cookie; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        _H.writes.append(self.rfile.read(n).decode())
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"sent")


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture(scope="module")
def pw():
    mod = pytest.importorskip("playwright.sync_api")
    with mod.sync_playwright() as p:
        yield p


@pytest.fixture()
def chromium(pw):
    """A real headless Chromium with its DevTools websocket: the stand-in for the extension's chrome.debugger session."""
    exe = pw.chromium.executable_path
    if not Path(exe).exists():
        pytest.skip("no Playwright Chromium")
    d = tempfile.mkdtemp(prefix="cu-remote-")
    # --use-mock-keychain / --password-store=basic: never touch the OS keychain (a bare launch on macOS asks for
    # "Chromium Safe Storage"); a throwaway --user-data-dir
    proc = subprocess.Popen([exe, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={d}", "--no-first-run",
                             "--use-mock-keychain", "--password-store=basic",
                             "--site-per-process", "--disable-gpu", "--disable-dev-shm-usage", "about:blank"],
                            stderr=subprocess.PIPE, text=True)
    ws = None
    t_end = time.time() + 20
    while time.time() < t_end:
        line = proc.stderr.readline()
        m = re.search(r"(ws://\S+)", line or "")
        if m:
            ws = m.group(1)
            break
    if not ws:
        proc.kill()
        pytest.skip("Chromium did not start")
    threading.Thread(target=lambda: [None for _ in proc.stderr], daemon=True).start()   # keep draining: a full pipe blocks Chromium
    yield ws
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(d, ignore_errors=True)


def scripted_chat(plan):
    """A ChatFn that answers from the element table: plan = [(action, row name, value)], then done."""
    it = iter(plan)

    def chat(messages, max_tokens):
        content = messages[-1]["content"]
        text = content if isinstance(content, str) else "\n".join(p.get("text", "") for p in content if p.get("type") == "text")
        try:
            action, name, value = next(it)
        except StopIteration:
            return AG.ChatOut('{"action": "done", "reason": "finished"}')
        m = re.search(r"^\[(\d+)\][^\n]*" + re.escape(name), text, re.M)
        row = int(m.group(1)) if m else None
        return AG.ChatOut(json.dumps({"action": action, "element": row, "value": value, "commit": False, "reason": "scripted"}))
    return chat


# ---- the allow-list -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("method", ["Network.getCookies", "Network.getAllCookies", "Storage.getCookies", "Fetch.enable", "Fetch.continueRequest",
                                    "Target.createTarget", "Target.attachToTarget", "Browser.close", "DOM.setFileInputFiles",
                                    "Network.getResponseBody", "Network.setExtraHTTPHeaders", "IndexedDB.requestData", "Page.close"])
def test_denied_methods(method):
    ok, why = R.method_allowed(method)
    assert not ok and "Decosa" in why


@pytest.mark.parametrize("method", ["Runtime.evaluate", "Runtime.callFunctionOn", "Input.dispatchMouseEvent", "Input.insertText",
                                    "Page.captureScreenshot", "Page.navigate", "DOM.describeNode", "Target.setAutoAttach", "Network.enable"])
def test_allowed_methods(method):
    assert R.method_allowed(method)[0]


def test_scrub_event_keeps_session_secrets_in_the_browser():
    ev = R.scrub_event("Network.requestWillBeSent", {"request": {"url": "https://x/", "headers": {"Cookie": "session=abc", "Accept": "*/*"}}})
    assert ev["request"]["headers"]["Cookie"] == R.REDACTED and ev["request"]["headers"]["Accept"] == "*/*"
    ev = R.scrub_event("Network.responseReceived", {"response": {"headers": {"set-cookie": "a=b"}, "requestHeaders": {"Authorization": "Bearer k"}}})
    assert ev["response"]["headers"]["set-cookie"] == R.REDACTED and ev["response"]["requestHeaders"]["Authorization"] == R.REDACTED
    assert R.scrub_event("Network.requestWillBeSentExtraInfo", {"headers": {"cookie": "x"}}) is None


def test_python_and_extension_tables_agree():
    """clients/decosa-extension/lib/policy.js enforces the same table in the browser."""
    js = Path(__file__).resolve().parents[1] / "clients/decosa-extension/lib/policy.js"
    node = shutil.which("node")
    if not js.exists() or not node:
        pytest.skip("extension or node not present")
    out = subprocess.run([node, "--input-type=module", "-e",
                          f"import * as P from '{js.as_uri()}'; console.log(JSON.stringify({{d: P.ALLOWED_DOMAINS, m: P.DENIED_METHODS, "
                          f"t: P.ALLOWED_TARGET, r: P.REDACT_HEADERS, x: P.DROP_EVENTS}}))"], capture_output=True, text=True, timeout=30)
    t = json.loads(out.stdout)
    assert set(t["d"]) == R.ALLOWED_DOMAINS and set(t["m"]) == R.DENIED_METHODS and set(t["t"]) == R.ALLOWED_TARGET
    assert set(t["r"]) == R.REDACT_HEADERS and set(t["x"]) == R.DROP_EVENTS


# ---- the relay ------------------------------------------------------------------------------------------------------------
def test_engine_runs_unchanged_through_the_relay(chromium, pw, site):
    ch = R.HeadlessTabChannel(chromium)
    sess = R.open_page(ch, playwright=pw, gate=False)
    try:
        page = sess.page
        page.goto(f"http://127.0.0.1:{site}/", wait_until="domcontentloaded")
        task = 'Put "Ana Sousa" as the full name and choose the city Porto. Do not submit.'
        res = AG.run(page, task, scripted_chat([("type", "Full name", "Ana Sousa"), ("select", "City", "Porto")]),
                     cfg=AG.Config(mode="table", commit_detector=False), values=PL.ValuePolicy(sources=[task]))
        assert res.outcome == "done", res.detail
        assert page.evaluate("document.getElementById('n').value") == "Ana Sousa"
        assert page.evaluate("document.getElementById('c').value") == "Porto"
        assert sess.relay.stats["commands"] > 10 and sess.relay.stats["refused"] == 0
    finally:
        sess.close()
        ch.close()


def test_cross_origin_iframe_through_child_sessions(chromium, pw, site):
    """An out-of-process iframe (127.0.0.1 page, localhost frame) is reached through a child session, like chrome.debugger's."""
    ch = R.HeadlessTabChannel(chromium)
    sess = R.open_page(ch, playwright=pw, gate=False)
    try:
        page = sess.page
        page.goto(f"http://127.0.0.1:{site}/", wait_until="load")
        page.wait_for_timeout(300)
        inner = [f for f in page.frames if "localhost" in f.url]
        assert inner, [f.url for f in page.frames]
        inner[0].click("#b")
        assert inner[0].evaluate("document.getElementById('b').textContent") == "pressed"
    finally:
        sess.close()
        ch.close()


def test_the_relay_cannot_read_cookies_or_reach_other_tabs(chromium, pw, site):
    ch = R.HeadlessTabChannel(chromium)
    sess = R.open_page(ch, playwright=pw, gate=False)
    try:
        page = sess.page
        page.goto(f"http://127.0.0.1:{site}/", wait_until="domcontentloaded")
        with pytest.raises(Exception, match="Decosa"):
            page.context.cookies()                                  # Storage.getCookies: not available through Decosa
        with pytest.raises(Exception, match="Decosa"):
            page.context.new_page()                                 # Target.createTarget: one tab only
        with pytest.raises(Exception, match="Decosa"):
            page.context.new_cdp_session(page)                      # no second session on the tab
        assert len(sess.browser.contexts[0].pages) == 1
    finally:
        sess.close()
        ch.close()


def test_tab_level_methods_are_filtered(chromium, site):
    """A raw client on the relay (what a compromised helper could send): session secrets and the gate stay out of reach."""
    from websockets.sync.client import connect
    ch = R.HeadlessTabChannel(chromium)
    relay = R.CdpRelay(ch).start()
    try:
        ws = connect(relay.ws_url, open_timeout=5)
        ws.send(json.dumps({"id": 1, "method": "Target.setAutoAttach", "params": {"autoAttach": True, "flatten": True}}))
        got = {}
        t_end = time.time() + 5
        while len(got) < 1 and time.time() < t_end:
            m = json.loads(ws.recv(timeout=5))
            if m.get("method") == "Target.attachedToTarget":
                got["s"] = m["params"]["sessionId"]
        sid = got["s"]
        answers = {}
        for i, (meth, params) in enumerate([("Network.getAllCookies", {}), ("Fetch.enable", {}), ("Storage.getCookies", {}),
                                            ("Runtime.evaluate", {"expression": "1+1", "returnByValue": True})], start=10):
            ws.send(json.dumps({"id": i, "sessionId": sid, "method": meth, "params": params}))
        while len(answers) < 4:
            m = json.loads(ws.recv(timeout=5))
            if m.get("id", 0) >= 10:
                answers[m["id"]] = m
        assert "Decosa" in answers[10]["error"]["message"] and "Decosa" in answers[11]["error"]["message"]
        assert "Decosa" in answers[12]["error"]["message"]
        assert answers[13]["result"]["result"]["value"] == 2
        ws.close()
    finally:
        relay.close()
        ch.close()


def test_relay_refuses_second_client_wrong_path_and_web_origins(chromium):
    from websockets.sync.client import connect
    ch = R.HeadlessTabChannel(chromium)
    relay = R.CdpRelay(ch).start()
    try:
        with pytest.raises(Exception):                              # a web page would send an Origin header
            with connect(relay.ws_url, additional_headers={"Origin": "https://evil.example"}, open_timeout=3) as ws:
                ws.recv(timeout=3)
        with pytest.raises(Exception):
            with connect(f"ws://127.0.0.1:{relay.port}/devtools/browser/guess", open_timeout=3) as ws:
                ws.recv(timeout=3)
        first = connect(relay.ws_url, open_timeout=3)
        first.send(json.dumps({"id": 1, "method": "Browser.getVersion"}))
        assert "product" in json.loads(first.recv(timeout=5))["result"]
        with pytest.raises(Exception):                              # one client only
            with connect(relay.ws_url, open_timeout=3) as ws:
                ws.recv(timeout=3)
        first.close()
    finally:
        relay.close()
        ch.close()


def test_extension_submit_guard_matches_the_engine():
    """One submit guard for every surface: the extension's copy (clients/decosa-extension/lib/gate.js) is the engine's
    netguard.DOM_GUARD_JS plus one addition, __cuGuardOff (the person's turn and the end of a task, when the patched
    prototypes outlive the debugger session). Enforced once the engine's follow-up rule (b68b6eb) is on main."""
    from decosa_cu import netguard
    js = Path(__file__).resolve().parents[1] / "clients/decosa-extension/lib/gate.js"
    if not js.exists() or "__cuFollow" not in netguard.DOM_GUARD_JS:
        pytest.skip("extension absent, or the engine's follow-up guard is not on this branch yet")
    src = js.read_text()
    ext = src[src.index("export const DOM_GUARD_JS = `") + len("export const DOM_GUARD_JS = `"):]
    ext = ext[:ext.index("})();`") + len("})();")]
    norm = lambda t: re.sub(r"\s+", " ", re.sub(r"(?m)^\s*//.*$", "", t)).strip()   # code only: comments may differ   # noqa: E731
    engine = norm(netguard.DOM_GUARD_JS)
    ours = norm(ext.replace("if (window.__cuGuardOff) return true; ", ""))
    assert ours == engine, "the extension's submit guard drifted from netguard.DOM_GUARD_JS"


def test_late_events_after_close_are_dropped_quietly():
    class Chan(R.TabChannel):
        def start(self, cb): self.cb = cb
        def post(self, msg): pass
        def info(self): return {"url": "about:blank", "title": "", "product": "Chrome/1", "user_agent": "x", "target_id": "t"}
    ch = Chan()
    relay = R.CdpRelay(ch).start()
    relay.close()
    ch.cb({"method": "Page.frameNavigated", "params": {}, "sessionId": None})     # must not raise
