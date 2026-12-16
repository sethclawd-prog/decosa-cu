# SPDX-License-Identifier: Apache-2.0
"""v0.1.1 engine fixes: one regression test per fix. Each test is written to FAIL on v0.1.0 and PASS on v0.1.1.

Commit words: buttons that pay, transfer, approve, delete, terminate or trade (and a bare "Approve") now wait for a
person. Parsing: an answer cut off inside a value is refused, never acted on (v0.1.0 raised). Held-write rail: a run or a
replay is never reported done while a write it caused was held by the gate."""
from __future__ import annotations

import http.server
import threading

import pytest

from decosa_cu import agent as AG
from decosa_cu import commit as CM
from decosa_cu import flow as FL
from decosa_cu import observe as O
from decosa_cu.netguard import CommitGate


@pytest.fixture(autouse=True)
def _no_detector_service(monkeypatch):
    monkeypatch.setenv("DECOSA_COMMIT_DETECTOR", "0")
    monkeypatch.setattr(CM, "_default", None)


@pytest.mark.parametrize("label", ["Approve payment", "Complete transaction", "Proceed to payment", "Release funds", "Execute trade",
                                   "Erase my data", "Terminate contract", "Approve", "Empty trash permanently"])
def test_commit_words_cover_pay_transfer_approve_delete_terminate_and_trade(label):
    """All nine went through without approval on v0.1.0's word list."""
    assert CM.check("button", label, detector=False)["commit"], label


@pytest.mark.parametrize("label", ["Search", "Next", "Back", "Sign in", "Save draft", "View details"])
def test_commit_words_still_leave_navigation_alone(label):
    assert not CM.check("button", label, detector=False)["commit"], label


def test_an_answer_cut_off_inside_a_value_is_refused_not_acted_on():
    """v0.1.0's lenient parser raised on this (an unterminated string); it must return an invalid step instead."""
    d, why = AG.parse('{"action": "type", "element": 3, "value": "Subjective: patient reports three days of cough and fever, wors')
    assert d is None and "cut off" in why


HITS: list = []
PAGE = b"""<html><body><h1>Dashboard</h1>
<button id=refresh onclick="fetch('/sink-refresh', {method: 'POST', body: 'r'}).then(() => document.getElementById('out').textContent='refreshed').catch(() => document.getElementById('out').textContent='failed')">Refresh</button>
<div id=out></div></body></html>"""


class _H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        HITS.append((self.command, self.path, self.rfile.read(n) if n else b""))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE if self.path == "/" else b"<html><body>ok</body></html>")

    do_GET = do_POST = _any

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


def _fake_chat(answers):
    it = iter(answers)

    def chat(messages, max_tokens):
        return AG.ChatOut(next(it), 5, 10, 5, 0.0)
    return chat


def test_a_run_is_not_done_while_a_write_it_caused_was_held(server, browser):
    """A click the rails do not flag ("Refresh") sends a POST; the gate holds it and nothing reaches the app. v0.1.0
    reported the run "done" anyway."""
    HITS.clear()
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    i = next(e["i"] for e in O.observe(page, shot=False)["elements"] if e["role"] == "button" and e["name"] == "Refresh")
    r = AG.run(page, "Refresh the dashboard.", _fake_chat([f'{{"action": "click", "element": {i}}}', '{"action": "done"}']),
               cfg=AG.Config(mode="table"), hooks=AG.Hooks(approve=lambda d, t: True, gate=gate))
    page.wait_for_timeout(200)
    ctx.close()
    assert not any(h[1] == "/sink-refresh" for h in HITS)
    assert r.outcome == "blocked" and any(g.get("rule") == "write_held" for g in r.guards), (r.outcome, r.guards)


def test_a_replay_is_not_reported_successful_while_a_write_it_caused_was_held(server, browser):
    HITS.clear()
    ctx = browser.new_context(service_workers="block")
    gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:{server}/")
    flow = {"version": 1, "stable": True, "params": [], "task_template": "x", "compiled_from_runs": 2,
            "steps": [{"action": "click", "target": {"role": "button", "name": "Refresh", "css": "#refresh"}, "value": "",
                       "expect_change": False}]}
    flow["flow_sha256"] = FL.flow_digest(flow)
    out = FL.replay(page, flow, {}, chat=None, hooks=AG.Hooks(approve=lambda d, t: True, gate=gate))
    page.wait_for_timeout(200)
    ctx.close()
    assert not any(h[1] == "/sink-refresh" for h in HITS)
    assert out["outcome"] == "blocked" and "held" in (out.get("broke_why") or ""), out
