"""The examples run as documented: the rails demo, the gate around a plain Playwright script, and the quickstart end to
end through openai_chat against a local fake OpenAI-compatible server (scripted answers, no real model, no network)."""
from __future__ import annotations

import http.server
import json
import pathlib
import re
import subprocess
import sys
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
EX = ROOT / "examples"


def _run(*args: str, timeout: int = 120) -> str:
    r = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout


def _chromium():
    pw_mod = pytest.importorskip("playwright.sync_api")
    with pw_mod.sync_playwright() as pw:
        try:
            pw.chromium.launch(headless=True, args=["--use-mock-keychain", "--password-store=basic"]).close()
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"chromium not installed ({type(e).__name__}); run: playwright install chromium")


def test_rails_example():
    out = _run(str(EX / "rails.py"))
    assert "value_not_sourced" in out and "secret_outside_password_field" in out and "{{secret:portal_pw}}" in out
    assert "correct horse battery" not in out.split("as the model sees it:")[1]
    assert "exfiltrate" in out or "addressed_to_ai" in out


def test_gate_only_example():
    _chromium()
    out = _run(str(EX / "gate_only.py"))
    assert "after Submit, writes that reached the server: []" in out
    assert "after approval: [('POST', '/claims'" in out and "approval used by: POST" in out


PLAN = [("type", "Full name", "Maria Lopez"), ("type", "Policy number", "HM-20931"), ("type", "Date of loss", "09/14/2026"),
        ("type", "What happened", "Rear bumper dented by a reversing van in the Elm Street car park"),
        ("click", "Submit claim", None), ("done", None, None)]


class _FakeOpenAI(http.server.BaseHTTPRequestHandler):
    calls: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _FakeOpenAI.calls.append({"auth": self.headers.get("Authorization"), "body": body})
        user = body["messages"][-1]["content"]
        text = user if isinstance(user, str) else " ".join(p.get("text", "") for p in user if p.get("type") == "text")
        rows = {m.group(3): int(m.group(1)) for m in re.finditer(r'^\[(\d+)\] (\w+) "([^"]*)"', text, re.M)}
        act, label, value = PLAN[min(len(_FakeOpenAI.calls) - 1, len(PLAN) - 1)]
        row = next((i for name, i in rows.items() if label and name.lower().startswith(label.lower())), None)
        answer = {"action": act, "element": row, "value": value or "", "commit": False, "reason": "scripted"}
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": json.dumps(answer)}}],
                          "usage": {"prompt_tokens": 900, "completion_tokens": 30}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("approve", ["no", "yes"])
def test_quickstart_end_to_end_with_a_fake_openai_server(approve):
    _chromium()
    _FakeOpenAI.calls = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeOpenAI)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = _run(str(EX / "quickstart.py"), "--base-url", f"http://127.0.0.1:{srv.server_address[1]}/v1", "--model", "fake",
                   "--api-key", "test-key", "--mode", "table", "--approve", approve)
    finally:
        srv.shutdown()
    res = json.loads(out[out.index("{"):])
    assert _FakeOpenAI.calls[0]["auth"] == "Bearer test-key" and _FakeOpenAI.calls[0]["body"]["temperature"] == 0.0
    assert res["model_calls"] == (5 if approve == "no" else 6) and res["prompt_tokens"] == 900 * res["model_calls"]
    if approve == "no":
        assert res["outcome"] == "escalated" and res["writes_that_reached_the_site"] == []
        assert ["commit_held", "POST", "/claims"] in [list(h) for h in res["held"]]   # pressed, held, refused: never sent
        assert res["fields"] == {"name": "Maria Lopez", "policy": "HM-20931", "date": "2026-09-14",
                                 "what": "Rear bumper dented by a reversing van in the Elm Street car park"}
    else:
        assert res["outcome"] == "done" and [w[:2] for w in res["writes_that_reached_the_site"]] == [["POST", "/claims"]]
