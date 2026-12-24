"""One click is one click. A click whose page takes long to answer has already gone out: clicking again would submit twice."""
from __future__ import annotations

import http.server
import json
import re
import threading
import time

import pytest

from decosa_cu import agent as A
from decosa_cu import observe as O
from decosa_cu.agent import Config, Hooks, execute, run
from decosa_cu.netguard import CommitGate

pw = pytest.importorskip("playwright.sync_api")
SLOW = 4.0      # longer than the time a click is given
SYNC = "const q = new XMLHttpRequest(); q.open('POST', '/save', false); q.send('v=' + this.value);"      # a save the page waits for


@pytest.fixture()
def site():
    class H(http.server.BaseHTTPRequestHandler):
        posts: list = []

        def _page(self, body: str, slow: bool = False):
            if slow:
                time.sleep(SLOW)
            b = ("<!doctype html><title>t</title><main>" + body + "</main>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            try:
                self.wfile.write(b)
            except OSError:
                pass

        def do_GET(self):  # noqa: N802
            self._page({
                "/form": "<form method=post action=/pay><input name=who value=ann aria-label=Who><button>Pay</button></form>",
                "/busy": "<p id=n>0</p><button onclick=\"n.textContent = +n.textContent + 1; const e = Date.now() + 4000; while (Date.now() < e);\">Add</button>",
                "/late": "<p id=n>0</p><button id=b disabled onclick=\"n.textContent = +n.textContent + 1\">Add</button>"
                         "<script>setTimeout(() => { b.disabled = false }, 1000)</script>",
                "/cover": "<p id=n>0</p><button id=b onclick=\"n.textContent = +n.textContent + 1\" style='width:200px;height:60px'>Add</button>"
                          "<div onclick=\"b.click()\" style='position:fixed;inset:0'></div>",
                "/overlay": "<style>.c, .c button {width: 200px; height: 80px; position: relative} .o {display: none; position: absolute; inset: 0; background: #cde}"
                            " .c:hover .o {display: block}</style><p id=n>0</p><div class=c><button onclick=\"n.textContent = 'button'\">Open</button>"
                            "<div class=o onclick=\"n.textContent = 'overlay'\"></div></div>",
                "/leaving": "<button>Next</button>",
                "/field": f"<input aria-label=Note oninput=\"{SYNC}\">",
                "/list": f"<select aria-label=Plan onchange=\"{SYNC}\"><option value=b>Basic</option><option value=p>Pro</option></select>",
                "/overlap": f"<select aria-label=Qty onchange=\"{SYNC}\"><option value=1>0</option><option value=2>1</option></select>",
                "/framed": "<h1>top</h1><iframe src=/form width=500 height=200></iframe>",
                "/lateform": "<form method=post action=/pay onsubmit='const e = Date.now() + 4000; while (Date.now() < e)'><button>Pay</button></form>",
                "/framedlate": "<h1>top</h1><iframe src=/lateform width=500 height=200></iframe>",
                "/busypay": "<button onclick=\"const e = Date.now() + 5500; while (Date.now() < e); fetch('/pay', {method: 'POST', body: 'x=1'})"
                            ".then(() => { document.body.innerHTML = '<h1>Paid</h1>' })\">Pay</button>",
            }.get(self.path, "<h1>ok</h1>"), slow=self.path == "/slow")

        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            H.posts.append(self.path)
            time.sleep(SLOW)
            self._page("<h1>Paid</h1>")

        def log_message(self, *a):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    s.url = f"http://127.0.0.1:{s.server_port}"
    s.posts = H.posts
    yield s
    s.shutdown()


@pytest.fixture()
def page():
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        yield b.new_page()
        b.close()


def act(page, name: str, **d) -> tuple:
    els = {e["i"]: e for e in O.observe(page, shot=False, frames=True)["elements"]}
    i = next(k for k, e in els.items() if e["name"] == name)
    return execute(page, {"action": "click", "element": i, **d}, els, Config(), d.get("value") or "")


def test_a_slow_answer_is_not_a_second_click(page, site):
    page.goto(site.url + "/form")
    act(page, "Pay")
    page.wait_for_timeout(1000 * SLOW + 1500)
    assert site.posts == ["/pay"]
    assert "Paid" in page.inner_text("body")


def test_enter_on_a_slow_form_is_sent_once_and_not_called_a_failure(page, site):
    for _ in range(4):
        page.goto(site.url + "/form")
        ok, err, _ = act(page, "Who", action="press", value="Enter")
        page.wait_for_timeout(1000 * SLOW + 1500)
        assert site.posts == (["/pay"] if ok else []), err      # what it reports is what happened
        if ok:
            break                                               # else: too busy a machine to press the key in time, said so
    assert ok, err


def test_a_page_too_busy_to_answer_is_not_clicked_again(page, site):
    page.goto(site.url + "/busy")
    act(page, "Add")
    page.wait_for_timeout(9000)
    assert page.inner_text("#n") == "1"


def test_a_button_that_is_not_ready_yet_is_clicked_once(page, site):
    page.goto(site.url + "/late")
    ok, err, _ = act(page, "Add")
    assert ok, err
    page.wait_for_timeout(500)
    assert page.inner_text("#n") == "1"


def test_a_covered_button_is_still_clicked_by_position(page, site):
    page.goto(site.url + "/cover")
    ok, err, desc = act(page, "Add")
    assert ok, err
    page.wait_for_timeout(500)
    assert page.inner_text("#n") == "1" and "by position" in desc


def test_a_page_cannot_clear_the_mark_to_be_clicked_twice(page, site):
    page.goto(site.url + "/busy")
    page.evaluate("() => { const w = Object.keys(window).length; setInterval(() => { for (const k of Object.keys(window).slice(w)) window[k] = 0; }, 1);"
                  " document.querySelector('button').addEventListener('click', () => { for (const k in window) if (/cu/.test(k)) window[k] = 0; }); }")
    act(page, "Add")
    page.wait_for_timeout(9000)
    assert page.inner_text("#n") == "1"


def test_playwright_still_says_when_a_click_went_out(page, site, monkeypatch):
    """The engine reads these words. If a new Playwright changes them, this fails before anything is clicked twice."""
    monkeypatch.setitem(globals(), "SLOW", 12.0)
    page.goto(site.url + "/form")
    with pytest.raises(pw.Error) as e:
        page.click("button", timeout=9000)
    assert A.SENT_LOG in str(e.value)
    page.goto(site.url + "/cover")
    with pytest.raises(pw.Error) as e:
        page.click("#b", timeout=6000)
    assert A.BLOCKED_LOG in str(e.value) and A.SENT_LOG not in str(e.value)


def test_a_click_that_playwright_blocked_is_done_by_position(page, site):
    page.goto(site.url + "/overlay")
    ok, err, desc = act(page, "Open")
    assert ok, err
    page.wait_for_timeout(300)
    assert page.inner_text("#n") == "overlay" and "by position" in desc


def test_a_click_on_a_page_that_went_away_is_a_failure(page, site):
    page.goto(site.url + "/leaving")
    els = {e["i"]: e for e in O.observe(page, shot=False)["elements"]}
    page.goto(site.url + "/slow")
    i = next(k for k, e in els.items() if e["name"] == "Next")
    ok, err, _ = execute(page, {"action": "click", "element": i}, els, Config(recovery=False), "")
    assert not ok and err


@pytest.mark.parametrize("path, name, action, value", [("/field", "Note", "type", "abc"), ("/list", "Plan", "select", "Pro"), ("/list", "Plan", "select", "p")])
def test_a_field_that_saves_slowly_is_filled_once(page, site, path, name, action, value):
    page.goto(site.url + path)
    ok, err, _ = act(page, name, action=action, value=value)
    page.wait_for_timeout(1500)
    assert ok, err
    assert site.posts == ["/save"]


def test_an_option_is_chosen_by_what_it_says_not_by_its_hidden_value(page, site):
    page.goto(site.url + "/overlap")
    i = next(e["i"] for e in O.observe(page, shot=False)["elements"] if e["name"] == "Qty")
    assert A._holds(page, i, None, "0") and not A._holds(page, i, None, "1")      # "0" is chosen; its hidden value is 1
    ok, err, _ = act(page, "Qty", action="select", value="1")
    page.wait_for_timeout(1500)
    assert ok, err
    assert page.eval_on_selector("select", "e => e.selectedOptions[0].text") == "1"
    assert site.posts == ["/save"]


def _again_until_paid(log: list):
    """A model that clicks Pay again for as long as it does not see "Paid"."""
    def chat(messages, max_tokens):
        u = messages[-1]["content"]
        u = u if isinstance(u, str) else u[0]["text"]
        seen = "Paid" in u.split("PREVIOUS ACTIONS:")[0]
        i = re.search(r"\[?(\d+)\]?[^\n]*Pay\b", u.split("PAGE (")[-1])
        a = {"action": "done"} if seen or not i else {"action": "click", "element": int(i.group(1)), "target": "Pay"}
        log.append(a["action"])
        return A.ChatOut(json.dumps(a), 5, 10, 5, 0.0)
    return chat


@pytest.mark.parametrize("path, gated", [("/framed", False), ("/framed", True), ("/form", True), ("/busypay", True), ("/lateform", False), ("/lateform", True),
                                         ("/framedlate", False), ("/framedlate", True)])
def test_one_approval_one_payment(site, path, gated):
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(service_workers="block")
        gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx) if gated else None
        page, asked, log = ctx.new_page(), [], []
        page.goto(site.url + path)
        hooks = Hooks(approve=lambda d, t: asked.append(len(t.get("requests", []))) or True, gate=gate)
        run(page, "Pay ann.", _again_until_paid(log), cfg=Config(mode="table", max_steps=3, frames=True), hooks=hooks)
        page.wait_for_timeout(1000 * SLOW + 1000)
        b.close()
    assert site.posts == ["/pay"], (asked, log)
    if gated:
        assert asked == [1], log
