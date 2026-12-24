"""A click that saves often navigates. If the page navigates while the engine is reading it, the read is repeated: the write
has already gone out, so ending the run with an error would leave the person not knowing whether it was saved."""
from __future__ import annotations

import http.server
import threading

import pytest

from decosa_cu import observe as O

pw = pytest.importorskip("playwright.sync_api")
DESTROYED = "Page.evaluate: Execution context was destroyed, most likely because of a navigation"


@pytest.fixture(scope="module")
def site():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hop = int(self.path.strip("/") or 0) if self.path.strip("/").isdigit() else 0
            nxt = f"<script>setTimeout(() => location.replace('/{hop - 1}'), 15)</script>" if hop > 0 else ""
            body = f"<!doctype html><title>hop {hop}</title><main><h1>hop {hop}</h1><button>Save</button></main>{nxt}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


@pytest.fixture()
def page():
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        yield b.new_page()
        b.close()


class Flaky:
    """The real page, except that the named call fails the first `times` times."""

    def __init__(self, page, name, times, message=DESTROYED):
        self._p, self._name, self._left, self._msg, self.calls = page, name, times, message, 0

    def __getattr__(self, k):
        v = getattr(self._p, k)
        if k != self._name:
            return v

        def f(*a, **kw):
            self.calls += 1
            if self._left > 0:
                self._left -= 1
                raise pw.Error(self._msg)
            return v(*a, **kw)
        return f


@pytest.mark.parametrize("call", ["evaluate", "title", "screenshot"])
def test_a_read_cut_off_by_navigation_is_repeated(page, site, call):
    page.goto(site + "/0")
    msg = DESTROYED if call == "evaluate" else f"Page.{call}: Execution context was destroyed, most likely because of a navigation"
    obs = O.observe(Flaky(page, call, 2, msg))
    assert obs["title"] == "hop 0" and any(e["name"] == "Save" for e in obs["elements"])


def test_a_screenshot_a_busy_machine_could_not_take_is_repeated(page, site):
    page.goto(site + "/0")
    f = Flaky(page, "screenshot", 2, "Page.screenshot: Protocol error (Page.captureScreenshot): Unable to capture screenshot")
    assert O.observe(f)["screenshot_b64"] and f.calls == 3


def test_it_gives_up_when_the_page_never_settles(page, site, monkeypatch):
    monkeypatch.setattr(O, "READ_WAIT_S", 0.5, raising=False)
    page.goto(site + "/0")
    f = Flaky(page, "evaluate", 10 ** 6)
    with pytest.raises(pw.Error, match="destroyed"):
        O.observe(f, shot=False)
    assert f.calls < 20


def test_other_errors_are_not_hidden(page, site):
    page.goto(site + "/0")
    f = Flaky(page, "evaluate", 1, "Page.evaluate: TypeError: x is undefined")
    with pytest.raises(pw.Error, match="TypeError"):
        O.observe(f, shot=False)
    assert f.calls == 1


def test_reading_through_a_real_chain_of_navigations(page, site):
    page.goto(site + "/8", wait_until="commit")
    seen = [O.observe(page, shot=False)["title"] for _ in range(25)]
    assert all(t.startswith("hop") for t in seen)
