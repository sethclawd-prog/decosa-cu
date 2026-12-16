"""The iframe-aware observer: visible frames are observed and acted in; hidden frames (app shells keep other tabs alive
as hidden iframes, e.g. OpenEMR) are never offered."""
from __future__ import annotations

import html

import pytest

from decosa_cu import agent as AG
from decosa_cu import observe as O


def _doc(label: str) -> str:
    return html.escape(f"""<html><body><h3>{label}</h3><input id='q' placeholder='Search {label}'>
      <button onclick="document.getElementById('out').textContent='searched {label}'">Search</button><div id='out'></div></body></html>""", quote=True)


SHELL = f"""<html><body><nav><a href='#'>Calendar</a> <a href='#'>Messages</a> <a href='#'>Patient</a></nav>
<iframe name='cal' style='display:none' srcdoc="{_doc('calendar')}"></iframe>
<iframe name='msg' style='display:none' srcdoc="{_doc('messages')}"></iframe>
<iframe name='pat' style='width:600px;height:300px' srcdoc="{_doc('patient')}"></iframe>
</body></html>"""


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


def _page(browser):
    ctx = browser.new_context(service_workers="block", viewport={"width": 1000, "height": 700})
    page = ctx.new_page()
    page.set_content(SHELL)
    page.wait_for_timeout(300)
    return ctx, page


def test_top_document_only_sees_the_shell(browser):
    ctx, page = _page(browser)
    obs = O.observe(page, shot=False)
    assert not any(e["name"] == "Search" for e in obs["elements"])
    ctx.close()


def test_frames_offer_only_the_visible_frame(browser):
    ctx, page = _page(browser)
    obs = O.observe(page, shot=False, frames=True)
    search = [e for e in obs["elements"] if e["role"] == "button" and e["name"] == "Search"]
    assert len(search) == 1 and search[0]["frame"] == "pat"
    ids = [e["i"] for e in obs["elements"]]
    assert len(ids) == len(set(ids))
    assert "patient" in obs["text"] and "calendar" not in obs["text"]
    ctx.close()


def test_agent_types_and_clicks_inside_the_frame(browser):
    ctx, page = _page(browser)
    obs = O.observe(page, shot=False, frames=True)
    q = next(e["i"] for e in obs["elements"] if e.get("frame") == "pat" and e["role"] == "textbox")
    b = next(e["i"] for e in obs["elements"] if e.get("frame") == "pat" and e["name"] == "Search")
    answers = iter([f'{{"action": "type", "element": {q}, "value": "Rivera"}}', f'{{"action": "click", "element": {b}}}', '{"action": "done"}'])
    r = AG.run(page, 'Search for "Rivera".', lambda m, k: AG.ChatOut(next(answers)), cfg=AG.Config(mode="table", frames=True))
    fr = page.frame(name="pat")
    assert r.outcome == "done" and fr.input_value("#q") == "Rivera" and fr.inner_text("#out") == "searched patient"
    assert page.frame(name="cal").input_value("#q") == ""
    assert r.trace[0]["target"]["frame"] == "pat"
    ctx.close()


MENU_DOC = html.escape("""<html><body><div>Labels: <span id="labels">none</span></div>
<div style="position:relative"><button id="t" onclick="document.getElementById('m').style.display='block'">Labels</button>
<div id="m" class="menu" style="position:absolute;top:20px;left:0;width:160px;display:none;background:#eee">
 <div class="item" onclick="this.classList.toggle('checked')">bug</div><div class="item" onclick="this.classList.toggle('checked')">docs</div>
 <div class="item" onclick="this.classList.toggle('checked')">question</div><div class="item" onclick="this.classList.toggle('checked')">help</div>
</div></div><div style="height:200px"></div>
<script>document.addEventListener('mousedown', (e) => { const m = document.getElementById('m');
  if (m.style.display === 'block' && !m.contains(e.target) && e.target.id !== 't') {
    m.style.display = 'none';
    document.getElementById('labels').innerText = [...m.querySelectorAll('.checked')].map((x) => x.innerText).join(',') || 'none'; } });</script>
</body></html>""", quote=True)


def test_popup_close_works_inside_an_iframe(browser):
    ctx = browser.new_context(service_workers="block", viewport={"width": 1000, "height": 700})
    page = ctx.new_page()
    page.set_content(f"<html><body><div style='height:120px'>shell</div><iframe name='app' style='width:600px;height:400px' srcdoc=\"{MENU_DOC}\"></iframe></body></html>")
    page.wait_for_timeout(300)
    fr = page.frame(name="app")
    obs = O.observe(page, shot=False, frames=True)
    t = next(e["i"] for e in obs["elements"] if e.get("frame") == "app" and e["name"] == "Labels" and e["role"] == "button")
    fr.click("#t")
    obs = O.observe(page, shot=False, frames=True)
    bug = next(e["i"] for e in obs["elements"] if e.get("frame") == "app" and e["name"] == "bug")
    fr.evaluate("() => document.getElementById('m').style.display='none'")
    answers = iter([f'{{"action": "click", "element": {t}}}', f'{{"action": "click", "element": {bug}}}', '{"action": "done"}'])
    r = AG.run(page, 'Add the label "bug".', lambda m, k: AG.ChatOut(next(answers)), cfg=AG.Config(mode="table", frames=True, popup_close=True),
               hooks=AG.Hooks(approve=lambda d, tg: True))
    assert fr.inner_text("#labels") == "bug", r.steps
    assert any(s.get("popup_closed") for s in r.steps)
    ctx.close()
