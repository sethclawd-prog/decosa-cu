"""CommitGate around your own Playwright script, no model: writes are held until a person approves one.

    pip install "decosa-cu[browser]" && playwright install chromium
    python examples/gate_only.py
"""
from playwright.sync_api import sync_playwright

from _site import Site
from decosa_cu.netguard import CommitGate

site = Site()
with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True, args=["--use-mock-keychain", "--password-store=basic"])     # never the OS keychain
    ctx = browser.new_context(service_workers="block")             # the gate refuses a context that allows service workers
    gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)     # only this host; every write held
    page = ctx.new_page()
    page.goto(site.url)
    page.fill("#name", "Maria Lopez")

    page.click("#send")                                  # a script (or a confused agent) presses Submit
    page.wait_for_timeout(500)
    print("after Submit, writes that reached the server:", site.writes)
    print("stopped in the page:", gate.dom_blocked(page))       # the submit event was cancelled
    print("held at the network:", [(e["kind"], e["method"], e["path"]) for e in gate.blocked])

    gate.release({"approved_by": "Maria Lopez", "what": "Submit claim"}, page=page)   # one request, within 15 s
    page.click("#send")
    page.wait_for_timeout(500)
    print("after approval:", site.writes)
    print("approval used by:", gate.released[-1].get("used_by"))
    browser.close()
site.close()
