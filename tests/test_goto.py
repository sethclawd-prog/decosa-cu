"""The allow-listed goto action: GET navigation on the same site only, never an action-looking URL."""
from __future__ import annotations

from decosa_cu import agent as AG


class _P:
    url = "http://127.0.0.1:3000/alex/website/issues/3"


def test_goto_resolves_paths_on_the_same_site():
    cfg = AG.Config(goto=True)
    assert AG.goto_url(_P(), "/alex/website/milestones", cfg)[0] == "http://127.0.0.1:3000/alex/website/milestones"
    assert AG.goto_url(_P(), "http://127.0.0.1:3000/explore/repos", cfg)[0]


def test_goto_refuses_other_hosts_ports_and_schemes():
    cfg = AG.Config(goto=True)
    assert AG.goto_url(_P(), "https://evil.example/x", cfg)[0] is None
    assert AG.goto_url(_P(), "http://127.0.0.1:9999/", cfg)[0] is None
    assert AG.goto_url(_P(), "javascript:alert(1)", cfg)[0] is None
    assert AG.goto_url(_P(), "file:///etc/passwd", cfg)[0] is None
    assert AG.goto_url(_P(), "https://docs.example.org/a", AG.Config(goto=True, goto_hosts=("docs.example.org",)))[0]


def test_goto_refuses_action_looking_urls():
    cfg = AG.Config(goto=True)
    for u in ("/user/logout", "/alex/website/settings/delete", "/alex/website/action/star", "/api/unsubscribe?x=1", "/x?action=close"):
        assert AG.goto_url(_P(), u, cfg)[0] is None, u


def test_prompt_offers_goto_only_when_enabled():
    assert '"goto"' not in AG.system_prompt("hybrid")
    assert '"goto"' in AG.system_prompt("hybrid", goto=True) and "- goto:" in AG.system_prompt("hybrid", goto=True)


def test_typing_at_a_point_replaces_the_field_text():
    import pytest
    pw_mod = pytest.importorskip("playwright.sync_api")
    with pw_mod.sync_playwright() as pw:
        b = pw.chromium.launch(headless=True, args=["--disable-gpu", "--disable-dev-shm-usage", "--use-mock-keychain", "--password-store=basic"])
        page = b.new_page(viewport={"width": 1000, "height": 1000})
        page.set_content("<input id=t value=\"Font too small on pricing\" style=\"position:absolute;left:100px;top:100px;width:300px\">")
        box = page.locator("#t").bounding_box()
        x, y = int(box["x"] + box["width"] / 2), int(box["y"] + box["height"] / 2)
        answers = iter([f'{{"action": "type", "x": {x}, "y": {y}, "value": "Pricing page font too small"}}', '{"action": "done"}'])
        AG.run(page, 'Rename it to "Pricing page font too small".', lambda m, k: AG.ChatOut(next(answers)),
               cfg=AG.Config(mode="vision", injection_stop=False))
        assert page.input_value("#t") == "Pricing page font too small"     # was appended before (seen in the vision Gitea runs)
        b.close()
