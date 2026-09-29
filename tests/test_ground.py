"""The grounding second model (decosa_cu.ground) and its use in the engine loop."""
from __future__ import annotations

import base64
import struct
import zlib

from decosa_cu import agent as AG
from decosa_cu import ground as GR


def _png(w: int, h: int) -> str:
    raw = b"".join(b"\x00" + b"\xff" * (3 * w) for _ in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    return base64.b64encode(png).decode()


def test_parse_point_formats():
    assert GR.parse_point("Action: click(point='<point>120 340</point>')", "uitars") == (120, 340)
    assert GR.parse_point("Action: click(start_box='(241,310)')", "uitars") == (241, 310)
    assert GR.parse_point('{"x": 512, "y": 88}', "qwen-rel") == (512, 88)
    assert GR.parse_point("[33, 44]", "qwen25-abs") == (33, 44)
    assert GR.parse_point("no idea", "uitars") is None


def test_smart_resize_and_image_size():
    assert GR.smart_resize(800, 1280) == (812, 1288)
    assert GR.image_size(_png(320, 420)) == (320, 420)


def test_uitars_absolute_point_maps_to_the_0_1000_frame():
    def post(url, body, headers):
        return {"choices": [{"message": {"content": "Action: click(point='<point>154 210</point>')"}}], "usage": {}}
    g = GR.Grounder("http://x/v1", "uitars", post=post)
    o = g.locate(_png(320, 420), "the blue circle")     # resized frame 308 x 420
    assert (o.x, o.y) == (500, 500)
    assert GR.point_in_box(o.x, o.y, [490, 490, 510, 510]) and not GR.point_in_box(o.x, o.y, [0, 0, 10, 10])


class _FakeGrounder:
    def __init__(self, x, y):
        self.x, self.y, self.asked = x, y, []

    def locate(self, b64, desc, mime="image/png", tag=None):
        self.asked.append(desc)
        return GR.GroundOut(self.x, self.y, "", 3)


def test_prompt_has_target_heads_only_with_a_grounder():
    assert '"target"' not in AG.system_prompt("vision")
    assert '"target"' in AG.system_prompt("vision", ground="all") and '"to_target"' in AG.system_prompt("hybrid", ground="coords")


def test_grounder_point_replaces_planner_point_in_the_loop():
    class Page:
        url = "about:blank"
        viewport_size = {"width": 1000, "height": 1000}
        clicks = []

        class mouse:  # noqa: N801
            @staticmethod
            def click(x, y):
                Page.clicks.append((x, y))

        def wait_for_load_state(self, *a, **k):
            pass

        def wait_for_timeout(self, *a):
            pass

        def evaluate(self, *a, **k):      # what is under the point: nothing named (a real page answers; an unreadable one escalates)
            return {}

    from decosa_cu import observe as O
    obs = {"url": "about:blank", "title": "", "elements": [], "text": "", "screenshot_b64": _png(10, 10), "mime": "image/png",
           "clip": None, "sig": "s", "focused": None}
    orig = O.observe
    O.observe = lambda *a, **k: dict(obs, sig=str(len(Page.clicks)))
    try:
        answers = iter(['{"action": "click", "target": "the blue circle", "x": 10, "y": 10}', '{"action": "done"}'])
        chat = lambda m, k: AG.ChatOut(next(answers))  # noqa: E731
        g = _FakeGrounder(700, 300)
        r = AG.run(Page(), "Click the blue circle.", chat, cfg=AG.Config(mode="vision", grounder=g, ground="all", injection_stop=False))
    finally:
        O.observe = orig
    assert g.asked == ["the blue circle"] and Page.clicks == [(700.0, 300.0)]
    assert r.ground_calls == 1 and r.steps[0]["ground"][0]["planner"] == [10, 10]
