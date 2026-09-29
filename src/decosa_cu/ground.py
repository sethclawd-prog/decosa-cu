# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""GUI grounding: "where on this screenshot is <target>?" -> a point on the engine's 0-1000 frame.

A grounder is a second model (or the planner itself) that only answers where. The engine uses it when it has no DOM row
for the target (vision mode, canvases, cross-origin iframes, desktop apps) and, optionally, as a second opinion on a
row choice. Every grounder is an OpenAI-compatible chat endpoint; the families differ only in prompt and coordinate
convention:

  qwen-rel      Qwen3/3.5-VL style: answers x,y on a 0-1000 scale (our planner, Qwen3.8-27B; Holo2 uses the same frame).
  uitars        UI-TARS-1.5: `click(point='<point>x y</point>')` in ABSOLUTE pixels of the image after Qwen2.5-VL's
                smart_resize (factor 28, min 3136, max 12845056 px).
  holo          H company Holo2 (Qwen3-VL base): its localisation prompt + constrained JSON, 0-1000 frame.
  qwen25-abs    Qwen2.5-VL grounders (GTA1, UI-Venus-Ground, UGround-V1): absolute pixels of the resized image.

Licences of the models this was measured with: UI-TARS-1.5-7B Apache-2.0, Holo2-8B Apache-2.0, GTA1-7B MIT,
UI-Venus-Ground-7B Apache-2.0 (checked on the HF model cards, 28 Sep 2026).
"""
from __future__ import annotations

import base64
import io
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Callable, Optional

PROMPTS = {
    "qwen-rel": ("This is a screenshot. Find the target and give the point to click on it.\nTarget: {instr}\n"
                 "Answer with one JSON object only: {{\"x\": <0-1000 from the left edge>, \"y\": <0-1000 from the top edge>}}"),
    "uitars": ("You are a GUI agent. You are given a task and your action history, with screenshots. You need to perform the next "
               "action to complete the task.\n\n## Output Format\n\nAction: ...\n\n\n## Action Space\nclick(point='<point>x1 y1</point>')\n\n"
               "## User Instruction\nClick {instr}"),
    "holo": ("Localize an element on the GUI image according to the provided target and output a click position.\n"
             " * You must output a valid JSON following the format: {{\"x\": int, \"y\": int}}\n Your target is: {instr}"),
    "qwen25-abs": "Output the center point of the position corresponding to the instruction: Click {instr}. Answer with (x, y) only.",
}


def smart_resize(h: int, w: int, factor: int = 28, min_pixels: int = 3136, max_pixels: int = 12845056) -> tuple[int, int]:
    hb = max(factor, round(h / factor) * factor)
    wb = max(factor, round(w / factor) * factor)
    if hb * wb > max_pixels:
        beta = math.sqrt((h * w) / max_pixels)
        hb = math.floor(h / beta / factor) * factor
        wb = math.floor(w / beta / factor) * factor
    elif hb * wb < min_pixels:
        beta = math.sqrt(min_pixels / (h * w))
        hb = math.ceil(h * beta / factor) * factor
        wb = math.ceil(w * beta / factor) * factor
    return hb, wb


def image_size(b64: str) -> tuple[int, int]:
    """(width, height) from PNG/JPEG bytes without PIL."""
    raw = base64.b64decode(b64[:200000] if len(b64) > 200000 else b64)
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return int.from_bytes(raw[16:20], "big"), int.from_bytes(raw[20:24], "big")
    i = 2
    while i < len(raw):
        if raw[i] != 0xFF:
            i += 1
            continue
        marker = raw[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):
            return int.from_bytes(raw[i + 7:i + 9], "big"), int.from_bytes(raw[i + 5:i + 7], "big")
        i += 2 + int.from_bytes(raw[i + 2:i + 4], "big")
    raise ValueError("unknown image format")


NUM2 = re.compile(r"(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)")


def parse_point(text: str, family: str) -> Optional[tuple[float, float]]:
    t = text or ""
    if family in ("qwen-rel", "holo"):
        m = re.search(r"\{.*?\}", t, re.S)
        if m:
            try:
                js = json.loads(m.group(0))
                return float(js["x"]), float(js["y"])
            except Exception:  # noqa: BLE001
                pass
    for pat in (r"<point>\s*(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s*</point>", r"\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)",
                r"\[\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)"):
        m = re.search(pat, t)
        if m:
            return float(m.group(1)), float(m.group(2))
    m = NUM2.search(t)
    return (float(m.group(1)), float(m.group(2))) if m else None


@dataclass
class GroundOut:
    x: Optional[int]          # 0-1000 of the screenshot, or None when the answer had no point
    y: Optional[int]
    text: str
    ms: int
    prompt_tokens: int = 0
    completion_tokens: int = 0


class Grounder:
    """post(url, json, headers) -> (status, json). Defaults to httpx."""

    def __init__(self, base_url: str, family: str, model: str = "ground", api_key: str = "ground", max_tokens: int = 64,
                 post: Optional[Callable] = None, timeout: float = 120.0):
        if family not in PROMPTS:
            raise ValueError(f"unknown grounder family {family!r}")
        self.base, self.family, self.model, self.key, self.max_tokens = base_url.rstrip("/"), family, model, api_key, max_tokens
        self._post = post
        self.timeout = timeout

    def _call(self, body: dict) -> dict:
        if self._post is not None:
            return self._post(self.base + "/chat/completions", body, {"Authorization": f"Bearer {self.key}"})
        import httpx
        r = httpx.post(self.base + "/chat/completions", json=body, headers={"Authorization": f"Bearer {self.key}"}, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def locate(self, screenshot_b64: str, instruction: str, mime: str = "image/png", tag: Optional[str] = None) -> GroundOut:
        w, h = image_size(screenshot_b64)
        body = {"model": self.model, "temperature": 0.0, "max_tokens": self.max_tokens,
                "messages": [{"role": "user", "content": [
                    {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{screenshot_b64}"}},
                    {"type": "text", "text": PROMPTS[self.family].format(instr=instruction)}]}]}
        if self.family == "qwen-rel":
            body["chat_template_kwargs"] = {"enable_thinking": False}
        if self.family == "holo":        # H company's recipe: constrained JSON; Holo2 (Qwen3-VL) answers on a 0-1000 frame
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "click", "schema": {
                "type": "object", "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}}, "required": ["x", "y"]}}}
        t0 = time.time()
        js = self._call(body) if tag is None else self._call_tagged(body, tag)
        ms = int(1000 * (time.time() - t0))
        text = js["choices"][0]["message"].get("content") or ""
        u = js.get("usage") or {}
        p = parse_point(text, self.family)
        if p is None:
            return GroundOut(None, None, text, ms, int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0))
        x, y = p
        if self.family in ("uitars", "qwen25-abs"):
            rh, rw = smart_resize(h, w)
            x, y = 1000.0 * x / rw, 1000.0 * y / rh
        return GroundOut(int(round(min(1000, max(0, x)))), int(round(min(1000, max(0, y)))), text, ms,
                         int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0))

    def _call_tagged(self, body: dict, tag: str) -> dict:
        key, self.key = self.key, tag
        try:
            return self._call(body)
        finally:
            self.key = key


def point_in_box(x: Optional[int], y: Optional[int], box1000: list, pad: float = 0.0) -> bool:
    if x is None or y is None:
        return False
    x0, y0, x1, y1 = box1000
    return x0 - pad <= x <= x1 + pad and y0 - pad <= y <= y1 + pad
