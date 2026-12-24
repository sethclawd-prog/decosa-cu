# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""The mixed observer: a numbered element table (with each element's position) plus a screenshot of the same region.

The v1 table (flight recorder) listed only a[href], button, input, select, textarea and a few ARIA roles. Pages built
from <span>/<div> with click handlers, SVG shapes, colour boxes and plain text came out empty, which was the biggest
single failure on MiniWoB. v2 also lists:
  - elements that look clickable (cursor: pointer, onclick, tabindex, more ARIA roles), outside any listed control;
  - text leaves (an element's own text), so a word on the page can be clicked by number;
  - SVG shapes and small colour boxes, with a colour name;
  - scrollable containers and canvases (targets for scroll, drag and coordinate clicks).
Each row carries its centre in the screenshot's 0-1000 frame, so the model can ground a coordinate on a row, or pick
a spot the table doesn't cover.
"""
from __future__ import annotations

import base64
import time
import hashlib
import io
import json
from typing import Any

EXTRACT_JS = r"""
(opts) => {
  const maxEls = opts.max || 160;
  const clip = opts.clip || {x: 0, y: 0, width: window.innerWidth, height: window.innerHeight};
  const clean = (t) => (t || '').replace(/\s+/g, ' ').trim();
  const vis = (el) => {
    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && parseFloat(s.opacity || '1') > 0.05;
  };
  const COLORS = {red:[255,0,0], green:[0,128,0], lime:[0,255,0], blue:[0,0,255], yellow:[255,255,0], orange:[255,165,0], purple:[128,0,128],
    magenta:[255,0,255], cyan:[0,255,255], pink:[255,192,203], brown:[165,42,42], black:[0,0,0], white:[255,255,255], gray:[128,128,128],
    navy:[0,0,128], teal:[0,128,128], olive:[128,128,0], maroon:[128,0,0], aqua:[0,255,255], silver:[192,192,192], violet:[238,130,238], gold:[255,215,0], indigo:[75,0,130]};
  const colorName = (c) => {
    const m = (c || '').match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?/);
    if (!m) { const k = (c || '').toLowerCase(); return COLORS[k] ? k : ''; }
    if (m[4] !== undefined && parseFloat(m[4]) < 0.1) return '';
    const v = [+m[1], +m[2], +m[3]]; let best = '', bd = 1e9;
    for (const [n, w] of Object.entries(COLORS)) { const d = (v[0]-w[0])**2 + (v[1]-w[1])**2 + (v[2]-w[2])**2; if (d < bd) { bd = d; best = n; } }
    return best;
  };
  const Q = 'a[href], button, input:not([type=hidden]), select, textarea, [role=button], [role=link], [role=checkbox], [role=radio], [role=tab], ' +
            '[role=menuitem], [role=option], [role=treeitem], [role=switch], [role=slider], [role=combobox], [role=textbox], [role=spinbutton], ' +
            '[contenteditable=""], [contenteditable=true], summary';
  document.querySelectorAll('[data-cu]').forEach((e) => e.removeAttribute('data-cu'));
  const rows = [], els = [];
  const interactive = new Set(document.querySelectorAll(Q));
  const inInteractive = (el) => { for (let p = el.parentElement; p; p = p.parentElement) if (interactive.has(p)) return true; return false; };
  const ownText = (el) => clean([...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join(' '));
  const labelOf = (el) => {
    const tag = el.tagName.toLowerCase(), type = (el.getAttribute('type') || '').toLowerCase();
    let name = el.getAttribute('aria-label') || '';
    if (!name && el.getAttribute('aria-labelledby')) { const l = document.getElementById(el.getAttribute('aria-labelledby')); if (l) name = l.innerText; }
    if (!name && el.id) { const l = document.querySelector('label[for="' + CSS.escape(el.id) + '"]'); if (l) name = l.innerText; }
    if (!name && el.closest('label')) name = el.closest('label').innerText;
    if (!name && (tag === 'input' || tag === 'textarea')) name = el.getAttribute('placeholder') || el.getAttribute('name') || el.id || '';
    if (!name) name = el.innerText || (type === 'submit' || type === 'button' ? el.value : '') || el.getAttribute('title') || el.getAttribute('alt') || '';
    return clean(name);
  };
  const hint = (el, row) => {
    const c = (typeof el.className === 'string' ? el.className : (el.getAttribute('class') || '')) || '';
    if (/(slider-handle|ui-slider-handle|slider-thumb)/i.test(c) || el.getAttribute('role') === 'slider') row.widget = 'slider';
    const sub = el.getAttribute('aria-haspopup') === 'true' || el.getAttribute('aria-haspopup') === 'menu'
      || [...el.children].some((ch) => /^(UL|OL)$/.test(ch.tagName) || ch.getAttribute('role') === 'menu');
    if (sub) row.submenu = true;
    if (el.getAttribute('aria-selected') === 'true' || el.getAttribute('aria-pressed') === 'true' || el.getAttribute('aria-current') === 'true'
        || /(^|\s)(selected|checked)(\s|$)/.test(c)) row.selected = true;
  };
  const push = (el, row, isInteractive) => {
    if (isInteractive) hint(el, row);
    const r = el.getBoundingClientRect();
    row.box = [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)];
    const cx = r.left + r.width / 2 - clip.x, cy = r.top + r.height / 2 - clip.y;
    row.at = [Math.round(1000 * cx / clip.width), Math.round(1000 * cy / clip.height)];
    if (cx < 0 || cy < 0 || cx > clip.width || cy > clip.height) row.offscreen = true;
    row.interactive = isInteractive;
    rows.push(row); els.push(el);
  };
  const all = document.body ? document.body.querySelectorAll('*') : [];
  for (const el of all) {
    const tag = el.tagName.toLowerCase();
    if (['script', 'style', 'noscript', 'head', 'meta', 'link', 'br', 'option', 'title'].includes(tag)) continue;
    if (el.closest('[aria-hidden=true]')) continue;
    if (!vis(el)) continue;
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (interactive.has(el)) {
      let role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'select' ? 'combobox' : tag === 'textarea' ? 'textbox'
        : tag === 'input' ? ({checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button', range: 'slider',
                              number: 'spinbutton', date: 'date', time: 'time', password: 'password'}[type] || 'textbox') : tag === 'summary' ? 'button' : tag);
      const row = {role, name: labelOf(el).slice(0, 120)};
      if ((tag === 'input' && !['checkbox', 'radio', 'submit', 'button', 'reset'].includes(type)) || tag === 'textarea')
        row.value = type === 'password' ? (el.value ? '(filled)' : '') : el.value;
      if (el.isContentEditable) row.value = clean(el.innerText).slice(0, 200);
      if (type === 'password') row.secret = true;
      if (tag === 'input' && (type === 'checkbox' || type === 'radio')) row.checked = el.checked;
      if (el.getAttribute('aria-checked')) row.checked = el.getAttribute('aria-checked') === 'true';
      if (el.getAttribute('aria-expanded')) row.expanded = el.getAttribute('aria-expanded') === 'true';
      if (tag === 'select') { row.options = [...el.options].map((o) => clean(o.text)); row.value = el.selectedIndex >= 0 ? clean(el.options[el.selectedIndex].text) : ''; }
      if (el.disabled) row.disabled = true;
      if (el.readOnly && (tag === 'input' || tag === 'textarea')) row.readonly = true;
      if (document.activeElement === el) row.focused = true;
      if ((tag === 'button' || (tag === 'input' && type === 'submit')) && el.form && (el.type || '').toLowerCase() === 'submit') row.form_submit = true;
      push(el, row, true);
      continue;
    }
    if (inInteractive(el)) continue;
    if (el.namespaceURI === 'http://www.w3.org/2000/svg') {
      if (['circle', 'rect', 'ellipse', 'polygon', 'path', 'line', 'polyline', 'text'].includes(tag)) {
        const s = getComputedStyle(el);
        const row = {role: tag === 'text' ? 'svg-text' : 'shape', name: tag === 'text' ? clean(el.textContent) : tag};
        const c = colorName(s.fill) || colorName(s.stroke);
        if (c) row.color = c;
        push(el, row, false);
      }
      continue;
    }
    if (tag === 'canvas') { push(el, {role: 'canvas', name: el.id || 'canvas'}, false); continue; }
    const s = getComputedStyle(el);
    const t = ownText(el);
    const r = el.getBoundingClientRect();
    const pointer = s.cursor === 'pointer' && (!el.parentElement || getComputedStyle(el.parentElement).cursor !== 'pointer');
    const clickable = pointer || el.hasAttribute('onclick') || (el.hasAttribute('tabindex') && el.getAttribute('tabindex') !== '-1');
    const scrollable = (s.overflowY === 'auto' || s.overflowY === 'scroll') && el.scrollHeight > el.clientHeight + 4;
    if (scrollable) { push(el, {role: 'scrollable', name: clean(el.id || el.className || 'area').slice(0, 40), scroll: [el.scrollTop, el.scrollHeight - el.clientHeight]}, false); }
    if (clickable) { push(el, {role: 'clickable', name: clean(el.innerText || el.getAttribute('title') || '').slice(0, 120)}, true); continue; }
    if (t) { push(el, {role: 'text', name: t.slice(0, 120)}, false); continue; }
    if (!el.children.length && r.width <= 120 && r.height <= 120) {
      const c = colorName(s.backgroundColor);
      if (c && c !== 'white') push(el, {role: 'box', name: '', color: c}, false);
    }
  }
  // repeated names get their container's heading (the "Add to cart" problem)
  const count = {};
  rows.forEach((r) => { count[r.role + '|' + r.name] = (count[r.role + '|' + r.name] || 0) + 1; });
  rows.forEach((r, k) => {
    if (r.interactive && r.name && count[r.role + '|' + r.name] > 1) {
      const box = els[k].closest('article, li, tr, [class*=item], [class*=card], [class*=product]');
      const h = box && box.querySelector('h1, h2, h3, h4, [class*=name], [class*=title]');
      if (h && clean(h.innerText) && clean(h.innerText) !== r.name) r.name = r.name + ' (' + clean(h.innerText).slice(0, 60) + ')';
    }
  });
  // keep interactive rows first when there are too many
  let keep = rows.map((r, k) => k);
  if (keep.length > maxEls) {
    const inter = keep.filter((k) => rows[k].interactive), rest = keep.filter((k) => !rows[k].interactive);
    keep = inter.concat(rest.filter((k) => !rows[k].offscreen)).slice(0, maxEls).sort((a, b) => a - b);
  }
  const start = opts.start || 0;
  const out = keep.map((k, j) => { rows[k].i = start + j + 1; els[k].setAttribute('data-cu', String(start + j + 1)); return rows[k]; });
  const main = document.querySelector('main') || document.body;
  const text = (main ? main.innerText : '').replace(/\n{3,}/g, '\n\n').slice(0, 6000);
  const ae = document.activeElement;
  return {elements: out, text, total: rows.length, focused: ae && ae.getAttribute ? ae.getAttribute('data-cu') : null,
          scroll: [window.scrollX, window.scrollY, document.documentElement.scrollHeight - window.innerHeight]};
}
"""



def viewport(page) -> tuple[int, int]:
    """The page's viewport in CSS px: the emulated size when we launched the browser, else the window's own (a browser
    the person already had open, attached over CDP, has no emulated viewport)."""
    vs = getattr(page, "viewport_size", None)
    if vs:
        return int(vs.get("width", 1280)), int(vs.get("height", 800))
    try:
        w, h = page.evaluate("() => [window.innerWidth, window.innerHeight]")
        return int(w) or 1280, int(h) or 800
    except Exception:  # noqa: BLE001
        return 1280, 800


def frame_rows(page, clip: dict | None, max_elements: int, start: int) -> tuple[list[dict], str]:
    """Rows from the page's visible iframes (same- or cross-origin; Playwright reaches both), numbered after the top
    document's rows, with boxes moved into the top viewport. Frames whose <iframe> is hidden (display:none, zero size,
    off-screen) are skipped: an app shell that keeps other tabs alive as hidden iframes (OpenEMR) must not offer their
    controls. Each row carries `_frame` (the Playwright Frame) so the executor acts in the right document."""
    rows, texts = [], []
    vw, vh = viewport(page)
    for fr in page.frames:
        if fr == page.main_frame:
            continue
        try:
            fe = fr.frame_element()
            if not fe.is_visible():
                continue
            box = fe.bounding_box()          # in the top viewport (nested frames included)
        except Exception:  # noqa: BLE001 - detached frame
            continue
        if not box or box["width"] < 4 or box["height"] < 4 or box["x"] >= vw or box["y"] >= vh or box["x"] + box["width"] <= 0 or box["y"] + box["height"] <= 0:
            continue
        # a hidden ancestor iframe hides this one too
        hidden, p = False, fr.parent_frame
        while p is not None and p != page.main_frame:
            try:
                if not p.frame_element().is_visible():
                    hidden = True
                    break
            except Exception:  # noqa: BLE001
                hidden = True
                break
            p = p.parent_frame
        if hidden:
            continue
        c = clip or {"x": 0, "y": 0, "width": vw, "height": vh}
        fclip = {"x": c["x"] - box["x"], "y": c["y"] - box["y"], "width": c["width"], "height": c["height"]}
        try:
            js = fr.evaluate(EXTRACT_JS, {"max": max(20, max_elements - start - len(rows)), "clip": fclip, "start": start + len(rows)})
        except Exception:  # noqa: BLE001
            continue
        for e in js["elements"]:
            b = e["box"]
            e["box"] = [round(b[0] + box["x"]), round(b[1] + box["y"]), b[2], b[3]]
            e["_frame"] = fr
            e["frame"] = (fr.name or fr.url or "")[:80]
            # a row outside its frame's visible box is off-screen for the person
            if b[0] + b[2] / 2 < 0 or b[1] + b[3] / 2 < 0 or b[0] + b[2] / 2 > box["width"] or b[1] + b[3] / 2 > box["height"]:
                e["offscreen"] = True
        rows += js["elements"]
        if js.get("text"):
            texts.append(js["text"])
        if start + len(rows) >= max_elements * 2:
            break
    return rows, "\n".join(texts)


# What Playwright says when the document goes away while it is being read.
_NAVIGATED = ("Execution context was destroyed", "Cannot find context with specified id", "Frame was detached",
              "Unable to retrieve content because the page is navigating")
_READ_AGAIN = (*_NAVIGATED, "Unable to capture screenshot")      # the last: a machine too busy to draw the page in time
READ_WAIT_S = 20.0       # as long as a page load may take (agent.ANSWER_WAIT_S)


def observe(page, **kw) -> dict:
    """{url, title, elements, text, screenshot_b64 (PNG or None), clip, sig}. frames=True adds rows from visible iframes.

    A click that saves often navigates, and the page can go away while it is being read. Reading changes nothing in the
    application, so the read is repeated on the new page for up to READ_WAIT_S seconds; then the last error is raised."""
    end, again = time.monotonic() + READ_WAIT_S, False
    while True:
        try:
            return _observe(page, **kw)
        except Exception as e:  # noqa: BLE001 - Playwright's error class is not imported here
            left = end - time.monotonic()
            if (again and left <= 0) or not any(m in str(e) for m in _READ_AGAIN):
                raise
            again = True               # a first read can itself wait longer than READ_WAIT_S for a slow page: one more is always due
        try:
            page.wait_for_load_state("domcontentloaded", timeout=max(1, left * 1000))
        except Exception:  # noqa: BLE001 - still loading: the next read decides
            pass
        page.wait_for_timeout(100)


def _observe(page, *, clip: dict | None = None, shot: bool = True, scale: float = 1.0, max_elements: int = 160,
            v1: bool = False, fmt: str = "png", frames: bool = False) -> dict:
    if v1:
        # the text-only v1 extractor (the flight recorder SDK's, Apache-2.0), kept so benches can run the old observer
        # through the new loop; imported here so the engine has no import-time dependency outside decosa_cu
        from decosa_api.verticals.flight.sdk.playwright_agent import EXTRACT_JS as EXTRACT_JS_V1
        js = page.evaluate(EXTRACT_JS_V1)
        # v1 tags data-fr; mirror it to data-cu so one executor serves both
        page.evaluate("() => document.querySelectorAll('[data-fr]').forEach(e => e.setAttribute('data-cu', e.getAttribute('data-fr')))")
        for e in js["elements"]:
            e["interactive"] = True
    else:
        js = page.evaluate(EXTRACT_JS, {"max": max_elements, "clip": clip})
        if frames:
            extra, ftext = frame_rows(page, clip, max_elements, len(js["elements"]))
            if extra:
                js["elements"] = js["elements"] + extra
                js["text"] = (js.get("text", "") + "\n" + ftext)[:12000]
                if not js.get("focused"):
                    js["focused"] = next((str(e["i"]) for e in extra if e.get("focused")), None)
    b64 = None
    if shot:
        kw = {"type": fmt} if fmt == "png" else {"type": "jpeg", "quality": 70}
        if clip:
            kw["clip"] = clip
        b64 = base64.b64encode(page.screenshot(**kw)).decode()
    return {"url": page.url, "title": page.title(), "elements": js["elements"], "text": js.get("text", ""), "screenshot_b64": b64,
            "mime": "image/png" if fmt == "png" else "image/jpeg",
            "clip": clip, "sig": signature(page.url, js), "focused": js.get("focused")}


def signature(url: str, js: dict) -> str:
    """A cheap fingerprint of what the page shows: URL, text and every field's value/checked state."""
    parts = [url, js.get("text", "")]
    for e in js.get("elements", []):
        parts.append(f"{e.get('role')}|{e.get('name')}|{e.get('value', '')}|{e.get('checked', '')}|{e.get('expanded', '')}|{e.get('box')}|{e.get('frame', '')}")
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:16]


def element_table(elements: list[dict], *, coords: bool = True, hints: bool = False, states: bool = False) -> str:
    lines = []
    for e in elements:
        s = f"[{e['i']}] {e['role']}"
        if e.get("name"):
            s += f" \"{e['name']}\""
        if e.get("color"):
            s += f" color={e['color']}"
        if "value" in e and not e.get("secret"):
            s += f" value=\"{str(e['value'])[:80]}\""
        if e.get("secret"):
            s += " (password field)"
        if "checked" in e:
            s += " checked" if e["checked"] else " unchecked"
        if "expanded" in e:
            s += " expanded" if e["expanded"] else " collapsed"
        if "options" in e:
            s += " options=" + json.dumps(e["options"][:30], ensure_ascii=False)
        if hints and e.get("widget") == "slider":
            s += " (slider handle)"
        if states and e.get("selected") and "checked" not in e:
            s += " (selected)"
        if hints and e.get("submenu"):
            s += " (has submenu)"
        if e.get("disabled"):
            s += " (disabled)"
        if e.get("focused"):
            s += " (focused)"
        if e.get("scroll"):
            s += f" scroll={e['scroll'][0]}/{e['scroll'][1]}"
        if coords and e.get("at"):
            s += " (off-screen)" if e.get("offscreen") else f" @{e['at'][0]},{e['at'][1]}"
        lines.append(s)
    return "\n".join(lines) or "(no elements)"
