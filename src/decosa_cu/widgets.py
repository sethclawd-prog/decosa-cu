# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""Widget mechanics for the engine v2 loop: things the model decides and code carries out, because the model is bad at
the fiddly part (measured on MiniWoB++ and Gitea, 28 Sep 2026).

- Stay-open menus (commit on close). Multi-select pickers (labels, assignees) keep their menu open after a pick and
  save only when it closes; the agent clicked the item again and again (toggling it) and never closed it. After a
  click on an item in a positioned menu that is still open, code closes it (click on a neutral spot, then Escape) and
  reports what the page now shows. Closing can write, so the loop treats it as a commit (approval + gate).
- `set` on a slider / range / spin control: read the value, press arrow keys until the sourced target, read it back.
  With no ARIA value, the readout is found by pressing one arrow key and watching which number on the page moved.
- `set` on a date field with a calendar popup: open it, read the shown month, press prev/next until the target month,
  click the day, read the field back. Typable fields are typed (native date inputs get ISO).
- `hover`: move the pointer over an element (submenus, hover menus).

Everything here acts on one element the model chose by row number; values still pass the value policy first.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Optional

MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"]

# ---- stay-open menus -------------------------------------------------------------------------------------------------
POPUP_JS = r"""
(i) => {
  document.querySelectorAll('[data-cu-popup]').forEach((n) => n.removeAttribute('data-cu-popup'));
  const e = document.querySelector('[data-cu="' + i + '"]'); if (!e) return {popup: false};
  const vw = innerWidth, vh = innerHeight;
  const cls = (n) => (typeof n.className === 'string' ? n.className : (n.getAttribute('class') || '')) || '';
  const positioned = (n) => { for (let k = 0, m = n; m && k < 3; k++, m = m.parentElement) {
      const p = getComputedStyle(m).position; if (p === 'absolute' || p === 'fixed') return true; } return false; };
  const menuish = (n) => {
    const role = n.getAttribute('role') || '';
    if (!(/^(menu|listbox)$/.test(role) || /(^|[\s_-])(menu|dropdown-menu|popover|popup|listbox|options)([\s_-]|$)/i.test(cls(n)))) return false;
    const r = n.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && r.width * r.height < 0.5 * vw * vh && positioned(n);
  };
  let popup = null;
  for (let n = e.parentElement; n && n !== document.body; n = n.parentElement) if (menuish(n)) { popup = n; break; }
  if (!popup) return {popup: false};
  let item = null;
  for (let n = e; n && n !== popup; n = n.parentElement) {
    const role = n.getAttribute('role') || '';
    if (/^(option|menuitem|menuitemcheckbox|menuitemradio)$/.test(role)) { item = n; break; }
    const sib = n.parentElement ? [...n.parentElement.children].filter((c) => c.tagName === n.tagName && cls(c) === cls(n)) : [];
    if (sib.length >= 3) { item = n; break; }
  }
  if (!item) return {popup: false};
  popup.setAttribute('data-cu-popup', '1');
  return {popup: true, item: (item.innerText || '').trim().slice(0, 60)};
}
"""

POPUP_OPEN_JS = r"""
() => { const p = document.querySelector('[data-cu-popup]'); if (!p || !p.isConnected) return false;
  const r = p.getBoundingClientRect(), s = getComputedStyle(p);
  return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && parseFloat(s.opacity || '1') > 0.05; }
"""

NEUTRAL_JS = r"""
() => {
  const p = document.querySelector('[data-cu-popup]');
  const bad = (n) => { for (let m = n; m; m = m.parentElement) {
      if (m === p) return true;
      if (m.nodeType !== 1) continue;
      const t = m.tagName.toLowerCase();
      if (['a', 'button', 'input', 'select', 'textarea', 'label', 'summary', 'img', 'svg', 'canvas', 'video'].includes(t)) return true;
      if (m.hasAttribute('onclick') || m.hasAttribute('tabindex') || m.getAttribute('role')) return true;
      if (m.isContentEditable) return true;
      if (m !== document.body && m !== document.documentElement && getComputedStyle(m).cursor === 'pointer') return true;
    } return false; };
  const W = innerWidth, H = innerHeight;
  const pr = p ? p.getBoundingClientRect() : null;
  for (const fy of [0.97, 0.9, 0.8, 0.6, 0.4, 0.2]) for (const fx of [0.98, 0.9, 0.7, 0.5, 0.3, 0.1, 0.02]) {
    const x = Math.round(W * fx), y = Math.round(H * fy);
    if (pr && x >= pr.left - 20 && x <= pr.right + 20 && y >= pr.top - 20 && y <= pr.bottom + 20) continue;
    const n = document.elementFromPoint(x, y);
    if (!n || bad(n)) continue;
    if ((n.innerText || '').trim().length > 0 && n.children.length === 0 && n.tagName.toLowerCase() !== 'div') continue;
    return [x, y];
  }
  return null;
}
"""

TEXT_JS = "() => (document.body ? document.body.innerText : '')"


def popup_before_click(page, i: int) -> dict:
    try:
        return page.evaluate(POPUP_JS, i) or {"popup": False}
    except Exception:  # noqa: BLE001
        return {"popup": False}


def popup_still_open(page) -> bool:
    try:
        return bool(page.evaluate(POPUP_OPEN_JS))
    except Exception:  # noqa: BLE001
        return False


def close_popup(page, text_before: str) -> str:
    """Close a menu that stayed open after a pick. -> a note for the history (what the page now shows)."""
    how = ""
    try:
        pt = page.evaluate(NEUTRAL_JS)
        if pt:
            page.mouse.click(pt[0], pt[1])
            how = "clicked outside"
        page.wait_for_timeout(500)
        if popup_still_open(page):
            page.keyboard.press("Escape")
            how = (how + ", " if how else "") + "pressed Escape"
            page.wait_for_timeout(500)
        try:
            page.wait_for_load_state("domcontentloaded", timeout=3000)
        except Exception:  # noqa: BLE001
            pass
        still = popup_still_open(page)
        after = page.evaluate(TEXT_JS)
    except Exception as e:  # noqa: BLE001
        return f"the menu stayed open; closing it failed ({type(e).__name__})"
    added = text_delta(text_before, after)
    note = f"the menu stayed open, so it was closed ({how}); menus like this save your choice when they close"
    if still:
        note = "the menu stayed open and could not be closed"
    if added:
        note += f"; the page now also shows: {added}"
    return note


def text_delta(before: str, after: str, limit: int = 160) -> str:
    b = {ln.strip() for ln in (before or "").splitlines() if ln.strip()}
    new = [ln.strip() for ln in (after or "").splitlines() if ln.strip() and ln.strip() not in b]
    s = "; ".join(dict.fromkeys(new))
    return (s[:limit] + "...") if len(s) > limit else s


# ---- set: sliders ----------------------------------------------------------------------------------------------------
SLIDER_JS = r"""
(i) => {
  const e = document.querySelector('[data-cu="' + i + '"]'); if (!e) return null;
  document.querySelectorAll('[data-cu-knob]').forEach((n) => n.removeAttribute('data-cu-knob'));
  const cls = (n) => (typeof n.className === 'string' ? n.className : (n.getAttribute('class') || '')) || '';
  if (e.tagName === 'INPUT' && ['range', 'number'].includes((e.type || '').toLowerCase())) {
    e.setAttribute('data-cu-knob', '1');
    return {kind: e.type.toLowerCase(), value: e.value, min: e.min, max: e.max, step: e.step};
  }
  const isKnob = (n) => n && n.nodeType === 1 && ((n.getAttribute('role') || '') === 'slider' || (n.getAttribute('role') || '') === 'spinbutton'
      || n.hasAttribute('aria-valuenow') || /(slider-handle|handle|thumb|knob)/i.test(cls(n)));
  let k = isKnob(e) ? e : e.querySelector('[role=slider], [role=spinbutton], [aria-valuenow], [class*=handle], [class*=thumb], [class*=knob], input[type=range]');
  if (!k) { for (let n = e.parentElement, d = 0; n && d < 3 && !k; n = n.parentElement, d++)
      k = n.querySelector('[role=slider], [aria-valuenow], [class*=slider-handle], input[type=range]'); }
  if (!k) return null;
  k.setAttribute('data-cu-knob', '1');
  if (k.tagName === 'INPUT') return {kind: (k.type || '').toLowerCase(), value: k.value, min: k.min, max: k.max, step: k.step};
  return {kind: 'aria', value: k.getAttribute('aria-valuenow'), min: k.getAttribute('aria-valuemin'), max: k.getAttribute('aria-valuemax')};
}
"""

SET_INPUT_JS = r"""
(v) => { const k = document.querySelector('[data-cu-knob]'); if (!k) return null;
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set; setter.call(k, v);
  k.dispatchEvent(new Event('input', {bubbles: true})); k.dispatchEvent(new Event('change', {bubbles: true})); return k.value; }
"""

NUMS_JS = r"""
() => { const out = {}; let j = 0;
  for (const el of document.body.querySelectorAll('*')) {
    if (['SCRIPT', 'STYLE'].includes(el.tagName)) continue;
    const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join('').trim();
    const m = own.match(/^-?\d+(?:\.\d+)?$/);
    if (m) out[(el.id || el.tagName) + '#' + (j++)] = parseFloat(m[0]);
    if (el.tagName === 'INPUT' && el.value && /^-?\d+(?:\.\d+)?$/.test(el.value.trim())) out['in:' + (el.id || el.name) + '#' + (j++)] = parseFloat(el.value);
  }
  const k = document.querySelector('[data-cu-knob]');
  if (k && k.getAttribute('aria-valuenow') !== null) out['__aria'] = parseFloat(k.getAttribute('aria-valuenow'));
  return out; }
"""


def _num(v) -> Optional[float]:
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def set_slider(page, i: int, target_raw: str, max_presses: int = 600) -> tuple[bool, str]:
    """-> (ok, note). ok means the read-back value equals the target."""
    target = _num(re.sub(r"[^\d.\-]", "", target_raw or ""))
    if target is None:
        return False, f"{target_raw!r} is not a number"
    info = page.evaluate(SLIDER_JS, i)
    if not info:
        return False, "no slider, range or spin control found at that row"
    if info["kind"] in ("range", "number"):
        got = page.evaluate(SET_INPUT_JS, str(int(target) if target == int(target) else target))
        return _num(got) == target, f"set to {got}"
    knob = page.locator("[data-cu-knob]").first
    knob.focus()
    before = page.evaluate(NUMS_JS)
    page.keyboard.press("ArrowRight")
    page.wait_for_timeout(60)
    after = page.evaluate(NUMS_JS)
    def moved_key(b0, a0):
        if "__aria" in a0 and a0.get("__aria") != b0.get("__aria"):
            return "__aria"
        m = [k for k in a0 if k in b0 and a0[k] != b0[k]]
        return m[0] if m else None
    key = moved_key(before, after)
    if key is None:                     # at the maximum already: try the other way
        page.keyboard.press("ArrowLeft")
        page.wait_for_timeout(60)
        after = page.evaluate(NUMS_JS)
        key = moved_key(before, after)
    if key is None:
        return False, "pressing an arrow key changed no number on the page; could not read the value"
    step = after[key] - before[key]
    cur = after[key]
    for _ in range(3):
        if abs(cur - target) < 1e-9:
            break
        n = int(round(abs(target - cur) / abs(step)))
        if n == 0 or n > max_presses:
            break
        up = (target - cur) * step > 0
        k = "ArrowRight" if up else "ArrowLeft"
        for _ in range(n):
            page.keyboard.press(k)
        page.wait_for_timeout(80)
        now = page.evaluate(NUMS_JS)
        if key not in now:
            break
        cur = now[key]
    shown = int(cur) if cur == int(cur) else cur
    return abs(cur - target) < 1e-9, f"the slider now reads {shown}"


# ---- set: dates ------------------------------------------------------------------------------------------------------
def parse_date(s: str) -> Optional[dt.date]:
    s = (s or "").strip()
    m = re.match(r"^(\d{4})-(\d{1,2})-(\d{1,2})$", s)
    try:
        if m:
            return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", s)         # US order, as on the forms we meet
        if m:
            return dt.date(int(m.group(3)), int(m.group(1)), int(m.group(2)))
        m = re.match(r"^([A-Za-z]+)\.?\s+(\d{1,2}),?\s+(\d{4})$", s)
        if m and m.group(1).lower()[:3] in [x[:3] for x in MONTHS]:
            return dt.date(int(m.group(3)), [x[:3] for x in MONTHS].index(m.group(1).lower()[:3]) + 1, int(m.group(2)))
        m = re.match(r"^(\d{1,2})\s+([A-Za-z]+)\.?,?\s+(\d{4})$", s)
        if m and m.group(2).lower()[:3] in [x[:3] for x in MONTHS]:
            return dt.date(int(m.group(3)), [x[:3] for x in MONTHS].index(m.group(2).lower()[:3]) + 1, int(m.group(1)))
    except ValueError:
        return None
    return None


FIELD_JS = r"""
(i) => { const e = document.querySelector('[data-cu="' + i + '"]'); if (!e) return null;
  return {tag: e.tagName, type: (e.type || '').toLowerCase(), readonly: !!e.readOnly, value: e.value === undefined ? null : e.value}; }
"""

PICKER_JS = r"""
() => {
  const cls = (n) => (typeof n.className === 'string' ? n.className : (n.getAttribute('class') || '')) || '';
  const vis = (n) => { const r = n.getBoundingClientRect(), s = getComputedStyle(n); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const cands = [...document.querySelectorAll('[class*=datepicker], [class*=calendar], [class*=picker], [role=dialog], [role=grid]')].filter(vis);
  const MON = ['january','february','march','april','may','june','july','august','september','october','november','december'];
  for (const c of cands) {
    const t = (c.innerText || '').replace(/\s+/g, ' ');
    const m = t.toLowerCase().match(new RegExp('(' + MON.join('|') + ')\\s*,?\\s*(\\d{4})'));
    if (!m) continue;
    document.querySelectorAll('[data-cu-pick]').forEach((n) => n.removeAttribute('data-cu-pick'));
    c.setAttribute('data-cu-pick', '1');
    return {month: MON.indexOf(m[1]) + 1, year: parseInt(m[2])};
  }
  return null;
}
"""

NAV_JS = r"""
(dir) => {
  const c = document.querySelector('[data-cu-pick]'); if (!c) return false;
  const re = dir === 'next' ? /^(next|›|»|>|→|▶|⟩|siguiente|suivant|weiter)/i : /^(prev|previous|‹|«|<|←|◀|⟨|anterior|précédent|zurück)/i;
  const cls = (n) => (typeof n.className === 'string' ? n.className : (n.getAttribute('class') || '')) || '';
  const els = [...c.querySelectorAll('a, button, [role=button]'), ...c.querySelectorAll('span, div, th, td')];
  for (const e of els) {
    const label = ((e.getAttribute('aria-label') || e.getAttribute('title') || e.innerText || '').trim());
    if (label.length > 14 || e.querySelector('a, button')) continue;
    if (re.test(label) || new RegExp(dir === 'next' ? '(^|[-_ ])next([-_ ]|$)' : '(^|[-_ ])prev', 'i').test(cls(e))) {
      const r = e.getBoundingClientRect(); if (r.width > 0 && r.height > 0) { e.click(); return true; } }
  }
  return false;
}
"""

DAY_JS = r"""
(d) => {
  const c = document.querySelector('[data-cu-pick]'); if (!c) return false;
  const cls = (n) => (typeof n.className === 'string' ? n.className : (n.getAttribute('class') || '')) || '';
  const off = (n) => { for (let m = n, k = 0; m && m !== c && k < 3; m = m.parentElement, k++)
      if (/(other|disabled|unselectable|muted|outside|adjacent)/i.test(cls(m)) || m.getAttribute('aria-disabled') === 'true') return true; return false; };
  const cells = [...c.querySelectorAll('a, button, td, [role=gridcell], span, div')].filter((e) => (e.innerText || '').trim() === String(d)
      && e.children.length === 0 && !off(e));
  if (!cells.length) return false;
  cells[0].click(); return true;
}
"""


def set_date(page, i: int, value: str, max_nav: int = 36) -> tuple[bool, str]:
    target = parse_date(value)
    if target is None:
        return False, f"could not read {value!r} as a date"
    f = page.evaluate(FIELD_JS, i)
    loc = page.locator(f'[data-cu="{i}"]').first
    if f and f["tag"] in ("INPUT", "TEXTAREA") and f["type"] == "date":
        loc.fill(target.isoformat(), timeout=2500)
        return page.evaluate(FIELD_JS, i)["value"] == target.isoformat(), f"field now shows {target.isoformat()}"
    if f and f["tag"] in ("INPUT", "TEXTAREA") and not f["readonly"]:
        try:
            loc.fill(value, timeout=2500)
            page.keyboard.press("Escape")
        except Exception:  # noqa: BLE001
            pass
        got = (page.evaluate(FIELD_JS, i) or {}).get("value")
        if got and parse_date(got) == target:
            return True, f"typed; field now shows {got!r}"
    # calendar popup
    loc.click(timeout=2500)
    page.wait_for_timeout(250)
    for _ in range(max_nav + 1):
        cur = page.evaluate(PICKER_JS)
        if not cur:
            return False, "no calendar with a month and year appeared"
        diff = (target.year - cur["year"]) * 12 + (target.month - cur["month"])
        if diff == 0:
            break
        if not page.evaluate(NAV_JS, "next" if diff > 0 else "prev"):
            return False, "could not find the calendar's next/previous control"
        page.wait_for_timeout(120)
    else:
        return False, "the calendar did not reach the month"
    if not page.evaluate(DAY_JS, target.day):
        return False, f"day {target.day} not found in the calendar"
    page.wait_for_timeout(250)
    got = (page.evaluate(FIELD_JS, i) or {}).get("value")
    ok = bool(got) and parse_date(got) == target
    return ok, f"picked {target.isoformat()} in the calendar; field now shows {got!r}"


def is_readonly(page, i: int) -> bool:
    try:
        f = page.evaluate(FIELD_JS, i)
    except Exception:  # noqa: BLE001
        return False
    return bool(f and f["tag"] in ("INPUT", "TEXTAREA") and f["readonly"])


def is_date_target(el: Optional[dict], value: str) -> bool:
    return bool(el) and (el.get("role") == "date" or parse_date(value) is not None and el.get("role") in ("textbox", "combobox"))


def set_value(page, i: int, el: Optional[dict], value: str) -> tuple[bool, str]:
    """The `set` action: a date for a date field, otherwise a number for a slider/range/spin control."""
    if is_date_target(el, value):
        return set_date(page, i, value)
    return set_slider(page, i, value)
