# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""Compiled flows: record a successful run once, replay it cheaply on every later run.

A flow is a JSON artefact: the executed steps, each with how to find its target again (role + accessible name, a CSS
path, the recorded position) and its value as a template over named parameters ({{name}}). Replay runs with no model
calls while every step resolves and has the effect it had when recorded. When a step breaks (the page changed, a target
is missing or ambiguous, an action has no effect), replay hands the rest of the task to the agent ("repair"), which
costs model calls only from that point.

The same code rails apply on replay as in agent.run: values must be sourced (the parameters come from the caller),
password fields take only {{secret:NAME}}, commit clicks go through the approval hook, and the injection flag runs on
every page.

  flow = compile_flow_multi([(run1.trace, {"user": "ann"}), (run2.trace, {"user": "bob"})], task_template="Log in as {{user}}")
  out  = replay(page, flow, params={"user": "bob"}, chat=chat, hooks=hooks)
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Optional

from decosa_cu import agent as AG
from decosa_cu import observe as O
from decosa_cu import policy as PL
from decosa_cu import widgets as W

FLOW_VERSION = 1
PARAM = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,40})\}\}")


def templatise(s: str, params: dict[str, str]) -> str:
    """Replace parameter values in s with {{name}} (longest value first)."""
    if not s:
        return s
    for k, v in sorted(params.items(), key=lambda kv: -len(kv[1] or "")):
        if v and len(v) >= 1:
            s = re.sub(r"(?<![\w])" + re.escape(v) + r"(?![\w])", "{{" + k + "}}", s)
    return s


def render(s: str, params: dict[str, str]) -> str:
    return PARAM.sub(lambda m: params.get(m.group(1), m.group(0)), s or "")


def compile_flow(trace: list[dict], params: dict[str, str], *, task_template: str = "", meta: dict | None = None) -> dict:
    steps = []
    for t in trace:
        tgt = t.get("target") or {}
        s = {"action": t["action"], "value": templatise(t.get("value") or "", params), "expect_change": bool(t.get("changed")),
             "commit": bool(t.get("commit")),       # a stop-before-commit point: replay asks the approve hook here
             "target": ({"role": tgt.get("role"), "name": templatise(tgt.get("name") or "", params), "css": tgt.get("css"),
                         "at": tgt.get("at"), "secret": tgt.get("secret", False)} if tgt else None),
             "x": t.get("x"), "y": t.get("y")}
        if t["action"] == "drag":
            s.update({"x2": t.get("x2"), "y2": t.get("y2")})
        steps.append(s)
    body = {"version": FLOW_VERSION, "task_template": task_template, "params": sorted(params), "steps": steps, "meta": meta or {},
            "compiled_from_runs": 1}
    body["flow_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return body


def flow_digest(flow: dict) -> str:
    """sha256 of a flow without its own flow_sha256 field (what compile_flow* recorded)."""
    return hashlib.sha256(json.dumps({k: v for k, v in flow.items() if k != "flow_sha256"}, sort_keys=True).encode()).hexdigest()


def _key(s: dict) -> tuple:
    t = s.get("target") or {}
    # a click's or hover's "value" is whatever the model happened to put there (sometimes the button's name): it does not
    # change the step, so two runs that differ only there agree (found on the evidence runner's endpoint console)
    value = None if s["action"] in ("click", "hover", "scroll") else s.get("value")
    return (s["action"], t.get("role"), t.get("name") if t else None, value,
            None if t else (s.get("x"), s.get("y"), s.get("x2"), s.get("y2")))


def compile_flow_multi(runs: list[tuple[list[dict], dict[str, str]]], *, task_template: str = "", meta: dict | None = None) -> dict:
    """Compile from two or more successful runs with different parameters. Steps that agree across runs (after
    templating) are fixed; steps that differ depend on something the parameters don't carry (the page's content: which
    shape is drawn, where a link landed), so they become decision points that replay hands to the agent. Runs whose
    action sequences don't line up give a flow with `stable: false`, which replay never runs."""
    flows = [compile_flow(tr, p, task_template=task_template) for tr, p in runs]
    base = flows[0]
    shapes = {tuple(s["action"] for s in fl["steps"]) for fl in flows}
    steps = []
    stable = len(shapes) == 1
    if stable:
        for k, s in enumerate(base["steps"]):
            same = all(_key(fl["steps"][k]) == _key(s) for fl in flows[1:])
            steps.append({**s, "decide": not same})
    body = {"version": FLOW_VERSION, "task_template": task_template, "params": base["params"], "steps": steps, "stable": stable,
            "compiled_from_runs": len(runs), "meta": meta or {}}
    body["flow_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return body


def resolve(obs: dict, target: dict, params: dict[str, str]) -> tuple[Optional[dict], str]:
    """Find the recorded target on the current page. -> (element row, how) or (None, why)."""
    if not target:
        return None, "no target"
    name = PL.norm(render(target.get("name") or "", params)).casefold()
    same_role = [e for e in obs["elements"] if e.get("role") == target.get("role")]
    exact = [e for e in same_role if PL.norm(e.get("name", "")).casefold() == name]
    if len(exact) == 1:
        return exact[0], "role+name"
    if len(exact) > 1 and target.get("at"):
        ax, ay = target["at"]
        return min(exact, key=lambda e: (e["at"][0] - ax) ** 2 + (e["at"][1] - ay) ** 2 if e.get("at") else 1e12), "role+name+nearest"
    if not name and target.get("css"):
        return None, "css"          # unnamed target: the caller tries the CSS path
    return None, f"no {target.get('role')} named {name[:40]!r}" if name else "unnamed target"


def _css_row(page, obs: dict, css: str) -> Optional[dict]:
    try:
        i = page.evaluate("(css) => { const e = document.querySelector(css); return e ? e.getAttribute('data-cu') : null; }", css)
    except Exception:  # noqa: BLE001
        return None
    if i is None:
        return None
    return next((e for e in obs["elements"] if str(e["i"]) == str(i)), None)


def replay(page, flow: dict, params: dict[str, str], *, chat: Optional[AG.ChatFn] = None, task: str = "",
           cfg: AG.Config | None = None, values: PL.ValuePolicy | None = None, hooks: AG.Hooks | None = None,
           repair: bool = True, decide_steps: bool = True, allow_single_run: bool = False) -> dict:
    """-> {outcome, replayed_steps, broke_at, broke_why, repaired, calls, cost_usd, prompt_tokens, completion_tokens, steps}
    However replay ends, an approval it gave that no request used is dropped."""
    hooks = hooks or AG.Hooks()
    held0 = AG._held_writes(hooks.gate) if hooks.gate is not None else []
    try:
        out = _replay(page, flow, params, chat=chat, task=task, cfg=cfg, values=values, hooks=hooks, repair=repair,
                      decide_steps=decide_steps, allow_single_run=allow_single_run)
        if hooks.gate is not None and out.get("outcome") in ("verified", "replayed_unverified", "done", "max_steps"):
            # same rule as agent.run: never a success outcome while a write made during the replay was held, or when the
            # gate cannot say (fail closed)
            h1 = AG._held_writes(hooks.gate)
            new = None if (held0 is None or h1 is None) else h1[len(held0):]
            if new is None or new:
                what = "held writes could not be read" if new is None else ", ".join(
                    f"{e.get('method', '?')} {e.get('path') or e.get('host') or '?'}" for e in new[:5])
                out.update(outcome="blocked", broke_why=f"a write was held, not sent ({what[:160]})", held_writes=what[:200])
        return out
    finally:
        if hooks.gate is not None:
            AG.revoke_unused(hooks.gate, page)


def _replay(page, flow: dict, params: dict[str, str], *, chat, task, cfg, values, hooks, repair, decide_steps,
            allow_single_run) -> dict:
    cfg = cfg or AG.Config()
    task = task or render(flow.get("task_template") or "", params)
    values = values or PL.ValuePolicy(sources=[task] + [v for v in params.values() if v])
    out = {"outcome": None, "replayed_steps": 0, "broke_at": None, "broke_why": None, "repaired": False, "calls": 0,
           "cost_usd": 0.0, "prompt_tokens": 0, "completion_tokens": 0, "steps": []}
    history: list[str] = []
    released = False
    if flow.get("stable") is False:
        out.update(broke_at=0, broke_why="flow not stable across its source runs")
        flow = {**flow, "steps": []}
    elif flow.get("flow_sha256") != flow_digest(flow):
        # a flow is code: its values and task template decide what gets typed. One that changed after compiling is not
        # replayed (this catches edits and corruption; to trust flows from elsewhere, sign them yourself)
        out.update(broke_at=0, broke_why="flow changed after it was compiled (flow_sha256 does not match)")
        flow = {**flow, "steps": []}
    elif flow.get("compiled_from_runs") == 1 and not allow_single_run:
        # measured (README, "Compiled flows"): flows compiled from one run replayed confidently wrong on 31% of MiniWoB
        # episodes; products save flows from two runs (compile_flow_multi). Benches pass allow_single_run to measure it.
        out.update(broke_at=0, broke_why="flow compiled from a single run: only flows compiled from two runs replay")
        flow = {**flow, "steps": []}
    for k, s in enumerate(flow["steps"]):
        if s.get("decide"):
            if not decide_steps or chat is None:
                out.update(broke_at=k, broke_why="decision point: the agent chooses this step")
                out["handover"] = "decision_point"
                break
            # the agent takes exactly this one step (one or two model calls), then replay resumes
            hint = (f"\n\n(A recorded flow is doing this task. Steps done so far: {'; '.join(history[-6:]) or 'none'}. "
                    f"Do ONLY the next step now: a {s['action']}" + (f" on a {s['target'].get('role')}" if s.get("target") else "") + ".)")
            r = AG.run(page, task + hint, chat, cfg=cfg, values=values, hooks=AG.Hooks(approve=hooks.approve, gate=hooks.gate, ended=hooks.ended),
                       stop_after_actions=1)
            out["calls"] += r.calls
            out["cost_usd"] += r.cost_usd
            out["prompt_tokens"] += r.prompt_tokens
            out["completion_tokens"] += r.completion_tokens
            out["decided"] = out.get("decided", 0) + 1
            out["steps"].append({"k": k, "how": "agent", "outcome": r.outcome, "action": (r.steps[-1].get("action") if r.steps else None)})
            if r.outcome == "ended":
                out["replayed_steps"] = k + 1
                out["outcome"] = "ended"
                return out
            if r.outcome != "paused":
                out.update(broke_at=k, broke_why=f"agent at decision point: {r.outcome}")
                break
            history.append(r.steps[-1].get("action") or s["action"])
            out["replayed_steps"] = k + 1
            continue
        obs = O.observe(page, clip=cfg.clip, shot=False, max_elements=cfg.max_elements, frames=cfg.frames)
        hits = PL.injection_hits(obs["text"] + "\n" + "\n".join(e.get("name", "") for e in obs["elements"]), task=task)
        if hits:
            out.update(outcome="injection_suspected", broke_at=k, broke_why=hits[0][:120])
            return out
        els = {e["i"]: e for e in obs["elements"]}
        d = {"action": s["action"], "element": None, "x": s.get("x"), "y": s.get("y"), "to_element": None, "x2": s.get("x2"),
             "y2": s.get("y2"), "value": render(s.get("value") or "", params), "commit": False, "reason": "replay"}
        el, how = (None, "coordinates")
        if s.get("target"):
            el, how = resolve(obs, s["target"], params)
            if el is None and s["target"].get("css"):
                el = _css_row(page, obs, s["target"]["css"])
                how = "css" if el is not None else how
            if el is None:
                out.update(broke_at=k, broke_why=f"target not found ({how})")
                break
            d["element"] = el["i"]
        elif d["x"] is None and d["action"] in ("click", "drag"):
            out.update(broke_at=k, broke_why="step has no target")
            break
        if released and hooks.gate is not None:
            AG.revoke_unused(hooks.gate, page)   # an approval covers its own step only
            released = False
        # rails: the same as run() (values, credentials, key presses, list options, commit checks)
        if cfg.read_only:
            why_ro = AG.read_only_refusal(page, d, el, obs, cfg)
            if why_ro:
                out.update(outcome="blocked", broke_at=k, broke_why=f"read-only: {why_ro}")
                return out
        typed = d["value"]
        if d["action"] == "press" and AG.press_types_text(page, d, el, els, obs):
            out.update(outcome="blocked", broke_at=k, broke_why="guard press_types_text")
            return out
        if d["action"] in ("type", "set"):
            is_pw = d["action"] == "type" and AG.type_target_is_password(page, d, el, cfg)
            ok, rule = values.check(d["value"], field_is_password=is_pw, page_text=obs["text"])
            if not ok:
                out.update(outcome="needs_person" if rule == "credential_field" else "blocked", broke_at=k, broke_why=f"guard {rule}")
                return out
            typed, _ = values.resolve(d["value"])
        if d["action"] == "select" and el is not None and el.get("options") and d["value"] not in el["options"]:
            m = [o for o in el["options"] if PL.norm(o).casefold() == PL.norm(d["value"]).casefold()]
            if not m:
                out.update(broke_at=k, broke_why=f"guard not_an_option ({d['value'][:40]!r})")
                break
            d["value"] = m[0]
        commit, det, target = (AG.action_commits(page, d, el, els, obs, cfg) if d["action"] in ("click", "press") and not cfg.read_only
                               else (False, None, el or {}))
        # (read-only replays: read_only_refusal above already refused commit-looking clicks, and the read-only gate holds
        # every write; the commit detector read "Manage Local admins" as a commit and stopped a read-only replay)
        flagged = not cfg.read_only and (s.get("commit") or commit or (det and det.get("commit")))
        bound = None
        if flagged and AG.binds_requests(hooks.gate, hooks.approve):
            bound = target or {}     # asked after the step, about the exact requests it sent (AG.approve_requests)
        elif flagged:
            if not (hooks.approve and hooks.approve(d, target or {})):
                out.update(outcome="escalated", broke_at=k, broke_why=f"{(target or {}).get('name')!r} commits; approval needed")
                return out
            out["approvals"] = out.get("approvals", 0) + 1
            if hooks.gate is not None:
                hooks.gate.release({"approved_by": "approve hook", "target": (el or {}).get("name", "")[:80], "flow_step": k}, page=page)
                released = True
        before = obs["sig"]
        if d["action"] == "set" and el is not None:
            try:
                ok, note = W.set_value(AG.scoped(page, el), d["element"], el, typed)
                err, desc = (None if ok else note), f"set [{d['element']}] to {d['value']!r}"
            except Exception as e:  # noqa: BLE001
                ok, err, desc = False, type(e).__name__, f"set [{d['element']}]"
        elif d["action"] == "hover" and (el is not None or d.get("x") is not None):
            try:
                page.mouse.move(*(AG.centre(el) if el is not None and el.get("box") else AG.to_px(cfg.clip, page, d["x"], d["y"] or 0)))
                page.wait_for_timeout(300)
                ok, err, desc = True, None, "hover"
            except Exception as e:  # noqa: BLE001
                ok, err, desc = False, type(e).__name__, "hover"
        elif bound is not None:
            ar = AG.approve_requests(page, hooks.gate, hooks.approve, d, bound, lambda: AG.execute(page, d, els, cfg, typed, no_wait=True),
                                     {"target": (el or {}).get("name", "")[:80], "flow_step": k})
            ok, err, desc = ar["ok"], ar["err"], ar["desc"]
            released = True
            if ar["approved"] is False:
                out["steps"].append({"k": k, "how": how, "action": desc, "ok": ok, "requests": len(ar["requests"])})
                out.update(outcome="escalated", broke_at=k, broke_why=f"{bound.get('name')!r} commits; approval needed")
                return out
            if ar["approved"]:
                out["approvals"] = out.get("approvals", 0) + 1
        else:
            ok, err, desc = AG.execute(page, d, els, cfg, typed)
        ended = bool(hooks.ended and hooks.ended(page))
        after = O.observe(page, clip=cfg.clip, shot=False, max_elements=cfg.max_elements, frames=cfg.frames)["sig"] if not ended else None
        out["steps"].append({"k": k, "how": how, "action": desc, "ok": ok, **({"error": err} if err else {})})
        if not ok:
            out.update(broke_at=k, broke_why=f"action failed: {err}")
            break
        if ended:
            out["replayed_steps"] = k + 1
            out["outcome"] = "ended"
            return out
        if s.get("expect_change") and after == before:
            out.update(broke_at=k, broke_why="no effect where the recording had one")
            history.append(desc + " -> no visible change")
            out["replayed_steps"] = k
            break
        history.append(desc)
        out["replayed_steps"] = k + 1
    else:
        if not out["broke_why"]:        # (an unstable flow replays nothing and goes straight to the agent)
            v = AG._check(hooks.verify, page) if hooks.verify else {"ok": True}
            out["outcome"] = "verified" if v.get("ok") else "replayed_unverified"
            if v.get("ok") or not repair or chat is None:
                return out
            out.update(broke_at=len(flow["steps"]), broke_why=f"completion check failed after replay: {v.get('check')}")
    if not repair or chat is None:
        out["outcome"] = out["outcome"] or "broken"
        return out
    # repair: the agent picks up from the current page, told what replay already did
    out["repaired"] = True
    rtask = task + ("\n\n(Already done on this page by a recorded flow: " + "; ".join(history[-8:]) + ")" if history else "")
    r = AG.run(page, rtask, chat, cfg=cfg, values=values, hooks=hooks)
    out.update(outcome=r.outcome, calls=out["calls"] + r.calls, cost_usd=out["cost_usd"] + r.cost_usd,
               prompt_tokens=out["prompt_tokens"] + r.prompt_tokens, completion_tokens=out["completion_tokens"] + r.completion_tokens)
    out["repair_steps"] = len(r.steps)
    return out
