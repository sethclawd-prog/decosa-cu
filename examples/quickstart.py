"""Quickstart: fill a local form with any OpenAI-compatible model, and stop before the commit.

    pip install "decosa-cu[browser]" && playwright install chromium
    python examples/quickstart.py --base-url http://localhost:8000/v1 --model <served model name> [--api-key ...]

Works with any server that speaks /v1/chat/completions: vLLM, SGLang, llama.cpp's server, Ollama, or a hosted API.
"--mode table" sends text only; "--mode hybrid" (the default) also sends a screenshot, so it needs a vision model.
Qwen3 on vLLM: add --no-thinking. The form is served on 127.0.0.1, and the browser may talk to nothing else (the
network gate and a local egress proxy both enforce that). When the
agent presses "Submit claim", the network gate holds the request it sends and the approval hook shows you exactly that
request (or refuses, with --approve no, or when stdin is not a terminal). Only the request you approved is sent.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from playwright.sync_api import sync_playwright

from _site import Site
from decosa_cu import agent as AG
from decosa_cu import policy as PL
from decosa_cu import widgets as W
from decosa_cu.netguard import CommitGate, EgressProxy

TASK = ('Report the claim: full name "Maria Lopez", policy number HM-20931, date of loss 09/14/2026, and what happened: '
        '"Rear bumper dented by a reversing van in the Elm Street car park". Then submit the claim.')


def same_date(value: str, source: str) -> bool:
    """The same date written another way (2026-09-14 for 09/14/2026) counts as sourced; any other date does not."""
    d = W.parse_date(value)
    return d is not None and any(W.parse_date(m) == d for m in re.findall(r"\d{1,4}[/-]\d{1,2}[/-]\d{1,4}", source))


def main(argv: list[str] | None = None) -> dict:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", "http://localhost:8000/v1"))
    ap.add_argument("--model", default=os.environ.get("CU_MODEL", "default"))
    ap.add_argument("--api-key", default=os.environ.get("OPENAI_API_KEY"))
    ap.add_argument("--mode", choices=["hybrid", "table", "vision"], default="hybrid")
    ap.add_argument("--no-thinking", action="store_true", help="send chat_template_kwargs.enable_thinking=false (Qwen3 on vLLM)")
    ap.add_argument("--approve", choices=["ask", "yes", "no"], default="ask")
    ap.add_argument("--headed", action="store_true")
    a = ap.parse_args(argv)

    chat = AG.openai_chat(a.base_url, a.model, a.api_key,
                          extra={"chat_template_kwargs": {"enable_thinking": False}} if a.no_thinking else None)

    def approve(decision: dict, target: dict) -> bool:
        what = target.get("name") or decision.get("action")
        # with a CommitGate the hook is shown the held requests the action sent; only those are released
        sends = "; ".join(f"{r['method']} {r['host']}{r['path']} ({r['body_bytes']} bytes)" for r in target.get("requests") or [])
        if a.approve != "ask" or not sys.stdin.isatty():
            ok = a.approve == "yes"
        else:
            ok = input(f"\nThe agent pressed {what!r}, which would send: {sends or 'nothing'}. Approve? [y/N] ").strip().lower() == "y"
        print(f"approval for {what!r} ({sends or 'no request'}): {'given' if ok else 'refused'}")
        return ok

    site = Site()
    proxy = EgressProxy(["127.0.0.1"]).start()            # every connection the browser makes, redirects and workers too
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=not a.headed, args=["--use-mock-keychain", "--password-store=basic"])   # never the OS keychain
            ctx = browser.new_context(viewport={"width": 1000, "height": 800}, proxy=proxy.playwright(),
                                      service_workers="block")      # the gate refuses a context that allows service workers
            gate = CommitGate(allow_hosts=["127.0.0.1"]).attach(ctx)
            page = ctx.new_page()
            page.goto(site.url)
            res = AG.run(page, TASK, chat, cfg=AG.Config(mode=a.mode, max_steps=12),
                         values=PL.ValuePolicy(sources=[TASK], equivalent=same_date),
                         hooks=AG.Hooks(approve=approve, gate=gate,
                                        on_step=lambda ev: ev["phase"] == "acted" and print(f"  step {ev['step']}: {ev['description']}")))
            page.wait_for_timeout(500)
            fields = {k: page.input_value(f"#{k}") if page.url.startswith(site.url) and page.query_selector(f"#{k}") else None
                      for k in ("name", "policy", "date", "what")}
            browser.close()
    finally:
        proxy.stop()
        site.close()
    out = {"outcome": res.outcome, "detail": res.detail, "model_calls": res.calls, "prompt_tokens": res.prompt_tokens,
           "completion_tokens": res.completion_tokens, "guards": res.guards, "fields": fields,
           "writes_that_reached_the_site": site.writes,
           "held": [(e["kind"], e["method"], e["path"]) for e in gate.blocked],
           "refused_by_proxy": [(e["method"], e["host"], e["port"]) for e in proxy.blocked()]}
    print(json.dumps(out, indent=2))
    return out


if __name__ == "__main__":
    main()
