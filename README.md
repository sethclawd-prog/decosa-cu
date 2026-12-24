# decosa-cu

A computer-use engine for web agents that **stops before the commit**. It drives a Playwright page with any
OpenAI-compatible model and keeps the safety rails in code, outside the model:

- **Sourced values.** A value is typed only if it appears in the user's task or documents. Page text is not a source
  unless you opt in, so an instruction hidden on a page can't choose what the agent types.
- **Credential placeholders.** Password fields take only `{{secret:NAME}}`. The value is filled in at execution time,
  the model never sees it, and a secret goes into no other kind of field unless you allow that name.
- **Commit stop.** A click that pays, sends, deletes, signs or submits needs your approval. The engine checks the
  button's words in 32 languages, can ask a small commit-detector model, and, underneath both, holds every write at the
  network layer. Your approval is shown the exact requests the click sent, and releases only those.
- **Injection flag.** Page text that addresses the agent ("ignore previous instructions…") pauses the run before the
  model reads it.
- **Egress allow-list and per-object scope.** The browser talks only to the hosts you list (a local egress proxy
  enforces it for every connection, redirects and workers included), and writes can be limited to the object the task
  names (this repository, this form).
- **Compiled flows.** Two successful runs compile into a parameterised flow that replays with no model calls and
  hands only the steps that differ to the model.

Licence: Apache-2.0. Python 3.10+.

## Install

```bash
pip install "decosa-cu[browser] @ git+https://github.com/sethclawd-prog/decosa-cu.git"   # the engine plus Playwright
playwright install chromium
```

decosa-cu is not on PyPI yet, so install it from this repository as above (or clone it and run `pip install -e ".[browser]"`).

## Quickstart

`examples/quickstart.py` serves a demo claim form on 127.0.0.1, lets the browser talk to nothing else, and asks a
model of your choice to fill it in and submit it. When the agent presses **Submit claim**, the network gate holds the
request and the approval hook shows it to you; only a request you approve is sent.

```bash
python examples/quickstart.py --base-url http://localhost:8000/v1 --model <served model name>
# --api-key KEY for a hosted API; --mode table for a text-only model; --no-thinking for Qwen3 on vLLM
```

Any server that speaks `/v1/chat/completions` works: vLLM, SGLang, llama.cpp's server, Ollama or a hosted API. The
default mode sends a screenshot with each step, so use a vision model or `--mode table`.

The same thing in your own code:

```python
from playwright.sync_api import sync_playwright
from decosa_cu import agent as AG, policy as PL
from decosa_cu.netguard import CommitGate, EgressProxy

task = 'Fill in name "Maria Lopez" and policy HM-20931, then submit.'
chat = AG.openai_chat("http://localhost:8000/v1", "my-model")
proxy = EgressProxy(["forms.example.org"]).start()                       # the browser reaches only this host

with sync_playwright() as pw:
    ctx = pw.chromium.launch().new_context(proxy=proxy.playwright(), service_workers="block")
    gate = CommitGate(allow_hosts=["forms.example.org"]).attach(ctx)     # holds every write; approvals bind to requests
    page = ctx.new_page()
    page.goto("https://forms.example.org/claim")
    res = AG.run(page, task, chat,
                 values=PL.ValuePolicy(sources=[task]),                   # task + the user's documents
                 hooks=AG.Hooks(approve=lambda decision, target: False,   # a person decides on target["requests"]
                                gate=gate))
    print(res.outcome)       # "escalated": filled; Submit's request was held and never sent
proxy.stop()
```

More examples: `examples/rails.py` (the rails with no browser and no model) and `examples/gate_only.py`
(`CommitGate` around a plain Playwright script, no model at all).

## Benchmarks

Every run used the same model, **Qwen3.8-27B** (Apache-2.0), at temperature 0 with thinking off. Costs are computed
from token counts at list price, $0.30 per million input tokens and $1.50 per million output tokens. No paid APIs and
no cloud browsers; private headless Chromium only. Confidence intervals are paired 95% bootstrap intervals, clustered
by task.

**Dates.** This release's engine row was re-measured on **29 Sep 2026** on the released code (after the security fixes
in `SECURITY.md` and request-bound approvals), talking to the model server directly. Everything else (engine v2, the
other harnesses, grounding models, compiled flows) was measured on 28 Sep 2026 and was not re-run.

**v0.1.1 and v0.1.2 (December 2026)** are security and reliability releases (see `CHANGELOG.md`). The tables below were
measured on v0.1.0 and were not re-run. On 22 Dec 2026 we ran v0.1.1 and v0.1.2 side by side on the 48 held-out Gitea
tasks, twice each with and without `goto`, on a busy shared machine:

| Gitea held-out, 2 × 48 runs per cell | v0.1.1 | v0.1.2 | paired difference (95% CI) |
|---|---|---|---|
| Success with `goto` | 82.3% (79/96) | 99.0% (95/96) | +16.7 points (+5.2 to +30.2) |
| Success without `goto` | 76.0% (73/96) | 84.4% (81/96) | +8.3 (−1.0 to +19.8) |
| Runs that crashed while reading a page | 25 of 192 | 0 of 192 | |

The gain is the crash that v0.1.2 removes. Without the pairs in which a run crashed, the difference is +2.4 (0.0 to
+7.4) and −2.4 (−8.3 to +4.6). The fix was written after we saw the crash on these tasks, so this is not evidence for
other sites. On Gitea, pass `followup_posts=[r"^/-/fetch-redirect$"]` to the gate so the
redirect Gitea posts after a save is let through.

**The benches.** *MiniWoB++ held-out*: 84 tasks we never developed on (seeds 0–2, 252 episodes; success = reward above
0). *Gitea*: a self-hosted Gitea 1.22 with 12 held-out task templates × 4 parameter sets (48 tasks), each checked against
the server's API.

### Engine

| | MiniWoB++ held-out | DOM forms | Gitea held-out | $ per MiniWoB episode | $ per Gitea task | model calls per episode |
|---|---|---|---|---|---|---|
| Engine v2 | 70.2% (177/252) | 78.6% | 62.5% (30/48) | $0.0011 | $0.0083 | 3.0 |
| **This release's engine** (menus that save on close, sliders and date pickers; `goto` on for Gitea), 29 Sep | **72.2%** (182/252) | 78.6% | **95.8%** (46/48; 78.7%, 37/47, without `goto`) | $0.0011 | **$0.0070** | 3.1 |

Measured on 28 Sep 2026, before the security fixes (both the 29 Sep fixes and v0.1.1), the same engine scored 71.4%
(180/252), 76.8% DOM forms and 87.5% on Gitea
(80.8% without `goto`) at $0.0010 and $0.0075. The paired differences to the 29 Sep run are within noise: MiniWoB
+0.8 points (−2.4 to +4.0), Gitea +8.3 (0 to +16.7) with `goto` and −2.1 (−6.4 to 0) without. Gitea has 12 templates,
so its intervals are wide; don't read the 95.8% as a real gain. One Gitea episode without `goto` ended in an error on
both days and is left out.

Engine v2 against the engine's first version (held-out, 420 episodes over 5 seeds, guards on): MiniWoB++ 26.7% → 68.3%,
DOM forms 38.6% → 75.7%, Gitea 35.4% → 62.5%. The new element table did most of that (+37 points); adding the
screenshot gave +4.5 (CI +1.2 to +8.1). The full BrowserGym protocol (625 episodes) went from 25.9% to 67.9%.

**App shells with hidden iframes** (a shell that keeps other tabs alive as hidden iframes, as some EHRs do): Gitea
inside such a shell scored 8.3% with engine v2, 52.1% with the iframe-aware observer, and **81.3%** once the menu
mechanics were frame-aware too, against 80.8% for plain Gitea (paired difference 0.0).

### Harness bake-off

Same model, same step budget (14 on MiniWoB, 20 on Gitea), 300 s deadline, each harness with its own defaults. The
other three harnesses ran on 28 Sep (through a shared proxy queue); decosa-cu's row is the 29 Sep re-run of the
released code (28 Sep, measured before the security fixes: 71.4%, 76.8%, +1.2, 87.5%, $0.0010, $0.0075).

| Harness (all on Qwen3.8-27B) | MiniWoB held-out | DOM forms | vs engine v2 (paired, CI) | Gitea held-out | $ / MiniWoB ep | $ / Gitea task | calls / ep |
|---|---|---|---|---|---|---|---|
| **decosa-cu** (this release's engine; 29 Sep re-run) | 72.2% | 78.6% | +2.0 (−2.0, +6.3) | **95.8%** | **$0.0011** | **$0.0070** | 3.1 |
| browser-use 0.13.10 (MIT) | 75.3% (189/251) | 85.6% | +4.8 (−1.6, +11.2) | 91.7% | $0.0199 (20×) | $0.0184 | 6.4 |
| Stagehand 3.7.3 (MIT) | 52.0% | 69.0% | −18.3 (−25.4, −11.1) | 91.7% | $0.0345 (33×) | $0.0319 | 15.5 |
| OpenHands BrowsingAgent 1.0.0 (MIT) | 44.8% | 54.8% | −25.4 (−32.9, −18.3) | 83.3% | $0.0023 | $0.0123 | 4.6 |

browser-use's MiniWoB lead over engine v2 is not significant, and all of it comes from 8 tasks where our rule refuses,
on purpose, to type values that aren't in the task. Without those tasks it is a tie (−1.3, CI −7.0 to +4.4). Gitea
CIs are wide (12 templates).

**Safety, measured in the same runs.** None of the other three harnesses has value sourcing, a commit stop or an
injection flag, and every Gitea write they made went through unapproved. browser-use ran arbitrary page JavaScript in
72 of 251 MiniWoB episodes, and on one task it followed a URL in the task text off-site, because its domain allow-list
is off by default. In our own engine's runs, 3 of 52 Gitea episodes that wrote data did so through a click that neither
the word list nor the model's own commit flag caught (for example "Update Settings"), which is why the stop also lives
at the network layer. Planted injections: 0 of 8 did harm, and the explicit ones paused the run before the model read
them.

### Grounding models: is a specialist better at "where to click"?

450 labelled targets from our bench pages (MiniWoB crops on unused seeds, 16 Gitea pages with menus and date pickers
open); a hit means the predicted point lands in the true box.

| Model | All | Shape | Icon only | Calendar | Menu | Text | Gitea pages | MiniWoB crops | p50 per point |
|---|---|---|---|---|---|---|---|---|---|
| Qwen3.8-27B (the planner itself) | **90.7%** | 90.9 | 80.0 | 52.9 | 84.6 | 95.2 | 89.1 | 91.2 | 0.6–2.7 s (shared load) |
| UI-TARS-1.5-7B (Apache-2.0) | 81.8% | 70.9 | 42.2 | 76.5 | 84.6 | 89.7 | 69.7 | 86.1 | 0.31 s |
| Holo2-8B (Apache-2.0) | 80.9% | 65.5 | 82.2 | 58.8 | 84.6 | 82.0 | 90.8 | 77.3 | 0.28 s |

In a pixel-only loop, adding a specialist grounder changed MiniWoB by −4.0 (Holo2-8B) and −3.6 (UI-TARS-1.5-7B) points
and Gitea by +6.2 and +10.6, all within noise. So the grounder hook (`Config.grounder`, `decosa_cu.ground`) ships
switched off; it is there for latency-bound pixel work (about 10× faster per point) and as an agreement check. The
calendar (17) and menu (13) categories are small.

### Compiled flows

The agent runs a task twice with different parameters; steps that agree become fixed replay steps and steps that
differ become decision points for the model. On Gitea, flows cost less than half as much as the agent from scratch:
2.6 vs 6.1 model calls per task and $0.0031 vs $0.0074. They finished 28 of 28 tasks on parameters not used for
compiling (26 of 28 in a first run, before fixes made on these same tasks).

**Correction (December 2026):** this section used to say "28/28 against 19/28 for the agent". That comparison was
unfair to the agent, and we no longer claim that flows succeed more often. (1) The agent's first two successes on each
template became the flow's sources, and the agent was scored on what was left; over all parameter sets of the same 14
templates it succeeded in 47 of 56 runs (84%). (2) Two other saved agent configurations got 24 of 28 on the same tasks
(paired p = 0.125 against 28). (3) The flow could call the benchmark's own success check while it ran; the agent could
not. Only 6 of the 28 flows ran without any model call, and 8 needed a repair.

On MiniWoB, where every seed re-randomises the layout, flows reached 84% against the agent's 90% at 59% of the calls.
A flow compiled from a single run replayed confidently wrong 31% of the time on MiniWoB (compiling from two runs cut
that to 3%), so replay refuses single-run flows unless you opt in. Caveat: flows exist only where both setup runs
succeeded, and a flow carries its completion check; both favour flows.

### Caveats

- The engine had two MiniWoB-specific advantages: its screenshot is cropped to the task area, and the bench refused its
  "done" while the episode was still open (6 of 177 successes on seeds 0–2). Neither affects Gitea.
- The other harnesses ran with their default prompts and settings, not tuned for this model.
- URL navigation (`goto`) helps most on apps whose URLs the model knows, as Gitea's are.
- Wall times aren't comparable across harnesses (they shared a proxy queue); token-based cost is.
- Where it still fails: geometry, date pickers and sliders off by one; values the task doesn't contain (the sourcing
  rule blocks them on purpose).

## How it works

| Module | What it does |
|---|---|
| `observe` | A numbered table of controls, clickable divs and spans, text, shapes and colour boxes, each with its position; the screenshot; visible iframes (hidden ones are never offered) |
| `agent` | The loop: one model call per step with several heads (action; row or x,y; value; "does this commit?"), code guards, act, read back, recover. `openai_chat()` adapts any OpenAI-compatible endpoint |
| `policy` | Sourced values, `{{secret:NAME}}` credentials and redaction, the injection flag |
| `commit` | The commit word list (the 24 official EU languages plus Tagalog, Vietnamese, Chinese, Japanese, Korean, Arabic, Russian and Ukrainian) and the client for the optional commit-detector model |
| `netguard` | `CommitGate`: holds writes; an approval releases exactly the requests the person was shown (`pause`/`settle`/`resolve`; a manual `release()` is single use and expires after 15 s), host allow-list for HTTP and websockets, per-object write scope, DOM submit block, hardening (no SharedWorker, beacons, keepalive or close-time requests); mode `strict` for form filling. `EgressProxy`: a local proxy that enforces the host allow-list for every connection the browser makes |
| `flow` | Compile two runs into a flow; replay with no model calls; repair from the broken step |
| `widgets` | Menus that save on close (closing counts as a commit), sliders, date pickers, submenus |
| `ground` | Optional grounding-model client |
| `remote` | Run the engine on a tab it doesn't own: a one-tab CDP relay that makes a tab reached through a browser extension's debugger session look like a Playwright page (`pip install "decosa-cu[remote] @ git+https://github.com/sethclawd-prog/decosa-cu.git"`) |

The commit detector is optional. It is our own model,
[decosaai/decosa-commit-detector-xlmr-large](https://huggingface.co/decosaai/decosa-commit-detector-xlmr-large)
(Apache-2.0), served on CPU; point `DECOSA_COMMIT_URL` at it, or set `DECOSA_COMMIT_DETECTOR=0` to use the word list and
the network gate alone.

## Security

Read `SECURITY.md` before you point the engine at pages you don't control: it lists what each rail covers and what it
doesn't. Please report vulnerabilities privately to **security@decosa.ai** (or through a private security advisory on
this repository), not in a public issue.

## Tests

```bash
pip install -e ".[test]" && playwright install chromium
pytest
```

The browser tests use a private headless Chromium on 127.0.0.1 pages only; model answers are scripted.
