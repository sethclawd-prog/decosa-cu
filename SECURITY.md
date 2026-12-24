# Security model

decosa-cu assumes two things can go wrong on every page: **the page is hostile** (its text, its scripts, its links),
and **the model is wrong or misled**. The rails below run in code, outside the model, so neither can switch them off.
This page says what each rail covers and, just as plainly, what it doesn't.

## The recommended setup

```python
proxy = EgressProxy(["forms.example.org"]).start()                      # every connection: listed hosts only
ctx = browser.new_context(proxy=proxy.playwright(), service_workers="block")   # a fresh context per task
gate = CommitGate(allow_hosts=["forms.example.org"]).attach(ctx)        # every write held; approvals bind to requests
res = agent.run(page, task, chat, values=ValuePolicy(sources=[task, *documents]),
                hooks=Hooks(approve=ask_the_person, gate=gate))
```

## What the rails cover

| Rail | Covers | Does not cover |
|---|---|---|
| **Sourced values** (`policy.ValuePolicy`) | A typed value must appear, as a whole token, in the task or the documents you pass. Page text counts only if you set `allow_page_values`. Values shaped like keys or card numbers are refused unless you declare them, and so are tabs and other control characters. A line break is typed only into a multi-line field (elsewhere it would press Enter). Key presses can't type text into a field (`press_types_text`, also when the focus is inside an iframe), and paste is off (every Ctrl/Cmd+V chord). | Options of a `<select>` come from the page and are allowed. Backspace/Delete can shorten a sourced value. Dragging text the page offers into a field is not checked. |
| **Credentials** (`{{secret:NAME}}`) | The model sees only the reference; the value is filled in at execution time. A secret goes only into a password field, unless you list its name in `secret_any_field` (a username). A model-chosen value never goes into a password field. Typing at a point is judged by the field under the point (inside iframes too), not by whatever was focused before. Declared secret values (4+ characters) are replaced by their reference in the URL, the text, the element table and the history the model reads, whatever their case and in URL-encoded form. A field's value is never used as its name in logs or hooks. | Screenshots are not redacted: a page that shows a secret in clear text (a "show password" toggle, a username in a header) shows it in the screenshot. Use `mode="table"` on such pages. |
| **Commit stop** (`commit`, approval hook) | These all go to your `approve` hook: a click whose name reads like a commit (32 languages); a form's submit button, named or not; a coordinate click, judged by what is under the point (inside iframes too, and a point the engine can't read counts as a commit); Enter or Space on a focused commit button; Ctrl/Cmd+Enter in a text box; closing a menu that saves on close; and, optionally, the commit-detector model's verdict. With a `CommitGate` in `Hooks(gate=...)`, the hook is asked after the action, about the exact requests it sent (`target["requests"]`: method, URL, body size and sha256), and only those are released; a flagged click that sends no request asks nothing. No hook means no approval, and the engine stops before the click. | A control no rail recognises, such as an unnamed icon button that isn't a submit button. The network gate is there for those. |
| **Network gate** (`netguard.CommitGate`) | Every request the browser context routes, service workers included: any method other than GET/HEAD/OPTIONS is held. An approval is bound to the requests it was shown: during a flagged action the gate keeps each write it would hold waiting (`pause`), the person sees exactly those, and `resolve` lets only them continue. A write a page script fires while the person decides is refused, and after the step every write is held again. A manual `release()` (for code that drives the page itself) is single-use, expires after `release_ttl_s` (15 s), and is dropped before the agent's next action and when a run or replay ends, however it ends. `object_scope` limits writes to the named object's URLs even after approval; it and `allow_writes` match scheme, host and path, never the query string. Only the agent's own page can use an approval: a pop-up or another window cannot spend it. The app's follow-up right after an approved write is let through once only if it is a GET/HEAD navigation, or a POST to the approved request's own path or to a path you declare in `followup_posts`, carrying nothing but redirect and anti-forgery fields. A scoped `release(only_url=...)` opens exactly that URL (scheme, host, port, path and query compared canonically). Channels request routing can't hold are closed by default: websockets (`websockets="block"`), WebRTC and dedicated workers, and always WebSocketStream, WebTransport and the browser features that fetch on a page's behalf; `attach()` refuses a context not created with `service_workers="block"`. Hardening (on by default) removes SharedWorker, `fetchLater` and `navigator.sendBeacon`, refuses keepalive requests, and refuses fetch/XHR in any frame once that frame, or a frame above it, starts going away, because request routing doesn't see those requests. A page that sets the guards' markers first does not switch them off: the guards install anyway and the gate stops releasing. `hold_always` rules read the decoded body and query string (form, JSON, multipart, text) and hold a body they cannot read. Mode `strict` (form filling) also holds navigations after the form loads, all background requests except allow-listed GETs, websockets and pop-ups. If the gate itself fails on a request, the request is aborted. | An approval covers every request the action sent before the hook was asked: a click that also fires an analytics POST shows both, so approve only what you recognise. A write the action sends more than about 0.5 s after its last one (1.2 s if it sent none) arrives after the pause and is held, so a slow app fails to save rather than saving unapproved. Without a gate that can pause (`RemoteGate`, `Hooks(gate=None)`), or while a websocket the page opened is live in mode `writes`, the hook is asked before the click and a release lets the next write through (15 s, dropped before the next action). In mode `writes`, **GET requests pass**: a link that changes state on GET (a logout link, some older apps) is not held. `goto` refuses URLs that look like actions (after decoding) and URLs with credentials or backslashes, but a click on such a link goes through. With the opt-in `websockets="allow"`, a websocket to an allowed host stays open (logged) and what it carries is not held. The hardening runs in the page's own JavaScript world, so a hostile page's own scripts can get round it (a fresh iframe, for example); `EgressProxy` still limits where their requests go, but it sees hosts, not content, so it cannot hold a write to an allowed host. |
| **Egress allow-list** (`EgressProxy`, `allow_hosts`) | With `EgressProxy` in the context, every HTTP(S) and websocket connection the browser makes goes only to listed hosts, including redirect hops, worker requests, requests sent while a page closes, and prefetches. It sees hosts and ports, not HTTPS content. | Without the proxy, the gate checks only each request's first hop: a redirect on an allowed host can lead to another host. An empty `allow_hosts` on the gate means no restriction (the proxy refuses to start without a list). WebRTC (UDP) doesn't use the proxy; if a hostile page exfiltrating what the agent typed is in your threat model, also firewall the browser's host. |
| **DOM submit block** | Cancels `form.submit()`, `requestSubmit()` and submit events until released (mode `writes`). | It is advisory against the page's own scripts (they run in the same JavaScript world). The network gate is the enforcement. |
| **Injection flag** (`policy.injection_hits`) | Text the model would read (page text, element names, field values, list options) that addresses an AI agent, asks for secrets, tells it to submit, or tells it to send data elsewhere (English and 8+ other languages). It pauses the run before the model reads the text. | Paraphrased instructions, instructions inside images or drawn by CSS (they reach the model only in the screenshot), and anything the patterns don't match. Treat it as a tripwire; the rails above limit what a missed injection can do. |
| **Compiled flows** (`flow`) | Replay applies the same rails as the agent: values, credentials, key presses, list options, commit checks (coordinate clicks included) and the injection flag. It refuses flows compiled from a single run unless you opt in, and it refuses a flow whose `flow_sha256` doesn't match its content. | The digest catches edits and corruption, not a determined forger. A flow decides what gets typed, so store flows where untrusted parties can't write, or sign them yourself. |

## What 0.1.2 does not guarantee yet (planned for v0.2.0)

- **Don't rely on the gate alone against a hostile page.** The gate holds writes in Playwright's request routing,
  with help from scripts in the page, and neither layer is a complete guarantee against a page written to evade it.
  `EgressProxy` keeps every connection on the hosts you allow, but it sees hosts, not content. So on pages you don't
  trust:
  - allow only hosts where an unapproved write would be tolerable;
  - run each task in a fresh, throwaway browser context;
  - check the stored result after the run instead of trusting the run's status alone.

  Holding every write at the proxy is planned for v0.2.0.
- **Approvals given before the click.** The approve hook is asked before the action in these cases:
  - there is no gate that can pause (`RemoteGate`, `Hooks(gate=None)`);
  - a websocket is open with `websockets="allow"`;
  - the agent closes a menu that saves on close;
  - your own code calls `release()`.

  The approval then lets the next write from the agent's page through within 15 s, whatever that write's body is.
  Binding these approvals to the exact form body is planned for v0.2.0. Until then:
  - prefer a `CommitGate` that can pause;
  - keep websockets blocked;
  - scope your own releases with `release(only_url=...)`.

## Your side of the contract

- **Use `EgressProxy` and a `CommitGate` with `allow_hosts`,** and pass the gate to `Hooks(gate=...)`. The click-level
  rails alone miss commits the words don't name (we measured 3 of 52 writing episodes on a real app).
- **Your approval hook is the decision.** Show the person what will be sent; don't auto-approve.
- **The model endpoint sees what the agent sees:** page text, the element table and screenshots. Use an endpoint you
  trust with that content (self-hosted if the pages hold personal data).
- **Put a wall-clock watchdog around each task.** A hostile page's own JavaScript can block the page (an endless loop),
  and the observer waits for it. Close the context when your deadline passes.
- **Keep Playwright current** (1.48 or later, for websocket routing). The tests pin the behaviours the gate relies on,
  such as service-worker requests passing through it.
- **Create the context with `service_workers="block"`.** `CommitGate.attach()` refuses one that allows them; for a browser
  you did not create (a person's own, over CDP), pass `attach(context, existing=True)` and every approval is checked first.
- **Declare your app's follow-up POST.** If your app posts a redirect form after a save (Gitea's `/-/fetch-redirect`),
  pass `followup_posts=[r"^/-/fetch-redirect$"]`; otherwise that POST is held after the approved save.
- **Turn the browser's OS sandbox on** where your platform allows it: Playwright launches Chromium without it unless you
  pass `chromium_sandbox=True`.
- Run each task in a fresh, throwaway browser context. Don't reuse a profile with other sessions logged in.

## Review history

- **29 Sep 2026, round 1** (our own review before the first release). Fixed, each with a regression test in
  `tests/test_security.py`:
  - WebDAV methods (MOVE, COPY, MKCOL, PROPPATCH, LOCK) passed mode `writes`.
  - Websockets to other hosts passed the allow-list in mode `writes`.
  - In mode `strict`, closing a websocket deadlocked the Playwright sync API and hung the run.
  - A release whose click sent nothing stayed live, so a later, unflagged write went through on it.
  - A gate error now fails closed.
  - A declared secret could be typed into any field, and a page echoing a secret showed it to the model.
  - Ctrl/Cmd+Shift+V got past the paste block, and key presses could type text that sourcing never saw.
  - Enter/Space on a focused commit button and Ctrl/Cmd+Enter in a text box skipped approval.
  - Replay ran flows edited after compiling.
- **29 Sep 2026, round 2** (an independent reviewer; the network findings were confirmed in a browser). Fixed, each with
  a regression test:
  - Redirect hops, SharedWorker requests, requests sent while a page closes and speculative prefetches got past the
    allow-list. `EgressProxy` enforces it for every connection, and hardening removes the APIs.
  - A line break in a typed value pressed Enter.
  - Typing at a point was checked against the field focused before the click.
  - Unnamed submit buttons and coordinate clicks into iframes skipped the commit check.
  - `object_scope` and `allow_writes` matched the query string.
  - `goto`'s checks could be dodged by percent-encoding and backslashes.
  - The injection flag didn't read field values or list options.
  - Redaction missed the URL line, other capitalisations and URL-encoded forms.
  - Replay lacked the key-press, list-option and coordinate-click checks, and `set` and `hover` steps raised an error.
  - A release could outlive a run that ended early.
  - The coordinate-click target took a password field's value as its name.
- **29 Sep 2026, round 3.** An approval let "the next write" through for 15 s, so any write in that window could use it.
  It is now bound to the requests the person was shown (`tests/test_bound_approval.py`: an approval for request A
  cannot release request B; a refused approval sends nothing; form submits, replay and save-on-close menus too).

- **December 2026, v0.1.1** (fixes found and made since 29 Sep, released here as v0.1.1). Each has a
  regression test in `tests/test_gate_v011.py` or `tests/test_engine_v011.py` that fails on v0.1.0:
  - Websockets to allowed hosts were open by default in mode `writes`; WebRTC, dedicated workers (whose sockets request
    routing does not see) and service worker registration were available; WebSocketStream and WebTransport got past
    websocket routing; and a context that allowed service workers was accepted.
  - A socket opened while the person was in control kept carrying the page's messages after the agent took control
    back.
  - A write a child frame started while the page was going away could reach an allowed app without being held.
  - A page that set the guards' "installed" markers first switched the hardening and the DOM submit block off.
  - After an approved write, the follow-up allowance accepted a POST carrying record fields, to any same-host path.
  - A write from another window could use the agent's approval, and `release(only=...)` matched a URL that merely ended
    in the approved one.
  - On an attached tab, an approval was accepted for a document loaded before the gate.
  - `hold_always` body rules read raw bytes only, so the same field sent as JSON, multipart or in the query string got
    past them; a rule written for a query parameter missed it in the body.
  - Nine commit labels (pay, transfer, approve, delete, terminate, trade) were not recognised; a model answer cut off
    inside a value crashed the parser; and a run or replay could report success while a write it caused was held.
- **December 2026, v0.1.2.** On a page that was busy for more than 2.5 seconds, 0.1.0 and 0.1.1 could send a click, a list
  choice or typed text twice. Without a gate, a form could be submitted twice. With the default gate, both requests could
  be shown to the approve hook at once, and one yes released both. An input that may have gone out is now never repeated
  (`tests/test_click_once.py` counts the requests that reach the server).

## Reporting a vulnerability

Please report it privately, by email to **security@decosa.ai** or through the repository's private security
advisories, rather than in a public issue.
