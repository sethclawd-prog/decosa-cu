# Changelog

## 0.1.2 (2026-12-23)

A security and reliability release. Everyone using 0.1.0 or 0.1.1 should upgrade: on a slow page, those versions could
send an action twice.

### Security

- **An input that may have gone out is never repeated.** A click got 2.5 seconds. If the page took longer to react, the
  engine counted the click as failed and clicked again by position, although the first click had often arrived.
  - *Without a gate*, a slow form could be submitted twice ("Pay" once in the task, two payments at the server).
  - *With the default gate*, on a page that was busy for more than 2.5 seconds, both requests were collected before the
    approve hook was asked. The hook was shown both, and one yes released both. On a page that was only slow to answer,
    the gate already held the second one.
  - Choosing from a list and typing into a field repeated in the same way.

  The engine now repeats a click only when two independent signs say that it never went out, or when the browser says it
  blocked the click. For lists and fields it first reads back what the page holds. An action whose page did not answer in
  time is reported as "sent, not repeated", so the model looks at the page before it does anything else.

### Fixed

- **A slow page no longer skips the question.** When a page was busy, the engine looked for the request before the page
  had sent it. The write was then held and nobody was asked. It now waits (at most 20 seconds) until the page answers.
- **The model sees the result of what was approved.** After a yes, the engine waits for the approved request to be
  answered before it reads the page. It also waits for page loads inside the iframe it acted on. Before, the model could
  read the old page and try again.
- **A page that navigates while it is read no longer ends the run.** The read is repeated on the new page for up to
  20 seconds. The same goes for a screenshot that a busy machine could not take.

### What this does not change

- If the page itself sends more than one write for one click (analytics from an iframe, for example), the approve hook is
  shown all of them, and one yes covers what was shown. Look at `target["requests"]`, not only at the button's name.
- A page can still send its own second request after the first was approved. The gate holds it.

### Checked

- 281 tests: 279 pass, 2 need the browser extension, which is not in this repository.
- 21 new tests drive real slow, busy and redirecting pages and count the requests that reach the server.
- Benchmark, v0.1.1 against this version, 192 runs each on 48 Gitea tasks: runs that crashed while reading a page 25 -> 0;
  success 152 -> 176. With `goto` +16.7 points (95% CI +5.2 to +30.2), without `goto` +8.3 (-1.0 to +19.8). Leaving out the
  crashed runs there is no clear difference, so the gain is the removed crash. The fix was written after we saw the crash
  on these tasks; it says nothing about other sites.

### Corrected in the README

- The claim that compiled flows went "28/28 against 19/28 for the agent" compared unfairly and is withdrawn; the README
  gives the full figures. Flows are cheaper; we do not claim that they succeed more often.

## 0.1.1 (2026-12-21)

A security release. Everyone using 0.1.0 should upgrade. 0.1.0 was installed from this repository (the package is not
on PyPI), so every 0.1.0 user is affected. Some defaults change and a few calls now refuse what 0.1.0 accepted; read
**Upgrading** before you update.

### Security

The network gate (`netguard.CommitGate`), which holds writes until a person approves them:

- **Closed by default.** These channels are now closed unless you opt in:
  - websockets to allowed hosts (they were open by default in mode `writes`);
  - WebRTC;
  - dedicated workers, whose sockets request routing does not see;
  - service worker registration.

  WebSocketStream, WebTransport and the browser features that make the browser itself fetch for a page are now always
  removed. `attach()` refuses a context that was not created with `service_workers="block"`.
- **Sockets after a hand-over.** A socket the page opened while the person was in control no longer carries anything
  once the agent takes control back.
- **Writes while a page goes away.** Fetch and XHR are refused in every frame once that frame, or a frame above it,
  starts going away. In 0.1.0, a write a child frame started then could reach an allowed app without being held.
- **Guard markers.** A page that sets the guards' "installed" markers before they load no longer switches the
  hardening or the DOM submit block off. The guards install anyway, and the gate stops releasing (`guard_tamper`).
- **Approvals, the follow-up rule.** After an approved write, only a GET/HEAD navigation counts as the app's
  follow-up. A POST counts only when it goes to the approved request's own path or to a path you declare, and carries
  nothing but redirect and anti-forgery fields.
- **Approvals, who can use them.** Only the agent's own page can use an approval; a pop-up or another window cannot.
- **Approvals, scoped releases.** A scoped release opens exactly the approved URL, not a URL that ends in it.
- **Attached tabs.** On an attached tab (`attach_page`, or `attach(context, existing=True)`), no write is released
  while:
  - the page's document was loaded before the gate;
  - a service worker controls the page;
  - a worker of an allowed host is running.
- **`hold_always` rules.**
  - Body rules now read the decoded body and query string: form, JSON at any depth, multipart and text.
  - They hold a body they cannot read.
  - They cover non-standard write methods.
  - A rule written for a query parameter (`action=delete`) also matches that parameter sent in the body.

The engine (`agent`, `flow`, `commit`):

- Commit labels that pay, transfer, approve, delete, terminate or trade now wait for a person, for example "Approve
  payment", "Release funds", "Execute trade", "Terminate contract", "Empty trash permanently" and a bare "Approve".
- A run or a replay that caused a write the gate held now ends `blocked` (guard `write_held`). In 0.1.0 it could report
  `done` although nothing was sent.
- A model answer cut off inside a value is refused as an invalid step. In 0.1.0 it crashed the parser.

### Changed: breaking

- `CommitGate.attach(context)` raises `ValueError` unless the context was created with `service_workers="block"`. For a
  browser you did not create (a person's own, over CDP), call `attach(context, existing=True)`; every approval is then
  checked by `attach_refusal()` first.
- `CommitGate` defaults: `websockets="block"`, and the new options `webrtc="block"` and `workers="block"`. Opt in with
  `websockets="allow"` (and so on) only for an app that needs it.
- The follow-up allowance after an approved write is narrower (see above). New option `followup_posts`: path regexes
  for an app that posts a redirect form after a save to a different path (Gitea: `r"^/-/fetch-redirect$"`).
- `release(only=...)` now compares a literal URL or path (`re.escape(url) + "$"`) exactly. Any other regex is matched
  from the start of the URL, never as a substring. New: `release(only_url=<exact URL>)`. A scope with a #fragment, a
  ;param, an encoded slash, double encoding or a dot segment is refused (`release_refused`, rule `scope_not_canonical`).
- Keepalive fetches are refused. 0.1.0 silently sent them without keepalive.
- `hold_always` rules:
  - their default methods now include non-standard write methods;
  - body rules also check a GET's query string;
  - a body they cannot decode is held (`<name>:undecodable`);
  - URL rules containing `=`, `&` or `[?&` also match body parameters (`<name>:in_body`; set `"in_body": False` to turn
    that off).
- `agent.run` and `flow.replay` return `blocked` where 0.1.0 returned `done`, `verified` or `replayed_unverified` with a
  held write.

### Fixed

- **Typing at a point replaces the field text on macOS.** `type` with a point (and the recovery path after a failed
  fill) selected the field's text with Control+A, which does not select all on macOS, so the value was appended to
  what the field held. It now uses Control on Linux and Windows and Command on macOS. This also failed in 0.1.0.

### Upgrading

1. Install 0.1.1 from this repository as the README shows, pinned to the tag: add `@v0.1.1` to the `git+` URL.
2. Create every browser context you gate with `service_workers="block"`:
   `browser.new_context(service_workers="block", proxy=proxy.playwright())`.
3. If your app saves over a websocket, either keep mode `strict` or pass `websockets="allow"` for that app only, knowing
   that what the socket carries is not held.
4. If your app posts a redirect after a save (Gitea), pass `followup_posts=[r"^/-/fetch-redirect$"]`.
5. Replace `release(only=re.escape(url) + "$")` with `release(only_url=url)`.
6. Treat `blocked` with guard `write_held` as "not done": a write the task needed was held.
7. Where your platform allows it, launch Chromium with `chromium_sandbox=True`. Playwright turns the OS sandbox off by
   default.

If you cannot upgrade yet, these reduce the exposure on 0.1.0 without closing it:
- pass `websockets="block"`;
- use mode `strict` where the agent only fills forms;
- avoid `release(only=...)`;
- don't use `attach_page` on a tab that was already loaded;
- treat a run as not done if `gate.of_kind("commit_held")` grew during it.

### Not changed

The benchmark numbers in the README were measured on 0.1.0 and were not re-run for this release.

## 0.1.0 (29 Sep 2026)

First release.
