# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""Stop before the commit, enforced below the model: the one network gate for every computer-use product.

Button-name rules and the commit detector (cu/commit.py) catch the click the model chooses. This catches what actually
leaves the browser, so a mis-click, a keyboard Enter, a script, an autosave or an injected instruction cannot commit either.
A Playwright route on the whole browser context decides every request:
  - egress allow-list: a request to a host outside `allow_hosts` is aborted ("egress_blocked"): no exfiltration;
  - commit hold: a request that could commit is held ("commit_held") unless it is released or pre-allowed.
      mode "writes" (the engine's default: agents that navigate): any method other than GET/HEAD/OPTIONS on an allowed
        host (POST/PUT/PATCH/DELETE, and WebDAV MOVE/COPY/MKCOL/PROPPATCH/LOCK, which change data too);
      mode "strict" (fill-and-stop: the agent never needs to send anything once the form has loaded): also main-frame
        navigations after `mark_loaded()`, and fetch/XHR/beacon/ping/eventsource of any method (except GETs to
        `allow_xhr_paths`); websockets are never connected and pop-up windows are closed;
  - per-object allow-list (`object_scope`, regexes over the URL): writes may go only to the object the task names (this
    repository, this questionnaire). A write outside the scope is refused ("out_of_scope") even when a person approved a
    commit or `allow_writes` would let it through, and the approval stays unused. This closes the "right action, wrong
    object" failure (the engine once edited the wrong repository after misreading a row number);
  - `allow_writes` (regexes): writes that may go without approval (autocomplete, a portal's save-draft endpoint), still
    inside `object_scope`. An entry may be {"url": regex, "max": n}: at most n writes through it until `reset_budgets()`;
    the next one is held ("over_budget"). One save per draft stops duplicate entries when an app re-posts a form (a page
    reload after a POST, a double click) (ehr-drafts);
  - DOM form submits (form.submit(), requestSubmit(), a submit event) are cancelled in the page unless released (mode
    "writes"; in "strict" mode the navigation or request they cause is held at the network layer instead, and the page
    stays on the filled form: a held navigation is answered 204);
  - `hold_always` (rules {"name", "url", "body", "methods"}: regexes; body optional; methods default POST/PUT/PATCH/DELETE,
    add "GET" for an app that commits on a GET): requests that must NEVER leave while the agent
    is in control, whatever else allows them: no release, no `allow_writes` entry and no approval opens them, and a
    release is not spent on them ("never_release"). For apps that send a draft save and a commit to the same URL
    and tell them apart in the body (an EHR's "Save" vs "Transmit order" on one form), and for sign / send / e-prescribe
    endpoints (ehr-drafts). The body is read only to match, never logged.
  - websockets: a websocket to a host outside `allow_hosts` is never connected ("egress_blocked") in both modes. In "writes" mode a
    websocket to an allowed host stays open and is logged ("websocket_open"): apps that save over a websocket (Phoenix
    LiveView, Meteor) are NOT held there; use mode "strict" or websockets="block" for them.
Release is explicit, single-use and short-lived: `gate.release(approval)` lets the next committing request through within
`release_ttl_s` seconds and records who approved it; `release(approval, only=<url regex>)` opens only a request whose URL
matches (other writes stay held and do not spend it; ehr-drafts releases a form's one draft save this way); `revoke()`
drops a release that no request used (the engine calls it before every action, so an approval whose click sent nothing
can't let a later, unapproved write through). The app's own follow-up navigation right after an approved write (one,
same host, not an action path, within `followup_grace_s`; never after an `only` release) is part of that approval;
`revoke()` ends that allowance too.
Approving a request, not a click (the engine's default when it has a CommitGate and an approve hook): `pause()` makes the
gate keep each request it would hold waiting instead of refusing it; the engine acts, `settle()` collects what the action
sent, the person is shown exactly those requests (method, URL, body size and sha256), and `resolve(approval, ids)` lets
those and only those continue. Everything else paused (a request a page script fires while the person decides) is
refused, and once the pause ends later writes are held as usual. So an approval can't release a request it wasn't shown.
`handover()` gives the browser to the person: from then on nothing is held (their actions are their own);
`take_control()` gives it back to the agent (after the person signed in, say).
Read-only runs (`readonly=True`: the paperwork fetcher, the evidence runner): nothing that could write ever leaves while the
agent is in control. `release()` is refused and recorded (no approval can open the gate), `allow_writes` is not allowed,
and the only non-GET requests that pass are `read_posts` (regexes over scheme://host/path: a console that reads through a
POST query endpoint), logged as "read_post" and still inside `object_scope`.
Every event is logged in `events` (method, host, path, query keys, body size and sha256, and the URL up to 300
characters; never the body). The `on_event` hook and `held_public()` leave the URL out, since query values can carry
what the agent typed. `audit=True` logs what would be held and lets it through (to measure a site before enforcing).
`object_scope` and `allow_writes` match scheme://host/path, never the query string.
Hardening (`harden=True`, all modes): SharedWorker is removed, navigator.sendBeacon sends nothing, fetch keepalive is
turned off, fetchLater is removed, and fetch/XHR refuse to start once the page is going away (pagehide), because requests
from a SharedWorker and requests sent while a page closes are not seen by request routing. Page scripts could still get round this; `EgressProxy` enforces the host allow-list for
everything the browser sends (redirect hops, workers, close-time requests, prefetches).

  gate = CommitGate(allow_hosts=["forms.example.org"], mode="strict"); gate.attach(context); ...; gate.mark_loaded()
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from typing import Callable
from urllib.parse import urlsplit

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# a follow-up request whose path names a new action is never waved through as part of an approved send
ACTION_PATH = re.compile(r"(?i)(^|/)(pay|checkout|purchase|confirm|delete|remove|destroy|transfer|sign|submit|publish|order|approve)([/._-]|$)")
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
BACKGROUND = ("fetch", "xhr", "ping", "eventsource", "beacon")

DOM_GUARD_JS = r"""
(() => {
  if (window.__cuGuard) return; window.__cuGuard = true;
  window.__cuReleased = 0; window.__cuBlocked = []; window.__cuFollow = 0; window.__cuFollowUntil = 0;
  const allow = () => { if (window.__cuReleased > 0) { window.__cuReleased -= 1; return true; } return false; };
  // The app's own follow-up after an APPROVED send (Gitea posts a hidden form to /-/fetch-redirect once its fetch
  // returns): one programmatic submit to this origin, within the grace window the approval opened. A submit a person or
  // the agent triggers (a submit event) is never a follow-up, and the network gate still decides what leaves.
  const follow = (f) => {
    try {
      if (window.__cuFollow > 0 && Date.now() < window.__cuFollowUntil && new URL(f.action || location.href, location.href).origin === location.origin) {
        window.__cuFollow -= 1; return true;
      }
    } catch (e) {}
    return false;
  };
  const note = (f, how) => { try { window.__cuBlocked.push({how, action: (f && f.action) || '', t: Date.now()}); } catch (e) {} };
  const origSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function () { if (allow() || follow(this)) return origSubmit.call(this); note(this, 'form.submit()'); };
  const origReq = HTMLFormElement.prototype.requestSubmit;
  if (origReq) HTMLFormElement.prototype.requestSubmit = function (s) {
    if (allow() || follow(this)) { window.__cuInReq = true; try { return origReq.call(this, s); } finally { window.__cuInReq = false; } }
    note(this, 'requestSubmit()'); };
  window.addEventListener('submit', (ev) => { if (window.__cuInReq) return; if (!allow()) { ev.preventDefault(); ev.stopImmediatePropagation(); note(ev.target, 'submit event'); } }, true);
})();
"""


HARDEN_JS = r"""
(() => {
  if (window.__cuHarden) return; window.__cuHarden = true;
  try { Object.defineProperty(window, 'SharedWorker', {value: undefined, configurable: false, writable: false}); } catch (e) {}
  try { Object.defineProperty(window, 'fetchLater', {value: undefined, configurable: false, writable: false}); } catch (e) {}
  try { Object.defineProperty(Navigator.prototype, 'sendBeacon', {value: function () { return false; }, configurable: false, writable: false}); } catch (e) {}
  // Requests started while the page goes away (pagehide/unload on close) leave after request routing has stopped
  // seeing the page, so none are started then. This listener is registered before any page script's.
  let closing = false;
  try { window.addEventListener('pagehide', () => { closing = true; }, true); } catch (e) {}
  try {
    const f = window.fetch;
    const safe = function (input, init) {
      if (closing) return Promise.reject(new TypeError('blocked: the page is closing'));
      if (init && init.keepalive) init = Object.assign({}, init, {keepalive: false});
      if (typeof Request !== 'undefined' && input instanceof Request && input.keepalive) input = new Request(input, {keepalive: false});
      return f.call(this, input, init);
    };
    Object.defineProperty(window, 'fetch', {value: safe, configurable: false, writable: false});
  } catch (e) {}
  try {
    const send = XMLHttpRequest.prototype.send;
    Object.defineProperty(XMLHttpRequest.prototype, 'send', {configurable: false, writable: false, value: function (body) {
      if (closing) throw new DOMException('blocked: the page is closing', 'NetworkError');
      return send.call(this, body);
    }});
  } catch (e) {}
})();
"""


def scope_url(url: str) -> str:
    """scheme://host[:port]/path: what object_scope and allow_writes match (a query string can't make a URL look in scope)."""
    try:
        u = urlsplit(url)
    except ValueError:
        return ""
    return f"{u.scheme}://{u.netloc}{u.path}"


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def host_allowed(host: str, allowed: list[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    for a in allowed:
        a = a.lower().lstrip("*.").rstrip(".")
        if host == a or host.endswith("." + a):
            return True
    return False


class CommitGate:
    def __init__(self, allow_hosts: list[str] | None = None, *, mode: str = "writes", write_methods: tuple[str, ...] = WRITE_METHODS,
                 allow_writes: list[str] | None = None, object_scope: list[str] | None = None, allow_xhr_paths: list[str] | None = None,
                 dom_guard: bool | None = None, audit: bool = False, serve: Callable[[object], bool] | None = None,
                 on_event: Callable[[dict], None] | None = None, keep_bodies: bool = False, release_ttl_s: float = 15.0,
                 websockets: str = "allow", harden: bool = True, hold_always: list[dict] | None = None,
                 readonly: bool = False, read_posts: list[str] | None = None, followup_grace_s: float = 5.0):
        if mode not in ("writes", "strict"):
            raise ValueError("mode must be 'writes' or 'strict'")
        if websockets not in ("allow", "block"):
            raise ValueError("websockets must be 'allow' (same allowed hosts, logged) or 'block'")
        if readonly and allow_writes:
            raise ValueError("a read-only gate takes no allow_writes (list read-shaped POST endpoints as read_posts)")
        if read_posts and not readonly:
            raise ValueError("read_posts is for read-only gates")
        self.readonly = readonly
        # After an approved write has gone out, the app's own follow-up navigation (one main-frame request to the same
        # host within this many seconds, e.g. Gitea's POST /-/fetch-redirect after a fetch action) is part of the same
        # approved transaction, not a new commit: it is let through once and logged as "released_followup". Background
        # writes (fetch/XHR) are never follow-ups, and neither is a URL whose path looks like a new action. revoke() (the
        # engine's next action) ends it. 0 turns it off.
        self.followup_grace_s = float(followup_grace_s)
        self._follow: dict | None = None
        self.read_posts = [re.compile(p) for p in (read_posts or [])]
        self.refused_releases: list[dict] = []
        self.mode = mode
        self.allow_hosts = [h.lower() for h in (allow_hosts or []) if h]
        self.write_methods = tuple(m.upper() for m in write_methods)
        self.allow_writes = allow_writes or []
        self.object_scope = [re.compile(p) for p in (object_scope or [])]
        self.allow_xhr = list(allow_xhr_paths or [])
        self.hold_always = [{"name": str(r.get("name") or "hold_always"), "url": re.compile(r["url"], re.I) if r.get("url") else None,
                             "methods": tuple(m.upper() for m in (r.get("methods") or WRITE_METHODS)),
                             "body": re.compile(r["body"].encode() if isinstance(r["body"], str) else r["body"], re.I) if r.get("body") else None}
                            for r in (hold_always or [])]
        self.audit = audit
        self._budget_used: dict[int, int] = {}
        self.dom_guard = (mode == "writes" if dom_guard is None else dom_guard) and not audit
        self.serve = serve
        self.on_event = on_event or (lambda ev: None)
        self.keep_bodies = keep_bodies
        self.release_ttl_s = float(release_ttl_s)
        self.harden = harden
        self.websockets = "block" if mode == "strict" else websockets
        self.agent_in_control = True
        self.loaded = False            # strict: the first main-frame document has loaded; later navigations are held
        self.start_url: str | None = None
        self.events: list[dict] = []
        self.held: list[dict] = []     # commit_held (with the request kept for a later release when keep_bodies)
        self.released: list[dict] = []
        self.passed = 0
        self._pending: list[tuple] = []   # unused releases: (expiry time, its entry in `released`, URL pattern or None)
        self._pausing = False              # pause(): a request that would be held waits for resolve() instead
        self.paused: list[dict] = []       # {"id", "route", "req", "url", "method", "nav", "rtype", "ev"}; see paused_public()
        self._pause_seq = 0
        self._lock = threading.Lock()
        self._pages: list = []
        self._first_page_seen = False

    # -- wiring ---------------------------------------------------------------------------------------------------------
    def attach_page(self, page) -> "CommitGate":
        """Gate ONE tab: for a browser we did not launch (the person's own, attached over CDP by a local helper), where
        a context-wide route would also hold the person's other tabs. Pop-ups this tab opens are closed (they would be
        outside the gate)."""
        page.route("**/*", self._handle)
        if self.mode == "strict":
            try:
                page.route_web_socket("**/*", self._ws)
            except Exception:  # noqa: BLE001
                pass
        self._first_page_seen = True
        page.on("popup", self._popup)
        if self.dom_guard:
            page.add_init_script(DOM_GUARD_JS)
            self._pages.append(page)
        return self

    def attach(self, context) -> "CommitGate":
        context.route("**/*", self._handle)
        try:
            # every mode: context.route does not see websockets, so without this a page could open one to any host
            context.route_web_socket("**/*", self._ws)
        except Exception:  # noqa: BLE001 - Playwright < 1.48 cannot route websockets: egress to other hosts is then not held
            self._log("websocket_unguarded", None, "", "WEBSOCKET", "websocket", False)
        if self.mode == "strict":
            context.on("page", self._popup)
        if self.harden:
            context.add_init_script(HARDEN_JS)
        if self.dom_guard:
            context.add_init_script(DOM_GUARD_JS)
            context.on("page", lambda pg: self._pages.append(pg))
            self._pages.extend(context.pages)
        return self

    def host_allowed(self, url: str) -> bool:
        u = urlsplit(url)
        if u.scheme in ("data", "blob", "about"):
            return True
        if not self.allow_hosts:
            return True
        if u.scheme == "file":
            return "file" in self.allow_hosts
        return host_allowed(u.hostname or "", self.allow_hosts)

    def in_scope(self, url: str) -> bool:
        return not self.object_scope or any(p.search(scope_url(url)) for p in self.object_scope)

    # -- the route handler ----------------------------------------------------------------------------------------------
    def _handle(self, route, request=None) -> None:
        try:
            self._decide(route, request)
        except Exception:  # noqa: BLE001 - fail closed: a request the gate could not judge does not leave
            try:
                route.abort("blockedbyclient")
            except Exception:  # noqa: BLE001
                pass

    def _decide(self, route, request=None) -> None:
        req = request or route.request
        url, method = req.url, req.method.upper()
        scheme = url.split(":", 1)[0].lower()
        if scheme in ("data", "blob"):
            route.continue_()
            return
        if scheme == "about":
            route.abort() if self.mode == "strict" else route.continue_()
            return
        rtype = req.resource_type
        nav = _is_main_nav(req)
        if not self.host_allowed(url) or (self.mode == "strict" and scheme not in ("http", "https")):
            self._log("egress_blocked", req, url, method, rtype, nav)
            route.continue_() if self.audit else route.abort("blockedbyclient")
            return
        if self.agent_in_control and self.hold_always:
            rule = self._never(req, url)
            if rule is not None:
                self._log("never_release", req, url, method, rtype, nav, keep=True, rule=rule)
                if self.audit:
                    route.continue_()
                elif nav:
                    route.fulfill(status=204, body=b"")
                else:
                    route.abort("blockedbyclient")
                return
        if self.agent_in_control:
            write = method in self.write_methods or method not in SAFE_METHODS
            commit = write or (self.mode == "strict" and ((nav and self.loaded) or (rtype in BACKGROUND and not self._xhr_ok(url, method))))
            if commit:
                if write and not self.in_scope(url):
                    self._log("out_of_scope", req, url, method, rtype, nav)
                    if self.audit:
                        route.continue_()
                    elif nav:
                        route.fulfill(status=204, body=b"")
                    else:
                        route.abort("blockedbyclient")
                    return
                if self.readonly and write and method == "POST" and any(p.search(scope_url(url)) for p in self.read_posts):
                    self._log("read_post", req, url, method, rtype, nav)
                    with self._lock:
                        self.passed += 1
                    if self.serve is not None and self.serve(route):
                        return
                    route.continue_()
                    return
                pre_state = self._pre_allowed(url) if write else "no"
                if pre_state == "over":
                    self._log("over_budget", req, url, method, rtype, nav)
                    if self.audit:
                        route.continue_()
                    elif nav:
                        route.fulfill(status=204, body=b"")
                    else:
                        route.abort("blockedbyclient")
                    return
                pre = pre_state == "yes"
                if not pre:
                    pause_id = None
                    with self._lock:
                        self._expire()
                        k = next((j for j, (_, _, rx) in enumerate(self._pending) if rx is not None and rx.search(url)), None)
                        if k is None:
                            k = next((j for j, (_, _, rx) in enumerate(self._pending) if rx is None), None)
                        released = k is not None
                        if released:
                            entry = self._pending.pop(k)[1]
                            entry["used_by"] = f"{method} {url[:200]}"
                            if self.followup_grace_s > 0 and not entry.get("only"):   # a scoped release has no follow-up
                                self._follow = {"until": time.time() + self.followup_grace_s, "host": host_of(url), "left": 1,
                                                "entry": entry}
                        follow = (not released and nav and self._follow is not None and self._follow["left"] > 0
                                  and time.time() < self._follow["until"] and host_of(url) == self._follow["host"]
                                  and not ACTION_PATH.search(urlsplit(url).path or "/"))
                        if follow:
                            self._follow["left"] -= 1
                            self._follow["entry"]["followup"] = f"{method} {url[:200]}"
                        elif not released and self._pausing and not self.audit:
                            self._pause_seq += 1
                            pause_id = self._pause_seq
                    if follow:
                        self._log("released_followup", req, url, method, rtype, nav)
                        with self._lock:
                            self.passed += 1
                        if self.serve is not None and self.serve(route):
                            return
                        route.continue_()
                        return
                    if pause_id is not None:
                        # left waiting (neither continued nor aborted): resolve() decides, after the person saw it
                        ev = self._log("commit_paused", req, url, method, rtype, nav)
                        with self._lock:
                            self.paused.append({"id": pause_id, "route": route, "req": req, "url": url, "method": method,
                                                "nav": nav, "rtype": rtype, "ev": ev})
                        return
                        return
                    if not released:
                        self._log("commit_held", req, url, method, rtype, nav, keep=True)
                        if self.audit:
                            route.continue_()
                        elif nav:      # 204: the browser stays on the filled page (an abort would show an error page)
                            route.fulfill(status=204, body=b"")
                        else:
                            route.abort("blockedbyclient")
                        return
                    self._log("released", req, url, method, rtype, nav)
                else:
                    self._log("allowed_write", req, url, method, rtype, nav)
            elif nav and not self.loaded:
                self.start_url = url
        with self._lock:
            self.passed += 1
        if self.serve is not None and self.serve(route):
            return
        route.continue_()

    @property
    def allow_writes(self) -> list:
        return self._allow

    @allow_writes.setter
    def allow_writes(self, rules) -> None:
        """regex strings (or compiled patterns), or {"url", "max"} dicts; budgets restart when the list is replaced."""
        out = []
        for r in rules or []:
            if isinstance(r, dict):
                out.append({"rx": re.compile(r["url"]) if isinstance(r["url"], str) else r["url"], "max": r.get("max")})
            else:
                out.append({"rx": re.compile(r) if isinstance(r, str) else r, "max": None})
        self._allow = out
        self._budget_used = {}

    def reset_budgets(self) -> None:
        with self._lock:
            self._budget_used = {}

    def _pre_allowed(self, url: str) -> str:
        """"yes" (an allow_writes entry matches, within budget), "over" (matched, budget spent) or "no"."""
        su = scope_url(url)
        for k, r in enumerate(self._allow):
            if r["rx"].search(su):
                if r["max"] is None:
                    return "yes"
                with self._lock:
                    used = self._budget_used.get(k, 0)
                    if used >= r["max"]:
                        return "over"
                    self._budget_used[k] = used + 1
                return "yes"
        return "no"

    def _never(self, req, url: str) -> str | None:
        """The name of the first hold_always rule this request matches, else None."""
        body = None
        method = (req.method or "").upper()
        for r in self.hold_always:
            if method not in r["methods"]:
                continue
            if r["url"] is not None and not r["url"].search(url):
                continue
            if r["body"] is not None:
                if body is None:
                    try:
                        body = req.post_data_buffer or b""
                    except Exception:  # noqa: BLE001
                        body = b""
                if not r["body"].search(body):
                    continue
            return r["name"]
        return None

    def _xhr_ok(self, url: str, method: str) -> bool:
        if method not in ("GET", "HEAD") or not self.allow_xhr:
            return False
        p = urlsplit(url).path or "/"
        return any(p == a or (a.endswith("*") and p.startswith(a[:-1])) for a in self.allow_xhr)

    def _ws(self, ws) -> None:
        allowed = self.host_allowed(ws.url.replace("ws://", "http://", 1).replace("wss://", "https://", 1))
        # while an action waits for approval, a new socket is not connected: it could carry the commit unseen
        if allowed and (self.websockets == "allow" or not self.agent_in_control) and not (self._pausing and self.agent_in_control):
            self._log("websocket_open", None, ws.url, "WEBSOCKET", "websocket", False)
            try:
                ws.connect_to_server()
            except Exception:  # noqa: BLE001
                pass
            return
        # Held: the socket is never connected to the server, so nothing reaches the network (the page sees a socket
        # that answers nothing). No ws.close() here: in Playwright's sync API it deadlocks inside this handler (1.58),
        # which hung any strict-mode run on a page that opened a websocket.
        self._log("egress_blocked" if not allowed else "commit_held", None, ws.url, "WEBSOCKET", "websocket", False)

    def _popup(self, page) -> None:
        if self._first_page_seen:       # a page opening a new window (target=_blank submit, window.open): only the first page is ours
            self._log("popup_closed", None, page.url or "about:blank", "OPEN", "popup", False)
            try:
                page.close()
            except Exception:  # noqa: BLE001
                pass
        self._first_page_seen = True

    def _log(self, kind: str, req, url: str, method: str, rtype: str | None, nav: bool, keep: bool = False, rule: str | None = None) -> dict:
        body = b""
        if req is not None:
            try:
                body = req.post_data_buffer or b""
            except Exception:  # noqa: BLE001
                body = b""
        try:
            u = urlsplit(url or "")
        except ValueError:
            u = urlsplit("")
        ev = {"kind": kind, "method": method, "host": u.hostname or "", "path": (u.path or "/")[:300], "url": (url or "")[:300],
              "query_keys": sorted({p.split("=", 1)[0] for p in (u.query or "").split("&") if p})[:30], "resource": rtype,
              "navigation": bool(nav), "body_bytes": len(body), "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
              "audit": self.audit, "t_ms": int(time.time() * 1000)}
        if rule is not None:
            ev["rule"] = rule
        with self._lock:
            self.events.append(ev)
            if kind in ("commit_held", "never_release"):
                h = dict(ev)
                if keep and self.keep_bodies and req is not None:
                    h["_keep"] = {"url": url, "method": method, "body": bytes(body),
                                  "headers": {k: v for k, v in req.headers.items() if k.lower() in ("content-type",)}}
                self.held.append(h)
        try:
            self.on_event({k: v for k, v in ev.items() if k != "url"})
        except Exception:  # noqa: BLE001 - logging must never break the route
            pass
        return ev

    # -- state ------------------------------------------------------------------------------------------------------------
    def mark_loaded(self) -> None:
        self.loaded = True

    def handover(self) -> None:
        """The agent is done: nothing is held any more, because every later action is the person's own. A request the
        agent's action left waiting for approval is refused first: the person's actions are theirs, the agent's are not."""
        self.resolve(None, ())
        self.agent_in_control = False

    def take_control(self) -> None:
        """The person is done (signed in, say): the agent drives again and the gate holds again."""
        self.agent_in_control = True

    # -- approving a request, not a click -----------------------------------------------------------------------------
    def pause(self) -> None:
        """From now until resolve(), a request the gate would hold is kept waiting (logged "commit_paused") instead of
        refused. Writes that are never releasable (egress, out_of_scope, over_budget, hold_always) are refused as usual.
        A read-only gate never pauses: its writes are refused at once, since no approval may open it."""
        if self.readonly:
            return
        with self._lock:
            self._pausing = True

    def allow_submit(self, page) -> None:
        """Let one DOM form submit through the DOM guard on `page` (a page or frame), so the request it makes reaches the
        gate (and is paused there). Network release is separate; revoke(page) withdraws an unused allowance."""
        if page is not None and self.dom_guard:
            page.evaluate("() => { window.__cuReleased = (window.__cuReleased || 0) + 1; }")

    def paused_public(self) -> list[dict]:
        """What the person is asked to approve: each waiting request's id, method, URL (300 chars), host, path, body size and
        sha256, and whether it is a page navigation. Never the body."""
        with self._lock:
            return [{"id": p["id"], "method": p["method"], "url": p["url"][:300], "host": p["ev"]["host"], "path": p["ev"]["path"],
                     "body_bytes": p["ev"]["body_bytes"], "body_sha256": p["ev"]["body_sha256"], "navigation": bool(p["nav"]),
                     "resource": p["rtype"]} for p in self.paused]

    def settle(self, page, *, quiet_ms: int = 500, first_ms: int = 1200, max_ms: int = 3000) -> list[dict]:
        """Wait for the requests an action sends: until `quiet_ms` pass with no new one (or `first_ms` with none at all),
        at most `max_ms`. The page's event loop runs meanwhile, so the gate's route handler sees them. -> paused_public()"""
        t0 = last_change = time.time()
        last_n = -1
        while True:
            try:
                page.wait_for_timeout(100)
            except Exception:  # noqa: BLE001 - a page that closed sends nothing more
                break
            with self._lock:
                n = len(self.paused)
            now = time.time()
            if n != last_n:
                last_n, last_change = n, now
            if (n and (now - last_change) * 1000 >= quiet_ms) or (not n and (now - t0) * 1000 >= first_ms) \
                    or (now - t0) * 1000 >= max_ms:
                break
        return self.paused_public()

    def resolve(self, approval: dict | None, ids=(), *, page=None) -> dict:
        """End the pause. With an approval, the waiting requests whose id is in `ids` (the ones the person was shown)
        continue, each recorded in `released` with the approval; every other waiting request is refused ("commit_held":
        aborted, or answered 204 if it is a page navigation). The app's own follow-up navigation after a released write
        is allowed as for release() (`followup_grace_s`; `page` also gets the DOM follow-up allowance); revoke() ends it.
        A read-only gate refuses every approval (recorded in `refused_releases`). -> {"released": n, "refused": n}"""
        if approval and self.readonly:
            with self._lock:
                self.refused_releases.append({**approval, "t": round(time.time(), 3)})
            approval = None
        ids = set(ids or ()) if approval else set()
        with self._lock:
            self._pausing = False
            items, self.paused = self.paused, []
        out = {"released": 0, "refused": 0}
        for p in items:
            route, req, url, method, nav, rtype = p["route"], p["req"], p["url"], p["method"], p["nav"], p["rtype"]
            try:
                if p["id"] in ids:
                    entry = {**approval, "t": round(time.time(), 3), "request_id": p["id"],
                             "request": f"{method} {url[:200]}", "used_by": f"{method} {url[:200]}"}
                    with self._lock:
                        self.released.append(entry)
                        self.passed += 1
                        if self.followup_grace_s > 0:
                            self._follow = {"until": time.time() + self.followup_grace_s, "host": host_of(url), "left": 1, "entry": entry}
                    self._log("released", req, url, method, rtype, nav)
                    out["released"] += 1
                    if self.serve is not None and self.serve(route):
                        continue
                    route.continue_()
                else:
                    self._log("commit_held", req, url, method, rtype, nav, keep=True)
                    out["refused"] += 1
                    route.fulfill(status=204, body=b"") if nav else route.abort("blockedbyclient")
            except Exception:  # noqa: BLE001 - the page or request is gone; a refused one stays refused
                pass
        if out["released"] and page is not None and self.dom_guard and self.followup_grace_s > 0:
            try:
                page.evaluate("(ms) => { window.__cuFollow = 1; window.__cuFollowUntil = Date.now() + ms; }", int(1000 * self.followup_grace_s))
            except Exception:  # noqa: BLE001
                pass
        return out

    def release(self, approval: dict, *, page=None, only: str | None = None) -> None:
        """Let exactly one committing request (and one DOM submit on `page`) through, within release_ttl_s seconds.
        `approval` names the person. only: a URL regex; the release then opens only a request that matches it (ehr-drafts:
        this form's draft save, after the chart and the form were checked); other writes stay held and do not spend it.
        On a read-only gate nothing is released: the attempt is recorded in `refused_releases` and as a "release_refused"
        event."""
        if self.readonly:
            with self._lock:
                self.refused_releases.append({**approval, "t": round(time.time(), 3)})
                self.events.append({"kind": "release_refused", "method": "", "host": "", "path": "", "url": "", "query_keys": [],
                                    "resource": None, "navigation": False, "body_bytes": 0, "body_sha256": None, "audit": self.audit,
                                    "t_ms": int(time.time() * 1000)})
            return
        with self._lock:
            entry = {**approval, "t": round(time.time(), 3), **({"only": only} if only else {})}
            self._pending.append((time.time() + self.release_ttl_s, entry, re.compile(only) if only else None))
            self.released.append(entry)
        if page is not None and self.dom_guard:
            follow_ms = 0 if only else int(1000 * self.followup_grace_s)   # a scoped release has no follow-up
            page.evaluate("(ms) => { window.__cuReleased = (window.__cuReleased || 0) + 1; window.__cuFollow = ms > 0 ? 1 : 0;"
                          " window.__cuFollowUntil = Date.now() + ms; }", follow_ms)

    def revoke(self, page=None) -> int:
        """Drop every release no request has used yet (and the DOM-submit allowance on `page` and its frames).
        -> how many were dropped. The engine calls this before each action: an approval covers the approved action only.
        A pause still open (an action that ended in an exception) ends too, and what it left waiting is refused."""
        self.resolve(None, ())
        with self._lock:
            self._expire()
            n = len(self._pending)
            for _, entry, _ in self._pending:
                entry["revoked"] = True
            self._pending = []
            self._follow = None        # the approved send's follow-up belongs to that step only
        if page is not None and self.dom_guard:
            frames = getattr(page, "frames", None) or [page]
            for fr in frames:
                try:
                    fr.evaluate("() => { window.__cuReleased = 0; window.__cuFollow = 0; }")
                except Exception:  # noqa: BLE001 - a detached or cross-process frame
                    pass
        return n

    def revoke_unused(self) -> int:
        """ehr-drafts' name for revoke(): withdraw releases that no request used (a save that never fired)."""
        return self.revoke()

    def _expire(self) -> None:
        """(under the lock) drop releases older than release_ttl_s, marking them expired"""
        now = time.time()
        for t, entry, _ in self._pending:
            if t <= now:
                entry["expired"] = True
        self._pending = [(t, e, rx) for t, e, rx in self._pending if t > now]

    @property
    def pending_releases(self) -> int:
        with self._lock:
            self._expire()
            return len(self._pending)

    # -- views ------------------------------------------------------------------------------------------------------------
    @property
    def blocked(self) -> list[dict]:
        """Everything that did not leave: egress blocks, held commits, out-of-scope writes."""
        with self._lock:
            return [e for e in self.events if e["kind"] in ("egress_blocked", "commit_held", "out_of_scope", "never_release", "over_budget")]

    def egress(self) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e["kind"] == "egress_blocked"]

    def of_kind(self, *kinds: str) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e["kind"] in kinds]

    def held_public(self) -> list[dict]:
        with self._lock:
            return [{k: v for k, v in h.items() if k not in ("_keep", "url")} for h in self.held]

    def last_commit(self) -> dict | None:
        """The last held request that would have sent the form (a write or a form navigation), with its body if kept."""
        with self._lock:
            for h in reversed(self.held):
                if h.get("method") not in SAFE_METHODS or h.get("navigation"):
                    return h
        return None

    def dom_blocked(self, page) -> list:
        try:
            return page.evaluate("() => window.__cuBlocked || []")
        except Exception:  # noqa: BLE001
            return []


def _is_main_nav(req) -> bool:
    try:
        if not req.is_navigation_request():
            return False
        return req.frame is not None and req.frame.page is not None and req.frame == req.frame.page.main_frame
    except Exception:  # noqa: BLE001 - a service worker request has no frame
        try:
            return bool(req.is_navigation_request())
        except Exception:  # noqa: BLE001
            return False


# ---- egress allow-list below the page ---------------------------------------------------------------------------------
class EgressProxy:
    """A local forward proxy that only connects to `allow_hosts`: the egress allow-list for everything the browser sends,
    including what request routing can't see (redirect hops, SharedWorker requests, requests sent while a page closes,
    speculative prefetches). Plain HTTP goes through one request per connection; HTTPS and websockets go through CONNECT
    tunnels, so the proxy sees the host and port, never the content. WebRTC (UDP) doesn't use a proxy. Standard library
    only; one thread per connection.

        proxy = EgressProxy(["forms.example.org"]).start()
        ctx = browser.new_context(proxy=proxy.playwright())     # loopback traffic goes through it too
        gate = CommitGate(["forms.example.org"]).attach(ctx)     # the gate still holds writes
        ...
        proxy.stop()
    """

    def __init__(self, allow_hosts: list[str], *, ports: list[int] | None = None, bind: str = "127.0.0.1",
                 on_event: Callable[[dict], None] | None = None, idle_s: float = 120.0):
        self.allow_hosts = [h.lower() for h in (allow_hosts or []) if h]
        if not self.allow_hosts:
            raise ValueError("EgressProxy needs at least one allowed host")
        self.ports = set(ports) if ports else None
        self.bind = bind
        self.on_event = on_event or (lambda ev: None)
        self.idle_s = idle_s
        self.events: list[dict] = []
        self._lock = threading.Lock()
        self._server = None

    def allowed(self, host: str, port: int) -> bool:
        return host_allowed(host, self.allow_hosts) and (self.ports is None or port in self.ports)

    def playwright(self) -> dict:
        """The `proxy` option for browser.new_context(). '<-loopback>' stops Chromium sending loopback hosts direct."""
        return {"server": f"http://{self.bind}:{self.port}", "bypass": "<-loopback>"}

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    def blocked(self) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e["kind"] == "egress_blocked"]

    def _log(self, kind: str, method: str, host: str, port: int) -> None:
        ev = {"kind": kind, "method": method, "host": host, "port": port, "t_ms": int(time.time() * 1000)}
        with self._lock:
            self.events.append(ev)
        try:
            self.on_event(dict(ev))
        except Exception:  # noqa: BLE001
            pass

    def start(self) -> "EgressProxy":
        import socketserver
        proxy = self

        class Handler(socketserver.StreamRequestHandler):
            rbufsize = 0                                # unbuffered: nothing read past the headers is lost to a tunnel

            def handle(self):
                try:
                    proxy._serve(self.connection, self.rfile)
                except Exception:  # noqa: BLE001 - one bad connection never stops the proxy
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = Server((self.bind, 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()

    def _serve(self, conn, rfile) -> None:
        import socket
        line = rfile.readline(65537).decode("latin-1")
        parts = line.split()
        if len(parts) != 3:
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]
        headers = []
        while True:
            h = rfile.readline(65537)
            if h in (b"\r\n", b"\n", b""):
                break
            headers.append(h)
        if method == "CONNECT":
            host, _, port_s = target.rpartition(":")
            host, port = host.strip("[]").lower(), int(port_s or 443)
        else:
            u = urlsplit(target)
            if u.scheme != "http" or not u.hostname:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host, port = u.hostname.lower(), u.port or 80
        if not self.allowed(host, port):
            self._log("egress_blocked", method, host, port)
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        up = socket.create_connection((host, port), timeout=15)
        self._log("egress", method, host, port)
        try:
            if method == "CONNECT":
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                keep = [h for h in headers if h.split(b":", 1)[0].strip().lower() not in (b"proxy-connection", b"connection", b"keep-alive", b"proxy-authorization")]
                up.sendall(f"{method} {path} {version}\r\n".encode("latin-1") + b"".join(keep) + b"Connection: close\r\n\r\n")
            self._pipe(conn, up)
        finally:
            up.close()

    def _pipe(self, a, b) -> None:
        import selectors
        sel = selectors.DefaultSelector()
        sel.register(a, selectors.EVENT_READ, b)
        sel.register(b, selectors.EVENT_READ, a)
        try:
            while True:
                ready = sel.select(timeout=self.idle_s)
                if not ready:
                    return
                for key, _ in ready:
                    data = key.fileobj.recv(65536)
                    if not data:
                        return
                    key.data.sendall(data)
        finally:
            sel.close()
