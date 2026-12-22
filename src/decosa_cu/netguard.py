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
    endpoints (ehr-drafts). The body is read only to match, never logged. A "body" rule matches the raw body OR the
    decoded (key, value) pairs of the body and the query string (form-urlencoded, JSON at any depth, multipart, text/plain
    lines, string values that are themselves encoded), and FAILS CLOSED: a body it cannot decode or read is held
    ("<name>:undecodable"). A rule's default methods cover every write method, including non-standard ones, and a body
    rule also reads a GET's query string. A URL-only rule written for a query parameter (its regex has "=", "&" or "[?&")
    also matches the same parameter sent in the body ("<name>:in_body"; set "in_body" to force it on or off).
  - every channel request routing cannot hold is CLOSED by default (v0.1.1): websockets="block", webrtc="block",
    workers="block", and attach(context) refuses a context not created with service_workers="block". Opt in only where
    an app needs a channel, in code.
  - websockets: a websocket to a host outside `allow_hosts` is never connected ("egress_blocked") in both modes. With the
    opt-in websockets="allow" ("writes" mode only) a websocket to an allowed host stays open and is logged
    ("websocket_open"): apps that save over a websocket (Phoenix LiveView, Meteor) are NOT held then. With "block" (the
    default), a socket that was connected while the person was in control (`handover()`) stays connected, but nothing the
    page sends on it reaches the server once the agent is back in control: each such message is dropped and logged
    ("commit_held", rule "ws_message").
  - webrtc="block" (default): RTCPeerConnection (and its prefixed / data-channel constructors) are removed from every
    frame, so a page cannot open a peer connection (its traffic is not HTTP, so neither request routing nor the host
    allow-list sees it).
  - workers="block" (default): dedicated Worker and service worker registration are removed from every frame. Request
    routing sees a worker's fetch/XHR, but Playwright's websocket routing does not reach inside a worker, so a socket
    opened there would connect unheld. Playwright's own service_workers="block" only replaces register() on the instance
    (the prototype's register still works), so this removes navigator.serviceWorker itself as well.
  - always (no option): WebSocketStream, WebTransport and the browser APIs that make the browser itself fetch on a page's
    behalf (federated sign-in, Protected Audience, Shared Storage, fenced frames, Private State Tokens, Topics, speech
    recognition, Payment Request, Presentation, NFC, USB, serial, HID, Bluetooth) are removed from every frame: request
    routing does not see their traffic.
  - attach surfaces (a browser or tab this code did not create: `attach_page()`, or `attach(context, existing=True)` over
    CDP): a service worker that already controls the page, a worker that already runs, or a document loaded before the
    gate's init scripts cannot be closed from here. Before ANY release or approval on such a surface the gate re-checks
    the pages it guards (attach_refusal()): it refuses ("release_refused", rule = the reason) when a page's document
    predates the gate, a service worker controls it, or a dedicated / shared / service worker target of an allowed host
    exists. This is decided gate-side: "under the gate" means the gate's own CDP session saw that main-frame document
    commit after attach, and service-worker control is read in a CDP isolated world. Globals a page can define itself
    never pass a page.
Release is explicit, single-use and short-lived: `gate.release(approval)` lets the next committing request through within
`release_ttl_s` seconds and records who approved it; `release(approval, only_url=<the exact URL>)` opens only that URL
(compared canonically: scheme, host, port and path exactly, the query as a parsed multiset; other writes stay held and do
not spend it; ehr-drafts releases a form's one draft save this way). `only=` still takes a pattern: a literal URL or path
(re.escape(...) + "$") is compared exactly as above, and any other regex is matched from the START of the canonical URL,
never as a substring search. A URL the gate will not compare (a #fragment, a ;param, an encoded slash or backslash,
double encoding, a dot segment) never matches, and a scope that is not canonical is refused ("scope_not_canonical").
Only a request from the agent's own page (the first page of the context, or the page given to attach_page) can use a
release or a follow-up: a pop-up, another window, or a request with no frame (a worker, a frame already dropped) never
spends it. `revoke()` drops a release that no request used (the engine calls it before every action, so an approval whose
click sent nothing can't let a later, unapproved write through). The app's own follow-up navigation right after an
approved write (one, same host, not an action path, within `followup_grace_s`; never after a scoped release) is part of
that approval: a GET/HEAD navigation, or a POST to the released request's own path or to a path declared in
`followup_posts` (e.g. r"^/-/fetch-redirect$"), whose body and query string carry nothing but navigation plumbing
(FOLLOWUP_POST_KEYS: redirect targets, anti-forgery tokens). PUT/PATCH/DELETE, a POST with any record field, or a body the
gate cannot read are never follow-ups. `revoke()` ends that allowance too.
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
Hardening (`harden=True`, all modes): SharedWorker is removed, navigator.sendBeacon sends nothing, fetchLater is removed,
keepalive requests are refused, and fetch/XHR refuse to start while the page is going away, in ANY frame: a frame is
"closing" from its first beforeunload / pagehide / unload / freeze / visibilitychange-hidden, and it also refuses while
any ancestor or opener it can read is closing or closed, or once its own window is closed (a detached frame). Requests
from a SharedWorker and requests sent while a page closes are not seen by request routing. The guards' "installed"
markers hold a per-gate random token: a page that defines a marker first does not switch a guard off; the guard installs
anyway, the gate records "guard_tamper", and from then on it releases nothing. Page scripts could still get round
the in-page hardening; `EgressProxy` enforces the host allow-list for everything the browser sends (redirect hops,
workers, close-time requests, prefetches), but it sees hosts, not content, so it cannot hold a write to an allowed host.

  gate = CommitGate(allow_hosts=["forms.example.org"], mode="strict"); gate.attach(context); ...; gate.mark_loaded()
"""
from __future__ import annotations

import hashlib
import json as _jsonmod
import re
import secrets
import threading
import time
from typing import Callable
from urllib.parse import urlsplit

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# a follow-up request whose path names a new action is never waved through as part of an approved send
ACTION_PATH = re.compile(r"(?i)(^|/)(pay|checkout|purchase|confirm|delete|remove|destroy|transfer|sign|submit|publish|order|approve)([/._-]|$)")
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
# the body and query string of a POST follow-up may carry only these (navigation plumbing: where to go next, anti-forgery
# tokens), never a record field. A body with any other key, or one the gate cannot decode or read, is not a follow-up.
FOLLOWUP_POST_KEYS = frozenset({"redirect", "redirect_to", "redirect_url", "next", "return_to", "returnto", "_csrf",
                                "csrf", "csrf_token", "csrfmiddlewaretoken", "authenticity_token", "_token"})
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
  // Requests started while a page goes away leave after request routing stopped seeing it (Playwright continues a
  // paused request whose frame it already dropped, unrouted). So none is started then, in ANY realm: this realm is
  // "closing" from its first beforeunload / pagehide / unload / freeze / visibilitychange-hidden (the listeners are
  // registered before any page script's), and a realm also refuses while any ancestor it can read is closing, or once
  // its own window is closed (a detached frame). keepalive (a request that outlives its page) is refused outright.
  // This runs in the page's own JavaScript world: it closes the ordinary case (an app that autosaves from an iframe while
  // the agent navigates away), not a page written to get round it.
  let closing = false;
  const mark = () => { closing = true; };
  try {
    for (const ev of ['beforeunload', 'pagehide', 'unload']) window.addEventListener(ev, mark, true);
    document.addEventListener('freeze', mark, true);
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') closing = true; }, true);
  } catch (e) {}
  try { Object.defineProperty(window, '__cuClosing', {get: () => closing, configurable: false}); } catch (e) {}
  const anyClosing = () => {
    if (closing) return true;
    try { if (window.closed) return true; } catch (e) { return true; }
    let w = window;
    for (let i = 0; i < 32; i++) {
      let p = null;
      try { p = w.parent; } catch (e) { return true; }
      if (!p || p === w) break;
      try { if (p.closed) return true; } catch (e) {}
      try { if (p.__cuClosing === true) return true; } catch (e) {}   // cross-origin ancestor: not readable
      w = p;
    }
    try { const o = window.opener; if (o && (o.closed || o.__cuClosing === true)) return true; } catch (e) {}
    return false;
  };
  const STRIP = ['keepalive', 'privateToken', 'browsingTopics', 'attributionReporting', 'sharedStorageWritable', 'adAuctionHeaders'];
  try {
    const f = window.fetch;
    const safe = function (input, init) {
      if (anyClosing()) return Promise.reject(new TypeError('blocked: the page is closing'));
      if ((init && init.keepalive) || (typeof Request !== 'undefined' && input instanceof Request && input.keepalive))
        return Promise.reject(new TypeError('blocked: keepalive requests are off'));
      if (init) { init = Object.assign({}, init); for (const k of STRIP) { if (k in init) delete init[k]; } }
      return f.call(this, input, init);
    };
    Object.defineProperty(window, 'fetch', {value: safe, configurable: false, writable: false});
  } catch (e) {}
  try {
    const send = XMLHttpRequest.prototype.send;
    Object.defineProperty(XMLHttpRequest.prototype, 'send', {configurable: false, writable: false, value: function (body) {
      if (anyClosing()) throw new DOMException('blocked: the page is closing', 'NetworkError');
      return send.call(this, body);
    }});
  } catch (e) {}
})();
"""

# Channels request routing cannot see (a socket, or a fetch the browser process makes for the page) are REMOVED in every
# frame, on every CommitGate surface, whatever its settings. WebSocketStream and WebTransport bypass route_web_socket (TCP /
# QUIC straight out); federated sign-in, Protected Audience, Shared Storage, fenced frames, Private State Tokens and speech
# recognition make the browser process fetch on the page's behalf.
NO_CHANNELS_JS = r"""
(() => {
  // no "already done" marker: a page-writable window flag would let a page that sets it first in a new realm skip every
  // removal. Each step is idempotent (non-configurable defines; a repeat throws and is caught).
  const gone = (obj, k) => { try { Object.defineProperty(obj, k, {value: undefined, configurable: false, writable: false}); } catch (e) {} };
  for (const k of ['WebSocketStream', 'WebTransport', 'WebTransportError', 'WebTransportBidirectionalStream',
                   'WebTransportDatagramDuplexStream', 'IdentityCredential', 'IdentityProvider', 'IdentityCredentialError',
                   'DigitalCredential', 'FencedFrameConfig', 'HTMLFencedFrameElement', 'SharedStorage',
                   'SharedStorageWorklet', 'sharedStorage', 'SpeechRecognition', 'webkitSpeechRecognition', 'PaymentRequest',
                   'PresentationRequest', 'NDEFReader']) gone(window, k);
  try {
    for (const k of ['joinAdInterestGroup', 'leaveAdInterestGroup', 'clearOriginJoinedAdInterestGroups', 'runAdAuction',
                     'updateAdInterestGroups', 'createAuctionNonce', 'deprecatedReplaceInURN', 'deprecatedURNToURL',
                     'getInterestGroupAdAuctionData', 'canLoadAdAuctionFencedFrame', 'protectedAudience', 'login', 'usb',
                     'serial', 'hid', 'bluetooth', 'presentation']) gone(Navigator.prototype, k);
  } catch (e) {}
  try { for (const k of ['hasPrivateToken', 'hasRedemptionRecord', 'browsingTopics']) gone(Document.prototype, k); } catch (e) {}
  try { for (const k of ['setAttributionReporting', 'setPrivateToken']) gone(XMLHttpRequest.prototype, k); } catch (e) {}
  try {
    if (typeof CredentialsContainer !== 'undefined') {
      const get = CredentialsContainer.prototype.get;
      Object.defineProperty(CredentialsContainer.prototype, 'get', {configurable: false, writable: false, value: function (o) {
        if (o && (o.identity || o.digital || o.otp)) return Promise.reject(new DOMException('blocked: federated / digital credentials are off', 'NotAllowedError'));
        return get.call(this, o);
      }});
    }
  } catch (e) {}
})();
"""

NO_RTC_JS = r"""
(() => {
  // no early return on a page-writable flag; the defines are idempotent
  try { window.__cuNoRtc = true; } catch (e) {}
  for (const k of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'RTCIceTransport', 'RTCSctpTransport']) {
    try { Object.defineProperty(window, k, {value: undefined, configurable: false, writable: false}); } catch (e) {}
  }
})();
"""

NO_WORKERS_JS = r"""
(() => {
  // no early return on a page-writable flag; the defines are idempotent. __cuNoWorkers stays as a marker that can only
  // ADD a refusal (attach_refusal); service-worker control is read gate-side in an isolated world.
  try { window.__cuNoWorkers = true; } catch (e) {}
  // read before navigator.serviceWorker is removed: an attach surface refuses writes on a page a service worker controls
  let ctl = false; try { ctl = !!(navigator.serviceWorker && navigator.serviceWorker.controller); } catch (e) { ctl = true; }
  try { Object.defineProperty(window, '__cuSwControlled', {value: ctl, configurable: false, writable: false}); } catch (e) {}
  try { Object.defineProperty(window, 'Worker', {value: undefined, configurable: false, writable: false}); } catch (e) {}
  try {
    if (typeof ServiceWorkerContainer !== 'undefined')
      Object.defineProperty(ServiceWorkerContainer.prototype, 'register', {configurable: false, writable: false,
        value: function () { return Promise.reject(new DOMException('blocked: service workers are off', 'SecurityError')); }});
  } catch (e) {}
  try { Object.defineProperty(Navigator.prototype, 'serviceWorker', {get: () => undefined, configurable: false}); } catch (e) {}
})();
"""

# attach_page (a tab in a browser this code did not create): only that tab is routed, so a window it opens would not be.
# window.open gives nothing (a script could otherwise use the new window's constructors before it is closed).
NO_POPUP_JS = r"""
(() => {
  // no early return on a page-writable flag; the define is idempotent
  try { window.__cuNoPopup = true; } catch (e) {}
  try { Object.defineProperty(window, 'open', {value: function () { return null; }, configurable: false, writable: false}); } catch (e) {}
})();
"""


def marked_js(js: str, marker: str, token: str, binding: str) -> str:
    """`js` with its "already installed" check on window.<marker> replaced by a per-gate token check: our token, defined
    non-writable and non-configurable, means this realm already has the guard (skip: the bodies are not idempotent). Any
    other value already there (a page that defined it first) -> install anyway and report it through the gate-owned
    binding. A script without that check is returned unchanged."""
    old = f"if (window.{marker}) return; window.{marker} = true;"
    head = (f"const __T = {_jsonmod.dumps(token)}; let __d; try {{ __d = Object.getOwnPropertyDescriptor(window, '{marker}'); }}"
            f" catch (e) {{ __d = null; }}"
            f" if (__d && __d.value === __T && __d.writable === false && __d.configurable === false) return;"
            f" if (__d !== undefined) {{ try {{ const __b = window[{_jsonmod.dumps(binding)}]; if (typeof __b === 'function') __b('{marker}'); }}"
            f" catch (e) {{}} }}"
            f" try {{ Object.defineProperty(window, '{marker}', {{value: __T, writable: false, configurable: false, enumerable: false}}); }}"
            f" catch (e) {{}}")
    return js.replace(old, head, 1)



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


# ---- decoded-body matching for hold_always ------------------------------------------------------------------------------
# A hold_always "body" regex used to run on the raw bytes only, so `(^|&)op=send(&|$)` matched a form-urlencoded body and
# nothing else: the same field in JSON, nested JSON, a JSON array, multipart, text/plain or the query string got past it.
# Now the body AND the query string are decoded into (key, value) pairs and a rule matches on the raw bytes OR on any pair
# rendered "key=value" OR on all pairs joined with "&". A body that cannot be decoded, sent to a URL a body-conditioned
# rule names, is held (fail closed).
CONTAINER = "{}"           # the decoded value of a JSON key that holds an object or array


def _flatten_json(v, key: str, out: list, depth: int) -> None:
    if depth > 12:
        raise ValueError("json too deep")
    if isinstance(v, dict):
        for k, x in v.items():
            k = str(k)
            if not isinstance(x, (dict, list)):
                out.append((k, _scalar(x)))
            else:
                out.append((k, CONTAINER))                # a key that holds an object still counts as present (send-class keys)
                _flatten_json(x, k, out, depth + 1)
    elif isinstance(v, list):
        for x in v:
            if isinstance(x, (dict, list)):
                _flatten_json(x, key, out, depth + 1)
            else:
                out.append((key, _scalar(x)))
    else:
        out.append((key, _scalar(v)))


def _scalar(x) -> str:
    if x is True:
        return "true"
    if x is False:
        return "false"
    return "" if x is None else str(x)


def _form_pairs(text: str, strict: bool) -> list[tuple[str, str]]:
    from urllib.parse import parse_qsl
    out = []
    for part in re.split(r"\r\n|\n|&", text):           # text/plain form bodies separate fields with CRLF
        if not part:
            continue
        if "=" not in part:
            if strict:
                raise ValueError("not a form field")
            out.append((part, ""))
            continue
        out.extend(parse_qsl(part, keep_blank_values=True, strict_parsing=True))
    return out


def _multipart_pairs(body: bytes, ctype: str) -> list[tuple[str, str]]:
    from email.parser import BytesParser
    from email.policy import HTTP
    if "boundary=" not in ctype.lower():
        m = re.match(rb"--([^\r\n]{1,200})\r?\n", body)
        if not m:
            raise ValueError("multipart without a boundary")
        ctype = f'multipart/form-data; boundary="{m.group(1).decode("latin-1")}"'
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    if not msg.is_multipart():
        raise ValueError("not multipart")
    out = []
    parts = list(msg.iter_parts())
    if not parts:
        raise ValueError("multipart with no parts")
    for part in parts:
        name = part.get_param("name", header="content-disposition")
        if name is None:
            raise ValueError("multipart part without a name")
        if part.get_filename():
            out.append((str(name), ""))
            continue
        payload = part.get_payload(decode=True) or b""
        out.append((str(name), payload.decode("utf-8", "replace")))
    return out


def decode_pairs(body: bytes | None, ctype: str = "", url: str = "", *, _depth: int = 0) -> tuple[list[tuple[str, str]], bool]:
    """(key, value) pairs from the URL's query string and the body (form-urlencoded, JSON at any depth, multipart, text/plain
    `k=v` lines; a string value that itself decodes as JSON or a form is decoded too), and whether the body was decodable.
    An empty body is decodable. The declared Content-Type is tried first, then every other decoder (apps mislabel bodies)."""
    from urllib.parse import parse_qsl
    import json as _json
    pairs: list[tuple[str, str]] = []
    if url and _depth == 0:
        try:
            pairs.extend(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        except ValueError:
            pass
    body = body or b""
    if not body.strip():
        return pairs, True
    ct = (ctype or "").lower()
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    def as_json():
        if text is None:
            raise ValueError("not utf-8")
        out: list = []
        _flatten_json(_json.loads(text), "", out, 0)
        return out

    def as_form():
        if text is None:
            raise ValueError("not utf-8")
        return _form_pairs(text.strip(), strict=True)

    def as_multipart():
        return _multipart_pairs(body, ctype if "multipart" in ct else "multipart/form-data")

    order = [as_json, as_multipart, as_form]
    if "json" in ct:
        order = [as_json, as_form, as_multipart]
    elif "multipart" in ct:
        order = [as_multipart, as_json, as_form]
    elif "x-www-form-urlencoded" in ct:
        order = [as_form, as_json, as_multipart]
    got = None
    for dec in order:
        try:
            got = dec()
            break
        except Exception:  # noqa: BLE001 - try the next decoder
            continue
    if got is None:
        return pairs, False
    pairs.extend(got)
    if _depth < 3:                                       # a value that is itself an encoded body: {"payload": "op=send"}
        for _k, v in list(got):
            vs = v.strip()
            if len(vs) > 2 and (vs[0] in "{[" or ("=" in vs and " " not in vs)):
                sub, ok = decode_pairs(vs.encode(), "", "", _depth=_depth + 1)
                if ok:
                    pairs.extend(sub)
    return pairs, True


class CommitGate:
    def __init__(self, allow_hosts: list[str] | None = None, *, mode: str = "writes", write_methods: tuple[str, ...] = WRITE_METHODS,
                 allow_writes: list[str] | None = None, object_scope: list[str] | None = None, allow_xhr_paths: list[str] | None = None,
                 dom_guard: bool | None = None, audit: bool = False, serve: Callable[[object], bool] | None = None,
                 on_event: Callable[[dict], None] | None = None, keep_bodies: bool = False, release_ttl_s: float = 15.0,
                 websockets: str = "block", harden: bool = True, hold_always: list[dict] | None = None,
                 readonly: bool = False, read_posts: list[str] | None = None, followup_grace_s: float = 5.0,
                 webrtc: str = "block", workers: str = "block", followup_posts: list[str] | None = None):
        if mode not in ("writes", "strict"):
            raise ValueError("mode must be 'writes' or 'strict'")
        if websockets not in ("allow", "block"):
            raise ValueError("websockets must be 'allow' (same allowed hosts, logged) or 'block'")
        if webrtc not in ("allow", "block"):
            raise ValueError("webrtc must be 'allow' or 'block'")
        self.webrtc = webrtc
        if workers not in ("allow", "block"):
            raise ValueError("workers must be 'allow' or 'block'")
        self.workers = workers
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
        # A follow-up is a GET/HEAD navigation; a POST is one only to the released request's own path or to a path the
        # caller declares in `followup_posts` (path regexes, e.g. Gitea's r"^/-/fetch-redirect$"), and only with an empty
        # body or one that carries nothing but FOLLOWUP_POST_KEYS. PUT/PATCH/DELETE are never follow-ups.
        self.followup_grace_s = float(followup_grace_s)
        self.followup_posts = [re.compile(p) for p in (followup_posts or [])]
        self._follow: dict | None = None
        self.read_posts = [re.compile(p) for p in (read_posts or [])]
        self.refused_releases: list[dict] = []
        self.mode = mode
        self.allow_hosts = [h.lower() for h in (allow_hosts or []) if h]
        self.write_methods = tuple(m.upper() for m in write_methods)
        self.allow_writes = allow_writes or []
        self.object_scope = [re.compile(p) for p in (object_scope or [])]
        self.allow_xhr = list(allow_xhr_paths or [])
        self.hold_always = [self._compile_never(r) for r in (hold_always or [])]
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
        self._pending: list[tuple] = []   # unused releases: (expiry time, its entry in `released`, URL scope or None)
        self._pausing = False              # pause(): a request that would be held waits for resolve() instead
        self.paused: list[dict] = []       # {"id", "route", "req", "url", "method", "nav", "rtype", "ev"}; see paused_public()
        self._pause_seq = 0
        self._lock = threading.Lock()
        self._pages: list = []
        self._first_page_seen = False
        self._agent_page = None         # the first page: the only page whose requests may use a release
        self.surface = "own"            # "attach": a browser / tab this code did not create (attach_page, attach(existing=True))
        # The guards' "installed" markers (__cuGuard, __cuHarden) hold a per-gate random token, defined non-writable and
        # non-configurable at install. Our token -> this realm already has the guard. Any other value already there (a page
        # that defined it first) -> install anyway and report through a gate-owned binding whose name is random. A report
        # only ADDS a refusal: once any realm reported tamper, or tamper cannot be observed, the gate releases nothing.
        self._mark_token = secrets.token_hex(16)
        self._tamper_binding = "__cuTamper_" + secrets.token_hex(8)
        self.tampered: list[dict] = []
        self._tamper_unobservable = False
        self._ctx = None
        self._attach_page = None
        self.pages_at_attach: int | None = None   # attach(): how many pages the context already had
        # attach surfaces: main-frame documents the gate itself saw commit after its init scripts were in place, per page
        # (CDP Page.frameNavigated, recorded on the gate's own CDP session). Page script cannot add to this.
        self._nav_seen: dict[int, set] = {}
        self._nav_cdp: dict[int, object] = {}

    # -- wiring ---------------------------------------------------------------------------------------------------------
    def attach_page(self, page) -> "CommitGate":
        """Gate ONE tab: for a browser we did not launch (the person's own, attached over CDP by a local helper), where
        a context-wide route would also hold the person's other tabs. Pop-ups this tab opens are closed (they would be
        outside the gate), and window.open gives nothing. Every release on this surface is checked by attach_refusal()."""
        self._agent_page = page
        page.route("**/*", self._handle)
        try:
            page.route_web_socket("**/*", self._ws)      # every mode: sockets are closed by default
        except Exception:  # noqa: BLE001
            self._log("websocket_unguarded", None, "", "WEBSOCKET", "websocket", False)
        self.surface, self._attach_page = "attach", page
        self._expose_tamper(page)                  # before the guard scripts that call it
        page.add_init_script(NO_CHANNELS_JS)       # always
        if self.harden:
            page.add_init_script(self._js(HARDEN_JS, "__cuHarden"))
        page.add_init_script(NO_POPUP_JS)
        try:
            # a service worker the person's browser already has for this site never sees this tab's requests (so it
            # neither controls the page nor sends on the agent's behalf); attach_refusal() still checks before any release
            self._cdp = page.context.new_cdp_session(page)
            self._cdp.send("Network.enable")
            self._cdp.send("Network.setBypassServiceWorker", {"bypass": True})
        except Exception:  # noqa: BLE001 - then a controlling service worker is caught by attach_refusal()
            self._log("sw_bypass_unavailable", None, "", "ATTACH", "service_worker", False)
        self._first_page_seen = True
        page.on("popup", self._popup)
        if self.webrtc == "block":
            page.add_init_script(NO_RTC_JS)
        if self.workers == "block":
            page.add_init_script(NO_WORKERS_JS)
        if self.dom_guard:
            page.add_init_script(self._js(DOM_GUARD_JS, "__cuGuard"))
            self._pages.append(page)
        self._watch_nav(page)            # last: a document counts only if it committed after every init script above
        return self

    def _js(self, js: str, marker: str) -> str:
        return marked_js(js, marker, self._mark_token, self._tamper_binding)

    def _expose_tamper(self, target) -> None:
        """The gate-owned binding the guard scripts call when a marker was already there. If it cannot be made, tamper
        cannot be observed: the gate then releases nothing (fail closed)."""
        if not (self.dom_guard or self.harden):
            return
        try:
            target.expose_binding(self._tamper_binding, self._on_tamper)
        except Exception:  # noqa: BLE001
            self._tamper_unobservable = True
            self._log("tamper_unobservable", None, "", "GUARD", "script", False)

    def _on_tamper(self, source, marker=None) -> None:
        """A realm found a guard marker it did not set. Add-only: whoever calls this (the page can too) only refuses."""
        try:
            url = scope_url(getattr(source.get("frame") if isinstance(source, dict) else getattr(source, "frame", None), "url", "") or "")
        except Exception:  # noqa: BLE001
            url = ""
        rec = {"marker": str(marker)[:40], "url": url[:200], "t": round(time.time(), 3)}
        with self._lock:
            self.tampered.append(rec)
        self._log("guard_tamper", None, url, "GUARD", "script", False, rule=str(marker)[:40])

    def _watch_nav(self, page) -> None:
        """Record, on the gate's own CDP session, every main-frame document of `page` that commits from now on.
        Page.frameNavigated fires for cross-document commits only (not pushState / hash changes). A document restored from
        the back/forward cache is the old document (its loaderId is not new) and is never recorded here. If the session
        cannot be made, nothing is recorded and attach_refusal() refuses every release on that page."""
        key = id(page)
        seen = self._nav_seen.setdefault(key, set())

        def on_nav(ev) -> None:
            fr = (ev or {}).get("frame") or {}
            if fr.get("parentId") or (ev or {}).get("type") == "BackForwardCacheRestore" or not fr.get("loaderId"):
                return
            seen.add(fr["loaderId"])
        try:
            cdp = page.context.new_cdp_session(page)
            cdp.on("Page.frameNavigated", on_nav)
            cdp.send("Page.enable")
            self._nav_cdp[key] = cdp
        except Exception:  # noqa: BLE001
            self._log("navigation_unobserved", None, "", "ATTACH", "document", False)

    def attach(self, context, *, existing: bool = False) -> "CommitGate":
        """Gate a whole browser context. A context you create must be made with service_workers="block" (else
        ValueError): request routing does not reliably see what a service worker sends. existing=True: a context this code
        did not create (a person's browser over CDP): every release is then checked by attach_refusal() first."""
        if not existing:
            sw = None
            try:
                sw = (getattr(getattr(context, "_impl_obj", None), "_options", None) or {}).get("serviceWorkers")
            except Exception:  # noqa: BLE001
                sw = None
            if sw != "block":
                raise ValueError("CommitGate.attach: create the context with service_workers='block' (or pass existing=True "
                                 "for a browser you did not create, whose writes are then checked by attach_refusal())")
        else:
            self.surface = "attach"
        self._ctx = context
        context.route("**/*", self._handle)
        try:
            # every mode: context.route does not see websockets, so without this a page could open one to any host
            context.route_web_socket("**/*", self._ws)
        except Exception:  # noqa: BLE001 - Playwright < 1.48 cannot route websockets: egress to other hosts is then not held
            self._log("websocket_unguarded", None, "", "WEBSOCKET", "websocket", False)
        if self.mode == "strict":
            context.on("page", self._popup)
        try:
            if self._agent_page is None and context.pages:
                self._agent_page = context.pages[0]
        except Exception:  # noqa: BLE001
            pass
        context.on("page", self._note_page)
        self._expose_tamper(context)               # before the guard scripts that call it
        context.add_init_script(NO_CHANNELS_JS)    # always
        if self.harden:
            context.add_init_script(self._js(HARDEN_JS, "__cuHarden"))
        if self.webrtc == "block":
            context.add_init_script(NO_RTC_JS)
        if self.workers == "block":
            context.add_init_script(NO_WORKERS_JS)
        try:
            # pages that existed before attach() never got the init scripts (and sockets they opened were not routed)
            self.pages_at_attach = len(context.pages)
        except Exception:  # noqa: BLE001
            self.pages_at_attach = None
        if self.dom_guard:
            context.add_init_script(self._js(DOM_GUARD_JS, "__cuGuard"))
            context.on("page", lambda pg: self._pages.append(pg))
            self._pages.extend(context.pages)
        if self.surface == "attach":
            # last, after every init script: pages already open, and every page opened later (a document that commits
            # before the gate's watch on a new page starts is not recorded: that page then refuses, failing closed)
            for pg in list(context.pages):
                self._watch_nav(pg)
            context.on("page", self._watch_nav)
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
                    own = self._from_agent_page(req)
                    with self._lock:
                        self._expire()
                        # a scope is matched on the CANONICAL URL, exactly or anchored (never a substring search)
                        k = next((j for j, (_, _, sc) in enumerate(self._pending) if sc is not None and scope_matches(sc, url)), None)
                        if k is None:
                            k = next((j for j, (_, _, sc) in enumerate(self._pending) if sc is None), None)
                        if not own:                 # another window's request never spends the agent's release
                            k = None
                        released = k is not None
                        if released:
                            entry = self._pending.pop(k)[1]
                            entry["used_by"] = f"{method} {url[:200]}"
                            if self.followup_grace_s > 0 and not entry.get("only"):   # a scoped release has no follow-up
                                self._follow = {"until": time.time() + self.followup_grace_s, "host": host_of(url), "left": 1,
                                                "entry": entry, "path": urlsplit(url).path or "/"}
                        follow = (own and not released and nav and self._follow is not None and self._follow["left"] > 0
                                  and time.time() < self._follow["until"] and host_of(url) == self._follow["host"]
                                  and not ACTION_PATH.search(urlsplit(url).path or "/")
                                  and self._followup_shape_ok(req, url, method, self._follow.get("path")))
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

    @staticmethod
    def _compile_never(r: dict) -> dict:
        """A hold_always rule: {"name", "url" (regex), "methods" (default: every write method, incl. non-standard ones),
        "body" (regex: on the raw body OR the decoded pairs of body and query string), "in_body" (a URL-only rule written
        for a query parameter also matches that parameter sent in the body; on by default when the url regex has "=", "&"
        or "[?&")}."""
        body = r.get("body")
        return {"name": str(r.get("name") or "hold_always"), "url": re.compile(r["url"], re.I) if r.get("url") else None,
                "methods": tuple(m.upper() for m in (r.get("methods") or WRITE_METHODS)),
                "body": re.compile(body.encode() if isinstance(body, str) else body, re.I) if body else None,
                "in_body": bool(r.get("in_body", bool(r.get("url")) and bool(re.search(r"[=&]|\[\?", r.get("url") or ""))))}

    def _followup_shape_ok(self, req, url: str, method: str, released_path: str | None) -> bool:
        """May this main-frame request be the approved send's follow-up? GET/HEAD: yes. POST: only to the released
        request's exact path or a declared `followup_posts` path, with an empty body or only FOLLOWUP_POST_KEYS (an
        undecodable or unreadable body is not), and a query string whose keys are all FOLLOWUP_POST_KEYS (unparsable: no).
        Anything else (PUT/PATCH/DELETE, OPTIONS, other POSTs): no."""
        if method in ("GET", "HEAD"):
            return True
        if method != "POST":
            return False
        path = urlsplit(url).path or "/"
        if not ((released_path is not None and path == released_path) or any(p.search(path) for p in self.followup_posts)):
            return False
        # frameworks read query parameters on a POST too: every query key must be plumbing; unparsable -> no
        from urllib.parse import parse_qsl
        try:
            qpairs = parse_qsl(urlsplit(url).query, keep_blank_values=True, strict_parsing=True) if urlsplit(url).query else []
        except ValueError:
            return False
        if not all(k.strip().lower() in FOLLOWUP_POST_KEYS for k, _ in qpairs):
            return False
        body, ctype, readable = self._req_body(req)
        if not readable:
            return False
        if not body:
            return True
        pairs, ok = decode_pairs(body, ctype, "", _depth=3)      # top-level keys only (a redirect value is not unpacked)
        return bool(ok) and all(k.strip().lower() in FOLLOWUP_POST_KEYS for k, _ in pairs)

    @staticmethod
    def _req_body(req) -> tuple[bytes, str, bool]:
        """(body, content-type, readable). An unreadable body (the browser would not give it to us) is not decodable."""
        try:
            headers = {k.lower(): v for k, v in (req.headers or {}).items()}
        except Exception:  # noqa: BLE001
            headers = {}
        try:
            body = req.post_data_buffer or b""
        except Exception:  # noqa: BLE001
            return b"", headers.get("content-type", ""), False
        try:
            declared = int(headers.get("content-length") or 0)
        except ValueError:
            declared = 0
        return bytes(body), headers.get("content-type", ""), not (declared > 0 and not body)

    def _never(self, req, url: str) -> str | None:
        """The name of the first hold_always rule this request matches, else None. Rules with a body condition match on the
        raw body and on the decoded (key, value) pairs of body and query string, and FAIL CLOSED: a body they cannot decode
        or read is held ("<name>:undecodable"). A safe method (GET) is matched on its query string by body rules."""
        dec = None
        method = (req.method or "").upper()
        for r in self.hold_always:
            conditional = r["body"] is not None
            write = method in r["methods"] or (method not in SAFE_METHODS and set(r["methods"]) >= set(WRITE_METHODS))
            if r["url"] is not None and not r["url"].search(url):
                # a URL-only rule (in_body) also matches "scheme://host/path?<the body's decoded params>": a rule written for a
                # query parameter (method=esign, mode=delete, ...) is not bypassed by sending that parameter in the body
                # (form, JSON, multipart). It can only hold more. Free-text values (whitespace, > 64 chars) are left out.
                if conditional or not r["in_body"] or not write or method in SAFE_METHODS:
                    continue
                if dec is None:
                    body, ctype, readable = self._req_body(req)
                    pairs, ok = decode_pairs(body, ctype, "")
                    dec = (body, pairs, ok and readable)
                bq = "&".join(k if v == "" else f"{k}={v}" for k, v in dec[1]
                              if not (len(v) > 64 or re.search(r"\s", v)))
                joined = url + ("&" if urlsplit(url).query else "?") + bq      # query and body params together
                if bq and (r["url"].search(scope_url(url) + "?" + bq) or r["url"].search(joined)):
                    return r["name"] + ":in_body"
                continue
            if not write and not (conditional and method in SAFE_METHODS and urlsplit(url).query):
                continue
            if not conditional:
                return r["name"]
            if dec is None or len(dec) == 3:
                body, ctype, readable = self._req_body(req) if write else (b"", "", True)
                pairs, ok = decode_pairs(body, ctype, url)
                dec = (body, pairs, ok and readable, "with_query")
            body, pairs, ok, _ = dec
            if not ok:
                return r["name"] + ":undecodable"
            rendered = [f"{k}={v}".encode("utf-8", "replace") for k, v in pairs]
            if (body and r["body"].search(body)) or any(r["body"].search(x) for x in rendered) or \
                    r["body"].search(b"&".join(rendered)):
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
                server = ws.connect_to_server()
            except Exception:  # noqa: BLE001
                return
            if self.websockets == "block":
                # connected only because the person was in control: once the agent is back in control, nothing the page
                # sends on this socket reaches the server (setting a page-side handler stops Playwright's auto-forwarding)
                url = ws.url

                def page_to_server(msg, _server=server, _url=url) -> None:
                    if self.agent_in_control:
                        self._log("commit_held", None, _url, "WEBSOCKET", "websocket", False, rule="ws_message")
                        return
                    try:
                        _server.send(msg)
                    except Exception:  # noqa: BLE001
                        pass
                ws.on_message(page_to_server)
            return
        # Held: the socket is never connected to the server, so nothing reaches the network (the page sees a socket
        # that answers nothing). No ws.close() here: in Playwright's sync API it deadlocks inside this handler (1.58),
        # which hung any strict-mode run on a page that opened a websocket.
        self._log("egress_blocked" if not allowed else "commit_held", None, ws.url, "WEBSOCKET", "websocket", False)

    def _note_page(self, page) -> None:
        if self._agent_page is None:
            self._agent_page = page

    def _from_agent_page(self, req) -> bool:
        """True only for a request a frame of the agent's own page sent. A popup, a page a script opened, or a request
        with no frame (a worker, a frame already dropped) never uses a release (a write another window sends while a page
        is torn down must not spend the agent's release)."""
        try:
            pg = req.frame.page
        except Exception:  # noqa: BLE001
            return False
        return pg is not None and pg is self._agent_page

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

    def _guarded_pages(self) -> list:
        if self._attach_page is not None:
            return [self._attach_page]
        try:
            return [pg for pg in (self._ctx.pages if self._ctx is not None else []) if self.host_allowed(pg.url or "")
                    and urlsplit(pg.url or "").scheme in ("http", "https")]
        except Exception:  # noqa: BLE001
            return []

    # read in an isolated world: the page's own script cannot reach or redefine anything there
    _SW_CTL_JS = "(() => { try { return !!(navigator.serviceWorker && navigator.serviceWorker.controller); } catch (e) { return true; } })()"

    def attach_refusal(self) -> str | None:
        """On an attach surface: the reason no write may be released now, or None. Fails closed (an error is a reason).
        Decided gate-side, never from page-writable globals: a page counts as under the gate only if the gate's own CDP
        session saw its current main-frame document commit after the gate attached (subframe documents are created after
        their parent document, so they are under the gate too); service-worker control is read in a CDP isolated world;
        worker targets from CDP Target.getTargets. The page's own markers (__cuHarden, __cuNoWorkers) can only add a
        refusal."""
        if self.surface != "attach":
            return None
        pages = self._guarded_pages()
        if not pages:
            return "attach_no_page"
        for pg in pages:
            seen = self._nav_seen.get(id(pg))
            if not seen:
                return "attach_document_predates_gate"
            try:
                cdp = pg.context.new_cdp_session(pg)
            except Exception:  # noqa: BLE001
                return "attach_page_unreadable"
            try:
                try:
                    main = (cdp.send("Page.getFrameTree") or {}).get("frameTree", {}).get("frame") or {}
                except Exception:  # noqa: BLE001
                    return "attach_page_unreadable"
                if not main.get("loaderId") or main["loaderId"] not in seen:
                    return "attach_document_predates_gate"
                try:
                    w = cdp.send("Page.createIsolatedWorld", {"frameId": main["id"], "worldName": "__cu_gate_check"})
                    r = cdp.send("Runtime.evaluate", {"expression": self._SW_CTL_JS, "contextId": w["executionContextId"],
                                                      "returnByValue": True})
                    sw = (r.get("result") or {}).get("value") is not False or r.get("exceptionDetails")
                    again = (cdp.send("Page.getFrameTree") or {}).get("frameTree", {}).get("frame") or {}
                except Exception:  # noqa: BLE001
                    return "attach_page_unreadable"
                if again.get("loaderId") != main["loaderId"]:
                    return "attach_page_changed_during_check"
                if sw:
                    return "attach_service_worker_controls_page"
                try:
                    infos = (cdp.send("Target.getTargets") or {}).get("targetInfos") or []
                except Exception:  # noqa: BLE001
                    return "attach_targets_unreadable"
            finally:
                try:
                    cdp.detach()
                except Exception:  # noqa: BLE001
                    pass
            for t in infos:
                if t.get("type") in ("service_worker", "shared_worker", "worker") and self.host_allowed(t.get("url") or "") \
                        and urlsplit(t.get("url") or "").scheme in ("http", "https"):
                    return "attach_worker_target_" + t["type"]
            try:      # an extra signal only: a page that lacks the gate's own markers is refused, having them proves nothing
                st = pg.evaluate("(t) => ({h: window.__cuHarden === t, w: window.__cuNoWorkers === true})", self._mark_token)
            except Exception:  # noqa: BLE001
                return "attach_page_unreadable"
            if not (st.get("h") and (st.get("w") or self.workers != "block")):
                return "attach_document_predates_gate"
        return None

    def _refuse_release(self, approval: dict, rule: str) -> None:
        with self._lock:
            self.refused_releases.append({**approval, "t": round(time.time(), 3), "rule": rule})
            self.events.append({"kind": "release_refused", "method": "", "host": "", "path": "", "url": "", "query_keys": [],
                                "resource": None, "navigation": False, "body_bytes": 0, "body_sha256": None, "audit": self.audit,
                                "t_ms": int(time.time() * 1000), "rule": rule})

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
        if approval and (self.tampered or self._tamper_unobservable):
            self._refuse_release(approval, "guard_tamper")
            approval = None
        if approval and self.surface == "attach":
            why = self.attach_refusal()
            if why:
                self._refuse_release(approval, why)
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
                            self._follow = {"until": time.time() + self.followup_grace_s, "host": host_of(url), "left": 1, "entry": entry,
                                            "path": urlsplit(url).path or "/"}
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

    def release(self, approval: dict, *, page=None, only: str | None = None, only_url: str | None = None) -> None:
        """Let exactly one committing request (and one DOM submit on `page`) through, within release_ttl_s seconds.
        `approval` names the person. only_url: the exact URL the release opens (compared canonically: scheme, host, port and
        path exactly, the query as a parsed multiset); other writes stay held and do not spend it (ehr-drafts: this form's
        draft save, after the chart and the form were checked). only: a pattern instead; a literal URL or path
        (re.escape(...) + "$") is compared exactly, any other regex is matched from the start of the canonical URL. A scope
        that is not canonical, or both only and only_url, is refused ("scope_not_canonical").
        On a read-only gate nothing is released: the attempt is recorded in `refused_releases` and as a "release_refused"
        event. On an attach surface attach_refusal() is checked first, and after a guard was tampered with nothing is
        released ("guard_tamper")."""
        if self.readonly:
            with self._lock:
                self.refused_releases.append({**approval, "t": round(time.time(), 3)})
                self.events.append({"kind": "release_refused", "method": "", "host": "", "path": "", "url": "", "query_keys": [],
                                    "resource": None, "navigation": False, "body_bytes": 0, "body_sha256": None, "audit": self.audit,
                                    "t_ms": int(time.time() * 1000)})
            return
        if self.tampered or self._tamper_unobservable:
            self._refuse_release(approval, "guard_tamper")      # add-only, never undone for this gate
            return
        if self.surface == "attach":
            why = self.attach_refusal()
            if why:
                self._refuse_release(approval, why)
                return
        scope = None
        if only_url is not None or only:
            if only_url is not None:
                c = None if only else canonical_url(only_url)       # never both
                scope = ("exact", c[:5]) if c is not None else None
            else:
                scope = url_scope(only)
            if scope is None:                     # a scope that is not canonical: nothing could match it exactly
                self._refuse_release(approval, "scope_not_canonical")
                return
        only = only_url if only_url is not None else only
        with self._lock:
            entry = {**approval, "t": round(time.time(), 3), **({"only": only} if only else {})}
            self._pending.append((time.time() + self.release_ttl_s, entry, scope))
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


# ---- one canonical URL rule for a release's scope ------------------------------------------------------------------------
_DEFAULT_PORT = {"http": 80, "https": 443}
_PATH_REFUSED = re.compile(r"%2f|%5c|%25", re.I)       # an encoded slash or backslash, or double encoding


def canonical_url(url: str) -> tuple | None:
    """(scheme, host, port | None, path, query multiset, raw query) with the scheme and host lower-cased and a default port
    dropped; None (never matches) for a URL the gate will not compare: not http(s), no host, a #fragment, a ;param or a
    backslash in the path, an encoded slash / backslash (%2F, %5C), double encoding (%25XX), or a dot segment (/./ or /../,
    raw or percent-encoded)."""
    from urllib.parse import parse_qsl, unquote
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return None
    scheme = (u.scheme or "").lower()
    scheme = {"ws": "http", "wss": "https"}.get(scheme, scheme)
    if scheme not in _DEFAULT_PORT or not u.hostname or "#" in url:
        return None
    path = u.path or "/"
    if ";" in path or "\\" in path or _PATH_REFUSED.search(path):
        return None
    if any(unquote(seg) in (".", "..") for seg in path.split("/")):
        return None
    if port == _DEFAULT_PORT[scheme]:
        port = None
    query = tuple(sorted(parse_qsl(u.query, keep_blank_values=True)))
    return (scheme, u.hostname.lower(), port, path, query, u.query)


def _canonical_str(c: tuple) -> str:
    host = f"[{c[1]}]" if ":" in c[1] else c[1]
    return f"{c[0]}://{host}{'' if c[2] is None else ':' + str(c[2])}{c[3]}{'?' + c[5] if c[5] else ''}"


def url_scope(only: str):
    """release(only=...) -> a scope. A LITERAL (after stripping one optional trailing "$", re.escape(unescaped) equals the
    pattern byte for byte, as re.escape(<url or path>) + "$" builds it) is compared EXACTLY on the canonical form: scheme,
    host, port and path byte-equal (a trailing slash differs), the query as a parsed multiset (none unless the approved URL
    has one). A path literal ("/save") compares path + query on any host the gate already allows. Any other regex is
    matched at the START of the canonical URL (re.match: never a substring search) and ends where the pattern says.
    None: a literal that is not canonical, or a pattern that does not compile (refused)."""
    lit = only[:-1] if only.endswith("$") else only           # one optional trailing "$"
    plain = re.sub(r"\\(.)", r"\1", lit, flags=re.S)
    if re.escape(plain) == lit:
        c = canonical_url(("http://scope.invalid" + plain) if plain.startswith("/") else plain)
        if c is None:
            return None
        return ("path", (c[3], c[4])) if plain.startswith("/") else ("exact", c[:5])
    try:
        return ("rx", re.compile(only))
    except re.error:
        return None


def scope_matches(scope, url: str) -> bool:
    c = canonical_url(url)
    if c is None:
        return False
    kind, want = scope
    if kind == "exact":
        return c[:5] == want
    if kind == "path":
        return (c[3], c[4]) == want
    return want.match(_canonical_str(c)) is not None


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
