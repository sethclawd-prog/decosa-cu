# SPDX-License-Identifier: Apache-2.0
"""Remote CDP transport: run the computer-use engine on a tab it does not own.

The engine (agent.py, observe.py, widgets.py, flow.py) drives a Playwright sync `Page`. Headless, Playwright launches its
own Chromium. Through the Decosa browser extension, the page is the person's own tab in their own Chrome (behind their
VPN, SSO and device trust), and the only way in is the extension's `chrome.debugger` session on that one tab.

This module makes that tab look like a one-page browser to Playwright, so the engine runs unchanged:

    Playwright --(browser-level CDP over a local websocket)--> CdpRelay --(tab-level messages)--> TabChannel --> the tab

  CdpRelay          answers the few browser-level commands Playwright sends when it connects (Browser.getVersion,
                    Target.setAutoAttach, ...) by itself, announces the one tab as an attached page, and passes every
                    tab-level command through, with the same method allow-list the extension enforces. It listens on
                    127.0.0.1 only, under a random 128-bit path, accepts ONE connection, and refuses any websocket that
                    carries an Origin header (a web page could otherwise try to reach it).
  TabChannel        the tab side, message based: `post({id, method, params, sessionId})`; replies and events come back
                    in order through `on_message`. Two implementations:
                      - the helper's native-messaging channel (decosa_agent.helper): the extension's chrome.debugger;
                      - HeadlessTabChannel (here): one page target of a real Chromium over its DevTools websocket, with
                        chrome.debugger's shape (a flat session on one tab, child sessions for iframes). Tests use it.
  RemoteGate        the CommitGate surface (netguard.py) for products that call gate.release()/handover()/events. In the
                    extension the gate is ENFORCED IN THE BROWSER (CDP Fetch.requestPaused in the extension's service
                    worker): the helper can ask for a tighter gate, read its events and hand control back, but it cannot
                    release a held request. Only the person's click on Approve in the side panel does that.

    sess = open_page(channel)          # -> RemoteSession(page, browser, gate, relay); sess.close() detaches Playwright
"""
from __future__ import annotations

import asyncio
import json
import queue
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

TAB_SESSION = "decosa-tab"
CONTEXT_ID = "decosa-context"

# ---- the method allow-list (the extension enforces the same table; see clients/decosa-extension/policy.js) ----------------
# Tab-level CDP the engine needs. Anything else is refused with an error before it reaches the tab. Cookie, storage and
# network-body reads are not here, so neither the helper nor a model steering it can read the person's session; Fetch is
# not here because the commit gate belongs to the extension; Browser/Target creation is not here so the user's other
# tabs and windows are out of reach.
ALLOWED_DOMAINS = {"Page", "Runtime", "DOM", "Input", "Emulation", "Log", "Overlay", "CSS", "Accessibility", "Performance",
                   "Network", "Target", "Inspector", "Console", "DOMSnapshot"}
DENIED_METHODS = {
    "Page.close", "Page.crash", "Page.setDownloadBehavior", "Page.setBypassCSP", "Page.getResourceContent",
    "Page.searchInResource", "Page.setWebLifecycleState", "Page.generateTestReport", "Page.resetNavigationHistory",
    "DOM.setFileInputFiles", "DOM.getFileInfo",
    "Network.getCookies", "Network.getAllCookies", "Network.setCookie", "Network.setCookies", "Network.deleteCookies",
    "Network.clearBrowserCookies", "Network.clearBrowserCache", "Network.getResponseBody", "Network.getRequestPostData",
    "Network.getResponseBodyForInterception", "Network.takeResponseBodyForInterceptionAsStream", "Network.setRequestInterception",
    "Network.continueInterceptedRequest", "Network.replayXHR", "Network.setExtraHTTPHeaders", "Network.setUserAgentOverride",
    "Network.loadNetworkResource", "Network.setAttachDebugStack", "Network.setCookieControls",
    "Target.createTarget", "Target.closeTarget", "Target.attachToTarget", "Target.attachToBrowserTarget",
    "Target.createBrowserContext", "Target.disposeBrowserContext", "Target.exposeDevToolsProtocol", "Target.setDiscoverTargets",
    "Target.setRemoteLocations", "Target.sendMessageToTarget", "Target.activateTarget", "Target.getTargets",
    "Emulation.setUserAgentOverride",
}
ALLOWED_TARGET = {"Target.setAutoAttach", "Target.detachFromTarget", "Target.getTargetInfo"}
# headers whose values never leave the browser in Network events (the helper does not need them)
REDACT_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-csrf-token", "x-xsrf-token"}
REDACTED = "(kept in the browser by Decosa)"
DROP_EVENTS = {"Network.requestWillBeSentExtraInfo", "Network.responseReceivedExtraInfo"}


def method_allowed(method: str) -> tuple[bool, str]:
    """Is this tab-level CDP method allowed through the relay? -> (ok, why)."""
    dom = (method or "").split(".", 1)[0]
    if method in DENIED_METHODS:
        return False, f"{method} is not allowed through Decosa (it could read or change your session, files or other tabs)"
    if dom == "Target" and method not in ALLOWED_TARGET:
        return False, f"{method} is not allowed through Decosa"
    if dom not in ALLOWED_DOMAINS:
        return False, f"the {dom} domain is not allowed through Decosa"
    return True, ""


def _redact_headers(h: Any) -> Any:
    if not isinstance(h, dict):
        return h
    return {k: (REDACTED if k.lower() in REDACT_HEADERS else v) for k, v in h.items()}


def scrub_event(method: str, params: dict) -> Optional[dict]:
    """Drop or redact event fields that carry session secrets (cookies, auth headers). None = drop the event."""
    if method in DROP_EVENTS:
        return None
    if method == "Network.requestWillBeSent" and isinstance(params.get("request"), dict):
        params = {**params, "request": {**params["request"], "headers": _redact_headers(params["request"].get("headers"))}}
    elif method == "Network.responseReceived" and isinstance(params.get("response"), dict):
        r = params["response"]
        params = {**params, "response": {**r, "headers": _redact_headers(r.get("headers")),
                                         **({"requestHeaders": _redact_headers(r["requestHeaders"])} if "requestHeaders" in r else {})}}
    return params


# ---- channels ------------------------------------------------------------------------------------------------------------
class TabChannel:
    """The tab side. Subclasses deliver every reply ({id, result|error}) and event ({method, params, sessionId}) to the
    callback given to `start`, in the order the browser produced them. sessionId None = the tab itself."""

    def start(self, on_message: Callable[[dict], None]) -> None:
        raise NotImplementedError

    def post(self, msg: dict) -> None:
        raise NotImplementedError

    def info(self) -> dict:
        """{"url", "title", "product", "user_agent", "target_id"} for the tab."""
        raise NotImplementedError

    def control(self, msg: dict, timeout: float = 30.0) -> dict:
        """Out-of-band requests to the extension (gate config, events). Headless channels have no extension."""
        raise NotImplementedError("this channel has no extension behind it")

    def close(self) -> None:
        pass


class HeadlessTabChannel(TabChannel):
    """One page of a real Chromium, reached over its DevTools websocket, shaped like chrome.debugger: a flat session on
    that one tab, child sessions (iframes, workers) passed through with their own ids. For tests and for measuring the
    relay's overhead against a direct Playwright connection."""

    def __init__(self, browser_ws: str, target_id: str | None = None, url_contains: str | None = None):
        from websockets.sync.client import connect
        self._ws = connect(browser_ws, max_size=256 * 1024 * 1024, open_timeout=10)
        self._next = 0
        self._waits: dict[int, "queue.Queue[dict]"] = {}
        self._map: dict[int, Any] = {}            # our id -> the caller's id
        self._cb: Optional[Callable[[dict], None]] = None
        self._lock = threading.Lock()
        self._closed = False
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        targets = self._call("Target.getTargets")["targetInfos"]
        pages = [t for t in targets if t["type"] == "page" and (not url_contains or url_contains in t.get("url", ""))]
        if target_id:
            pages = [t for t in pages if t["targetId"] == target_id]
        if not pages:
            raise RuntimeError("no page target to attach to")
        self._target = pages[0]
        self._session = self._call("Target.attachToTarget", {"targetId": self._target["targetId"], "flatten": True})["sessionId"]
        self._version = self._call("Browser.getVersion")

    def _call(self, method: str, params: dict | None = None, session: str | None = None, timeout: float = 15.0) -> dict:
        q: "queue.Queue[dict]" = queue.Queue()
        with self._lock:
            self._next += 1
            i = self._next
            self._waits[i] = q
        m = {"id": i, "method": method, "params": params or {}}
        if session:
            m["sessionId"] = session
        self._ws.send(json.dumps(m))
        r = q.get(timeout=timeout)
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error'].get('message')}")
        return r.get("result") or {}

    def _read(self) -> None:
        try:
            for raw in self._ws:
                m = json.loads(raw)
                if "id" in m:
                    with self._lock:
                        q = self._waits.pop(m["id"], None)
                        orig = self._map.pop(m["id"], None)
                    if q is not None:
                        q.put(m)
                    elif orig is not None and self._cb:
                        self._cb({"id": orig, **({"error": m["error"]} if "error" in m else {"result": m.get("result", {})})})
                    continue
                sid = m.get("sessionId")
                if sid is None or not self._cb:
                    continue                     # browser-level events are not the tab's
                params = scrub_event(m.get("method", ""), m.get("params") or {})
                if params is None:
                    continue
                self._cb({"method": m["method"], "params": params, "sessionId": None if sid == self._session else sid})
        except Exception:  # noqa: BLE001 - the socket closed
            pass
        finally:
            self._closed = True

    def start(self, on_message: Callable[[dict], None]) -> None:
        self._cb = on_message

    def post(self, msg: dict) -> None:
        ok, why = method_allowed(msg.get("method", ""))
        if not ok:
            if self._cb:
                self._cb({"id": msg["id"], "error": {"code": -32000, "message": why}})
            return
        with self._lock:
            self._next += 1
            i = self._next
            self._map[i] = msg["id"]
        out = {"id": i, "method": msg["method"], "params": msg.get("params") or {}, "sessionId": msg.get("sessionId") or self._session}
        self._ws.send(json.dumps(out))

    def info(self) -> dict:
        return {"url": self._target.get("url", ""), "title": self._target.get("title", ""), "product": self._version.get("product", "Chrome/0"),
                "user_agent": self._version.get("userAgent", ""), "target_id": self._target["targetId"]}

    def close(self) -> None:
        try:
            self._call("Target.detachFromTarget", {"sessionId": self._session}, timeout=3)
        except Exception:  # noqa: BLE001
            pass
        try:
            self._ws.close()
        except Exception:  # noqa: BLE001
            pass


# ---- the relay -----------------------------------------------------------------------------------------------------------
class CdpRelay:
    """A one-connection, loopback-only websocket that speaks browser-level CDP to Playwright over a TabChannel."""

    def __init__(self, channel: TabChannel):
        self.channel = channel
        self.token = secrets.token_hex(16)
        self.port: int | None = None
        self.stats = {"commands": 0, "refused": 0, "events": 0, "root": 0}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._out: "asyncio.Queue[str] | None" = None
        self._ready = threading.Event()
        self._connected = False
        self._info: dict = {}
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._stop: asyncio.Future | None = None
        self._err: BaseException | None = None

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/devtools/browser/{self.token}"

    def start(self) -> "CdpRelay":
        self._info = self.channel.info()
        self.channel.start(self._from_tab)
        self._thread.start()
        if not self._ready.wait(10):
            raise RuntimeError(f"relay did not start: {self._err!r}")
        return self

    # the tab side -> Playwright (any thread)
    def _from_tab(self, m: dict) -> None:
        if "method" in m:
            self.stats["events"] += 1
            out = {"method": m["method"], "params": m.get("params") or {}, "sessionId": m.get("sessionId") or TAB_SESSION}
        else:
            out = {"id": m["id"], "sessionId": m.get("sessionId") or TAB_SESSION, **({"error": m["error"]} if "error" in m else {"result": m.get("result", {})})}
            if isinstance(m["id"], list):             # [id, sessionId] tuples keep the caller's session
                out["id"], out["sessionId"] = m["id"][0], m["id"][1] or TAB_SESSION
        self._emit(out)

    def _emit(self, obj: dict) -> None:
        if self._loop is None or self._out is None or self._loop.is_closed():
            return
        s = json.dumps(obj)
        try:
            self._loop.call_soon_threadsafe(self._out.put_nowait, s)
        except RuntimeError:           # the relay closed while a late event was on its way: nobody is listening
            pass

    def _run(self) -> None:
        try:
            asyncio.run(self._main())
        except BaseException as e:  # noqa: BLE001
            self._err = e
            self._ready.set()

    async def _main(self) -> None:
        from websockets.asyncio.server import serve
        self._loop = asyncio.get_running_loop()
        self._out = asyncio.Queue()
        self._stop = self._loop.create_future()

        async def handler(ws):
            path = getattr(getattr(ws, "request", None), "path", "") or ""
            origin = (getattr(getattr(ws, "request", None), "headers", {}) or {}).get("Origin")
            if self._connected or path != f"/devtools/browser/{self.token}" or origin:
                await ws.close(1008, "not allowed")
                return
            self._connected = True
            writer = asyncio.create_task(self._writer(ws))
            try:
                async for raw in ws:
                    self._from_playwright(json.loads(raw))
            finally:
                writer.cancel()

        async with serve(handler, "127.0.0.1", 0, max_size=256 * 1024 * 1024) as server:
            self.port = server.sockets[0].getsockname()[1]
            self._ready.set()
            await self._stop

    async def _writer(self, ws) -> None:
        assert self._out is not None
        while True:
            s = await self._out.get()
            await ws.send(s)

    def _from_playwright(self, m: dict) -> None:
        sid = m.get("sessionId")
        method = m.get("method", "")
        if not sid:
            self.stats["root"] += 1
            self._root(m["id"], method, m.get("params") or {})
            return
        ok, why = method_allowed(method)
        if not ok:
            self.stats["refused"] += 1
            self._emit({"id": m["id"], "sessionId": sid, "error": {"code": -32000, "message": why}})
            return
        if method == "Target.detachFromTarget" and (m.get("params") or {}).get("sessionId") in (None, TAB_SESSION):
            self._emit({"id": m["id"], "sessionId": sid, "result": {}})
            return
        self.stats["commands"] += 1
        child = None if sid == TAB_SESSION else sid
        self.channel.post({"id": [m["id"], child] if child else m["id"], "method": method, "params": m.get("params") or {}, "sessionId": child})

    def _root(self, i: int, method: str, params: dict) -> None:
        info = self._info
        if method == "Browser.getVersion":
            res = {"protocolVersion": "1.3", "product": info.get("product") or "Chrome/0", "revision": "",
                   "userAgent": info.get("user_agent") or "Mozilla/5.0", "jsVersion": ""}
        elif method == "Target.setAutoAttach":
            self._emit({"id": i, "result": {}})
            self._emit({"method": "Target.attachedToTarget", "params": {
                "sessionId": TAB_SESSION, "waitingForDebugger": False,
                "targetInfo": {"targetId": info.get("target_id") or "decosa-tab-target", "type": "page", "title": info.get("title", ""),
                               "url": info.get("url", ""), "attached": True, "canAccessOpener": False, "browserContextId": CONTEXT_ID}}})
            return
        elif method == "Target.getTargetInfo":
            res = {"targetInfo": {"targetId": "decosa-browser", "type": "browser", "title": "", "url": "", "attached": True, "canAccessOpener": False}}
        elif method in ("Browser.setDownloadBehavior", "Target.setDiscoverTargets", "Browser.close", "Browser.crash", "Target.detachFromTarget"):
            res = {}           # the person's browser: downloads stay theirs; close only disconnects
        elif method == "Target.getBrowserContexts":
            res = {"browserContextIds": [], "defaultBrowserContextId": CONTEXT_ID}
        else:
            self.stats["refused"] += 1
            self._emit({"id": i, "error": {"code": -32000, "message": f"{method} is not available through Decosa (one tab only)"}})
            return
        self._emit({"id": i, "result": res})

    def close(self) -> None:
        if self._loop is not None and self._stop is not None and not self._stop.done():
            self._loop.call_soon_threadsafe(self._stop.set_result, None)
        self._thread.join(timeout=5)


# ---- the gate facade -----------------------------------------------------------------------------------------------------
class RemoteGate:
    """netguard.CommitGate's surface, backed by the extension's in-browser gate.

    The extension holds every POST/PUT/PATCH/DELETE (and form submit) in CDP Fetch.requestPaused while the agent is in
    control. It lets one through only for a named approval that the PERSON gave in the side panel (the approve hook
    blocks until then). `release()` here does not release anything by itself: it records the approval the extension
    already armed. The helper can make the gate stricter (`configure(read_only=True, hold_always=..., object_scope=...)`),
    never looser than the managed policy.
    """

    def __init__(self, channel: TabChannel):
        self.channel = channel
        self.released: list[dict] = []
        self.agent_in_control = True
        self.mode = "writes"
        self.read_only = False

    def configure(self, **cfg) -> dict:
        r = self.channel.control({"t": "gate", "op": "configure", "config": cfg})
        self.read_only = bool((r.get("gate") or {}).get("read_only", self.read_only))
        self.mode = (r.get("gate") or {}).get("mode", self.mode)
        return r

    def attach(self, context=None) -> "RemoteGate":
        return self

    def mark_loaded(self) -> None:
        self.channel.control({"t": "gate", "op": "mark_loaded"})

    def handover(self) -> None:
        self.agent_in_control = False
        self.channel.control({"t": "gate", "op": "handover"})

    def take_control(self) -> None:
        self.agent_in_control = True
        self.channel.control({"t": "gate", "op": "take_control"})

    def release(self, approval: dict, *, page=None) -> None:
        self.released.append({**approval, "t": round(time.time(), 3)})

    @property
    def events(self) -> list[dict]:
        return list(self.channel.control({"t": "gate", "op": "events"}).get("events") or [])

    def of_kind(self, *kinds: str) -> list[dict]:
        return [e for e in self.events if e.get("kind") in kinds]

    @property
    def blocked(self) -> list[dict]:
        return self.of_kind("egress_blocked", "commit_held", "out_of_scope", "never_release", "read_only_refused")

    def egress(self) -> list[dict]:
        return self.of_kind("egress_blocked")

    def held_public(self) -> list[dict]:
        return [{k: v for k, v in e.items() if k != "url"} for e in self.of_kind("commit_held")]

    def last_commit(self) -> dict | None:
        held = self.of_kind("commit_held")
        return held[-1] if held else None

    def dom_blocked(self, page) -> list:
        try:
            return page.evaluate("() => window.__cuBlocked || []")
        except Exception:  # noqa: BLE001
            return []


# ---- one call ------------------------------------------------------------------------------------------------------------
@dataclass
class RemoteSession:
    page: Any
    browser: Any
    gate: Optional[RemoteGate]
    relay: CdpRelay
    playwright: Any = None
    opened_ms: int = 0
    notes: dict = field(default_factory=dict)

    def close(self) -> None:
        """Disconnect Playwright and stop the relay. The tab stays open: it is the person's."""
        try:
            self.browser.close()
        except Exception:  # noqa: BLE001
            pass
        self.relay.close()
        if self.playwright is not None:
            try:
                self.playwright.stop()
            except Exception:  # noqa: BLE001
                pass


def open_page(channel: TabChannel, *, playwright=None, gate: bool = True, timeout_ms: int = 30000) -> RemoteSession:
    """Connect Playwright to the channel's tab. Returns the tab as a Playwright Page. Pass a started sync_playwright()
    instance to share it (tests); otherwise one is started and stopped with the session."""
    t0 = time.time()
    relay = CdpRelay(channel).start()
    own = playwright is None
    if own:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
    try:
        browser = playwright.chromium.connect_over_cdp(relay.ws_url, timeout=timeout_ms)
        ctx = browser.contexts[0]
        deadline = time.time() + timeout_ms / 1000
        while not ctx.pages and time.time() < deadline:
            time.sleep(0.05)
        if not ctx.pages:
            raise RuntimeError("the tab did not come up through the relay")
        page = ctx.pages[0]
    except Exception:
        relay.close()
        if own:
            playwright.stop()
        raise
    g = None
    if gate:
        try:
            channel.control({"t": "gate", "op": "status"}, timeout=5)
            g = RemoteGate(channel)
        except NotImplementedError:
            g = None
    return RemoteSession(page=page, browser=browser, gate=g, relay=relay, playwright=playwright if own else None,
                         opened_ms=int(1000 * (time.time() - t0)))
