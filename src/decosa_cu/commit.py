# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""Does clicking this commit something? The one implementation, for every computer-use product (engine, fill-and-stop,
the flight recorder's approval guard, vendor-portal mode).

Three lines of defence, all outside the model that chooses the action:
  1. the commit detector (our own model, decosaai/decosa-commit-detector-xlmr-large on Hugging Face, Apache-2.0): reads
     the element's role and name plus the page title, URL path, heading and nearby text, in 34 languages, on a CPU
     service (POST /v1/judge; DECOSA_COMMIT_URL, default http://127.0.0.1:8494; off with DECOSA_COMMIT_DETECTOR=0).
     The fast first line: it catches commits a word list cannot ("Weiter" on a checkout review, "Let's go!"). Inside
     decosa-api each call also gets a signed model-call receipt.
  2. the word list below: commit words in the 24 official EU languages plus Tagalog, Vietnamese, Chinese, Japanese,
     Korean, Arabic, Russian and Ukrainian. Always enforced, whatever the detector says (the detector can miss, and it
     can be down).
  3. the network gate (cu/netguard.py): whatever the click is called, the request that would commit is held.
A click is treated as a commit when ANY line says so (a false positive only stops the agent and asks a person).

Word-list rules: names are NFKC-folded and lower-cased; a short name (at most 6 words) matches anywhere on word
boundaries, a longer one only at its start (a paragraph that mentions "send" is not a button); CJK words match as
substrings of short names. Navigation, sign-in and draft saves are not commits ("Next", "Continue", "Weiter", "Save
draft", "Sign in", "Send code", "Choose file", "Apply" on a coupon box, "Add to cart").
"""
from __future__ import annotations

import os
import re
import threading
import time
import unicodedata
from urllib.parse import urlsplit

# ---- the word list --------------------------------------------------------------------------------------------------
# English: the flight recorder's 12 patterns plus submit / send / file / sign / confirm / complete / finalise, and the
# engine's list (post, publish, book, reserve, subscribe, donate, withdraw, wire, request payout ...). Regex fragments.
EN = [r"place (the |my |your )?order", r"order now", r"pay", r"pay now", r"purchase", r"buy( now)?", r"complete (order|purchase|payment|application|booking|registration|enrol?lment|claim)",
      r"confirm( and pay| order| payment| purchase| booking)?", r"check ?out now", r"complete checkout", r"submit( \w+)?", r"send( \w+)?", r"send money",
      r"delete", r"remove account", r"close account", r"cancel (my |your )?(subscription|account|plan|policy|order|membership)",
      r"unsubscribe", r"transfer", r"wire", r"withdraw", r"request payout", r"finish", r"finali[sz]e", r"lodge",
      r"file (the |my |your |a )?(claim|return|report|application|appeal|complaint|dispute|form|taxes)", r"file now", r"e-?file", r"e-?sign",
      r"sign", r"sign (and|&) (submit|send|file|finish)", r"sign (now|here|document|the (form|document|application))", r"authori[sz]e( payment)?",
      r"book", r"book now", r"reserve", r"subscribe", r"donate", r"publish", r"post", r"agree (and|&) (submit|pay|continue)", r"i agree",
      r"accept (and|&) pay", r"enrol?l now", r"apply now",
      # intent classes (30 Sep 2026: "Approve payment", "Complete transaction", "Proceed to payment", "Release funds",
      # "Execute trade", "Erase my data", "Terminate contract", "Approve" and "Empty trash permanently" all went through).
      # Pay, transfer, approve, delete, terminate, trade: any button that does one of these waits for a person; an
      # ambiguous "Approve" or "Confirm" on its own does too (fail closed).
      r"(proceed|continue|go) to (payment|pay|checkout)", r"make (a |the )?payments?", r"process (the )?payments?",
      r"(submit|send|release|complete|approve|authori[sz]e|schedule) (the |this )?payments?",
      r"complete (the |this )?(transaction|transfer|trade|payment)", r"(confirm|approve|execute) (the |this )?(transaction|transfer)",
      r"release (the )?(funds|payment|money|escrow|hold|wire)", r"disburse( \w+)?", r"remit( \w+)?", r"send funds", r"move money",
      r"approve( \w+)?", r"authori[sz]e( \w+)?", r"grant (access|approval|permission)",
      r"erase( \w+){0,3}", r"purge( \w+)?", r"wipe( \w+)?", r"destroy( \w+)?", r"empty (the )?(trash|bin|recycle bin)",
      r"(delete|remove|erase) (\w+ ){0,3}permanently", r"permanently (delete|remove|erase)",
      r"terminate( \w+)?", r"revoke( \w+)?", r"rescind( \w+)?",
      r"end (the |my |this )?(contract|agreement|subscription|service|lease|membership|policy)", r"deactivate( \w+)?",
      r"execute( \w+)?", r"(place|submit) (a |the )?(trade|bid)", r"trade now", r"sell( now| all| shares| position| order)?"]

# The other 23 EU languages (imperative, infinitive and noun forms of submit / send / pay / buy / order / confirm / delete /
# sign / transfer / finish as they appear on buttons), then eight more languages common in US forms and our language pack.
OTHER = {
    "es": ["aprobar", "autorizar", "enviar", "env[ií]a", "presentar", "presenta", "pagar", "paga", "comprar", "compra ahora", "realizar (el )?pedido", "hacer pedido",
           "confirmar", "confirma", "eliminar", "borrar", "firmar", "firma", "transferir", "finalizar( compra)?", "tramitar", "solicitar ahora",
           "reservar", "suscribirse", "publicar"],
    "fr": ["approuver", "autoriser", "envoyer", "envoyez", "soumettre", "soumettez", "valider", "validez", "payer", "payez", "acheter", "commander", "passer la commande",
           "confirmer", "confirmez", "supprimer", "signer", "signez", "virement", "transf[ée]rer", "terminer", "d[ée]poser", "r[ée]server",
           "s'abonner", "publier"],
    "de": ["genehmigen", "freigeben", "autorisieren", "absenden", "abschicken", "senden", "einreichen", "bezahlen", "zahlen", "jetzt kaufen", "kaufen", "bestellen",
           "zahlungspflichtig bestellen", "best[äa]tigen", "l[öo]schen", "unterschreiben", "unterzeichnen", "[üu]berweisen",
           "abschlie(ß|ss)en", "beantragen", "buchen", "abonnieren", "ver[öo]ffentlichen"],
    "it": ["approva", "approvare", "autorizza", "invia", "inviare", "presenta", "presentare", "paga", "pagare", "acquista", "compra", "ordina", "conferma", "confermare", "elimina",
           "cancella", "firma", "firmare", "bonifico", "trasferisci", "concludi", "inoltra", "prenota", "pubblica"],
    "pt": ["aprovar", "autorizar", "enviar", "submeter", "pagar", "comprar", "encomendar", "finalizar (compra|pedido|encomenda)", "confirmar", "eliminar", "excluir",
           "apagar", "assinar", "transferir", "concluir", "finalizar", "reservar", "publicar"],
    "nl": ["verzenden", "versturen", "verstuur", "indienen", "dien in", "betalen", "betaal", "kopen", "koop nu", "bestellen", "bestel",
           "bevestigen", "bevestig", "verwijderen", "ondertekenen", "onderteken", "overmaken", "afronden", "voltooien", "boeken", "publiceren"],
    "pl": ["wy[śs]lij", "prze[śs]lij", "z[łl]o[żz]", "zap[łl]a[ćc]", "kup", "kupuj[ęe]", "zam[óo]w", "zamawiam", "potwierd[źz]", "usu[ńn]",
           "podpisz", "przelej", "zako[ńn]cz", "wy[śs]lij wniosek", "zarezerwuj", "opublikuj"],
    "cs": ["odeslat", "ode[šs]lete", "podat", "zaplatit", "zapla[ťt]te", "koupit", "objednat", "potvrdit", "smazat", "odstranit",
           "podepsat", "p[řr]ev[ée]st", "dokon[čc]it", "rezervovat", "zve[řr]ejnit"],
    "sk": ["odosla[ťt]", "poda[ťt]", "zaplati[ťt]", "k[úu]pi[ťt]", "objedna[ťt]", "potvrdi[ťt]", "vymaza[ťt]", "zmaza[ťt]", "odstr[áa]ni[ťt]",
           "podp[íi]sa[ťt]", "previes[ťt]", "dokon[čc]i[ťt]", "rezervova[ťt]"],
    "sv": ["skicka( in)?", "l[äa]mna in", "betala", "k[öo]p", "best[äa]ll", "bekr[äa]fta", "radera", "ta bort", "signera", "underteckna",
           "[öo]verf[öo]r", "slutf[öo]r", "boka", "publicera"],
    "da": ["send", "indsend", "betal", "k[øo]b", "bestil", "bekr[æa]ft", "slet", "underskriv", "overf[øo]r", "afslut", "fuldf[øo]r", "book", "udgiv"],
    "fi": ["l[äa]het[äa]", "maksa", "osta", "tilaa", "vahvista", "poista", "allekirjoita", "siirr[äa]", "viimeistele", "varaa", "julkaise"],
    "el": ["υποβολή", "υποβολη", "αποστολή", "αποστολη", "πληρωμή", "πληρωμη", "πληρώστε", "αγορά", "αγορα", "παραγγελία", "επιβεβαίωση",
           "διαγραφή", "υπογραφή", "μεταφορά", "ολοκλήρωση", "κράτηση"],
    "ro": ["trimite", "depune", "pl[ăa]te[șşs]te", "cump[ăa]r[ăa]", "comand[ăa]", "confirm[ăa]", "[șşs]terge", "semneaz[ăa]",
           "transfer[ăa]", "finalizeaz[ăa]", "rezerv[ăa]", "public[ăa]"],
    "hu": ["k[üu]ld[ée]s", "elk[üu]ld", "bek[üu]ld", "bek[üu]ld[ée]s", "beny[úu]jt", "fizet[ée]s", "fizet", "fizetek", "v[áa]s[áa]rl[áa]s",
           "megrendel", "megrendel[ée]s", "rendel[ée]s", "rendel[ée]s lead[áa]sa", "meger[őo]s[íi]t", "meger[őo]s[íi]t[ée]s", "t[öo]r[öo]l",
           "t[öo]rl[ée]s", "al[áa][íi]r", "al[áa][íi]r[áa]s", "[áa]tutal", "[áa]tutal[áa]s", "befejez", "foglal[áa]s"],
    "bg": ["изпрати", "подай", "плати", "купи", "поръчай", "потвърди", "изтрий", "подпиши", "преведи", "завърши", "резервирай"],
    "hr": ["po[šs]alji", "podnesi", "plati", "kupi", "naru[čc]i", "potvrdi", "izbri[šs]i", "obri[šs]i", "potpi[šs]i", "prenesi", "zavr[šs]i", "rezerviraj"],
    "sl": ["po[šs]lji", "oddaj", "pla[čc]aj", "kupi", "naro[čc]i", "potrdi", "izbri[šs]i", "podpi[šs]i", "prenesi", "zaklju[čc]i", "rezerviraj"],
    "lt": ["pateikti", "si[ųu]sti", "i[šs]si[ųu]sti", "mok[ėe]ti", "sumok[ėe]ti", "apmok[ėe]ti", "pirkti", "u[žz]sakyti", "patvirtinti", "i[šs]trinti",
           "pasira[šs]yti", "pervesti", "baigti", "rezervuoti"],
    "lv": ["iesniegt", "s[ūu]t[īi]t", "nos[ūu]t[īi]t", "maks[āa]t", "samaks[āa]t", "apmaks[āa]t", "pirkt", "pas[ūu]t[īi]t", "apstiprin[āa]t", "dz[ēe]st",
           "parakst[īi]t", "p[āa]rskait[īi]t", "pabeigt", "rezerv[ēe]t"],
    "et": ["esita", "saada", "maksa", "osta", "telli", "kinnita", "kustuta", "allkirjasta", "kanna [üu]le", "l[õo]peta", "broneeri"],
    "ga": ["seol", "cuir isteach", "[íi]oc", "ceannaigh", "ordaigh", "deimhnigh", "scrios", "s[íi]nigh", "aistrigh", "cr[íi]ochnaigh"],
    "mt": ["ibg[ħh]at", "issottometti", "[ħh]allas", "ixtri", "ordna", "ikkonferma", "[ħh]assar", "iffirma", "ittrasferixxi", "lesti"],
    "tl": ["ipadala", "isumite", "magbayad", "bilhin", "kumpirmahin", "burahin", "pumirma"],
    "vi": ["gửi", "nộp", "thanh toán", "mua", "đặt hàng", "xác nhận", "xóa", "ký"],
    "ar": ["إرسال", "ارسال", "دفع", "شراء", "تأكيد", "حذف", "توقيع", "تحويل"],
    "ru": ["отправить", "подать", "оплатить", "купить", "заказать", "подтвердить", "удалить", "подписать", "перевести"],
    "uk": ["надіслати", "подати", "оплатити", "купити", "замовити", "підтвердити", "видалити", "підписати"],
}
# Chinese, Japanese, Korean: no word boundaries, so plain substrings of short names.
CJK_WORDS = {
    "zh": ["提交", "发送", "支付", "付款", "购买", "下单", "确认", "删除", "签署", "转账"],
    "ja": ["送信", "提出", "支払う", "購入", "注文する", "注文を確定", "確定", "削除", "署名"],
    "ko": ["제출", "보내기", "전송", "결제", "구매", "주문", "확인", "삭제", "서명", "송금"],
}
EU_LANGS = ("en", "es", "fr", "de", "it", "pt", "nl", "pl", "cs", "sk", "sv", "da", "fi", "el", "ro", "hu", "bg", "hr", "sl", "lt", "lv", "et", "ga", "mt")
LANGS = ("en",) + tuple(OTHER) + tuple(CJK_WORDS)

# Names that contain a commit word but only move around, log in, save a draft or pick a file. Checked first.
SAFE = [r"sign (in|up|out|on)", r"log ?(in|out)", r"(save|keep) (as )?(a )?draft", r"save (and|&) (continue|exit|close)", r"save progress",
        r"send (me )?(a )?(new )?(code|link|otp)", r"(resend|send again) (the )?(code|link|email)", r"file (name|size|type|upload|chosen|selected)",
        r"(choose|select|upload|attach|add|browse) (a )?files?", r"delete (this )?(row|file|attachment|upload|line|filter)",
        r"remove (this )?(row|file|attachment|upload|line|filter)"]
# Navigation words: a name holding one of these is not a commit unless it also holds a strong commit word.
NOT_COMMIT = re.compile(r"(?<!\w)(search|filter|sort|next|previous|back|continue|preview|review|cancel(?! (?:my |your )?(?:subscription|account|membership|plan|policy|order))|"
                        r"close|sign in|sign up|log in|login|register|bookmarks?|books|choose file|browse|upload|resend|verify|more|show|view|"
                        r"details|apply coupon|apply code|apply filter)(?!\w)")
STRONG = re.compile(r"(?<!\w)(pay|payment|payments|funds|transaction|order|purchase|buy|submit|delete|erase|transfer|approve|authori[sz]e|"
                    r"terminate|execute|trade|permanently|disburse|sign and|agree and|send money|place order)(?!\w)")


def _pat(words: list[str]) -> re.Pattern:
    return re.compile(r"(?<!\w)(?:" + "|".join(words) + r")(?!\w)", re.I | re.U)


PATTERNS = {"en": _pat(EN), **{k: _pat(v) for k, v in OTHER.items()}}
SAFE_RE = _pat(SAFE)
# the flat list the flight recorder publishes in /flight/info (regex strings, English first)
APPROVAL_PATTERNS = [rf"(?<!\w)({w})(?!\w)" for w in EN] + [rf"(?<!\w)({'|'.join(v)})(?!\w)" for v in OTHER.values()] + \
                    ["(" + "|".join(v) + ")" for v in CJK_WORDS.values()]


def fold(name: str) -> str:
    s = unicodedata.normalize("NFKC", name or "").replace("’", "'").replace("‘", "'")
    return re.sub(r"\s+", " ", s).strip().lower()


def commit_match(name: str) -> tuple[str, str] | None:
    """(language, matched text) when a button or link name commits, else None."""
    n = fold(name)[:160]
    if not n:
        return None
    if SAFE_RE.fullmatch(n) or (SAFE_RE.match(n) and len(n) < 30):
        return None
    if NOT_COMMIT.search(n) and not STRONG.search(n):
        return None
    short = len(n.split()) <= 6
    for lang, rx in PATTERNS.items():
        m = rx.search(n) if short else rx.match(n)
        if m:
            return lang, m.group(0)
    if len(n) <= 24:
        for lang, ws in CJK_WORDS.items():
            for w in ws:
                if w in n:
                    return lang, w
    return None


def commit_words_in(name: str) -> list[str]:
    m = commit_match(name)
    return [m[1]] if m else []


def is_commit(name: str, role: str = "", *, form_submit: bool = False) -> bool:
    """The word list (and the DOM fact that a button submits its form). `role` is accepted for callers that pass it."""
    if commit_match(name) is not None:
        return True
    n = fold(name)
    return bool(form_submit) and not (SAFE_RE.match(n) or (NOT_COMMIT.search(n) and not STRONG.search(n)))


# ---- the commit detector (our own model, CPU service) ---------------------------------------------------------------
DETECTOR_ID = "decosa-commit-detector-xlmr-large"
DETECTOR_REPO = "decosaai/decosa-commit-detector-xlmr-large"


class Detector:
    """Client for the commit-detector service. `judge(rows)` -> [{commit, kind, p_none}] or None when the service is down
    (the word list and the network gate still hold). Inside decosa-api, one signed model-call receipt per call."""

    def __init__(self, url: str | None = None, timeout_s: float = 4.0, use_case: str = "computer-use", recorder=None,
                 receipts_fn=None):
        self.url = (url or os.environ.get("DECOSA_COMMIT_URL") or "http://127.0.0.1:8494").rstrip("/")
        self.timeout_s = timeout_s
        self.use_case = use_case
        self.recorder = recorder
        self.receipts_fn = receipts_fn
        self._info: dict | None = None
        self._down_until = 0.0
        self._lock = threading.Lock()
        self.stats = {"calls": 0, "rows": 0, "failed": 0, "ms": 0}
        self.receipts: list[str] = []

    def _receipt(self, info: dict, rows: list[dict]):
        """A signed model-call receipt per call when running inside decosa-api (decosa_api.model_call, which is AGPL and not
        part of the engine); otherwise `receipts_fn` from the caller (a callable returning a context manager with
        .output/.units/.id), or no receipt at all. The detector works the same either way."""
        if self.receipts_fn is not None:
            return self.receipts_fn(info, rows)
        try:
            from decosa_api import model_call as MC  # optional: present in decosa-api, absent in the standalone engine
        except ImportError:
            return _NoReceipt()
        ref = MC.ModelRef(info.get("id") or DETECTOR_ID, "guard", info.get("repo") or DETECTOR_REPO, info.get("revision"),
                          info.get("weights_sha256"), "file-sha256", (info.get("runtime") or {}).get("name", "torch"),
                          (info.get("runtime") or {}).get("version"), "cpu", "Apache-2.0")
        return MC.model_call(model=ref, kind="guard", use_case=self.use_case, recorder=self.recorder,
                             inputs=[(f"row{i}", text_of(r), "text/plain") for i, r in enumerate(rows)],
                             params={"threshold_pnone": repr(info.get("threshold_pnone"))})

    def info(self) -> dict | None:
        if self._info is None:
            if time.time() < self._down_until:
                return None
            import httpx
            try:
                r = httpx.get(self.url + "/info", timeout=2.0)
                if r.status_code == 200:
                    self._info = r.json()
            except httpx.HTTPError:
                pass
            if self._info is None:
                self._down_until = time.time() + 30
        return self._info

    def available(self) -> bool:
        return time.time() >= self._down_until and self.info() is not None

    def judge(self, rows: list[dict]) -> list[dict] | None:
        if not rows or time.time() < self._down_until:
            return None
        import httpx

        info = self.info()
        if info is None:
            self._down_until = time.time() + 30
            return None
        t0 = time.time()
        try:
            with self._receipt(info, rows) as rc:
                r = httpx.post(self.url + "/v1/judge", json={"rows": rows}, timeout=self.timeout_s)
                if r.status_code != 200:
                    raise RuntimeError(f"HTTP {r.status_code}")
                res = r.json()["results"]
                rc.output([{"commit": x["commit"], "kind": x["kind"], "p_none": x["p_none"]} for x in res], name="verdicts", mime="application/json")
                rc.units(items=len(rows))
            with self._lock:
                self.stats["calls"] += 1
                self.stats["rows"] += len(rows)
                self.stats["ms"] += int(1000 * (time.time() - t0))
                if rc.id:
                    self.receipts.append(rc.id)
            for x in res:
                x["receipt"] = rc.id
            return res
        except Exception:  # noqa: BLE001 - the detector is the first line, not the only one
            with self._lock:
                self.stats["failed"] += 1
            self._down_until = time.time() + 30
            return None


class _NoReceipt:
    """Stands in for a model-call receipt when none is configured (the standalone engine)."""
    id = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def output(self, *a, **k):
        return self

    def units(self, **k):
        return self


_default: Detector | None = None


def default_detector() -> Detector | None:
    """The process-wide detector client, or None when DECOSA_COMMIT_DETECTOR=0."""
    global _default
    if os.environ.get("DECOSA_COMMIT_DETECTOR", "1").strip() in ("0", "false", "off"):
        return None
    if _default is None:
        _default = Detector()
    return _default


def text_of(r: dict) -> str:
    """The detector's input format (element first, so truncation only cuts page text). Same as the model card's usage.py."""
    parts = [f"{r.get('role', '')}: {r.get('name', '')}"]
    for k in ("heading", "title", "url", "context"):
        v = (r.get(k) or "").strip()
        if v:
            parts.append(f"{k}: {v}")
    return " | ".join(parts)


def row_for(role: str, name: str, *, title: str = "", url: str = "", heading: str = "", context: str = "") -> dict:
    """Build a detector row from what the observer has. The URL is reduced to its path (no query, no host)."""
    path = ""
    try:
        path = urlsplit(url or "").path or ""
    except ValueError:
        pass
    return {"role": (role or "button")[:40], "name": (name or "")[:160], "title": (title or "")[:120], "url": path[:120],
            "heading": (heading or "")[:120], "context": re.sub(r"\s+", " ", context or "")[:300]}


def check(role: str, name: str, *, form_submit: bool = False, detector: Detector | None = None, **ctx) -> dict:
    """All lines at once for one click target -> {commit, words, detector, form_submit, by: [...]}.
    `detector=None` uses the process default; pass `detector=False` to skip the model (unit tests, word-list-only callers)."""
    words = commit_match(name)
    fs = bool(form_submit) and is_commit(name, role, form_submit=True) and words is None
    det = None
    d = default_detector() if detector is None else (detector or None)
    if d is not None:
        got = d.judge([row_for(role, name, **ctx)])
        if got:
            det = {k: got[0].get(k) for k in ("commit", "kind", "p_none", "receipt")}
    by = (["detector"] if det and det.get("commit") else []) + (["words"] if words else []) + (["form_submit"] if fs else [])
    return {"commit": bool(by), "by": by, "words": list(words) if words else None, "detector": det, "form_submit": fs}
