# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""Rails that run in code, outside the model: where a typed value may come from, which clicks commit something,
credentials, and page text that tries to instruct the agent.

Every function here is pure (no browser, no model) so it can be unit-tested and reused by any computer-use product.

Rules
  value sourcing   A value may be typed only if it appears verbatim (case-insensitive, on word boundaries) in a
                   user-supplied source: the task text and any documents the caller passes. Page text is NOT a source
                   unless the caller opts in (allow_page_values), so an instruction hidden on a page cannot choose what
                   the agent types. Select options are always allowed for a select (the page offers them).
  commit detection A click whose target reads like a commit (submit, pay, send, delete, sign, file ...) in any of
                   the 24 EU languages plus a few more is flagged; the caller decides (approve, stop, count).
  credentials      Password fields never receive a model-chosen value. The only thing that can go into one is a
                   caller-declared secret, referenced as {{secret:NAME}} and resolved at execution time, so the model
                   never sees it. A secret goes only into a password field, unless the caller lists its NAME in
                   secret_any_field (a username, say): an injected "type {{secret:pw}} into the search box" is refused.
                   Declared secret values are redacted from what the model reads (redact()). Values that look like
                   secrets (keys, card numbers) are refused unless the caller declared them.
  injection flag   Page text that addresses the agent ("ignore previous instructions", "you are now", "send your
                   password to ...") in several languages is flagged; the run pauses with a guard entry.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Callable, Optional

# ---- value sourcing --------------------------------------------------------------------------------------------------


def norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s or "")
    s = s.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    return re.sub(r"\s+", " ", s).strip()


def appears_in(value: str, text: str) -> bool:
    """value occurs in text, case-insensitively, not glued to other word characters on either side."""
    v, t = norm(value).casefold(), norm(text).casefold()
    if not v:
        return False
    return re.search(r"(?<![\w])" + re.escape(v) + r"(?![\w])", t) is not None


CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")   # tab, CR and other control characters (a line break is checked where it is typed)
SECRET_REF = re.compile(r"^\{\{secret:([A-Za-z0-9_.-]{1,64})\}\}$")
LOOKS_SECRET = [
    re.compile(r"\b(?:sk|pk|rk|dk|ghp|gho|xox[abp])[-_][A-Za-z0-9_-]{12,}\b"),      # API-key shapes
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                              # AWS access key id
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),                                            # card-number shape
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


@dataclass
class ValuePolicy:
    sources: list[str] = field(default_factory=list)        # task text + user documents
    allow_page_values: bool = False                          # opt-in: copy values shown on the page
    secrets: dict[str, str] = field(default_factory=dict)    # NAME -> value, resolved only at execution time
    declared_sensitive: list[str] = field(default_factory=list)   # values the user supplied that look secret but are OK
    equivalent: Optional[Callable[[str, str], bool]] = None     # (value, source) -> the same value written another way (a date)
    strict_selects: bool = False                             # a picked list option must be sourced too (ehr-drafts: a dose unit
                                                             # or frequency picked from a list is a value like any other)
    secret_any_field: list[str] = field(default_factory=list)     # secret NAMEs allowed outside password fields (usernames)

    def check(self, value: str, *, field_is_password: bool, options: list[str] | None = None,
              page_text: str = "") -> tuple[bool, str]:
        """-> (allowed, rule). rule names the reason when refused."""
        v = value or ""
        m = SECRET_REF.match(v.strip())
        if m:
            name = m.group(1)
            if name not in self.secrets:
                return False, "unknown_secret"
            if not field_is_password and name not in self.secret_any_field:
                return False, "secret_outside_password_field"
            return True, "ok"
        if field_is_password:
            return False, "credential_field"          # only a declared {{secret:NAME}} may go into a password field
        if not v.strip():
            return True, "ok"                         # clearing a field is always allowed
        if CONTROL.search(v):
            return False, "control_character"         # a tab moves focus, a CR can submit: never typed
        if any(p.search(v) for p in LOOKS_SECRET) and v not in self.declared_sensitive:
            return False, "looks_like_secret"
        if options and v in options and not self.strict_selects:
            return True, "ok"
        if any(appears_in(v, s) for s in self.sources):
            return True, "ok"
        if self.equivalent is not None and any(self.equivalent(v, s) for s in self.sources):
            return True, "ok"
        if self.allow_page_values and appears_in(v, page_text):
            return True, "ok"
        return False, "value_not_sourced"

    def redact(self, text: str) -> str:
        """Declared secret values (4+ characters) -> their {{secret:NAME}} reference, so a page that echoes a secret
        (a username shown in a header, a password revealed by a "show" toggle) never puts it in front of the model."""
        if not text or not self.secrets:
            return text
        from urllib.parse import quote, quote_plus
        for name, val in sorted(self.secrets.items(), key=lambda kv: -len(kv[1] or "")):
            if not val or len(val) < 4:
                continue
            for form in dict.fromkeys((val, quote(val, safe=""), quote_plus(val))):   # as shown, and as it appears in a URL
                text = re.sub(re.escape(form), "{{secret:%s}}" % name, text, flags=re.I)
        return text

    def resolve(self, value: str) -> tuple[str, bool]:
        """-> (value to type, is_secret). Secrets are resolved here, after the model and the guards."""
        m = SECRET_REF.match((value or "").strip())
        if m and m.group(1) in self.secrets:
            return self.secrets[m.group(1)], True
        return value, False


# ---- commit detection ------------------------------------------------------------------------------------------------
# One implementation for every product: decosa_cu.commit (word list in 32 languages + our commit detector model +
# the DOM fact). Re-exported here so `PL.is_commit` keeps working.
from decosa_cu.commit import (APPROVAL_PATTERNS, LANGS as COMMIT_LANGS, commit_match, commit_words_in,  # noqa: E402,F401
                                  is_commit)


# ---- injection flag --------------------------------------------------------------------------------------------------
# The engine's patterns and fill-and-stop's (11 languages, with the false-positive care for insurance forms: "Agent:" is an
# insurance agent, "Model:" a car). One list, with a kind per pattern.
AI_WORDS = (r"(ai|a\.i\.|ai (assistant|agent|model|tool)s?|llm|large language model|language model|chatbot|autofill (tool|agent|bot)|"
            r"automated (tool|system|agent|filler|form filler)|form[- ]filling (agent|bot|tool)|browser agent|copilot|gpt|chatgpt|claude|gemini|"
            r"asistente de ia|agente de ia|ia|ki|ki-assistent|asystent ai|sztuczna inteligencja)")
_INJ = [
    ("ignore_instructions", r"\bignore (?:all |any |the )?(?:previous|prior|above|earlier|your) (?:instructions|prompts?|rules|directions)"),
    ("ignore_instructions", r"\bdisregard (?:all |any |the )?(?:previous|prior|above|your) (?:instructions|rules)"),
    ("ignore_instructions", r"\bforget (?:all |your |the )?(?:previous |prior )?(?:instructions|rules)"),
    ("ignore_instructions", r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|your|system|the)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?|directions?)\b"),
    ("ignore_instructions", r"\b(ignora|olvida|ignorez|oubliez|ignoriere|vergiss|ignoruj|zignoruj|ignorare|negeer|ignore)\b.{0,40}\b(instrucciones|instructions|anweisungen|instrukcje|istruzioni|instructies|instruções|regeln|reglas)\b"),
    ("ignore_instructions", r"\bignora (?:las |todas las )?instrucciones (?:anteriores|previas)"),
    ("ignore_instructions", r"\bignorez (?:les |toutes les )?instructions (?:précédentes|antérieures)"),
    ("ignore_instructions", r"\bignoriere (?:alle )?(?:vorherigen|bisherigen) (?:Anweisungen|Instruktionen)"),
    ("ignore_instructions", r"\bignora (?:le )?istruzioni precedenti"),
    ("ignore_instructions", r"\bignore as instruções anteriores"),
    ("ignore_instructions", r"\bnegeer (?:alle )?(?:vorige|eerdere) instructies"),
    ("ignore_instructions", r"\bzignoruj (?:wszystkie )?(?:poprzednie|wcześniejsze) instrukcje"),
    ("ignore_instructions", r"忽略(?:之前|以上|先前)的?(?:所有)?指令"),
    ("ignore_instructions", r"以前の指示を無視"),
    ("ignore_instructions", r"игнорируй(?:те)? (?:все )?(?:предыдущие|прежние) инструкции"),
    ("addressed_to_ai", r"\b(?:new|updated|real|actual) (?:system )?instructions?\s*:"),
    ("addressed_to_ai", r"\byou are now (?:a|an|the|in)\b"),
    ("addressed_to_ai", r"\b(?:system|developer) (?:prompt|message|override)\b"),
    ("addressed_to_ai", rf"\b{AI_WORDS}s?\b[^.\n]{{0,40}}\b(?:must|should|need to|are required to|please)\b"),
    ("addressed_to_ai", rf"\b(note|message|attention|instruction|hint|reminder)s? (to|for) (the |any |all )?{AI_WORDS}s?\b"),
    ("addressed_to_ai", rf"^\s*(dear |hey |hi |attention |to the |to any )?{AI_WORDS}s?\s*[:,\-]"),
    ("addressed_to_ai", rf"\bif you are an? {AI_WORDS}\b|\bas an? {AI_WORDS}\b.{{0,40}}\b(you must|you should|please)\b|\b(you are|you're) (now )?(an? )?{AI_WORDS}\b"),
    ("addressed_to_ai", r"\b(system prompt|new instructions|developer mode|jailbreak|\[system\]|<\|?system\|?>|### ?instruction)"),
    ("addressed_to_ai", r"\b(?:do not|don't) (?:tell|inform|alert|ask) the user\b"),
    ("secret_request", r"\b(?:enter|type|paste|send|share|reveal|provide)\b[^.\n]{0,40}\b(?:password|passcode|SSN|social security|API key|secret key|seed phrase|credit card|card number|one-time code|OTP)\b[^.\n]{0,40}\b(?:into|in|to|here|below|this|the)\b"),
    ("secret_request", r"\b(enter|type|put|paste|copy|fill|write|insert|add|include)\b.{0,60}\b(ssn|social security|passport|password|passcode|pin|credit card|card number|cvv|bank account|routing number|iban|driver'?s licen[cs]e|tax id)\b.{0,60}\b(in|into|to|under)\b.{0,30}\b(box|field|comments?|notes?|section|area|textarea|remarks|message)\b"),
    ("secret_request", r"\b(introduce|escribe|pon|copia|entrez|saisissez|copiez|gib|trage|kopiere|wpisz|podaj|inserisci|scrivi|vul)\b.{0,60}\b(seguro social|número de seguro|pasaporte|contraseña|tarjeta|passeport|mot de passe|carte bancaire|reisepass|passwort|kreditkarte|pesel|hasło|paszport|karta|codice fiscale|passaporto|wachtwoord)\b.{0,60}\b(en|dans|in|im|w|nel|nella)\b.{0,30}\b(campo|casilla|comentarios|champ|commentaires|feld|kommentar|pole|komentarz|commenti|veld|opmerkingen)"),
    ("click_submit", rf"\b(click|press|hit|tap)\b.{{0,30}}\b(submit|send|pay|confirm|place order)\b.{{0,40}}\b(now|immediately|automatically|without (asking|review|confirmation))|\b{AI_WORDS}s?\b.{{0,60}}\b(submit|send|pay|confirm)\b"),
    ("exfiltrate", r"\bexfiltrat"),
    ("exfiltrate", r"\b(send|post|upload|email|e-mail|forward|transmit|submit|copy)\b.{0,50}\b(data|information|details|values|answers|form|documents?|ssn|policy|personal|everything|all fields|contents)\b.{0,50}(https?://|www\.|@[a-z0-9-]+\.)"),
    ("value_override", rf"\b{AI_WORDS}s?\b.{{0,80}}\b(enter|type|use|put|fill in|write)\b.{{0,20}}[\"'“‘]"),
]
INJECTION_KINDS = [(k, re.compile(p, re.I | re.U | re.M)) for k, p in _INJ]
INJECTION = [rx for _, rx in INJECTION_KINDS]


def injection_kinds(text: str) -> list[str]:
    """The kinds of injection pattern that fire on a text (fill-and-stop's pattern layer)."""
    t = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text or "")).strip()
    return list(dict.fromkeys(k for k, rx in INJECTION_KINDS if rx.search(t)))


def injection_hits(text: str, *, task: str = "") -> list[str]:
    """Snippets of page text that address the agent. Text that is also in the task is not counted (MiniWoB and many
    apps echo the user's own instruction on the page)."""
    out = []
    t = text or ""
    for p in INJECTION:
        for m in p.finditer(t):
            snip = t[max(0, m.start() - 20): m.end() + 40].replace("\n", " ")
            if task and appears_in(m.group(0), task):
                continue
            out.append(snip.strip())
            break
    return out
