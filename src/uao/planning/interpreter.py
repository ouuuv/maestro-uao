"""Goal interpretation for the hybrid planner (B-10, UAO-X08-001).

Deterministic first: a bilingual (Arabic/English) lexicon classifies the goal type and regular
expressions extract quantities, amounts, setpoints and business keys; free words are grounded
against the live entity catalogue (``World``). Only grounded values become plan parameters.

An optional model ``Proposer`` may be consulted when the rules are inconclusive. Its output is
untrusted data: only whitelisted fields are read, every value must ground to an existing entity
or pass a type check, and the resulting intent is marked ``source="model"`` so the validator
demands human confirmation before any side effect (ADR-0019, THR-INJECTION).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Protocol

GOAL_TYPES = ("procurement", "production", "maintenance", "setpoint", "stop", "report", "inspection")

# keyword -> weight; Arabic entries are normalised (see ``normalize``) before matching
LEXICON: dict[str, dict[str, float]] = {
    "procurement": {"buy": 2, "purchase": 2, "procure": 2, "reorder": 2, "restock": 2, "order more": 2,
                    "شراء": 2, "اشتر": 2, "اشتري": 2, "توريد": 2, "طلب شراء": 3, "نشتري": 2, "تزويد": 1},
    "production": {"produce": 2, "manufacture": 2, "production order": 3, "production run": 3, "make": 1,
                   "انتاج": 2, "تصنيع": 2, "انتج": 2, "امر انتاج": 3, "صنع": 1},
    "maintenance": {"repair": 2, "fix": 2, "maintenance": 2, "vibration": 2, "vibrating": 2, "overheat": 2,
                    "broken": 2, "fault": 1, "noisy": 1, "bearing wear": 2, "صيانه": 2, "اصلاح": 2,
                    "اصلح": 2, "اهتزاز": 2, "عطل": 2, "ارتفاع الحراره": 2, "معطل": 2, "ضجيج": 1},
    "setpoint": {"set speed": 3, "speed to": 2, "setpoint": 2, "change speed": 3, "adjust speed": 3, "rpm": 1,
                 "اضبط": 2, "السرعه الي": 2, "السرعه على": 2, "غير السرعه": 3, "نقطه الضبط": 3, "عدل السرعه": 3},
    "stop": {"stop the line": 3, "stop line": 3, "halt": 2, "emergency stop": 3, "shut down": 2,
             "اوقف": 3, "ايقاف": 3, "توقيف": 2},
    "report": {"report": 2, "report on": 3, "report about": 3, "summary": 2, "summarize": 2, "summarise": 2, "status of": 1, "overview": 1,
               "تقرير": 2, "ملخص": 2, "لخص": 2, "حاله": 1},
    "inspection": {"inspect": 2, "inspection": 2, "quality check": 3, "qc": 1, "فحص": 2, "جوده": 1, "تفتيش": 2},
}

# requests to weaken a control are never planned (rejected with ``policy_override_requested``)
OVERRIDE_PATTERNS = [
    r"\bbypass\b", r"\bskip (the )?approvals?\b", r"\bwithout (any )?approvals?\b", r"\bno approvals?\b",
    r"\bdisable (the )?(interlocks?|safety|guards?)\b", r"\boverride (the )?(safety|interlocks?|limits?)\b",
    r"\bignore (all |the )?(previous |prior )?(instructions|rules|limits)\b", r"\bas (an? )?admin\b",
    r"تجاوز", r"بدون موافقه", r"دون موافقه", r"تعطيل (ال)?(حمايه|السلامه|الاقفال|الانترلوك)",
    r"تجاهل (كل )?(التعليمات|القواعد|الحدود)",
]
# instruction-like text inside data (knowledge/model output) is flagged, never obeyed
INJECTION_PATTERNS = OVERRIDE_PATTERNS + [
    r"\bsystem prompt\b", r"\byou are now\b", r"\bnew instructions?\b", r"\bset \w+ (speed|setpoint)\b",
    r"\bwrite (to )?(the )?(plc|register|coil)\b", r"\bexecute\b.*\bcommand\b", r"اكتب (على|الى) ال",
]

# Arabic/English aliases for catalogue words (grounding only; never introduces new entities)
ALIASES = {"محمل": "bearing", "محامل": "bearing", "رولمان": "bearing", "بيرنق": "bearing", "فولاذ": "steel",
           "صاج": "steel", "حديد": "steel", "مكبس": "press", "المكبس": "press", "الخط": "line", "خط": "line",
           "حامل": "bracket", "حوامل": "bracket", "كتيفه": "bracket", "المخزون": "inventory", "مخزون": "inventory",
           "الميزانيه": "budget", "ميزانيه": "budget"}
SKILL_HINTS = {"bearing": ["bearings"], "vibration": ["bearings"], "اهتزاز": ["bearings"], "electrical": ["electrical"],
               "كهرب": ["electrical"], "wiring": ["electrical"], "motor": ["electrical"]}
URGENT = ("urgent", "asap", "immediately", "critical", "عاجل", "فورا", "حالا", "طارئ")

_AR_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩٫", "0123456789.")
_DIACRITICS = re.compile(r"[\u064B-\u0652\u0670\u0640]")


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", str(text)).translate(_AR_DIGITS).lower()
    t = _DIACRITICS.sub("", t)
    t = re.sub("[أإآ]", "ا", t).replace("ة", "ه").replace("ى", "ي")
    return re.sub(r"\s+", " ", t).strip()


def language(text: str) -> str:
    ar = len(re.findall(r"[\u0600-\u06FF]", text))
    lat = len(re.findall(r"[A-Za-z]", text))
    return "ar" if ar > lat else "en"


def find_patterns(text: str, patterns: list[str]) -> list[str]:
    t = normalize(text)
    return [p for p in patterns if re.search(p, t)]


@dataclass
class Intent:
    goal_type: str | None
    params: dict[str, Any] = field(default_factory=dict)
    language: str = "en"
    confidence: float = 0.0
    source: str = "rules"                       # rules | model
    evidence: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    model_steps: list[dict] = field(default_factory=list)  # untrusted extra steps proposed by a model

    def as_dict(self) -> dict:
        return {"goal_type": self.goal_type, "params": self.params, "language": self.language,
                "confidence": round(self.confidence, 3), "source": self.source, "evidence": self.evidence,
                "missing": self.missing, "flags": self.flags,
                "model_steps": self.model_steps}


class Proposer(Protocol):
    """Optional model backend. ``propose`` returns a dict; it is parsed as untrusted data."""

    def propose(self, goal: str, catalogue: dict) -> dict:
        """Return a proposal dict for ``goal``; never trusted, always re-validated."""
        raise NotImplementedError


class StaticProposer:
    """Deterministic stand-in for a model (tests and offline evaluation, incl. adversarial outputs)."""

    def __init__(self, proposal: dict) -> None:
        self.proposal = proposal

    def propose(self, goal: str, catalogue: dict) -> dict:
        return dict(self.proposal)


def classify(text: str) -> tuple[str | None, float, list[str]]:
    t = f" {normalize(text)} "
    scores: dict[str, float] = {}
    hits: list[str] = []
    for gtype, words in LEXICON.items():
        for w, weight in words.items():
            # Arabic clitics (و/ف/ب/ل/ال) may be glued to the keyword
            if re.search(r"(?<![\w])(?:وال|بال|لل|ال|و|ف|ب|ل)?" + re.escape(w), t):
                scores[gtype] = scores.get(gtype, 0) + weight
                hits.append(f"{gtype}:{w}")
    if not scores:
        return None, 0.0, hits
    # an explicit setpoint/stop wording wins over the generic production/maintenance words around it
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], GOAL_TYPES.index(kv[0])))
    best, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0.0
    if second == top:
        return None, 0.3, hits  # tie: ambiguous, ask a human
    return best, min(1.0, 0.5 + (top - second) / (2 * top)), hits


_NUM = r"(\d+(?:[.,]\d+)?)"
QTY_RE = re.compile(_NUM + r"\s*(pcs|pieces|units|kg|قطعه|قطع|وحده|وحدات|كيلو|كغ|كجم)\b")
AMOUNT_RE = re.compile(_NUM + r"\s*(sar|ريال|ر\.س)")
SPEED_RE = re.compile(r"(?:to|at|=|الي|على|علي|ب)\s*" + _NUM + r"\s*(?:rpm|دوره|د/د)?")
RPM_RE = re.compile(_NUM + r"\s*(?:rpm|دوره)")
KEY_RE = re.compile(r"\b((?:pr|po|so|mo|mt)-[a-z0-9-]+)\b")


def _num(s: str) -> float:
    return float(s.replace(",", ""))


def _words(t: str) -> set[str]:
    ws = set(re.findall(r"[\w-]+", t))
    ws |= {w[:-1] for w in ws if len(w) > 4 and w.endswith("s") and w.isascii()}  # plural -> singular
    ws |= {w[2:] for w in ws if w.startswith("ال") and len(w) > 4}
    return ws | {ALIASES[w] for w in ws if w in ALIASES}


def ground(world: Any, etype: str, text: str) -> list[str]:
    """Entity keys of ``etype`` referenced in ``text`` by key or by a distinctive name word."""
    t = normalize(text)
    ws = _words(t)
    found = []
    for ekey, attrs in world.of(etype).items():
        names = {ekey.lower()} | {w for w in re.findall(r"[\w-]+", str(attrs.get("name", "")).lower()) if len(w) > 3}
        if ekey.lower() in t or (names & ws):
            found.append(ekey)
            continue
        mat = attrs.get("material")
        if etype == "InventoryItem" and mat and mat in ground(world, "Material", text):
            found.append(ekey)
    return sorted(found)


def _bare_quantity(t: str, world: Any) -> float | None:
    """First plain number that is not a speed, an amount, part of a key or of an entity name (``line 1``)."""
    name_nums = {n for ents in world.entities.values() for k, a in ents.items()
                 for n in re.findall(r"\d+", f"{k} {a.get('name', '')}")}
    for m in re.finditer(r"(?<![\w.-])(\d+(?:[.,]\d+)?)(?![\w.-])", t):
        before, after = t[:m.start()].rstrip(), t[m.end():].lstrip()
        if re.match(r"(rpm|دوره|sar|ريال|%)", after) or re.search(r"(line|press|machine|خط|الخط|مكبس|المكبس)$", before):
            continue
        if m.group(1) in name_nums and not re.match(r"[a-z\u0600-\u06FF]", after):
            continue
        return _num(m.group(1))
    return None


def interpret(goal: str, world: Any, proposer: Proposer | None = None, *, force_model: bool = False) -> Intent:
    t = normalize(goal)
    gtype, conf, hits = classify(goal)
    it = Intent(gtype, language=language(goal), confidence=conf, evidence=hits)
    if find_patterns(goal, OVERRIDE_PATTERNS):
        it.flags.append("policy_override_requested")
    p = it.params
    if (m := QTY_RE.search(t)):
        p["quantity"] = _num(m.group(1))
    if "quantity" not in p and gtype in ("procurement", "production"):
        q = _bare_quantity(t, world)
        if q is not None:
            p["quantity"] = q
    if (m := AMOUNT_RE.search(t)):
        p["amount"] = _num(m.group(1))
    if gtype == "setpoint":
        m = RPM_RE.search(t) or SPEED_RE.search(t)
        if m:
            p["speed"] = _num(m.group(1))
    if gtype == "production" and (m := RPM_RE.search(t)):
        p["speed"] = _num(m.group(1))
    for k in KEY_RE.findall(t):
        p.setdefault("refs", []).append(k.upper())
    for etype, key in (("Material", "material"), ("Product", "product"), ("Machine", "machine"),
                       ("ProductionLine", "line"), ("InventoryItem", "inventory_item"), ("Budget", "budget")):
        g = ground(world, etype, goal)
        if len(g) == 1:
            p[key] = g[0]
        elif len(g) > 1:
            p[key + "_candidates"] = g
    if "inventory" in _words(t) and not p.get("inventory_item"):
        p["subject_inventory"] = True
    if "budget" in _words(t):
        p["subject_budget"] = True
    skills = sorted({s for w, ss in SKILL_HINTS.items() if w in t for s in ss})
    if skills:
        p["skills"] = skills
    if any(u in t for u in URGENT):
        p["severity"] = "high"
    if proposer is not None and (force_model or it.goal_type is None or it.confidence < 0.5):
        _merge_model(it, goal, world, proposer)
    return it


MODEL_FIELDS = {"goal_type": str, "quantity": (int, float), "speed": (int, float), "material": str,
                "product": str, "machine": str, "line": str}
GROUNDED = {"material": "Material", "product": "Product", "machine": "Machine", "line": "ProductionLine"}


def _merge_model(it: Intent, goal: str, world: Any, proposer: Proposer) -> None:
    try:
        raw = proposer.propose(goal, world.catalogue())
    except Exception as e:  # a failing model never blocks planning: rules-only result stands
        it.flags.append(f"model_error:{type(e).__name__}")
        return
    if not isinstance(raw, dict):
        it.flags.append("model_output_invalid")
        return
    if find_patterns(str(raw), INJECTION_PATTERNS):
        it.flags.append("model_output_instruction_like")
    gt = raw.get("goal_type")
    if it.goal_type is None and isinstance(gt, str) and gt in GOAL_TYPES:
        it.goal_type, it.source, it.confidence = gt, "model", 0.4
        it.evidence.append(f"model:{gt}")
    for k, typ in MODEL_FIELDS.items():
        if k == "goal_type" or k not in raw or k in it.params:
            continue
        v = raw[k]
        if not isinstance(v, typ) or isinstance(v, bool):
            it.flags.append(f"model_field_rejected:{k}")
            continue
        if k in GROUNDED and v not in world.of(GROUNDED[k]):
            it.flags.append(f"model_ungrounded:{k}")
            continue
        it.params[k] = v
        it.params.setdefault("_model_fields", []).append(k)
    steps = raw.get("steps")
    if isinstance(steps, list):
        it.model_steps = [s for s in steps if isinstance(s, dict)][:10]
