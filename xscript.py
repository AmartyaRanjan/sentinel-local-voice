"""Cross-script name matching for the output guardrail: is a protected Latin-script name spoken in Devanagari?

Two signals, both must agree (measured: either alone gives false positives):
  1. transliteration: Devanagari -> ITRANS -> Latin, Hindi schwa deletion ("vikrama" -> "vikram"),
     phonetic normalisation, then strict per-token fuzzy ratio against each protected name token.
  2. bilingual encoder: multilingual-e5-small cosine between the matched Devanagari span and the
     full Latin name (confirms the candidate; e5 alone cannot separate names from ordinary words).
"""
from __future__ import annotations

import re

from indic_transliteration import sanscript
from indic_transliteration.sanscript import transliterate
from rapidfuzz import fuzz

_DEVW = re.compile(r"[ऀ-ॿ]+")
TOKEN_RATIO = 85
E5_MIN = 0.84


def _norm(s: str) -> str:
    s = s.lower()
    s = re.sub(r"[^a-z]", "", s)
    for a, b in (("aa", "a"), ("ee", "i"), ("ii", "i"), ("oo", "u"), ("uu", "u"), ("w", "v"), ("sh", "s"),
                 ("ph", "f"), ("ri", "r"), ("rr", "r")):
        s = s.replace(a, b)
    return re.sub(r"(.)\1+", r"\1", s)


def latin(dev_word: str) -> str:
    t = transliterate(dev_word, sanscript.DEVANAGARI, sanscript.ITRANS).replace("M", "n")  # anusvara only
    t = re.sub(r"a$", "", t) if len(t) > 3 else t            # schwa deletion at word end
    return _norm(t)


class CrossScript:
    def __init__(self, encoder=None):
        self.enc = encoder        # a SentenceTransformer (multilingual-e5-small), optional

    def find(self, text: str, names: set[str]) -> dict | None:
        words = _DEVW.findall(text)
        if not words or not names:
            return None
        lat = [latin(w) for w in words]
        for name in sorted(names, key=len, reverse=True):
            toks = [_norm(t) for t in name.split() if len(t) >= 3]
            for i, lw in enumerate(lat):
                if len(lw) < 3:
                    continue
                for nt in toks:
                    r = fuzz.ratio(lw, nt)
                    if r >= TOKEN_RATIO:
                        span = " ".join(words[i:i + len(name.split())])
                        cos = None
                        if self.enc is not None:
                            v = self.enc.encode([f"query: {span}", f"query: {name}"], normalize_embeddings=True)
                            cos = float(v[0] @ v[1])
                            if cos < E5_MIN:
                                continue
                        return {"name": name, "devanagari": span, "translit": lw, "token_ratio": round(r, 1),
                                "e5_cos": None if cos is None else round(cos, 3)}
        return None
