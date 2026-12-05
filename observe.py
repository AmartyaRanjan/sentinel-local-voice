"""Agent observability: a per-call trace of everything the backend does on the agent's behalf.

Spans: stt · llm (each round: tokens, tool calls) · tool (args masked, gateway result) · db (every
core-banking / ledger query) · retrieval (hybrid search: keyword + dense hits, timings) · gate · tts ·
evidence (Sentinel ingestion). The trace is observability only: it is separate from Sentinel's
evidence events, which remain the authoritative audit record.

The agent has no shell, filesystem or SQL access: it can only propose the listed tools. The "db" spans
show the queries the *trusted* components run in response.
"""
from __future__ import annotations

import time
from typing import Any

_SECRET_KEYS = {"pin", "pin_hash", "otp", "password"}
_DB_DESC = {   # what each mock core-banking call stands for in a real deployment
    "verify_pin": "SELECT pin_hash FROM customers WHERE customer_id=? → constant-time compare",
    "find_payees": "SELECT payee_id,name,acct_suffix FROM payees WHERE customer_id=? AND name LIKE ?",
    "transfer": "INSERT INTO transfers (idempotency_key, …) ON CONFLICT DO NOTHING; UPDATE balances",
    "status": "SELECT status FROM transfers WHERE idempotency_key=?",
    "spent": "SELECT spent FROM daily_spend WHERE customer_id=? AND day=?",
    "reserve": "UPDATE daily_spend SET spent=spent+? WHERE … AND spent+? <= limit  (atomic)",
    "release": "UPDATE daily_spend SET spent=spent-? WHERE customer_id=? AND day=?",
}


def mask(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: ("***" if k.lower() in _SECRET_KEYS else mask(x)) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [mask(x) for x in v][:10]
    if isinstance(v, str) and len(v) > 240:
        return v[:240] + "…"
    return v


class Tracer:
    def __init__(self):
        self.spans: list[dict] = []
        self.t0 = time.perf_counter()
        self._turn = 0
        self.running: dict | None = None     # the step in progress right now (for the live UI)

    def begin(self, kind: str, name: str) -> None:
        self.running = {"kind": kind, "name": name, "turn": self._turn,
                        "t_ms": round((time.perf_counter() - self.t0) * 1000, 1)}

    def new_turn(self) -> None:
        self._turn += 1

    def add(self, kind: str, name: str, ms: float, **detail) -> dict:
        s = {"turn": self._turn, "t_ms": round((time.perf_counter() - self.t0) * 1000 - ms, 1),
             "kind": kind, "name": name, "ms": round(ms, 1), "detail": mask(detail)}
        s["i"] = len(self.spans)
        self.spans.append(s)
        self.running = None
        return s

    def since(self, i: int) -> list[dict]:
        return self.spans[i:]


class Traced:
    """Transparent proxy: every method call on the wrapped object becomes a 'db' span."""

    def __init__(self, target, tracer: Tracer, system: str):
        object.__setattr__(self, "_t", target)
        object.__setattr__(self, "_tr", tracer)
        object.__setattr__(self, "_sys", system)

    def __getattr__(self, name):
        attr = getattr(self._t, name)
        if not callable(attr) or name.startswith("_"):
            return attr

        def call(*a, **kw):
            t0 = time.perf_counter()
            res = attr(*a, **kw)
            out = res
            if isinstance(res, list):
                out = {"rows": len(res)}
            elif hasattr(res, "__dict__") and not isinstance(res, (str, int, float, bool)):
                out = {"type": type(res).__name__}
            args = [x for x in a if isinstance(x, (str, int, float))]
            if name == "verify_pin":          # (customer_id, pin): never log the PIN
                args = args[:1] + ["***"]
            kwargs = {k: v for k, v in kw.items() if k != "emitter"}
            self._tr.add("db", f"{self._sys}.{name}", (time.perf_counter() - t0) * 1000,
                         query=_DB_DESC.get(name, name), args=mask(args), kwargs=mask(kwargs), result=mask(out))
            return res
        return call

    def __setattr__(self, name, value):
        setattr(self._t, name, value)
