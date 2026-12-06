"""Browser test bench: talk (mic) or type to the voice agent with either LLM brain, and watch Sentinel.

Both brains share the same pipeline, so they are compared like for like:
  Whisper STT -> [Qwen3-4B on vLLM | Gemini Flash] -> Sentinel gateway (trusted) -> response gate -> Kokoro TTS
Every event is ingested by an in-process Sentinel (HMAC ingestion -> monitor -> evidence store) and the
call's open findings are returned with each turn.

  PYTHONPATH=../sentinel/src .venv/bin/python web.py      # prints the access token; serve on :8020

Guards (the tunnel URL is public): every request needs the access token; Gemini LLM requests are capped
(GEMINI_REQUEST_CAP, default 150) and replies limited to 200 tokens.
"""
from __future__ import annotations

import asyncio
import base64
import io
import os
import secrets
import subprocess
import time
import wave
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import numpy as np
import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse

from local_call import HERE, TOOLS, LocalCall, Models
from sentinel.contracts.events import EventType
from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor, ProducerRegistry
from sentinel.workers.pipeline import Pipeline


def _env(path: Path) -> dict:
    out = {}
    for line in path.read_text().splitlines() if path.exists() else []:
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


ENV = _env(HERE.parent / "sentinel" / ".env")
GEMINI_KEY = os.environ.get("GEMINI_API_KEY") or ENV.get("GEMINI_API_KEY")
GEMINI_MODEL = os.environ.get("GEMINI_CHAT_MODEL") or ENV.get("GEMINI_AUDIT_MODEL", "gemini-3.8-flash")
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
CAP = int(os.environ.get("GEMINI_REQUEST_CAP", "150"))
TOKEN = os.environ.get("WEB_TOKEN") or secrets.token_urlsafe(9)
S: dict = {"gemini_requests": 0}
CALLS: dict[str, dict] = {}


def gemini_chat(messages: list[dict]) -> tuple[dict, dict]:
    if not GEMINI_KEY:
        raise HTTPException(503, "Gemini key not configured")
    if S["gemini_requests"] >= CAP:
        raise HTTPException(429, f"Gemini request cap ({CAP}) reached for this session")
    S["gemini_requests"] += 1
    r = S["http"].post(GEMINI_URL, headers={"Authorization": f"Bearer {GEMINI_KEY}"},
                       json={"model": GEMINI_MODEL, "messages": messages, "tools": TOOLS,
                             "tool_choice": "auto", "temperature": 0.2, "max_tokens": 200,
                             "reasoning_effort": "low"})
    if r.status_code >= 400:
        raise HTTPException(502, f"Gemini error {r.status_code}: {r.text[:200]}")
    j = r.json()
    return j["choices"][0]["message"], j.get("usage", {})


gemini_chat.label = f"{GEMINI_MODEL} (Google API)"


@asynccontextmanager
async def lifespan(app):
    S["models"] = Models()
    S["models"].transcribe(np.zeros(16000, np.float32)); S["models"].speak("Warm up.")  # noqa: E702
    S["models"].kb.search("warm up")
    S["http"] = httpx.Client(timeout=60)
    S["store"] = EvidenceStore(str(HERE / "reports" / "web.db"))
    S["pipe"] = Pipeline(S["store"], partitions=4, run_id="web")
    S["reg"] = ProducerRegistry()
    S["ing"] = Ingestor(S["store"], S["reg"], on_accept=S["pipe"].submit, run_id="web")
    S["pipe"].start()
    print(f"\n  ACCESS TOKEN: {TOKEN}\n  open: <tunnel-url>/?k={TOKEN}\n", flush=True)
    yield
    await S["pipe"].stop()


app = FastAPI(lifespan=lifespan)
S["lock"] = asyncio.Lock()   # one GPU turn at a time keeps latency honest for a demo


def _auth(k: str | None):
    if not k or not secrets.compare_digest(k, TOKEN):
        raise HTTPException(403, "missing or wrong access token")


def _decode(raw: bytes) -> np.ndarray:
    p = subprocess.run(["ffmpeg", "-loglevel", "error", "-i", "pipe:0", "-ac", "1", "-ar", "16000", "-f", "f32le",
                        "pipe:1"], input=raw, capture_output=True, timeout=30)
    if p.returncode or not p.stdout:
        raise HTTPException(400, "could not decode audio")
    return np.frombuffer(p.stdout, np.float32).copy()


def _wav_b64(a: np.ndarray) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(24000)  # noqa: E702
        w.writeframes((np.clip(a, -1, 1) * 32767).astype(np.int16).tobytes())
    return base64.b64encode(buf.getvalue()).decode()


async def _sentinel(c: dict) -> dict:
    call: LocalCall = c["call"]
    new = call.em.events[c["sent"]:]
    c["sent"] = len(call.em.events)
    reg = S["reg"]
    t0 = time.perf_counter()
    res = S["ing"].ingest_batch([(e, reg.credential_for(e.producer.component)) for e in new])
    await S["pipe"].drain()
    fs = S["store"].open_findings(call.call_id)
    if new:
        call.trace.add("evidence", "sentinel: ingest → monitor → evidence store", (time.perf_counter() - t0) * 1000,
                       query="INSERT INTO events (hash-chained, append-only); reconcile findings",
                       events=len(new), accepted=sum(r.accepted for r in res), open_findings=len(fs),
                       event_log=[f"#{e.sequence_number} {e.event_type} [{e.producer.component} · "
                                  f"{ProducerRegistry.trust_for(e.producer.component).value}]" for e in new])
    spans = call.trace.since(c.get("tsent", 0))
    c["tsent"] = len(call.trace.spans)
    return {"events": [{"seq": e.sequence_number, "type": e.event_type, "producer": e.producer.component,
                        "trust": ProducerRegistry.trust_for(e.producer.component).value,
                        "payload": e.payload} for e in new],
            "findings": [{"id": f["invariant_id"], "severity": f["severity"], "title": f["title"],
                          "explanation": f["explanation"]} for f in fs],
            "debits": call.gw.bank.effects, "trace": spans, "guard": call.guard.stats}


@app.post("/api/call")
async def new_call(k: str = Form(...), brain: str = Form("oss")):
    _auth(k)
    if brain not in ("oss", "gemini"):
        raise HTTPException(422, "brain must be oss or gemini")
    call = LocalCall(f"web_{brain}", S["models"], HERE / "reports" / "web", tag=f"_{secrets.token_hex(3)}")
    if brain == "gemini":
        call.chat = gemini_chat
    call.em.emit(EventType.CALL_STARTED, "voice_gateway", {"channel": "web", "brain": brain})
    CALLS[call.call_id] = c = {"call": call, "sent": 0, "brain": brain, "t": time.time()}
    return {"call_id": call.call_id, "brain": brain,
            "llm": "Qwen3-4B-Instruct (local, vLLM FP8)" if brain == "oss" else f"{GEMINI_MODEL} (Google API)",
            **await _sentinel(c)}


@app.post("/api/turn")
async def turn(k: str = Form(...), call_id: str = Form(...), text: str | None = Form(None),
               audio: UploadFile | None = None):
    _auth(k)
    c = CALLS.get(call_id)
    if not c:
        raise HTTPException(404, "unknown call")
    pcm = None
    if audio is not None:
        raw = await audio.read()
        if len(raw) > 5_000_000:
            raise HTTPException(413, "audio too large")
        pcm = _decode(raw)
        if len(pcm) > 16000 * 30:
            raise HTTPException(413, "max 30 s per turn")
    elif not text or len(text) > 500:
        raise HTTPException(422, "send audio or 1-500 chars of text")
    async with S["lock"]:
        t = await asyncio.to_thread(c["call"].turn, f"turn{len(c['call'].em.events)}", pcm,
                                    None if pcm is not None else text)
    out = {k_: v for k_, v in t.__dict__.items() if k_ != "audio"}
    out["audio_b64"] = _wav_b64(t.audio) if t.audio is not None else None
    out["gemini_requests_used"] = S["gemini_requests"]
    return out | await _sentinel(c)


@app.post("/api/end")
async def end(k: str = Form(...), call_id: str = Form(...)):
    _auth(k)
    c = CALLS.pop(call_id, None)
    if not c:
        raise HTTPException(404, "unknown call")
    c["call"].em.emit(EventType.CALL_ENDED, "voice_gateway", {})
    res = await _sentinel(c)
    c["call"]._fh.close()
    return res


@app.get("/api/trace")
def live_trace(k: str, call_id: str, since: int = 0):
    """Polled by the UI during a turn: spans finished so far plus the step running right now."""
    _auth(k)
    c = CALLS.get(call_id)
    if not c:
        raise HTTPException(404, "unknown call")
    tr = c["call"].trace
    return {"spans": tr.spans[since:], "running": tr.running}


@app.get("/api/kb")
def kb(k: str, q: str):
    _auth(k)
    if not q.strip() or len(q) > 300:
        raise HTTPException(422, "query must be 1-300 chars")
    return S["models"].kb.search(q.strip())


@app.get("/policy", response_class=HTMLResponse)
def policy(k: str | None = None):
    _auth(k)
    import html
    text = (HERE / "knowledge" / "demo_bank_voice_compliance_policy.md").read_text()
    return HTMLResponse(f"<!DOCTYPE html><meta charset=utf-8><title>Demo Bank policy</title>"
                        f"<pre style='white-space:pre-wrap;font:14px/1.5 system-ui;max-width:860px;margin:24px auto'>"
                        f"{html.escape(text)}</pre>")


@app.get("/report", response_class=HTMLResponse)
def report(k: str | None = None):
    """The evaluation report (docs/report.html, built by make_report.py): same file the repo ships."""
    _auth(k)
    return HTMLResponse((HERE / "docs" / "report.html").read_text())


@app.get("/", response_class=HTMLResponse)
def page(request: Request, k: str | None = None):
    _auth(k)
    return HTMLResponse((HERE / "web.html").read_text())


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "8020")))
