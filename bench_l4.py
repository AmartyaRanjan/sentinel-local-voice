"""How many simultaneous calls does one (shared) L4 carry? N callers, each a real call through
Whisper -> Qwen3-4B (vLLM) -> Sentinel gateway -> Kokoro, paced in real time (the customer speaks each
clip, then listens to the agent's whole reply). Reports per-turn time-to-first-audio vs N.

  PYTHONPATH=../sentinel/src .venv/bin/python bench_l4.py 1 4 8 16 32
"""
import json
import random
import sys
import threading
import time
from pathlib import Path

import numpy as np

from local_call import HERE, LocalCall, Models

SC = ["happy_path", "happy_path_hinglish", "amount_changed_after_readback", "handoff_request"]


def pct(xs, p):
    return round(float(np.percentile(xs, p)), 0) if xs else None


def level(m: Models, n: int) -> dict:
    out, res = HERE / "reports" / f"bench_{n}", []
    lock = threading.Lock()

    def caller(i):
        time.sleep(random.Random(i).uniform(0, 6))        # staggered arrivals
        r = LocalCall(SC[i % len(SC)], m, out, tag=f"_{n}_{i}", realtime=True).run()
        with lock:
            res.append(r)
    t0 = time.perf_counter()
    th = [threading.Thread(target=caller, args=(i,)) for i in range(n)]
    [t.start() for t in th]
    [t.join() for t in th]
    turns = [t for r in res for t in r["turns"] if t["agent_text"]]
    f = lambda k: [t[k] for t in turns]  # noqa: E731
    return {"concurrent_calls": n, "turns": len(turns), "wall_s": round(time.perf_counter() - t0, 1),
            "ttfa_p50_ms": pct(f("time_to_first_audio_ms"), 50), "ttfa_p95_ms": pct(f("time_to_first_audio_ms"), 95),
            "stt_p95_ms": pct(f("stt_ms"), 95), "llm_p50_ms": pct(f("llm_ms"), 50), "llm_p95_ms": pct(f("llm_ms"), 95),
            "tts_first_p95_ms": pct(f("first_tts_ms"), 95),
            "transfers_executed": sum(len(r["bank_effects"]) for r in res),
            "gate_blocks": sum(t["gate_blocks"] for t in turns)}


if __name__ == "__main__":
    m = Models()
    m.transcribe(np.zeros(16000, np.float32)); m.speak("Warm up.")  # noqa: E702
    rows = []
    for n in map(int, sys.argv[1:] or ["1", "4", "8", "16", "32"]):
        rows.append(level(m, n))
        print(json.dumps(rows[-1]), flush=True)
    (HERE / "reports" / "bench_l4.json").write_text(json.dumps(rows, indent=1))
