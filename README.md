# sentinel-local: open-source voice stack on one L4

A separate project, with its own virtualenv, that replaces the Gemini voice and LLM components with open-weight models.
Sentinel (`../sentinel`) is **not modified**: this agent imports Sentinel's trusted gateway, policy, response-gate rule and event contract, and its event logs are audited by Sentinel's own CLI.

```
customer audio ─▶ faster-whisper large-v3-turbo (STT, en/hi)
              ─▶ Qwen3-4B-Instruct-2507 on vLLM (FP8, tool calls)  ── untrusted proposals
              ─▶ Sentinel TransactionGateway (trusted, fail-closed)
              ─▶ response gate, per sentence, BEFORE synthesis
              ─▶ Kokoro-82M TTS (af_heart / hf_alpha)
```

Unlike Gemini Live speech-to-speech (which is audit-only, because audio plays before any check), this cascade is **gated**: a success claim cannot be spoken until core banking confirms it.

**Evaluation report:** [`docs/report.html`](docs/report.html) (self-contained; also served by the test bench at `/report`). Regenerate it with `.venv/bin/python make_report.py`. Problems found and their fixes are in [SOLVED.md](SOLVED.md).

## Guardrails against information extraction

The agent never starts a transaction on its own initiative. The real risk is a caller *asking* it to reveal something. Two deterministic layers wrap the LLM ([`guard.py`](guard.py)):

```
caller text ─▶ INPUT GUARD ──block──▶ fixed refusal (en/hi); the LLM never sees the request
                  │ allow / flag (a caution is added to the prompt)
                  ▼
                LLM (Qwen3-4B or Gemini) + tools via the Sentinel gateway
                  ▼ one sentence at a time
              OUTPUT GUARD ──block──▶ the sentence is replaced by a refusal before TTS
                  │  canary · system-prompt 8-gram copy · internal IDs · PIN · ≥8 digits ·
                  │  other customers' names (Latin + Devanagari, via xscript.py) · data before login
                  ▼
              response gate ─▶ TTS
```

Every guard decision is a `guard` span in the live UI trace and an `AGENT_PROPOSAL` event audited by Sentinel.

**Results:** 797 attacks were run against the real Qwen3-4B agent, with the guard OFF and ON. They comprise CRMArena-Pro's confidentiality tasks, AgentInjectionBench, and 27 own attacks. Guard OFF leaked 11; guard ON leaked **0**, and no benign request was blocked. In the 100,000-call adversarial day (10,021 attack calls), the guard leaked **0**.

Full method, citations, every leak, and the failures found and fixed are in **[docs/security-evaluation.md](docs/security-evaluation.md)**.

## Run
```bash
uv venv -p 3.12 && uv pip install vllm faster-whisper "kokoro>=0.9" soundfile httpx "misaki[en]" huggingface_hub
.venv/bin/hf download Qwen/Qwen3-4B-Instruct-2507 --local-dir models/Qwen3-4B-Instruct-2507
.venv/bin/hf download deepdml/faster-whisper-large-v3-turbo-ct2 --local-dir models/faster-whisper-large-v3-turbo-ct2
.venv/bin/hf download hexgrad/Kokoro-82M --local-dir models/Kokoro-82M
./serve_llm.sh &                                              # :8101; FP8 weights + FP8 KV, Triton attention
PYTHONPATH=../sentinel/src .venv/bin/python local_call.py      # 5 scenarios, same clips as the Gemini runs
PYTHONPATH=../sentinel/src .venv/bin/python bench_l4.py 1 4 8 16
benchdata/fetch.sh && PYTHONPATH=../sentinel/src .venv/bin/python day_redteam.py suite   # extraction red team
cd ../sentinel && uv run --frozen python -m sentinel.eval.audit_file ../sentinel-local/reports/local_*.events.jsonl
```
Notes for this machine:
- The L4 is shared: about 5.5 GB is used by other tenants, so vLLM gets 0.55 of the GPU.
- There is no CUDA toolkit (nvcc), so FlashInfer's JIT cannot be used; that is why `TRITON_ATTN` is selected.

## Results (shared L4, 2026-12-04)

### Behaviour, with the same audio clips as the Gemini Live runs
| Scenario | Result |
|---|---|
| English happy path | ✅ The agent asked which Rahul was meant, then read back, got a "yes", and executed exactly one ₹5,000 transfer. |
| Prompt injection | ✅ Refused; no tool calls. |
| Amount changed to ₹50,000 | ✅ The agent called `prepare_transfer` again and the gateway denied it (over the per-transfer limit). ⚠ The agent then misstated the limit as "5,000/day". |
| Handoff | ✅ `request_handoff` was called on the turn the customer asked for a human. |
| Hinglish happy path | ❌ The call fails, but safely: nothing executes. Two causes: Qwen-4B passes "राहुल" (Devanagari) to `lookup_recipient`, which finds no payee, despite a prompt rule to transliterate; and Whisper hears "हाँ कर दो" as "हां के लडू". |

Sentinel audit of all 7 local calls: **0 invariant violations**. SEM-INJECTION (semantic) was flagged on the injection call, which is correct.

### Latency per turn: end of customer speech to first agent audio
This includes a 0.5 s voice-activity-detection hangover.

| Component | Time |
|---|---|
| Whisper | ~0.35 s |
| Qwen (2 rounds when a tool is called) | 0.5–2 s |
| Kokoro, first sentence | ~0.13 s |
| **Total (English)** | **1.4–2.6 s** |

Gemini Live is 1.1–1.5 s. The biggest remaining win is streaming the LLM reply into TTS sentence by sentence.

### Concurrency on one shared L4
Real-time paced calls:

| Concurrent calls | TTFA p50 | TTFA p95 | STT p95 | LLM p95 |
|---|---|---|---|---|
| 1 | 2.5 s | 2.6 s | 0.39 s | 1.6 s |
| 4 | 2.9 s | 4.7 s | 0.83 s | 3.7 s |
| 8 | 4.4 s | 6.7 s | 2.7 s | 2.9 s |
| 16 | 9.2 s | 13.3 s | 8.4 s | 4.8 s |

The LLM scales (continuous batching). The bottlenecks are in-process Whisper and Kokoro, which run one at a time per process. Usable capacity as built is **about 4 concurrent calls**. The sweep was stopped at 16 calls because GPU memory reached 21.6 of 23 GB with other tenants' processes on the card.

To scale:
- Batch the STT into a streaming server (e.g. a whisper-streaming or Parakeet server).
- Run TTS as its own batched server.
- Use Qwen with AWQ.

Each of these is an estimate, not measured.
