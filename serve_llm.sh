#!/usr/bin/env bash
# Qwen3-4B-Instruct-2507 on vLLM, sized to the VRAM other tenants leave free on the shared L4 (~17.5 GB).
# FP8 weights (~4.4 GB) + FP8 KV cache: 0.55 x 23 GB = 12.6 GB for vLLM; Whisper+Kokoro (~2.5 GB) fit beside it.
cd "$(dirname "$0")"
exec .venv/bin/vllm serve models/Qwen3-4B-Instruct-2507 --served-model-name qwen3-4b \
  --host 127.0.0.1 --port 8101 --gpu-memory-utilization ${GPU_UTIL:-0.55} --max-model-len 8192 \
  --quantization fp8 --kv-cache-dtype fp8 --attention-backend TRITON_ATTN \
  --enable-auto-tool-choice --tool-call-parser hermes --enable-prefix-caching --max-num-seqs 64
