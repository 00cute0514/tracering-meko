# TraceRing on Meko

- **Demo Video (3:30):** https://youtu.be/UrKQF0hd7KI
- **GitHub Repository (MIT):** https://github.com/00cute0514/tracering-meko

**Cross-Agent, Cross-Session Account Takeover Defense powered by Meko Shared Memory, Governed Datapacks, Promoted Collective Patterns & 2-Minute Decision Traces.**

Built by **Team NoA** for **HackerEarth ContextCon: Remember Everything** — **Track 03: Agentic Fraud Detection ("Remember the Attacker")** and **Best Use of Shared Memory**.

---

## Why TraceRing Exists

Account takeover (ATO) happens across channels over hours or days: a credential-stuffing burst or split-ASN proxy login hits the **Login Agent**, a password reset or silent device bind hits the **Device/Reset Agent**, and a $1.19 card-validation micro-probe or mule beneficiary addition hits the **Transaction Agent** right before a $5,000+ wire drain.

Each isolated signal looks harmless on its own:
- **Siloed Agents (Baseline A)** miss 70.8% of multi-stage attacks before takeover because agents cannot see prior cross-channel signals without triggering massive false positives on legitimate travelers and device upgrades.
- **Naive Full-Context Stuffing (Baseline B)** dumps raw logs and full playbooks into every prompt—exploding prompt size to **10,119 tokens/decision**, burying subtle signals in noise (67 false positives across benign decoys, F1 = `0.267`), and failing to transfer novel Wave 1 tactics to new accounts in Wave 2.

**TraceRing on Meko** eliminates context silos and the retrieval quality paradox using Meko as a single governed context layer over Streamable HTTP MCP (`/mcp`):
1. **Two Governed Separate Datapacks**:
   - `tracering-live-signals`: Stores **only verified risk signals** (`memory_add`) and agent decision turns (`conversation_add_message` with `reasoning` & `plan`) — zero benign noise pollution.
   - `tracering-confirmed-playbooks`: Stores fraud playbooks (`knowledgebase_upload_document`), **Promoted Collective Memories** (`memory_promote`), and **SHA-256 content-addressed SAR Audit Bundles** (`artifact_put` / `artifact_get`).
2. **True Cross-Session Learning (`Wave 1 -> Wave 2`)**:
   - Novel tactics absent from initial playbooks trigger Meko **Context Gaps** in Wave 1.
   - Once intercepted and verified by `agent:audit-promoter`, the generalized tactic is promoted via `memory_promote` into collective memory and Knowledge Base chunks.
   - In Wave 2 (fresh agent sessions, completely new victim accounts), downstream agents inherit promoted patterns via `context_search`—cutting interception lead time from Step 3 to **Step 2** (Split-ASN Proxy) and **Step 1** (Cross-Account Fraud Ring).
3. **PostgreSQL-Compatible SQL + Meko Semantic Blending**:
   - Indexed SQL entity-graph queries (`accounts`, `entity_observations` for shared device fingerprints, `/28` subnets, and approved travel itineraries) blend directly with Meko's `Xenova/all-MiniLM-L6-v2` (384d) + FTS5 BM25 hybrid retrieval.

---

## Measured 3-Way Benchmark Results (`seed=20261214`, 1,800 Synthetic Events)

All figures below come from real logged execution (`npm run benchmark`, `Xenova/all-MiniLM-L6-v2 (q8, 384d)`, 24 planted 4-stage ATO kill-chains + 180 hard benign decoys across 120 synthetic accounts):

| Architecture | Pre-Takeover Catch | Mean Steps Early | Wave 1 -> Wave 2 Steps Early | False Positives | Precision / Recall / F1 | Avg Tokens / Decision |
|---|---|---|---|---|---|---|
| **Baseline A: Siloed Agents** | 7 / 24 (29.2%) | 0.58 | 0.67 -> 0.50 | 0 (0.000%) | 100.0% / 29.2% / 0.452 | 574 |
| **Baseline B: Full-Context Stuffing** | 14 / 24 (58.3%) | 0.88 | 1.00 -> 0.75 | 67 (3.932%) | 17.3% / 58.3% / 0.267 | 10,119 |
| **Treatment C: TraceRing (Local Harness)** | **24 / 24 (100.0%)** | **2.08** | **1.92 -> 2.25 (+17.2%)** | **0 (0.000%)** | **100.0% / 100.0% / 1.000** | **454 (-95.5% vs Stuffing)** |
| **Treatment C: TraceRing (Live Meko Cloud)** | **24 / 24 (100.0%)** | **2.08** | **1.92 -> 2.25 (+17.2%)** | **0 (0.000%)** | **100.0% / 100.0% / 1.000** | **335 (-96.7% vs Stuffing)** |

Meko telemetry verified across both **Local Harness** and **Live Meko Cloud (`https://mcp.mekodata.ai/mcp`, YugabyteDB)**:
- **96** active risk memories in `tracering-live-signals` (case-scoped via official `memory_search(run_id=conversation_id)` for cross-agent zero-interference lookup, 0 benign events leaked) + **2** promoted memories in `tracering-confirmed-playbooks` (`98` total writes)
- **2** novel attack patterns promoted via `memory_promote` -> **5** novel-tactic Context Gaps healed (`open` -> `taught`, local harness); `rerank_score: 0.9998` collective retrieval on live Meko Cloud
- **92.4%** Meko formula token savings on Live Meko Cloud (`5,102,200` saved; **96.7%** prompt token reduction vs. stuffing) and **81.4%** on local harness
- **7 / 7** SAR Decision Audit Artifacts stored via `artifact_put` and **100% SHA-256 round-trip verified** via `artifact_get` on both local harness and live Meko Cloud
- Latency: **14.02 ms p50 / 23.47 ms p95** (local harness) · **1,445.87 ms p50 / 2,454.89 ms p95** (Live Meko Cloud HTTPS round-trip)

> **Execution Mode Transparency:** `npm run benchmark:live` has been executed end-to-end across all 1,800 events directly against **Live Meko Cloud (`https://mcp.mekodata.ai/mcp`)**, including 2-step S3 Presigned POST Knowledge Base uploads, `memory_search(run_id)` case scoping, `memory_promote`, and `artifact_put`/`artifact_get` SHA-256 round-trips. On Windows / offline machines without an API key, `npm run benchmark` runs against our **Protocol-Faithful Local Meko Harness** (Streamable HTTP JSON-RPC 2.0 `/mcp` + SQLite FTS5 BM25 + `Xenova/all-MiniLM-L6-v2`).

---

## Quick Start (< 2 Minutes)

Prerequisites: **Node.js 22.13+** (verified on Node `v26.13.0`, uses built-in `node:sqlite`, zero native compilation required).

```bash
# 1. Install dependencies
npm install

# 2. Run automated protocol, SQL graph & 3-way benchmark tests
npm test

# 3. Run the deterministic 1,800-event benchmark (generates data/benchmark-results.json)
npm run benchmark

# 4. Launch the TraceRing Forensic Workbench UI
npm run dev
# Open http://127.0.0.1:4173
```

### Connect to Live Meko Cloud (YugabyteDB) or Local Linux/macOS Meko

```bash
# Option A: Meko Cloud (free signup at https://cloud.mekodata.ai/signup)
export MEKO_MODE=live
export MEKO_MCP_URL="https://mcp.mekodata.ai/mcp"
export MEKO_API_KEY="your_meko_cloud_api_key"
npm run benchmark:live

# Option B: Official local Meko daemon on Linux / macOS
meko start
export MEKO_MODE=live
export MEKO_MCP_URL="http://127.0.0.1:7777/mcp"
export MEKO_API_KEY="$(meko token)"
npm run benchmark:live
```

---

## Project Structure

- `src/meko/client.ts` — Production `@modelcontextprotocol/sdk` Streamable HTTP Meko MCP client (wire-compatible with Meko Cloud & `yugabyte/meko`).
- `src/meko/local-harness.ts` — Protocol-faithful local Meko `/mcp` + `/api/v1` harness (SQLite + FTS5 BM25 + `Xenova/all-MiniLM-L6-v2` + official Meko scoring, `memory_promote`, `token_savings`, `context_gaps`, `artifact_put/get`).
- `src/meko/embedder.ts` — Local `Xenova/all-MiniLM-L6-v2` (384d q8) ONNX embedder via `@huggingface/transformers`.
- `src/db/relational-graph.ts` — PostgreSQL/YugabyteDB-compatible relational SQL entity graph blended with Meko retrieval.
- `src/data/synthetic-stream.ts` — Deterministic `mulberry32` 1,800-event synthetic ATO dataset + 5 initial Fraud Playbooks (zero PII, RFC-5737/1918 synthetic IPs).
- `src/agents/pipeline.ts` — 4 specialized agents (`login-sentinel`, `device-reset-correlator`, `tx-guardian`, `audit-promoter`) + fair 3-way evaluator.
- `src/benchmark/run-benchmark.ts` — Reproducible CLI benchmark runner (`local-harness` and `live` modes).
- `src/server/app-server.ts` & `public/` — Editorial Swiss-Grid Forensic Workbench UI with interactive Live A/B Simulation Lab and 2-Minute Decision Trace Explorer.
- `tests/` — Vitest unit & integration suite covering Meko MCP wire protocol, SQL fraud-ring graph, and full benchmark assertions.

## License

MIT License — Copyright (c) 2026 Team NoA. Synthetic data only; for demonstration and research purposes.
