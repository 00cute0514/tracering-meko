# TraceRing on Meko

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
| **Treatment C: TraceRing on Meko** | **24 / 24 (100.0%)** | **2.08** | **1.92 -> 2.25 (+17.2%)** | **0 (0.000%)** | **100.0% / 100.0% / 1.000** | **454 (-95.5% vs Stuffing)** |

Meko telemetry verified on the same run:
- **96** active risk memories in `tracering-live-signals` (0 benign events leaked into memory) + **2** promoted memories in `tracering-confirmed-playbooks` (98 total `memory_add` writes)
- **2** novel attack patterns promoted via `memory_promote` -> **5** novel-tactic Context Gaps healed (`open` -> `taught`)
- **81.4%** Meko official `context_search` formula savings (`5,785,000` saved / `7,103,000` baseline across all searches; **95.5%** actual prompt token reduction vs. full-context stuffing)
- **7 / 7** SAR Decision Audit Artifacts stored via `artifact_put` and **100% SHA-256 round-trip verified** via `artifact_get`
- **14.02 ms p50 / 23.47 ms p95** per multi-datapack decision latency (local harness with `Xenova/all-MiniLM-L6-v2` q8)

> **Execution Mode Transparency:** Official `yugabyte/meko` local binaries currently support macOS 14+ (Apple Silicon) and Linux x64/arm64 (Windows is not supported natively). On Windows / offline machines, `npm run benchmark` runs against our **Protocol-Faithful Local Meko Harness** (Streamable HTTP JSON-RPC 2.0 `/mcp` + REST `/api/v1` + SQLite FTS5 BM25 + `Xenova/all-MiniLM-L6-v2`). To run the identical code against **Live Meko Cloud (YugabyteDB)** or a Linux/macOS `meko` daemon, simply set `MEKO_MCP_URL` and `MEKO_API_KEY` and run `npm run benchmark:live`.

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
