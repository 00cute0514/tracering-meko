import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateSyntheticDataset } from '../data/synthetic-stream.js';
import { MekoLocalHarness } from '../meko/local-harness.js';
import { MekoMcpClient } from '../meko/client.js';
import {
  runBaselineFullContextStuffing,
  runBaselineSiloed,
  runMekoSharedMemoryPipeline,
} from '../agents/pipeline.js';
import type { BenchmarkReport, MekoMode } from '../types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '../..');

export interface RunBenchmarkOptions {
  mode: MekoMode;
  seed?: number;
  mcpUrl?: string;
  apiKey?: string;
  outputPath?: string;
  forceFastFallback?: boolean;
}

export async function runFullBenchmark(options: RunBenchmarkOptions): Promise<BenchmarkReport> {
  const seed = options.seed ?? 20261214;
  const dataset = generateSyntheticDataset(seed);

  let harness: MekoLocalHarness | null = null;
  let mcpUrl = options.mcpUrl ?? process.env.MEKO_MCP_URL ?? '';
  let apiKey = options.apiKey ?? process.env.MEKO_API_KEY ?? '';
  let embedderModel = 'Meko Server Managed';
  let embedderDims = 384;

  if (options.mode === 'live') {
    if (!mcpUrl || !apiKey) {
      throw new Error(
        'Live Meko mode requires MEKO_MCP_URL (e.g. https://mcp.mekodata.ai/mcp or http://127.0.0.1:7777/mcp) and MEKO_API_KEY.',
      );
    }
  } else {
    harness = new MekoLocalHarness({
      port: 0,
      dbPath: ':memory:',
      authToken: 'tracering-benchmark-token',
      cacheDir: path.join(APP_ROOT, '.cache/hf'),
      forceFastFallback: options.forceFastFallback,
    });
    const started = await harness.start();
    mcpUrl = started.mcpUrl;
    apiKey = started.token;
    const emb = harness.getEmbedderInfo();
    embedderModel = emb.model;
    embedderDims = emb.dims;
  }

  const client = new MekoMcpClient({ mcpUrl, apiKey });

  try {
    // Run Baseline A (Siloed) and Baseline B (Full-Context Stuffing)
    const siloed = runBaselineSiloed(dataset.accounts, dataset.events, dataset.playbooks);
    const stuffing = runBaselineFullContextStuffing(dataset.accounts, dataset.events, dataset.playbooks);

    // Run Treatment C (TraceRing on Meko via real MCP Streamable HTTP!)
    const mekoRun = await runMekoSharedMemoryPipeline({
      client,
      accounts: dataset.accounts,
      events: dataset.events,
      playbooks: dataset.playbooks,
    });

    // Compute actual token reduction vs Naive Full-Context Stuffing
    const stuffingAvg = stuffing.metrics.avgTokensPerDecision;
    if (stuffingAvg > 0) {
      siloed.metrics.tokenReductionVsStuffingPct = Number(
        (((stuffingAvg - siloed.metrics.avgTokensPerDecision) / stuffingAvg) * 100).toFixed(1),
      );
      mekoRun.metrics.tokenReductionVsStuffingPct = Number(
        (((stuffingAvg - mekoRun.metrics.avgTokensPerDecision) / stuffingAvg) * 100).toFixed(1),
      );
    }

    // Collect Meko telemetry (Context Gaps, Call Log, Memory Graph)
    const contextGaps = harness ? harness.getContextGaps() : [];
    mekoRun.metrics.contextGapsDetected = contextGaps.length;
    mekoRun.metrics.contextGapsResolved = contextGaps.filter((g) => g.state === 'taught').length;

    const recentMcpCalls = harness ? harness.getRecentCallLogs(150) : client.getRecentCallLogs(150);
    const aggStats = harness
      ? harness.getAggregateCallStats()
      : client.getMatchQualityBands();
    const snapshot = harness
      ? harness.getAllMemoriesAndKbSnapshot()
      : await client.getLiveDatapackSnapshot();

    const handoffEdges = [...mekoRun.handoffCounts.entries()].map(([edge, val]) => {
      const [fromAgent, toAgent] = edge.split('->');
      return { fromAgent, toAgent, count: val.count, samplePattern: val.samplePattern };
    });

    const perAttackComparison = [...mekoRun.attackStates.values()].map((mk) => {
      const si = siloed.attackStates.get(mk.attackId)!;
      const st = stuffing.attackStates.get(mk.attackId)!;
      const fmt = (step: number | null) =>
        step === null ? 'MISSED' : step < 4 ? `CAUGHT (Step ${step}/4)` : 'LATE (Step 4/4)';
      return {
        attackId: mk.attackId,
        wave: mk.wave,
        patternId: mk.patternId,
        isNovelInWave1:
          mk.patternId === 'PATTERN_C_NOVEL_SPLIT_ASN_VOUCHER' ||
          mk.patternId === 'PATTERN_D_NOVEL_FRAUD_RING',
        accountId: mk.accountId,
        siloedResult: fmt(si.caughtStep),
        siloedStepsEarly: si.caughtStep !== null && si.caughtStep < 4 ? 4 - si.caughtStep : 0,
        stuffingResult: fmt(st.caughtStep),
        stuffingStepsEarly: st.caughtStep !== null && st.caughtStep < 4 ? 4 - st.caughtStep : 0,
        mekoResult: fmt(mk.caughtStep),
        mekoStepsEarly: mk.caughtStep !== null && mk.caughtStep < 4 ? 4 - mk.caughtStep : 0,
        caughtByAgent: mk.caughtByAgent,
        usedPromotedMemory: mk.usedPromotedMemory,
      };
    });

    // Curate featured traces (attacks across Wave 1 & Wave 2 + benign decoys)
    const preferredOrder = ['ATO-W1-01', 'ATO-W1-03', 'ATO-W1-04', 'ATO-W2-01', 'ATO-W2-02'];
    const featuredTraces = [
      ...preferredOrder
        .map((id) => mekoRun.tracesByKey.get(id))
        .filter((x): x is NonNullable<typeof x> => Boolean(x)),
      ...[...mekoRun.tracesByKey.values()].filter((t) => t.category === 'benign_decoy').slice(0, 2),
      ...[...mekoRun.tracesByKey.values()].filter((t) => !preferredOrder.includes(t.traceId) && t.category !== 'benign_decoy').slice(0, 5),
    ];

    const report: BenchmarkReport = {
      generatedAt: new Date().toISOString(),
      seed,
      mekoMode: options.mode,
      mekoEndpoint: options.mode === 'live' ? mcpUrl : 'local-harness (Streamable HTTP /mcp, SQLite+FTS5+MiniLM)',
      embedderModel,
      embedderDims,
      datasetSummary: {
        totalEvents: dataset.stats.totalEvents,
        totalAccounts: dataset.stats.totalAccounts,
        totalAttacks: dataset.stats.totalAttacks,
        wave1Attacks: dataset.stats.wave1Attacks,
        wave2Attacks: dataset.stats.wave2Attacks,
        hardBenignDecoys: dataset.stats.hardBenignDecoys,
        playbooksIndexed: dataset.playbooks.length,
      },
      modes: {
        baseline_siloed: siloed.metrics,
        baseline_full_context: stuffing.metrics,
        meko_shared_memory: mekoRun.metrics,
      },
      perAttackComparison,
      featuredTraces,
      memoryGraph: {
        datapacks: snapshot.dpSummaries,
        memories: snapshot.items,
        handoffEdges,
        matchQualityBands: {
          high: Number(aggStats.high ?? 0),
          mid: Number(aggStats.mid ?? 0),
          low: Number(aggStats.low ?? 0),
        },
      },
      recentMcpCalls,
      contextGaps: contextGaps.slice(0, 40),
      artifacts: mekoRun.artifacts,
    };

    const outPath = options.outputPath ?? path.join(APP_ROOT, 'data/benchmark-results.json');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf8');

    return report;
  } finally {
    await client.close();
    if (harness) await harness.stop();
  }
}

// CLI entrypoint
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const envFile = path.join(APP_ROOT, '.env');
  if (fs.existsSync(envFile) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(envFile);
  }
  const modeArgIdx = process.argv.indexOf('--mode');
  const mode = (modeArgIdx >= 0 ? process.argv[modeArgIdx + 1] : 'local-harness') as MekoMode;
  const outArgIdx = process.argv.indexOf('--out');
  const outputPath = outArgIdx >= 0 ? path.resolve(APP_ROOT, process.argv[outArgIdx + 1]) : undefined;
  runFullBenchmark({ mode, outputPath })
    .then((r) => {
      console.log('=== TraceRing Benchmark Complete ===');
      console.log(`Mode: ${r.mekoMode} | Embedder: ${r.embedderModel} | Seed: ${r.seed}`);
      for (const m of [r.modes.baseline_siloed, r.modes.baseline_full_context, r.modes.meko_shared_memory]) {
        console.log(
          `- ${m.label}\n  Pre-Takeover Catch: ${m.attacksCaughtBeforeTakeover}/${m.totalAttacks} (${m.preTakeoverCatchRatePct}%) | Mean Steps Early: ${m.meanStepsEarly} | FP: ${m.falsePositivesTotal} (${m.falsePositiveRatePct}%) | F1: ${m.f1Score} | Avg Tokens/Decision: ${m.avgTokensPerDecision} (${m.tokenReductionVsStuffingPct}% vs stuffing) | Wave1->Wave2 Steps Early: ${m.wave1.meanStepsEarly} -> ${m.wave2.meanStepsEarly} | Runtime: ${m.totalRuntimeMs}ms`,
        );
      }
      console.log(
        `Meko Telemetry: Memories=${r.modes.meko_shared_memory.memoriesStored}, Promoted=${r.modes.meko_shared_memory.memoriesPromoted}, Artifacts=${r.modes.meko_shared_memory.artifactsStored} (100% SHA-256 verified=${r.artifacts.every((a) => a.verifiedRoundTrip)}), ContextGaps=${r.modes.meko_shared_memory.contextGapsDetected} (resolved=${r.modes.meko_shared_memory.contextGapsResolved})`,
      );
    })
    .catch((err) => {
      console.error('Benchmark failed:', err);
      process.exit(1);
    });
}
