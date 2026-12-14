import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runFullBenchmark } from '../benchmark/run-benchmark.js';
import { generateSyntheticDataset } from '../data/synthetic-stream.js';
import { MekoLocalHarness } from '../meko/local-harness.js';
import { MekoMcpClient } from '../meko/client.js';
import { runBaselineSiloed, runMekoSharedMemoryPipeline } from '../agents/pipeline.js';
import type { BenchmarkReport, MekoMode, SyntheticEvent } from '../types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '../..');
const PUBLIC_DIR = path.join(APP_ROOT, 'public');
const REPORT_PATH = path.join(APP_ROOT, 'data/benchmark-results.json');

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

let cachedReport: BenchmarkReport | null = null;
let rerunInFlight: Promise<BenchmarkReport> | null = null;

function loadReportFromDisk(): BenchmarkReport | null {
  if (fs.existsSync(REPORT_PATH)) {
    try {
      return JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8')) as BenchmarkReport;
    } catch {
      return null;
    }
  }
  return null;
}

async function getOrComputeReport(forceRerun = false): Promise<BenchmarkReport> {
  if (!forceRerun) {
    if (cachedReport) return cachedReport;
    const disk = loadReportFromDisk();
    if (disk) {
      cachedReport = disk;
      return disk;
    }
  }
  if (!rerunInFlight) {
    const mode: MekoMode =
      process.env.MEKO_MCP_URL && process.env.MEKO_API_KEY && process.env.MEKO_MODE === 'live'
        ? 'live'
        : 'local-harness';
    rerunInFlight = runFullBenchmark({ mode, outputPath: REPORT_PATH })
      .then((rep) => {
        cachedReport = rep;
        return rep;
      })
      .finally(() => {
        rerunInFlight = null;
      });
  }
  return rerunInFlight;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const ch of req) {
    chunks.push(Buffer.isBuffer(ch) ? ch : Buffer.from(ch));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

/**
 * Runs a live side-by-side simulation (Siloed Baseline vs TraceRing on Meko)
 * against a fresh local Meko harness MCP endpoint for a chosen scenario preset.
 */
async function runInteractiveSimulation(scenarioId: string) {
  const dataset = generateSyntheticDataset(20261214);

  const scenarioMap: Record<
    string,
    {
      label: string;
      description: string;
      attackIds: string[];
      decoyType?: SyntheticEvent['groundTruth']['benignDecoyType'];
    }
  > = {
    novel_split_asn_transfer: {
      label: 'Wave 1 -> Wave 2 Novel Split-ASN Residential Proxy Transfer',
      description:
        'Runs Wave 1 novel attack ATO-W1-03 (learns & promotes collective memory via memory_promote), then runs fresh-session Wave 2 attack ATO-W2-01 on a brand-new victim account to show earlier interception.',
      attackIds: ['ATO-W1-03', 'ATO-W2-01'],
    },
    fraud_ring_cross_account: {
      label: 'Cross-Account Fraud Ring (SQL Entity Graph + Meko Collective Memory)',
      description:
        'Runs Wave 1 mule attack ATO-W1-04 (learns shared canvas fingerprint & /28 subnet), then runs Wave 2 attack ATO-W2-02 on a different account — Meko + SQL blocks at Step 1 login.',
      attackIds: ['ATO-W1-04', 'ATO-W2-02'],
    },
    credential_stuffing_handoff: {
      label: 'Classic Cross-Channel Credential Stuffing -> Reset -> Drain',
      description:
        'Demonstrates Login Sentinel writing a risk signal to tracering-live-signals so Device/Reset Correlator blocks Step 2 password reset before the micro-probe or wire drain.',
      attackIds: ['ATO-W1-01'],
    },
    benign_corporate_travel: {
      label: 'Hard Benign Decoy: Pre-Approved Corporate Travel',
      description:
        'Verifies zero false positives when a legitimate customer logs in from an approved travel country on a trusted device (SQL itinerary + Playbook 03 via Meko).',
      attackIds: [],
      decoyType: 'travel_benign',
    },
  };

  const chosen = scenarioMap[scenarioId] ?? scenarioMap.novel_split_asn_transfer;
  let subset: SyntheticEvent[];
  if (chosen.decoyType) {
    subset = dataset.events.filter((e) => e.groundTruth.benignDecoyType === chosen.decoyType).slice(0, 3);
  } else {
    subset = dataset.events.filter((e) => e.groundTruth.attackId && chosen.attackIds.includes(e.groundTruth.attackId));
  }

  const siloed = runBaselineSiloed(dataset.accounts, subset, dataset.playbooks);

  const harness = new MekoLocalHarness({
    port: 0,
    dbPath: ':memory:',
    authToken: 'sim-token',
    cacheDir: path.join(APP_ROOT, '.cache/hf'),
  });
  const started = await harness.start();
  const client = new MekoMcpClient({ mcpUrl: started.mcpUrl, apiKey: started.token });

  try {
    const meko = await runMekoSharedMemoryPipeline({
      client,
      accounts: dataset.accounts,
      events: subset,
      playbooks: dataset.playbooks,
    });

    const stepsComparison = subset.map((e) => {
      const si = siloed.eventDecisions.get(e.eventId);
      const mk = meko.eventDecisions.get(e.eventId);
      return {
        eventId: e.eventId,
        wave: e.wave,
        accountId: e.accountId,
        channel: e.channel,
        eventType: e.eventType,
        summary: e.summary,
        attackId: e.groundTruth.attackId,
        attackStep: e.groundTruth.attackStepIndex,
        siloed: si ?? { action: 'ALLOW', riskScore: 0, agentId: '', reasoning: '', tokensEst: 0 },
        meko: mk ?? { action: 'ALLOW', riskScore: 0, agentId: '', reasoning: '', tokensEst: 0 },
      };
    });

    return {
      scenarioId,
      label: chosen.label,
      description: chosen.description,
      embedder: harness.getEmbedderInfo(),
      summary: {
        siloedPreTakeoverCaught: siloed.metrics.attacksCaughtBeforeTakeover,
        mekoPreTakeoverCaught: meko.metrics.attacksCaughtBeforeTakeover,
        totalAttacks: meko.metrics.totalAttacks,
        siloedMeanStepsEarly: siloed.metrics.meanStepsEarly,
        mekoMeanStepsEarly: meko.metrics.meanStepsEarly,
        mekoPromotedMemories: meko.metrics.memoriesPromoted,
        mekoMemoriesStored: meko.metrics.memoriesStored,
        mekoAvgTokens: meko.metrics.avgTokensPerDecision,
        siloedAvgTokens: siloed.metrics.avgTokensPerDecision,
        mcpCallsExecuted: harness.getRecentCallLogs(200).length,
      },
      stepsComparison,
      traces: [...meko.tracesByKey.values()],
    };
  } finally {
    await client.close();
    await harness.stop();
  }
}

export function createAppServer(): http.Server {
  return http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const pathname = urlObj.pathname;

      if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(res, 200, { ok: true, service: 'tracering-meko-workbench' });
      }

      if (pathname === '/api/report' && req.method === 'GET') {
        const report = await getOrComputeReport(false);
        return sendJson(res, 200, report);
      }

      if (pathname === '/api/benchmark/rerun' && req.method === 'POST') {
        const report = await getOrComputeReport(true);
        return sendJson(res, 200, report);
      }

      if (pathname === '/api/simulate' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const scenarioId = String(body.scenarioId ?? 'novel_split_asn_transfer');
        const result = await runInteractiveSimulation(scenarioId);
        return sendJson(res, 200, result);
      }

      const artMatch = pathname.match(/^\/api\/artifact\/([^/]+)$/);
      if (artMatch && req.method === 'GET') {
        const traceId = decodeURIComponent(artMatch[1]);
        const report = await getOrComputeReport(false);
        const trace = report.featuredTraces.find((t) => t.traceId === traceId);
        if (!trace) return sendJson(res, 404, { error: 'Trace not found' });
        const meta = report.artifacts.find((a) => a.traceId === traceId);
        return sendJson(res, 200, {
          traceId: trace.traceId,
          contentHash: trace.artifactHash,
          verifiedRoundTrip: trace.artifactVerified,
          filename: meta?.filename ?? `sar-audit-${traceId.toLowerCase()}.json`,
          bundle: {
            schema: 'tracering-sar-audit-bundle/v1',
            traceId: trace.traceId,
            accountId: trace.accountId,
            wave: trace.wave,
            patternId: trace.patternId,
            finalAction: trace.finalAction,
            caughtBeforeTakeover: trace.caughtBeforeTakeover,
            stepsEarly: trace.stepsEarly,
            summaryForNonEngineer: trace.summaryForNonEngineer,
            crossAgentHandoffs: trace.crossAgentHandoffs,
            steps: trace.steps,
          },
        });
      }

      // Serve static files from public/
      const relPath = pathname === '/' ? '/index.html' : pathname;
      const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
      const fullPath = path.join(PUBLIC_DIR, safePath);
      if (fullPath.startsWith(PUBLIC_DIR) && fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
        const ext = path.extname(fullPath).toLowerCase();
        const content = fs.readFileSync(fullPath);
        res.writeHead(200, {
          'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
          'Content-Length': content.byteLength,
        });
        res.end(content);
        return;
      }

      sendJson(res, 404, { error: `Not found: ${pathname}` });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 4173);
  const server = createAppServer();
  server.listen(port, '127.0.0.1', () => {
    console.log(`TraceRing on Meko Workbench listening at http://127.0.0.1:${port}`);
  });
}
