import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { performance } from 'node:perf_hooks';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { cosineSimilarity, createLocalEmbedder, type LocalEmbedder } from './embedder.js';
import type { ContextGapRecord, McpCallLogEntry } from '../types.js';

export interface LocalHarnessOptions {
  port?: number;
  host?: string;
  dbPath?: string;
  authToken?: string;
  cacheDir?: string;
  forceFastFallback?: boolean;
}

interface StoredMemory {
  id: string;
  datapack_id: string;
  agent_id: string;
  conversation_id: string;
  role: string;
  text: string;
  hash: string;
  metadata_json: string;
  promotion_action: string;
  created_at: string;
  updated_at: string;
  embedding: Buffer;
}

interface StoredKbChunk {
  id: string;
  datapack_id: string;
  document_id: string;
  filename: string;
  chunk_index: number;
  chunk_text: string;
  metadata_json: string;
  created_at: string;
  embedding: Buffer;
}

function normalizeConvId(raw: unknown): string {
  return String(raw ?? '')
    .replace(/-/g, '')
    .trim()
    .toLowerCase();
}

function deriveSessionId(sessionId: string): string {
  const clean = normalizeConvId(sessionId);
  if (/^[0-9a-f]{32}$/.test(clean)) return clean;
  if (sessionId.trim()) {
    return createHash('sha256').update(sessionId.trim()).digest('hex').slice(0, 32);
  }
  return randomUUID().replace(/-/g, '');
}

function toFloatBuffer(vec: Float32Array): Buffer {
  return Buffer.from(vec.buffer, vec.byteOffset, vec.byteLength);
}

function fromFloatBuffer(buf: Uint8Array): Float32Array {
  const copy = new Uint8Array(buf.byteLength);
  copy.set(buf);
  return new Float32Array(copy.buffer);
}

function sanitizeFtsQuery(query: string): string {
  const tokens = query
    .toLowerCase()
    .replace(/[^a-z0-9_.-]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((t) => t.length >= 2)
    .slice(0, 32);
  if (tokens.length === 0) return '';
  return tokens.map((t) => `"${t.replace(/"/g, '')}"`).join(' OR ');
}

function bm25Sigmoid(rawPositiveBm25: number): number {
  if (rawPositiveBm25 <= 0) return 0;
  // Monotonic 0..1 normalization calibrated to SQLite FTS5 bm25() magnitudes
  return 1 / (1 + Math.exp(-(rawPositiveBm25 - 1.5) * 0.7));
}

/**
 * Official Meko scoring formula (src/meko/context_engine/src/scoring.ts):
 * min((semantic + bm25 + boost) / (1 + [bm25 > 0] + 0.5 * [boost > 0]), 1)
 */
function mekoHybridScore(semanticCosine: number, bm25Norm: number, entityBoost: number): number {
  const sem = Math.max(0, semanticCosine);
  const denom = 1 + (bm25Norm > 0 ? 1 : 0) + (entityBoost > 0 ? 0.5 : 0);
  return Math.min((sem + bm25Norm + entityBoost) / denom, 1.0);
}

function extractEntityTokens(text: string): Set<string> {
  const matches = text.toLowerCase().match(/(?:acct-\d+|fp-[a-z0-9-]+|as\d+|\d+\.\d+\.\d+\.\d+\/?\d*|pattern_[a-z0-9_]+|ring-[a-z0-9-]+)/g);
  return new Set(matches ?? []);
}

const TOOL_DEFINITIONS = [
  { name: 'context_search', description: 'Hybrid search across memories, knowledge base (including promoted collective memories), and conversations.' },
  { name: 'memory_add', description: 'Save a verbatim memory in a datapack.' },
  { name: 'memory_search', description: 'Search memories in a datapack across all agents.' },
  { name: 'memory_get_all', description: 'List memories or promoted collective memories in a datapack.' },
  { name: 'memory_get_by_id', description: 'Get one memory by UUID.' },
  { name: 'memory_update', description: 'Update a memory text (writer agent only).' },
  { name: 'memory_delete_by_id', description: 'Delete one memory by UUID (writer agent only).' },
  { name: 'memory_promote', description: 'Promote verified learnings to collective memory and knowledge base.' },
  { name: 'conversation_create', description: 'Create or reconnect a conversation idempotently via session_id.' },
  { name: 'conversation_add_message', description: 'Record a turn with input, output, reasoning, plan, and seed dedupe.' },
  { name: 'conversation_get', description: 'Get conversation metadata and turns.' },
  { name: 'conversation_list', description: 'List conversations in a datapack.' },
  { name: 'datapack_create', description: 'Create a governed datapack workspace.' },
  { name: 'datapack_list', description: 'List datapacks.' },
  { name: 'datapack_search', description: 'Search datapacks by query.' },
  { name: 'datapack_describe', description: 'Return counts for memories, learnings, collective memory, KB chunks, conversations.' },
  { name: 'datapack_metrics', description: 'Return context size, token savings, and match quality bands.' },
  { name: 'knowledgebase_upload_document', description: 'Upload and index a document into the datapack knowledge base.' },
  { name: 'knowledgebase_search', description: 'Hybrid search knowledge base chunks and promoted collective memories.' },
  { name: 'artifact_put', description: 'Store a versioned SHA-256 deduplicated artifact in a datapack.' },
  { name: 'artifact_get', description: 'Retrieve an artifact by SHA-256 content_hash.' },
];

/**
 * Protocol-Faithful Local Meko Harness Server for Windows / offline verification.
 * Exposes Meko's exact Streamable HTTP MCP endpoint at /mcp and REST routes at /api/v1,
 * backed by SQLite + FTS5 BM25 + Xenova/all-MiniLM-L6-v2 384D vectors.
 */
export class MekoLocalHarness {
  private db: DatabaseSync;
  private embedder!: LocalEmbedder;
  private httpServer: http.Server | null = null;
  private port: number;
  private host: string;
  private authToken: string;
  private defaultDatapackId = '';
  private options: LocalHarnessOptions;

  constructor(options: LocalHarnessOptions = {}) {
    this.options = options;
    this.port = options.port ?? 0;
    this.host = options.host ?? '127.0.0.1';
    this.authToken = options.authToken ?? 'local-harness-token';
    this.db = new DatabaseSync(options.dbPath ?? ':memory:');
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS datapacks (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS conversations (
        id TEXT PRIMARY KEY,
        datapack_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        session_id TEXT NOT NULL DEFAULT '',
        run_id TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_conv_dp_sess ON conversations(datapack_id, session_id);

      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL,
        datapack_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        input TEXT NOT NULL,
        output TEXT NOT NULL,
        reasoning TEXT NOT NULL DEFAULT '',
        plan_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        seed TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        embedding BLOB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_msg_conv ON messages(conversation_id, created_at);

      CREATE TABLE IF NOT EXISTS memories (
        id TEXT PRIMARY KEY,
        datapack_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        conversation_id TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'assistant',
        text TEXT NOT NULL,
        hash TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        promotion_action TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        embedding BLOB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_mem_dp ON memories(datapack_id, created_at);

      CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
        memory_id UNINDEXED,
        datapack_id,
        text
      );

      CREATE TABLE IF NOT EXISTS promoted_memories (
        id TEXT PRIMARY KEY,
        datapack_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        conversation_id TEXT NOT NULL,
        text TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        promoted_at TEXT NOT NULL,
        promoted_by TEXT NOT NULL,
        embedding BLOB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pmem_dp ON promoted_memories(datapack_id, promoted_at);

      CREATE TABLE IF NOT EXISTS kb_documents (
        id TEXT PRIMARY KEY,
        datapack_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'completed',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kb_chunks (
        id TEXT PRIMARY KEY,
        datapack_id TEXT NOT NULL,
        document_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        chunk_index INTEGER NOT NULL,
        chunk_text TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        embedding BLOB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_kb_dp ON kb_chunks(datapack_id);

      CREATE VIRTUAL TABLE IF NOT EXISTS kb_chunks_fts USING fts5(
        chunk_id UNINDEXED,
        datapack_id,
        chunk_text
      );

      CREATE TABLE IF NOT EXISTS artifacts (
        artifact_id TEXT PRIMARY KEY,
        datapack_id TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        filename TEXT NOT NULL,
        content_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        agent_id TEXT NOT NULL,
        content_base64 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(datapack_id, content_hash)
      );

      CREATE TABLE IF NOT EXISTS call_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at TEXT NOT NULL,
        tool TEXT NOT NULL,
        datapack_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        conversation_id TEXT NOT NULL,
        ok INTEGER NOT NULL,
        error_code TEXT NOT NULL DEFAULT '',
        latency_ms REAL NOT NULL,
        memory_n INTEGER NOT NULL DEFAULT 0,
        kb_n INTEGER NOT NULL DEFAULT 0,
        conversation_n INTEGER NOT NULL DEFAULT 0,
        score_high INTEGER NOT NULL DEFAULT 0,
        score_mid INTEGER NOT NULL DEFAULT 0,
        score_low INTEGER NOT NULL DEFAULT 0,
        tokens_sent INTEGER NOT NULL DEFAULT 0,
        tokens_saved INTEGER NOT NULL DEFAULT 0,
        tokens_baseline INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS context_gaps (
        datapack_id TEXT NOT NULL,
        q_key TEXT NOT NULL,
        query TEXT NOT NULL,
        quality TEXT NOT NULL,
        top_score REAL NOT NULL,
        asks INTEGER NOT NULL DEFAULT 1,
        agents_json TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL DEFAULT 'open',
        taught_text TEXT,
        first_at TEXT NOT NULL,
        last_at TEXT NOT NULL,
        PRIMARY KEY (datapack_id, q_key)
      );
    `);
  }

  async start(): Promise<{ url: string; mcpUrl: string; restUrl: string; token: string; port: number }> {
    this.embedder = await createLocalEmbedder({
      cacheDir: this.options.cacheDir,
      forceFastFallback: this.options.forceFastFallback,
    });

    // Ensure a default datapack exists just like official local Meko on first start
    const existing = this.db.prepare('SELECT id FROM datapacks ORDER BY created_at ASC LIMIT 1').get() as
      | { id: string }
      | undefined;
    if (existing) {
      this.defaultDatapackId = existing.id;
    } else {
      const id = randomUUID();
      const now = new Date().toISOString();
      this.db
        .prepare('INSERT INTO datapacks (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
        .run(id, 'default', 'Default local Meko harness datapack', now, now);
      this.defaultDatapackId = id;
    }

    this.httpServer = http.createServer((req, res) => {
      void this.handleHttp(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.httpServer!.once('error', reject);
      this.httpServer!.listen(this.port, this.host, () => resolve());
    });

    const addr = this.httpServer.address();
    if (addr && typeof addr === 'object') {
      this.port = addr.port;
    }

    const baseUrl = `http://${this.host}:${this.port}`;
    return {
      url: baseUrl,
      mcpUrl: `${baseUrl}/mcp`,
      restUrl: `${baseUrl}/api/v1`,
      token: this.authToken,
      port: this.port,
    };
  }

  getEmbedderInfo() {
    return this.embedder.info();
  }

  async stop(): Promise<void> {
    if (this.httpServer) {
      await new Promise<void>((resolve) => this.httpServer!.close(() => resolve()));
      this.httpServer = null;
    }
    this.db.close();
  }

  private checkAuth(req: IncomingMessage): boolean {
    const auth = req.headers.authorization ?? '';
    if (!this.authToken) return true;
    return auth === `Bearer ${this.authToken}`;
  }

  private async readBodyJson(req: IncomingMessage): Promise<unknown> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) return {};
    return JSON.parse(raw);
  }

  private sendJson(res: ServerResponse, status: number, payload: unknown): void {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  private createMcpServerInstance(): Server {
    const server = new Server(
      { name: 'Meko', version: '1.0.0-local-harness' },
      { capabilities: { tools: {} } },
    );

    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: TOOL_DEFINITIONS.map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: { type: 'object', properties: {}, additionalProperties: true },
      })),
    }));

    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const name = request.params.name;
      const args = (request.params.arguments ?? {}) as Record<string, unknown>;
      const resultObj = await this.executeTool(name, args);
      const text = JSON.stringify(resultObj);
      return {
        content: [{ type: 'text', text }],
        structuredContent: { result: text },
        isError: false,
      };
    });

    return server;
  }

  private async handleHttp(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const urlObj = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = urlObj.pathname;

    if (pathname === '/healthz') {
      return this.sendJson(res, 200, {
        ok: true,
        mode: 'local-harness',
        embedder: this.embedder.info(),
      });
    }

    if (!this.checkAuth(req)) {
      res.writeHead(401, { 'WWW-Authenticate': 'Bearer', 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'Invalid bearer token' } }));
      return;
    }

    if (pathname === '/mcp') {
      if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Method not allowed on stateless /mcp' }));
        return;
      }
      try {
        const body = await this.readBodyJson(req);
        const server = this.createMcpServerInstance();
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
          enableJsonResponse: true,
        });
        res.on('close', () => {
          void transport.close();
          void server.close();
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, body);
      } catch (err) {
        if (!res.headersSent) {
          this.sendJson(res, 500, {
            jsonrpc: '2.0',
            error: { code: -32603, message: err instanceof Error ? err.message : String(err) },
            id: null,
          });
        }
      }
      return;
    }

    if (pathname.startsWith('/api/v1/')) {
      return this.handleRest(req, res, pathname, urlObj);
    }

    this.sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Unknown path ${pathname}` } });
  }

  private async handleRest(
    req: IncomingMessage,
    res: ServerResponse,
    pathname: string,
    urlObj: URL,
  ): Promise<void> {
    if (pathname === '/api/v1/status' && req.method === 'GET') {
      return this.sendJson(res, 200, {
        data: {
          mode: 'local-harness',
          context_engine: { state: 'ready', embedder: this.embedder.info() },
        },
        error: null,
      });
    }

    if (pathname === '/api/v1/datapacks' && req.method === 'GET') {
      const rows = this.db.prepare('SELECT id AS datapack_id, name AS datapack_name, description, created_at, updated_at FROM datapacks ORDER BY name ASC').all();
      return this.sendJson(res, 200, { data: rows, error: null });
    }

    if (pathname === '/api/v1/calls' && req.method === 'GET') {
      const limit = Math.min(Number(urlObj.searchParams.get('limit') ?? 100), 500);
      return this.sendJson(res, 200, { data: { calls: this.getRecentCallLogs(limit) }, error: null });
    }

    const metricsMatch = pathname.match(/^\/api\/v1\/datapacks\/([^/]+)\/metrics$/);
    if (metricsMatch && req.method === 'GET') {
      const dpId = metricsMatch[1];
      const metrics = this.computeDatapackMetrics(dpId);
      return this.sendJson(res, 200, { data: metrics, error: null });
    }

    const gapsMatch = pathname.match(/^\/api\/v1\/datapacks\/([^/]+)\/questions$/);
    if (gapsMatch && req.method === 'GET') {
      return this.sendJson(res, 200, { data: { questions: this.getContextGaps(gapsMatch[1]) }, error: null });
    }

    this.sendJson(res, 404, { data: null, error: { code: 'NOT_FOUND', message: pathname } });
  }

  private resolveDatapack(named: unknown): string | null {
    const raw = String(named ?? '').trim();
    if (!raw) return this.defaultDatapackId || null;
    const row = this.db
      .prepare('SELECT id FROM datapacks WHERE id = ? OR name = ? LIMIT 1')
      .get(raw, raw) as { id: string } | undefined;
    return row ? row.id : null;
  }

  private getDatapackName(id: string): string {
    const row = this.db.prepare('SELECT name FROM datapacks WHERE id = ?').get(id) as { name: string } | undefined;
    return row?.name ?? id;
  }

  private recordCall(entry: {
    tool: string;
    datapackId: string;
    agentId: string;
    conversationId: string;
    ok: boolean;
    errorCode?: string;
    latencyMs: number;
    memoryN?: number;
    kbN?: number;
    conversationN?: number;
    scoreHigh?: number;
    scoreMid?: number;
    scoreLow?: number;
    tokensSent?: number;
    tokensSaved?: number;
    tokensBaseline?: number;
  }): void {
    this.db
      .prepare(`
        INSERT INTO call_log (
          at, tool, datapack_id, agent_id, conversation_id, ok, error_code, latency_ms,
          memory_n, kb_n, conversation_n, score_high, score_mid, score_low,
          tokens_sent, tokens_saved, tokens_baseline
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        new Date().toISOString(),
        entry.tool,
        entry.datapackId,
        entry.agentId,
        entry.conversationId,
        entry.ok ? 1 : 0,
        entry.errorCode ?? '',
        Number(entry.latencyMs.toFixed(2)),
        entry.memoryN ?? 0,
        entry.kbN ?? 0,
        entry.conversationN ?? 0,
        entry.scoreHigh ?? 0,
        entry.scoreMid ?? 0,
        entry.scoreLow ?? 0,
        entry.tokensSent ?? 0,
        entry.tokensSaved ?? 0,
        entry.tokensBaseline ?? 0,
      );
  }

  private recordContextGapIfPoor(
    datapackId: string,
    query: string,
    agentId: string,
    memResults: { score: number }[],
    kbResults: { rerank_score: number }[],
    convCount: number,
  ): void {
    const qKey = query.trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 240);
    if (!qKey) return;
    const now = new Date().toISOString();
    const topMem = memResults.length > 0 ? Math.max(...memResults.map((m) => m.score)) : 0;
    const topKb = kbResults.length > 0 ? Math.max(...kbResults.map((k) => k.rerank_score)) : 0;
    const topScore = Math.max(topMem, topKb);
    const isEmpty = memResults.length === 0 && kbResults.length === 0 && convCount === 0;
    // Calibrated to all-MiniLM-L6-v2 q8 hybrid score bands:
    // - Playbook KB chunks scoring >= 0.58 are strong matches; below 0.58 signals a real Playbook Context Gap.
    // - Pure memory-only searches without KB/conv require >= 0.72 (per Meko WeakMemoryScore).
    const isWeak =
      !isEmpty &&
      convCount === 0 &&
      ((kbResults.length > 0 && topKb < 0.58) || (kbResults.length === 0 && topMem < 0.72));

    if (!isEmpty && !isWeak) {
      // Mark any matching open gap as resolved/taught when a later search succeeds strongly
      this.db
        .prepare(`UPDATE context_gaps SET state = 'taught', top_score = ?, last_at = ? WHERE datapack_id = ? AND q_key = ? AND state = 'open'`)
        .run(Number(topScore.toFixed(4)), now, datapackId, qKey);
      return;
    }

    const quality = isEmpty ? 'empty' : 'weak';
    const existing = this.db
      .prepare('SELECT asks, agents_json FROM context_gaps WHERE datapack_id = ? AND q_key = ?')
      .get(datapackId, qKey) as { asks: number; agents_json: string } | undefined;

    if (existing) {
      const agents = new Set<string>(JSON.parse(existing.agents_json) as string[]);
      agents.add(agentId);
      this.db
        .prepare(`
          UPDATE context_gaps
          SET asks = ?, agents_json = ?, quality = ?, top_score = ?, last_at = ?, state = 'open'
          WHERE datapack_id = ? AND q_key = ?
        `)
        .run(existing.asks + 1, JSON.stringify([...agents]), quality, Number(topScore.toFixed(4)), now, datapackId, qKey);
    } else {
      this.db
        .prepare(`
          INSERT INTO context_gaps (datapack_id, q_key, query, quality, top_score, asks, agents_json, state, first_at, last_at)
          VALUES (?, ?, ?, ?, ?, 1, ?, 'open', ?, ?)
        `)
        .run(datapackId, qKey, query.slice(0, 1000), quality, Number(topScore.toFixed(4)), JSON.stringify([agentId]), now, now);
    }
  }

  private async executeTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    const t0 = performance.now();
    const agentId = String(args.agent_id ?? '').trim() || 'meko_agent';
    const convId = normalizeConvId(args.conversation_id);
    let dpId = '';

    const finish = (
      result: unknown,
      extras?: {
        ok?: boolean;
        errorCode?: string;
        memoryN?: number;
        kbN?: number;
        conversationN?: number;
        scoreHigh?: number;
        scoreMid?: number;
        scoreLow?: number;
        tokensSent?: number;
        tokensSaved?: number;
        tokensBaseline?: number;
      },
    ) => {
      this.recordCall({
        tool: name,
        datapackId: dpId,
        agentId,
        conversationId: convId,
        ok: extras?.ok ?? true,
        errorCode: extras?.errorCode,
        latencyMs: performance.now() - t0,
        memoryN: extras?.memoryN,
        kbN: extras?.kbN,
        conversationN: extras?.conversationN,
        scoreHigh: extras?.scoreHigh,
        scoreMid: extras?.scoreMid,
        scoreLow: extras?.scoreLow,
        tokensSent: extras?.tokensSent,
        tokensSaved: extras?.tokensSaved,
        tokensBaseline: extras?.tokensBaseline,
      });
      return result;
    };

    try {
      switch (name) {
        case 'datapack_create': {
          const dpName = String(args.name ?? '').trim();
          const desc = String(args.description ?? '').trim();
          if (dpName.length < 3 || dpName.length > 60) {
            return finish({ error: 'VALIDATION_ERROR', detail: 'Datapack name must be 3 to 60 characters.' }, { ok: false, errorCode: 'VALIDATION_ERROR' });
          }
          const existing = this.db.prepare('SELECT id, name FROM datapacks WHERE name = ?').get(dpName) as
            | { id: string; name: string }
            | undefined;
          if (existing) {
            return finish({ error: 'CONFLICT', detail: `Datapack ${dpName} already exists` }, { ok: false, errorCode: 'CONFLICT' });
          }
          const id = randomUUID();
          const now = new Date().toISOString();
          this.db
            .prepare('INSERT INTO datapacks (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
            .run(id, dpName, desc, now, now);
          dpId = id;
          return finish({ datapack_id: id, agent_id: agentId, name: dpName });
        }

        case 'datapack_list': {
          const q = String(args.query ?? '').trim().toLowerCase();
          const limit = Math.max(1, Number(args.limit ?? 50));
          const rows = this.db
            .prepare('SELECT id, name, description, created_at, updated_at FROM datapacks ORDER BY created_at DESC')
            .all() as { id: string; name: string; description: string; created_at: string; updated_at: string }[];
          const filtered = rows
            .filter((r) => !q || r.name.toLowerCase().includes(q) || r.description.toLowerCase().includes(q))
            .slice(0, limit)
            .map((r) => ({
              datapack_id: r.id,
              datapack_name: r.name,
              description: r.description,
              grant: 'owner',
              user_id: 'local_user',
              created_at: r.created_at,
              updated_at: r.updated_at,
            }));
          return finish(filtered);
        }

        case 'datapack_search': {
          const list = (await this.executeTool('datapack_list', args)) as unknown[];
          return { datapacks: list, has_more: false, next_cursor: null, total: list.length };
        }

        case 'datapack_describe': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const row = this.db.prepare('SELECT * FROM datapacks WHERE id = ?').get(dpId) as Record<string, string>;
          const memCount = Number((this.db.prepare('SELECT COUNT(*) AS c FROM memories WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          const learnCount = Number((this.db.prepare("SELECT COUNT(*) AS c FROM memories WHERE datapack_id = ? AND promotion_action = ''").get(dpId) as { c: number }).c);
          const promCount = Number((this.db.prepare('SELECT COUNT(*) AS c FROM promoted_memories WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          const kbChunkCount = Number((this.db.prepare('SELECT COUNT(*) AS c FROM kb_chunks WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          const kbFileCount = Number((this.db.prepare('SELECT COUNT(*) AS c FROM kb_documents WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          const convCount = Number((this.db.prepare('SELECT COUNT(*) AS c FROM conversations WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          const artCount = Number((this.db.prepare('SELECT COUNT(*) AS c FROM artifacts WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          return finish({
            datapack_id: row.id,
            datapack_name: row.name,
            description: row.description,
            grant: 'owner',
            memory_count: memCount,
            learnings_count: learnCount,
            collective_memory_count: promCount,
            knowledge_count: kbChunkCount,
            knowledge_chunk_count: kbChunkCount,
            knowledge_base_file_count: kbFileCount > 0 ? 1 : 0,
            shared_knowledge_count: promCount + (kbFileCount > 0 ? 1 : 0),
            conversation_count: convCount,
            artifact_count: artCount,
            conversation_search_opt_out: false,
          });
        }

        case 'datapack_metrics': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          return finish(this.computeDatapackMetrics(dpId));
        }

        case 'conversation_create': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const sessionId = String(args.session_id ?? '');
          const id = deriveSessionId(sessionId);
          const title = String(args.title ?? 'Untitled conversation').trim() || 'Untitled conversation';
          const runId = String(args.run_id ?? '');
          const metadataStr = typeof args.metadata === 'string' ? args.metadata : JSON.stringify(args.metadata ?? {});
          const existing = this.db
            .prepare('SELECT * FROM conversations WHERE id = ? AND datapack_id = ?')
            .get(id, dpId) as Record<string, string> | undefined;
          if (existing) {
            if (existing.agent_id !== agentId) {
              return finish(
                { error: 'agent_id_mismatch', detail: `Conversation ${id} belongs to ${existing.agent_id}` },
                { ok: false, errorCode: 'agent_id_mismatch' },
              );
            }
            return finish({
              id: existing.id,
              agent_id: existing.agent_id,
              user_id: 'local_user',
              app_id: null,
              run_id: existing.run_id,
              title: existing.title,
              metadata: JSON.parse(existing.metadata_json),
              created_at: existing.created_at,
              updated_at: existing.updated_at,
            });
          }
          const now = new Date().toISOString();
          this.db
            .prepare(`
              INSERT INTO conversations (id, datapack_id, agent_id, session_id, run_id, title, metadata_json, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            `)
            .run(id, dpId, agentId, sessionId, runId, title, metadataStr, now, now);
          return finish({
            id,
            agent_id: agentId,
            user_id: 'local_user',
            app_id: null,
            run_id: runId,
            title,
            metadata: JSON.parse(metadataStr),
            created_at: now,
            updated_at: now,
          });
        }

        case 'conversation_add_message': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const conv = this.db
            .prepare('SELECT * FROM conversations WHERE id = ? AND datapack_id = ?')
            .get(convId, dpId) as Record<string, string> | undefined;
          if (!conv) {
            return finish({ error: 'not_found', detail: `Conversation ${convId} not found` }, { ok: false, errorCode: 'not_found' });
          }
          if (conv.agent_id !== agentId) {
            return finish({ error: 'agent_id_mismatch', detail: 'Conversation belongs to another agent' }, { ok: false, errorCode: 'agent_id_mismatch' });
          }
          const input = String(args.input ?? '');
          const output = String(args.output ?? '');
          const reasoning = String(args.reasoning ?? '');
          const plan = Array.isArray(args.plan) ? args.plan.map(String) : [];
          const seed = String(args.seed ?? '');
          const metadataStr = typeof args.metadata === 'string' ? args.metadata : JSON.stringify(args.metadata ?? {});
          const msgId = seed
            ? createHash('sha256').update(`${convId}:${seed}`).digest('hex').slice(0, 32)
            : randomUUID().replace(/-/g, '');
          const existing = this.db.prepare('SELECT id FROM messages WHERE id = ? AND conversation_id = ?').get(msgId, convId);
          if (existing) {
            return finish({ status: 'accepted', message_id: msgId, conversation_id: convId });
          }
          const emb = await this.embedder.embed(`${input}\n${output}\n${reasoning}`);
          const now = new Date().toISOString();
          this.db
            .prepare(`
              INSERT INTO messages (id, conversation_id, datapack_id, agent_id, input, output, reasoning, plan_json, metadata_json, seed, created_at, embedding)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `)
            .run(msgId, convId, dpId, agentId, input, output, reasoning, JSON.stringify(plan), metadataStr, seed, now, toFloatBuffer(emb));
          this.db.prepare('UPDATE conversations SET updated_at = ? WHERE id = ?').run(now, convId);
          return finish({ status: 'accepted', message_id: msgId, conversation_id: convId });
        }

        case 'conversation_get': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const conv = this.db
            .prepare('SELECT * FROM conversations WHERE id = ? AND datapack_id = ?')
            .get(convId, dpId) as Record<string, string> | undefined;
          if (!conv) {
            return finish({ error: 'not_found', detail: `Conversation ${convId} not found` }, { ok: false, errorCode: 'not_found' });
          }
          const msgs = this.db
            .prepare('SELECT id, input, output, reasoning, plan_json, metadata_json, created_at FROM messages WHERE conversation_id = ? ORDER BY created_at ASC')
            .all(convId) as Record<string, string>[];
          return finish({
            id: conv.id,
            agent_id: conv.agent_id,
            title: conv.title,
            message_count: msgs.length,
            messages: args.include_messages
              ? msgs.map((m) => ({
                  id: m.id,
                  input: m.input,
                  output: m.output,
                  reasoning: m.reasoning,
                  plan: JSON.parse(m.plan_json),
                  metadata: JSON.parse(m.metadata_json),
                  created_at: m.created_at,
                }))
              : undefined,
          });
        }

        case 'conversation_list': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const rows = this.db
            .prepare('SELECT * FROM conversations WHERE datapack_id = ? ORDER BY updated_at DESC LIMIT 200')
            .all(dpId) as Record<string, string>[];
          return finish({
            datapack_id: dpId,
            datapack_name: this.getDatapackName(dpId),
            langfuse_project_id: null,
            limit: 200,
            offset: 0,
            has_more: false,
            conversations: rows.map((r) => ({
              id: r.id,
              agent_id: r.agent_id,
              title: r.title,
              created_at: r.created_at,
              updated_at: r.updated_at,
            })),
          });
        }

        case 'memory_add': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const text = String(args.text ?? '').trim();
          if (!text) {
            return finish({ error: 'messages_missing', detail: 'Provide text to store' }, { ok: false, errorCode: 'messages_missing' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const metadataStr = typeof args.metadata === 'string' ? args.metadata : JSON.stringify(args.metadata ?? {});
          const id = randomUUID();
          const hash = createHash('sha256').update(text).digest('hex');
          const now = new Date().toISOString();
          const emb = await this.embedder.embed(text);
          this.db
            .prepare(`
              INSERT INTO memories (id, datapack_id, agent_id, conversation_id, role, text, hash, metadata_json, promotion_action, created_at, updated_at, embedding)
              VALUES (?, ?, ?, ?, 'assistant', ?, ?, ?, '', ?, ?, ?)
            `)
            .run(id, dpId, agentId, convId, text, hash, metadataStr, now, now, toFloatBuffer(emb));
          this.db.prepare('INSERT INTO memories_fts (memory_id, datapack_id, text) VALUES (?, ?, ?)').run(id, dpId, text);
          return finish({
            results: [{ id, memory: text, event: 'ADD', actor_id: agentId, role: 'assistant' }],
          });
        }

        case 'memory_get_all': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const promoted = Boolean(args.promoted);
          if (promoted) {
            const rows = this.db
              .prepare('SELECT id, conversation_id, agent_id, text, metadata_json, created_at, promoted_at FROM promoted_memories WHERE datapack_id = ? ORDER BY promoted_at DESC LIMIT 50')
              .all(dpId) as Record<string, string>[];
            const total = Number((this.db.prepare('SELECT COUNT(*) AS c FROM promoted_memories WHERE datapack_id = ?').get(dpId) as { c: number }).c);
            return finish({
              criteria: { datapack_id: dpId, user_id: 'local_user' },
              promoted_memories: rows.map((r) => ({
                id: r.id,
                conversation_id: r.conversation_id,
                agent_id: r.agent_id,
                data: r.text,
                metadata: JSON.parse(r.metadata_json),
                created_at: r.created_at,
                promoted_to_kb_at: r.promoted_at,
              })),
              total,
              page: 1,
              page_size: 50,
              total_pages: 1,
            });
          }
          const rows = this.db
            .prepare('SELECT id, conversation_id, agent_id, text, metadata_json, created_at FROM memories WHERE datapack_id = ? ORDER BY created_at DESC LIMIT 50')
            .all(dpId) as Record<string, string>[];
          const total = Number((this.db.prepare('SELECT COUNT(*) AS c FROM memories WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          return finish({
            criteria: { datapack_id: dpId, user_id: 'local_user' },
            memories: rows.map((r) => ({
              id: r.id,
              data: r.text,
              agent_id: r.agent_id,
              conversation_id: r.conversation_id,
              user_id: 'local_user',
              metadata: JSON.parse(r.metadata_json),
              created_at: r.created_at,
              is_mine: true,
            })),
            top_k: 50,
            total,
            page: 1,
            page_size: 50,
            total_pages: 1,
          });
        }

        case 'memory_promote': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const ids = Array.isArray(args.memory_ids) ? args.memory_ids.map(String) : [];
          if (ids.length === 0) {
            return finish({ error: 'memory_ids_required', detail: 'Pass at least one memory id' }, { ok: false, errorCode: 'memory_ids_required' });
          }
          const insertedIds: string[] = [];
          const notFoundIds: string[] = [];
          const now = new Date().toISOString();

          for (const id of new Set(ids)) {
            const mem = this.db
              .prepare('SELECT * FROM memories WHERE id = ? AND datapack_id = ?')
              .get(id, dpId) as StoredMemory | undefined;
            if (!mem || mem.promotion_action === 'keep_as_memory') {
              notFoundIds.push(id);
              continue;
            }
            // Official Meko behavior: copy to promoted_memories, index as KB chunk, delete from memories
            this.db
              .prepare(`
                INSERT OR REPLACE INTO promoted_memories
                  (id, datapack_id, agent_id, conversation_id, text, metadata_json, created_at, promoted_at, promoted_by, embedding)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              `)
              .run(mem.id, dpId, mem.agent_id, mem.conversation_id, mem.text, mem.metadata_json, mem.created_at, now, agentId, mem.embedding);

            const kbMeta = JSON.stringify({
              ...JSON.parse(mem.metadata_json || '{}'),
              source: 'memory',
              promoted: true,
              agent_id: mem.agent_id,
              memory_id: mem.id,
            });
            const chunkId = `promoted:${mem.id}`;
            this.db
              .prepare(`
                INSERT OR REPLACE INTO kb_chunks
                  (id, datapack_id, document_id, filename, chunk_index, chunk_text, metadata_json, created_at, embedding)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)
              `)
              .run(chunkId, dpId, mem.conversation_id, `promoted-collective-memory:${mem.id.slice(0, 8)}`, mem.text, kbMeta, now, mem.embedding);
            this.db.prepare('INSERT INTO kb_chunks_fts (chunk_id, datapack_id, chunk_text) VALUES (?, ?, ?)').run(chunkId, dpId, mem.text);

            this.db.prepare('DELETE FROM memories WHERE id = ?').run(mem.id);
            this.db.prepare('DELETE FROM memories_fts WHERE memory_id = ?').run(mem.id);
            insertedIds.push(mem.id);

            // Resolve any open context gaps matching this promoted learning
            const openGaps = this.db
              .prepare("SELECT q_key FROM context_gaps WHERE datapack_id = ? AND state = 'open'")
              .all(dpId) as { q_key: string }[];
            const textLower = mem.text.toLowerCase();
            for (const g of openGaps) {
              const gapWords = g.q_key.split(' ').filter((w) => w.length >= 4);
              const overlap = gapWords.filter((w) => textLower.includes(w)).length;
              if (overlap >= 2) {
                this.db
                  .prepare("UPDATE context_gaps SET state = 'taught', taught_text = ?, last_at = ? WHERE datapack_id = ? AND q_key = ?")
                  .run(mem.text, now, dpId, g.q_key);
              }
            }
          }

          return finish({ inserted_ids: insertedIds, updated_ids: [], not_found_ids: notFoundIds });
        }

        case 'knowledgebase_upload_document': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const filename = String(args.filename ?? 'playbook.md');
          const contentBase64 = String(args.content_base64 ?? args.content_head_base64 ?? '');
          const rawText = args.content_text
            ? String(args.content_text)
            : Buffer.from(contentBase64, 'base64').toString('utf8');
          const contentHash = String(args.content_hash ?? createHash('sha256').update(rawText, 'utf8').digest('hex'));
          const existing = this.db
            .prepare('SELECT id, filename FROM kb_documents WHERE datapack_id = ? AND content_hash = ?')
            .get(dpId, contentHash) as { id: string; filename: string } | undefined;
          if (existing) {
            return finish({
              datapack_id: dpId,
              url: '',
              key: existing.id,
              already_uploaded: true,
              existing_filename: existing.filename,
            });
          }
          const docId = randomUUID();
          const now = new Date().toISOString();
          this.db
            .prepare('INSERT INTO kb_documents (id, datapack_id, filename, content_hash, size_bytes, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
            .run(docId, dpId, filename, contentHash, Buffer.byteLength(rawText, 'utf8'), 'completed', now);

          // Split into clean semantic chunks (~600 chars by paragraph/section)
          const sections = rawText
            .split(/\n{2,}/)
            .map((s) => s.trim())
            .filter((s) => s.length > 20);
          const chunks = sections.length > 0 ? sections : [rawText.trim()];
          const embeddings = await this.embedder.embedBatch(chunks);
          for (let i = 0; i < chunks.length; i++) {
            const chunkId = randomUUID();
            const meta = JSON.stringify({ source: 'knowledge_base', filename, document_id: docId });
            this.db
              .prepare(`
                INSERT INTO kb_chunks (id, datapack_id, document_id, filename, chunk_index, chunk_text, metadata_json, created_at, embedding)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
              `)
              .run(chunkId, dpId, docId, filename, i, chunks[i], meta, now, toFloatBuffer(embeddings[i]));
            this.db.prepare('INSERT INTO kb_chunks_fts (chunk_id, datapack_id, chunk_text) VALUES (?, ?, ?)').run(chunkId, dpId, chunks[i]);
          }
          return finish({
            datapack_id: dpId,
            document_id: docId,
            key: docId,
            chunks_processed: chunks.length,
            already_uploaded: false,
            status: 'completed',
          });
        }

        case 'memory_search': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const query = String(args.query ?? '');
          const limit = Math.max(1, Number(args.limit ?? 10));
          const runId = normalizeConvId(args.run_id);
          const hits = await this.searchMemoriesInternal(dpId, query, limit, 0.2, runId);
          const bands = this.countScoreBands(hits.map((h) => h.score));
          this.recordContextGapIfPoor(dpId, query, agentId, hits, [], 0);
          return finish(
            { results: hits },
            { memoryN: hits.length, scoreHigh: bands.high, scoreMid: bands.mid, scoreLow: bands.low },
          );
        }

        case 'knowledgebase_search': {
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const query = String(args.query ?? '');
          const limit = Math.max(1, Number(args.limit ?? 6));
          const hits = await this.searchKbInternal(dpId, query, limit);
          const bands = this.countScoreBands(hits.map((h) => h.rerank_score));
          return finish(
            { results: hits, count: hits.length },
            { kbN: hits.length, scoreHigh: bands.high, scoreMid: bands.mid, scoreLow: bands.low },
          );
        }

        case 'context_search': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const query = String(args.query ?? '');
          const limit = Math.max(1, Number(args.limit ?? 8));
          const forceSource = String(args.force_source ?? 'auto') || 'auto';
          if (!['auto', 'memory', 'knowledge_base', 'conversation'].includes(forceSource)) {
            return finish({ error: 'invalid_force_source', detail: 'Invalid force_source' }, { ok: false, errorCode: 'invalid_force_source' });
          }

          const wantMem = forceSource === 'auto' || forceSource === 'memory';
          const wantKb = forceSource === 'auto' || forceSource === 'knowledge_base';
          const wantConv = forceSource === 'auto' || forceSource === 'conversation';

          const [memHits, kbHits, convHits] = await Promise.all([
            wantMem ? this.searchMemoriesInternal(dpId, query, limit, forceSource === 'memory' ? 0.2 : 0.12, '') : Promise.resolve(null),
            wantKb ? this.searchKbInternal(dpId, query, limit) : Promise.resolve(null),
            wantConv ? this.searchConversationsInternal(dpId, query, convId, Math.min(limit, 5)) : Promise.resolve(null),
          ]);

          // Official Meko context efficiency formula (src/meko/docs/api.md lines 140-151)
          const totalKbChunks = Number((this.db.prepare('SELECT COUNT(*) AS c FROM kb_chunks WHERE datapack_id = ?').get(dpId) as { c: number }).c);
          const kbN = kbHits?.length ?? 0;
          const memN = memHits?.length ?? 0;
          const convN = convHits?.hits.length ?? 0;
          const tokensSent = kbN * 1000 + memN * 200 + (convN > 0 ? 1000 : 0);
          const baseline = totalKbChunks > 0 ? Math.max(totalKbChunks * 1000, 10000) : 10000;
          const tokensSaved = Math.max(0, baseline - tokensSent);
          const savedPct = baseline > 0 ? Number(((tokensSaved / baseline) * 100).toFixed(1)) : 0;

          const allScores = [
            ...(memHits ?? []).map((m) => m.score),
            ...(kbHits ?? []).map((k) => k.rerank_score),
            ...(convHits?.hits ?? []).map((c) => 1 - c.distance),
          ];
          const bands = this.countScoreBands(allScores);
          this.recordContextGapIfPoor(dpId, query, agentId, memHits ?? [], kbHits ?? [], convN);

          return finish(
            {
              results: {
                knowledge_base: kbHits,
                memory: memHits,
                conversation: convHits,
              },
              token_savings: {
                tokens_sent: tokensSent,
                tokens_saved: tokensSaved,
                baseline,
                saved_pct: savedPct,
              },
            },
            {
              memoryN: memN,
              kbN,
              conversationN: convN,
              scoreHigh: bands.high,
              scoreMid: bands.mid,
              scoreLow: bands.low,
              tokensSent,
              tokensSaved,
              tokensBaseline: baseline,
            },
          );
        }

        case 'artifact_put': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const filename = String(args.filename ?? 'artifact.json');
          const contentType = String(args.content_type ?? 'application/json');
          const contentBase64 = String(args.content_base64 ?? '').trim();
          const buf = Buffer.from(contentBase64, 'base64');
          if (buf.byteLength > 5 * 1024 * 1024) {
            return finish({ error: 'artifact_too_large', detail: 'Max 5 MiB' }, { ok: false, errorCode: 'artifact_too_large' });
          }
          const contentHash = createHash('sha256').update(buf).digest('hex');
          const existing = this.db
            .prepare('SELECT * FROM artifacts WHERE datapack_id = ? AND content_hash = ?')
            .get(dpId, contentHash) as Record<string, unknown> | undefined;
          if (existing) {
            return finish({
              artifact_id: existing.artifact_id,
              content_hash: existing.content_hash,
              filename: existing.filename,
              content_type: existing.content_type,
              size_bytes: existing.size_bytes,
              stored_in: 'db',
              created_at: existing.created_at,
            });
          }
          const artifactId = randomUUID();
          const now = new Date().toISOString();
          this.db
            .prepare(`
              INSERT INTO artifacts (artifact_id, datapack_id, content_hash, filename, content_type, size_bytes, agent_id, content_base64, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            `)
            .run(artifactId, dpId, contentHash, filename, contentType, buf.byteLength, agentId, contentBase64, now);
          return finish({
            artifact_id: artifactId,
            content_hash: contentHash,
            filename,
            content_type: contentType,
            size_bytes: buf.byteLength,
            stored_in: 'db',
            created_at: now,
          });
        }

        case 'artifact_get': {
          if (!convId) {
            return finish({ error: 'conversation_id_required', detail: 'Pass conversation_id' }, { ok: false, errorCode: 'conversation_id_required' });
          }
          const resolved = this.resolveDatapack(args.datapack_id);
          if (!resolved) {
            return finish({ error: 'datapack_access_denied', detail: 'Datapack not found' }, { ok: false, errorCode: 'datapack_access_denied' });
          }
          dpId = resolved;
          const hash = String(args.content_hash ?? '').trim().toLowerCase();
          const row = this.db
            .prepare('SELECT * FROM artifacts WHERE datapack_id = ? AND content_hash = ?')
            .get(dpId, hash) as Record<string, unknown> | undefined;
          if (!row) {
            return finish({ error: 'ARTIFACT_NOT_FOUND', detail: `No artifact ${hash}` }, { ok: false, errorCode: 'ARTIFACT_NOT_FOUND' });
          }
          return finish({
            artifact_id: row.artifact_id,
            content_hash: row.content_hash,
            filename: row.filename,
            content_type: row.content_type,
            size_bytes: row.size_bytes,
            stored_in: 'db',
            created_at: row.created_at,
            content_base64: row.content_base64,
          });
        }

        default:
          return finish({ error: 'unknown_tool', detail: `Unknown tool: ${name}` }, { ok: false, errorCode: 'unknown_tool' });
      }
    } catch (err) {
      return finish(
        { error: 'internal_error', detail: err instanceof Error ? err.message : String(err) },
        { ok: false, errorCode: 'internal_error' },
      );
    }
  }

  private async searchMemoriesInternal(
    datapackId: string,
    query: string,
    limit: number,
    minRawCosine: number,
    runIdFilter: string,
  ) {
    const qEmb = await this.embedder.embed(query);
    const qEntities = extractEntityTokens(query);

    // 1. FTS5 BM25 keyword scores
    const bm25Map = new Map<string, number>();
    const ftsQuery = sanitizeFtsQuery(query);
    if (ftsQuery) {
      try {
        const ftsRows = this.db
          .prepare(`
            SELECT memory_id, -bm25(memories_fts) AS raw_bm25
            FROM memories_fts
            WHERE memories_fts MATCH ?
            LIMIT 200
          `)
          .all(`datapack_id:"${datapackId}" AND text:(${ftsQuery})`) as { memory_id: string; raw_bm25: number }[];
        for (const r of ftsRows) {
          bm25Map.set(r.memory_id, bm25Sigmoid(r.raw_bm25));
        }
      } catch {
        /* ignore syntax edge cases */
      }
    }

    // 2. Vector scan in datapack partition
    const rows = (
      runIdFilter
        ? this.db
            .prepare('SELECT * FROM memories WHERE datapack_id = ? AND conversation_id = ?')
            .all(datapackId, runIdFilter)
        : this.db.prepare('SELECT * FROM memories WHERE datapack_id = ?').all(datapackId)
    ) as unknown as StoredMemory[];

    const scored = [];
    for (const r of rows) {
      const emb = fromFloatBuffer(r.embedding);
      const rawSim = cosineSimilarity(qEmb, emb);
      const bm25Norm = bm25Map.get(r.id) ?? 0;
      const rEntities = extractEntityTokens(r.text);
      let entityMatches = 0;
      for (const tok of qEntities) {
        if (rEntities.has(tok)) entityMatches++;
      }
      const entityBoost = entityMatches > 0 ? Math.min(0.65, 0.35 + entityMatches * 0.15) : 0;

      if (rawSim < minRawCosine && entityMatches === 0) continue;

      const score = mekoHybridScore(rawSim, bm25Norm, entityBoost);
      scored.push({
        id: r.id,
        memory: r.text,
        hash: r.hash,
        score: Number(score.toFixed(4)),
        raw_similarity_score: Number(Math.max(0, rawSim).toFixed(4)),
        created_at: r.created_at,
        updated_at: r.updated_at,
        user_id: 'local_user',
        agent_id: r.agent_id,
        run_id: r.conversation_id,
        role: r.role,
        metadata: JSON.parse(r.metadata_json || '{}'),
      });
    }

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, limit);
  }

  private async searchKbInternal(datapackId: string, query: string, limit: number) {
    const qEmb = await this.embedder.embed(query);
    const qEntities = extractEntityTokens(query);

    const bm25Map = new Map<string, number>();
    const ftsQuery = sanitizeFtsQuery(query);
    if (ftsQuery) {
      try {
        const ftsRows = this.db
          .prepare(`
            SELECT chunk_id, -bm25(kb_chunks_fts) AS raw_bm25
            FROM kb_chunks_fts
            WHERE kb_chunks_fts MATCH ?
            LIMIT 200
          `)
          .all(`datapack_id:"${datapackId}" AND chunk_text:(${ftsQuery})`) as { chunk_id: string; raw_bm25: number }[];
        for (const r of ftsRows) {
          bm25Map.set(r.chunk_id, bm25Sigmoid(r.raw_bm25));
        }
      } catch {
        /* ignore */
      }
    }

    const rows = this.db
      .prepare('SELECT * FROM kb_chunks WHERE datapack_id = ?')
      .all(datapackId) as unknown as StoredKbChunk[];

    const scored = [];
    for (const r of rows) {
      const emb = fromFloatBuffer(r.embedding);
      const rawSim = cosineSimilarity(qEmb, emb);
      const distance = Math.max(0, 1 - rawSim);
      const bm25Norm = bm25Map.get(r.id) ?? 0;
      const rEntities = extractEntityTokens(r.chunk_text);
      let entityMatches = 0;
      for (const tok of qEntities) {
        if (rEntities.has(tok)) entityMatches++;
      }
      const entityBoost = entityMatches > 0 ? Math.min(0.6, 0.3 + entityMatches * 0.15) : 0;

      // Official Meko cutoff: cosine distance <= 0.6 or strong keyword/hybrid match
      if (distance > 0.6 && bm25Norm < 0.35 && entityMatches === 0) continue;

      const rerankScore = mekoHybridScore(rawSim, bm25Norm, entityBoost);
      const matchType = rawSim >= 0.4 && bm25Norm > 0 ? 'hybrid' : bm25Norm > 0 ? 'keyword' : 'vector';
      scored.push({
        id: r.id,
        chunk_text: r.chunk_text,
        document_id: r.document_id,
        metadata_filters: JSON.parse(r.metadata_json || '{}'),
        distance: Number(distance.toFixed(4)),
        match_type: matchType,
        rerank_score: Number(rerankScore.toFixed(4)),
      });
    }

    scored.sort((a, b) => b.rerank_score - a.rerank_score);
    return scored.slice(0, limit).map((item, idx) => ({ ...item, rank: idx + 1 }));
  }

  private async searchConversationsInternal(
    datapackId: string,
    query: string,
    callerConversationId: string,
    limit: number,
  ) {
    const qEmb = await this.embedder.embed(query);
    const rows = this.db
      .prepare(`
        SELECT id, conversation_id, agent_id, input, output, reasoning, created_at, embedding
        FROM messages
        WHERE datapack_id = ? AND conversation_id != ?
        ORDER BY created_at DESC
        LIMIT 300
      `)
      .all(datapackId, callerConversationId) as unknown as {
      id: string;
      conversation_id: string;
      agent_id: string;
      input: string;
      output: string;
      reasoning: string;
      created_at: string;
      embedding: Buffer;
    }[];

    const hits = [];
    for (const r of rows) {
      const emb = fromFloatBuffer(r.embedding);
      const sim = cosineSimilarity(qEmb, emb);
      const distance = Math.max(0, 1 - sim);
      if (distance > 0.58) continue;
      hits.push({
        id: r.id,
        conversation_id: r.conversation_id,
        agent_id: r.agent_id,
        text: `${r.input} => ${r.output} (${r.reasoning})`,
        distance: Number(distance.toFixed(4)),
        score: Number(sim.toFixed(4)),
        created_at: r.created_at,
      });
    }
    hits.sort((a, b) => a.distance - b.distance);
    const topHits = hits.slice(0, limit);
    return { hits: topHits, thread: topHits };
  }

  private countScoreBands(scores: number[]) {
    let high = 0;
    let mid = 0;
    let low = 0;
    for (const s of scores) {
      if (s >= 0.75) high++;
      else if (s >= 0.5) mid++;
      else low++;
    }
    return { high, mid, low };
  }

  computeDatapackMetrics(datapackId: string) {
    const row = this.db
      .prepare(`
        SELECT
          COUNT(*) AS searches,
          COALESCE(SUM(tokens_sent), 0) AS tokens_sent,
          COALESCE(SUM(tokens_saved), 0) AS tokens_saved,
          COALESCE(SUM(tokens_baseline), 0) AS tokens_baseline,
          COALESCE(SUM(score_high), 0) AS high,
          COALESCE(SUM(score_mid), 0) AS mid,
          COALESCE(SUM(score_low), 0) AS low
        FROM call_log
        WHERE datapack_id = ? AND tool = 'context_search' AND tokens_sent > 0
      `)
      .get(datapackId) as Record<string, number>;

    const totalBands = row.high + row.mid + row.low;
    const savedPct = row.tokens_baseline > 0 ? Number(((row.tokens_saved / row.tokens_baseline) * 100).toFixed(1)) : 0;
    const relevantPct = totalBands > 0 ? Number((((row.high + row.mid) / totalBands) * 100).toFixed(1)) : 0;

    return {
      datapack_id: datapackId,
      datapack_name: this.getDatapackName(datapackId),
      searches: row.searches,
      context_efficiency: {
        tokens_sent: row.tokens_sent,
        tokens_saved: row.tokens_saved,
        tokens_baseline: row.tokens_baseline,
        saved_pct: savedPct,
      },
      context_relevance: {
        relevant_pct: relevantPct,
        high: row.high,
        mid: row.mid,
        low: row.low,
      },
    };
  }

  getRecentCallLogs(limit = 120): McpCallLogEntry[] {
    const rows = this.db
      .prepare('SELECT * FROM call_log ORDER BY id DESC LIMIT ?')
      .all(limit) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: Number(r.id),
      at: String(r.at),
      tool: String(r.tool),
      datapackId: String(r.datapack_id),
      datapackName: this.getDatapackName(String(r.datapack_id)),
      agentId: String(r.agent_id),
      conversationId: String(r.conversation_id),
      ok: Boolean(r.ok),
      errorCode: String(r.error_code ?? ''),
      latencyMs: Number(r.latency_ms),
      memoryN: Number(r.memory_n),
      kbN: Number(r.kb_n),
      conversationN: Number(r.conversation_n),
      scoreHigh: Number(r.score_high),
      scoreMid: Number(r.score_mid),
      scoreLow: Number(r.score_low),
      tokensSent: Number(r.tokens_sent),
      tokensSaved: Number(r.tokens_saved),
      tokensBaseline: Number(r.tokens_baseline),
    }));
  }

  getContextGaps(datapackId?: string): ContextGapRecord[] {
    const rows = (
      datapackId
        ? this.db.prepare('SELECT * FROM context_gaps WHERE datapack_id = ? ORDER BY last_at DESC').all(datapackId)
        : this.db.prepare('SELECT * FROM context_gaps ORDER BY last_at DESC').all()
    ) as Record<string, unknown>[];
    return rows.map((r) => ({
      key: String(r.q_key),
      query: String(r.query),
      datapackName: this.getDatapackName(String(r.datapack_id)),
      quality: (String(r.quality) === 'empty' ? 'empty' : 'weak') as 'empty' | 'weak',
      topScore: Number(r.top_score),
      asks: Number(r.asks),
      agents: JSON.parse(String(r.agents_json || '[]')) as string[],
      state: (String(r.state) === 'taught' ? 'taught' : 'open') as 'open' | 'taught',
      taughtText: r.taught_text ? String(r.taught_text) : null,
      firstAt: String(r.first_at),
      lastAt: String(r.last_at),
    }));
  }

  getAggregateCallStats() {
    const totals = this.db
      .prepare(`
        SELECT
          COUNT(*) AS total_calls,
          COALESCE(SUM(tokens_sent), 0) AS tokens_sent,
          COALESCE(SUM(tokens_saved), 0) AS tokens_saved,
          COALESCE(SUM(tokens_baseline), 0) AS tokens_baseline,
          COALESCE(SUM(score_high), 0) AS high,
          COALESCE(SUM(score_mid), 0) AS mid,
          COALESCE(SUM(score_low), 0) AS low
        FROM call_log
      `)
      .get() as Record<string, number>;
    return totals;
  }

  getAllMemoriesAndKbSnapshot() {
    const datapacks = this.db.prepare('SELECT * FROM datapacks ORDER BY created_at ASC').all() as Record<string, string>[];
    const dpSummaries = datapacks
      .filter((d) => d.name !== 'default')
      .map((d) => ({
        id: d.id,
        name: d.name,
        description: d.description,
        memoryCount: Number((this.db.prepare('SELECT COUNT(*) AS c FROM memories WHERE datapack_id = ?').get(d.id) as { c: number }).c),
        learningsCount: Number((this.db.prepare("SELECT COUNT(*) AS c FROM memories WHERE datapack_id = ? AND promotion_action = ''").get(d.id) as { c: number }).c),
        collectiveMemoryCount: Number((this.db.prepare('SELECT COUNT(*) AS c FROM promoted_memories WHERE datapack_id = ?').get(d.id) as { c: number }).c),
        knowledgeChunkCount: Number((this.db.prepare('SELECT COUNT(*) AS c FROM kb_chunks WHERE datapack_id = ?').get(d.id) as { c: number }).c),
        conversationCount: Number((this.db.prepare('SELECT COUNT(*) AS c FROM conversations WHERE datapack_id = ?').get(d.id) as { c: number }).c),
        artifactCount: Number((this.db.prepare('SELECT COUNT(*) AS c FROM artifacts WHERE datapack_id = ?').get(d.id) as { c: number }).c),
      }));

    const mems = this.db
      .prepare('SELECT id, datapack_id, agent_id, text, metadata_json, created_at FROM memories ORDER BY created_at DESC LIMIT 80')
      .all() as Record<string, string>[];
    const promoted = this.db
      .prepare('SELECT id, datapack_id, agent_id, text, metadata_json, promoted_at FROM promoted_memories ORDER BY promoted_at DESC LIMIT 40')
      .all() as Record<string, string>[];
    const kbDocs = this.db
      .prepare(`
        SELECT id, datapack_id, filename, chunk_text, metadata_json, created_at
        FROM kb_chunks
        WHERE id NOT LIKE 'promoted:%'
        ORDER BY created_at ASC
        LIMIT 30
      `)
      .all() as Record<string, string>[];

    const items = [
      ...promoted.map((r) => ({
        id: r.id,
        datapackName: this.getDatapackName(r.datapack_id),
        agentId: r.agent_id,
        text: r.text,
        state: 'collective' as const,
        createdAt: r.promoted_at,
        metadata: JSON.parse(r.metadata_json || '{}') as Record<string, unknown>,
      })),
      ...mems.map((r) => ({
        id: r.id,
        datapackName: this.getDatapackName(r.datapack_id),
        agentId: r.agent_id,
        text: r.text,
        state: 'learning' as const,
        createdAt: r.created_at,
        metadata: JSON.parse(r.metadata_json || '{}') as Record<string, unknown>,
      })),
      ...kbDocs.map((r) => ({
        id: r.id,
        datapackName: this.getDatapackName(r.datapack_id),
        agentId: 'knowledge_base',
        text: `[${r.filename}] ${r.chunk_text}`,
        state: 'kb_playbook' as const,
        createdAt: r.created_at,
        metadata: JSON.parse(r.metadata_json || '{}') as Record<string, unknown>,
      })),
    ];

    return { dpSummaries, items };
  }
}
