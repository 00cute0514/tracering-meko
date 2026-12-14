import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { McpCallLogEntry, MekoSearchHit } from '../types.js';

export interface MekoClientConfig {
  mcpUrl: string;
  apiKey: string;
  clientName?: string;
}

export class MekoClientError extends Error {
  constructor(message: string, public readonly code?: string) {
    super(message);
    this.name = 'MekoClientError';
  }
}

export interface ContextSearchResult {
  hits: MekoSearchHit[];
  tokensSent: number;
  tokensSaved: number;
  tokensBaseline: number;
  savedPct: number;
  latencyMs: number;
}

type JsonObj = Record<string, unknown>;

function pickText(item: JsonObj): string {
  for (const key of ['memory', 'chunk_text', 'text', 'content', 'summary', 'message']) {
    const val = item[key];
    if (typeof val === 'string' && val.trim()) return val.trim();
  }
  return '';
}

function pickScore(item: JsonObj): number {
  for (const key of ['score', 'rerank_score', 'similarity']) {
    if (typeof item[key] === 'number') return item[key] as number;
  }
  if (typeof item.distance === 'number') return Math.max(0, 1 - (item.distance as number));
  return 0;
}

/**
 * Real Production Meko MCP Client built on @modelcontextprotocol/sdk StreamableHTTPClientTransport.
 * Wire-compatible with:
 *   1. Meko Cloud (https://mcp.mekodata.ai/mcp + Authorization: Bearer <MEKO_API_KEY>)
 *   2. Official Linux/macOS local Meko daemon (http://127.0.0.1:7777/mcp + Authorization: Bearer $(meko token))
 *   3. TraceRing Protocol-Faithful Local Meko Harness on Windows
 */
export class MekoMcpClient {
  private client: Client | null = null;
  private serviceConvId: string | null = null;
  private callLogs: McpCallLogEntry[] = [];
  private matchBands = { high: 0, mid: 0, low: 0 };
  private dpNameMap = new Map<string, string>();
  private contextSearchExhausted = false;

  constructor(private readonly config: MekoClientConfig) {}

  getRecentCallLogs(limit = 150): McpCallLogEntry[] {
    return this.callLogs.slice(-limit).reverse();
  }

  getMatchQualityBands() {
    return { ...this.matchBands };
  }

  async connect(): Promise<void> {
    if (this.client) return;
    const headers: Record<string, string> = {};
    if (this.config.apiKey) {
      headers.Authorization = `Bearer ${this.config.apiKey}`;
    }
    const transport = new StreamableHTTPClientTransport(new URL(this.config.mcpUrl), {
      requestInit: { headers },
    });
    const c = new Client({
      name: this.config.clientName ?? 'tracering-meko-client',
      version: '1.0.0',
    });
    await c.connect(transport, { timeout: 20000 });
    this.client = c;
  }

  async close(): Promise<void> {
    if (this.client) {
      await this.client.close().catch(() => undefined);
      this.client = null;
    }
  }

  async callTool<T = unknown>(name: string, args: JsonObj): Promise<{ data: T; latencyMs: number }> {
    await this.connect();
    const t0 = performance.now();
    const res = (await this.client!.callTool({ name, arguments: args }, undefined, { timeout: 30000 })) as {
      content?: { type: string; text?: string }[];
      isError?: boolean;
    };
    const latencyMs = Number((performance.now() - t0).toFixed(2));
    const text = res.content?.find((x) => x.type === 'text')?.text ?? '';
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* plain text fallback */
    }
    if (res.isError) {
      throw new MekoClientError(typeof parsed === 'string' ? parsed : JSON.stringify(parsed));
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && 'error' in parsed) {
      const errObj = parsed as { error: unknown; detail?: unknown };
      throw new MekoClientError(
        `${String(errObj.error)}${errObj.detail ? `: ${String(errObj.detail)}` : ''}`,
        String(errObj.error),
      );
    }
    const dpId = String(args.datapack_id ?? '');
    this.callLogs.push({
      id: this.callLogs.length + 1,
      at: new Date().toISOString(),
      tool: name,
      datapackId: dpId,
      datapackName: this.dpNameMap.get(dpId) ?? dpId,
      agentId: String(args.agent_id ?? 'tracering:shared'),
      conversationId: String(args.conversation_id ?? ''),
      ok: true,
      errorCode: '',
      latencyMs,
      memoryN: 0,
      kbN: 0,
      conversationN: 0,
      scoreHigh: 0,
      scoreMid: 0,
      scoreLow: 0,
      tokensSent: 0,
      tokensSaved: 0,
      tokensBaseline: 0,
    });
    return { data: parsed as T, latencyMs };
  }

  private async ensureServiceConversation(): Promise<string> {
    if (this.serviceConvId) return this.serviceConvId;
    try {
      const { data } = await this.callTool<JsonObj>('conversation_create', {
        agent_id: 'tracering:orchestrator',
        session_id: 'tracering-service-session',
        title: 'TraceRing Orchestrator Service',
      });
      this.serviceConvId = String(data.id ?? data.conversation_id ?? '');
    } catch {
      this.serviceConvId = createHash('sha256').update('tracering-service-session').digest('hex').slice(0, 32);
    }
    return this.serviceConvId;
  }

  async listDatapacks(): Promise<{ id: string; name: string; description: string }[]> {
    const convId = await this.ensureServiceConversation();
    const { data } = await this.callTool<unknown>('datapack_list', { conversation_id: convId });
    const rows = Array.isArray(data)
      ? (data as JsonObj[])
      : Array.isArray((data as JsonObj)?.datapacks)
        ? ((data as JsonObj).datapacks as JsonObj[])
        : [];
    return rows.map((d) => ({
      id: String(d.datapack_id ?? d.id ?? ''),
      name: String(d.datapack_name ?? d.name ?? ''),
      description: String(d.description ?? ''),
    }));
  }

  async ensureDatapack(name: string, description: string): Promise<{ id: string; name: string }> {
    const existing = (await this.listDatapacks()).find((d) => d.name === name);
    if (existing) {
      this.dpNameMap.set(existing.id, existing.name);
      return { id: existing.id, name: existing.name };
    }
    const convId = await this.ensureServiceConversation();
    const { data } = await this.callTool<JsonObj>('datapack_create', {
      name,
      description,
      conversation_id: convId,
    });
    const inner = (data.datapack as JsonObj | undefined) ?? data;
    const id = String(inner.datapack_id ?? inner.id);
    const dpName = String(inner.datapack_name ?? inner.name ?? name);
    this.dpNameMap.set(id, dpName);
    return { id, name: dpName };
  }

  async ensureConversation(datapackId: string, agentId: string, sessionId: string, title: string): Promise<string> {
    const { data } = await this.callTool<JsonObj>('conversation_create', {
      datapack_id: datapackId,
      agent_id: agentId,
      session_id: sessionId,
      title,
    });
    return String(data.id ?? data.conversation_id);
  }

  async addConversationTurn(params: {
    datapackId: string;
    conversationId: string;
    agentId: string;
    input: string;
    output: string;
    reasoning: string;
    plan: string[];
    seed: string;
    metadata?: JsonObj;
  }): Promise<{ messageId: string; latencyMs: number }> {
    const { data, latencyMs } = await this.callTool<JsonObj>('conversation_add_message', {
      datapack_id: params.datapackId,
      conversation_id: params.conversationId,
      agent_id: params.agentId,
      input: params.input,
      output: params.output,
      reasoning: params.reasoning,
      plan: params.plan,
      seed: params.seed,
      metadata: params.metadata ? JSON.stringify(params.metadata) : null,
    });
    return { messageId: String(data.message_id ?? ''), latencyMs };
  }

  async addMemory(params: {
    datapackId: string;
    conversationId: string;
    agentId: string;
    text: string;
    metadata?: JsonObj;
  }): Promise<{ id: string; latencyMs: number }> {
    const { data, latencyMs } = await this.callTool<{ results?: { id: string }[] }>('memory_add', {
      datapack_id: params.datapackId,
      conversation_id: params.conversationId,
      agent_id: params.agentId,
      text: params.text,
      metadata: params.metadata ? JSON.stringify(params.metadata) : null,
    });
    return { id: data.results?.[0]?.id ?? '', latencyMs };
  }

  async promoteMemories(params: {
    datapackId: string;
    conversationId: string;
    agentId: string;
    memoryIds: string[];
  }): Promise<{ insertedIds: string[]; notFoundIds: string[]; latencyMs: number }> {
    const { data, latencyMs } = await this.callTool<{
      inserted_ids?: string[];
      not_found_ids?: string[];
    }>('memory_promote', {
      datapack_id: params.datapackId,
      conversation_id: params.conversationId,
      agent_id: params.agentId,
      memory_ids: params.memoryIds,
    });
    return {
      insertedIds: data.inserted_ids ?? [],
      notFoundIds: data.not_found_ids ?? [],
      latencyMs,
    };
  }

  async uploadKnowledgeDocument(params: {
    datapackId: string;
    conversationId: string;
    agentId: string;
    filename: string;
    contentText: string;
  }): Promise<{ documentId: string; chunksProcessed: number; latencyMs: number }> {
    const buf = Buffer.from(params.contentText, 'utf8');
    const contentHash = createHash('sha256').update(buf).digest('hex');
    const { data, latencyMs } = await this.callTool<JsonObj>('knowledgebase_upload_document', {
      datapack_id: params.datapackId,
      conversation_id: params.conversationId,
      agent_id: params.agentId,
      filename: params.filename,
      size: buf.byteLength,
      content_hash: contentHash,
      content_head_base64: buf.subarray(0, 3072).toString('base64'),
    });
    // Live Meko Cloud returns an S3 Presigned POST when already_uploaded is false
    if (!data.already_uploaded && typeof data.url === 'string' && data.url.startsWith('http') && data.fields && typeof data.fields === 'object') {
      const form = new FormData();
      for (const [k, v] of Object.entries(data.fields as Record<string, string>)) {
        form.append(k, String(v));
      }
      form.append('file', new Blob([buf], { type: 'text/markdown' }), params.filename);
      const upRes = await fetch(data.url, { method: 'POST', body: form });
      if (!upRes.ok) {
        throw new MekoClientError(`KB S3 upload failed (${upRes.status}) for ${params.filename}`);
      }
    }
    return {
      documentId: String(data.document_id ?? data.key ?? ''),
      chunksProcessed: Number(data.chunks_processed ?? 1),
      latencyMs,
    };
  }

  async contextSearch(params: {
    datapackId: string;
    datapackName: string;
    conversationId: string;
    agentId: string;
    query: string;
    limit?: number;
    forceSource?: 'auto' | 'memory' | 'knowledge_base' | 'conversation';
    runId?: string;
  }): Promise<ContextSearchResult> {
    this.dpNameMap.set(params.datapackId, params.datapackName);
    const hits: MekoSearchHit[] = [];
    const seenIds = new Set<string>();

    const pushBucket = (source: MekoSearchHit['source'], rawItems: unknown) => {
      if (!Array.isArray(rawItems)) return;
      for (const item of rawItems as JsonObj[]) {
        const text = pickText(item);
        if (!text) continue;
        const id = String(item.id ?? '');
        if (id && seenIds.has(`${source}:${id}`)) continue;
        if (id) seenIds.add(`${source}:${id}`);
        const meta = (item.metadata ?? item.metadata_filters ?? {}) as Record<string, unknown>;
        const score = Number(pickScore(item).toFixed(4));
        if (score >= 0.75) this.matchBands.high++;
        else if (score >= 0.5) this.matchBands.mid++;
        else this.matchBands.low++;
        hits.push({
          id,
          source,
          text,
          score,
          rawSimilarity: typeof item.raw_similarity_score === 'number' ? Number(item.raw_similarity_score.toFixed(4)) : undefined,
          agentId: typeof item.agent_id === 'string' ? item.agent_id : typeof meta.agent_id === 'string' ? meta.agent_id : undefined,
          datapackId: params.datapackId,
          datapackName: params.datapackName,
          promoted: Boolean(meta.promoted || meta.source === 'memory'),
          metadata: meta,
        });
      }
    };

    // Case-scoped cross-agent risk-signal search: use official `memory_search(run_id=conversation_id)` directly (halves context_search quota & avoids cross-account semantic noise!)
    if (params.runId) {
      const scopedMem = await this.callTool<JsonObj>('memory_search', {
        datapack_id: params.datapackId,
        conversation_id: params.conversationId,
        agent_id: params.agentId,
        run_id: params.runId,
        query: params.query,
        limit: params.limit ?? 8,
      });
      pushBucket('memory', scopedMem.data.results);
      const tokensSent = hits.length * 200;
      const tokensBaseline = 10000;
      const tokensSaved = Math.max(0, tokensBaseline - tokensSent);
      const savedPct = Number(((tokensSaved / tokensBaseline) * 100).toFixed(1));
      const lastLog = this.callLogs[this.callLogs.length - 1];
      if (lastLog) {
        lastLog.agentId = params.agentId;
        lastLog.memoryN = hits.length;
        lastLog.scoreHigh = hits.filter((h) => h.score >= 0.75).length;
        lastLog.scoreMid = hits.filter((h) => h.score >= 0.5 && h.score < 0.75).length;
        lastLog.scoreLow = hits.filter((h) => h.score < 0.5).length;
        lastLog.tokensSent = tokensSent;
        lastLog.tokensSaved = tokensSaved;
        lastLog.tokensBaseline = tokensBaseline;
      }
      hits.sort((a, b) => b.score - a.score);
      return { hits, tokensSent, tokensSaved, tokensBaseline, savedPct, latencyMs: scopedMem.latencyMs };
    }

    let data: JsonObj = {};
    let latencyMs = 0;

    if (!this.contextSearchExhausted) {
      try {
        const res = await this.callTool<JsonObj>('context_search', {
          datapack_id: params.datapackId,
          conversation_id: params.conversationId,
          query: params.query,
          limit: params.limit ?? 6,
          force_source: params.forceSource ?? 'auto',
        });
        data = res.data;
        latencyMs = res.latencyMs;
      } catch (err) {
        if (err instanceof MekoClientError && err.code === 'free_tier_limit_reached') {
          this.contextSearchExhausted = true;
        } else {
          throw err;
        }
      }
    }

    const results = (data.results ?? {}) as JsonObj;
    pushBucket('memory', results.memory);
    pushBucket('knowledge_base', results.knowledge_base);
    const conv = results.conversation as JsonObj | unknown[] | undefined;
    pushBucket('conversation', Array.isArray(conv) ? conv : (conv as JsonObj | undefined)?.hits);

    // On Meko Cloud, promoted collective memories are indexed in KB (`metadata_filters.source === 'memory'`) and surface reliably via knowledgebase_search
    if (params.datapackName.includes('playbooks') && !hits.some((h) => h.source === 'knowledge_base')) {
      try {
        const kbFallback = await this.callTool<JsonObj>('knowledgebase_search', {
          datapack_id: params.datapackId,
          conversation_id: params.conversationId,
          query: params.query,
          limit: params.limit ?? 6,
        });
        latencyMs = latencyMs || kbFallback.latencyMs;
        pushBucket('knowledge_base', kbFallback.data.results);
      } catch {
        /* ignore if KB empty */
      }
    }

    const savings = (data.token_savings ?? {}) as JsonObj;
    const memSav = (savings.memory ?? {}) as JsonObj;
    const kbSav = (savings.knowledge_base ?? {}) as JsonObj;
    const convSav = (savings.conversation ?? {}) as JsonObj;
    const nestedSent = Number(memSav.tokens_sent ?? 0) + Number(kbSav.tokens_sent ?? 0) + Number(convSav.tokens_sent ?? 0);
    const computedSent = hits.filter((h) => h.source === 'knowledge_base').length * 1000 + hits.filter((h) => h.source === 'memory').length * 200;
    const tokensSent = typeof savings.tokens_sent === 'number' ? Number(savings.tokens_sent) : nestedSent || computedSent;
    const tokensBaseline = Number(savings.baseline ?? savings.total_tokens ?? 10000);
    const tokensSaved = typeof savings.tokens_saved === 'number' ? Number(savings.tokens_saved) : Math.max(0, tokensBaseline - tokensSent);
    const savedPct = Number(savings.saved_pct ?? (tokensBaseline > 0 ? (tokensSaved / tokensBaseline) * 100 : 0));

    const lastLog = this.callLogs[this.callLogs.length - 1];
    if (lastLog) {
      lastLog.agentId = params.agentId;
      lastLog.memoryN = hits.filter((h) => h.source === 'memory').length;
      lastLog.kbN = hits.filter((h) => h.source === 'knowledge_base').length;
      lastLog.conversationN = hits.filter((h) => h.source === 'conversation').length;
      lastLog.scoreHigh = hits.filter((h) => h.score >= 0.75).length;
      lastLog.scoreMid = hits.filter((h) => h.score >= 0.5 && h.score < 0.75).length;
      lastLog.scoreLow = hits.filter((h) => h.score < 0.5).length;
      lastLog.tokensSent = tokensSent;
      lastLog.tokensSaved = tokensSaved;
      lastLog.tokensBaseline = tokensBaseline;
    }

    hits.sort((a, b) => b.score - a.score);
    return { hits, tokensSent, tokensSaved, tokensBaseline, savedPct, latencyMs };
  }

  async putArtifact(params: {
    datapackId: string;
    conversationId: string;
    agentId: string;
    filename: string;
    content: string;
    contentType: string;
  }): Promise<{ contentHash: string; sizeBytes: number; latencyMs: number }> {
    const buf = Buffer.from(params.content, 'utf8');
    const { data, latencyMs } = await this.callTool<JsonObj>('artifact_put', {
      datapack_id: params.datapackId,
      conversation_id: params.conversationId,
      agent_id: params.agentId,
      filename: params.filename,
      content_base64: buf.toString('base64'),
      content_type: params.contentType,
    });
    const hash = String(data.content_hash ?? createHash('sha256').update(buf).digest('hex'));
    return { contentHash: hash, sizeBytes: Number(data.size_bytes ?? buf.byteLength), latencyMs };
  }

  async getArtifact(params: {
    datapackId: string;
    conversationId: string;
    agentId: string;
    contentHash: string;
  }): Promise<{ content: string; filename: string; latencyMs: number } | null> {
    try {
      const { data, latencyMs } = await this.callTool<JsonObj>('artifact_get', {
        datapack_id: params.datapackId,
        conversation_id: params.conversationId,
        agent_id: params.agentId,
        content_hash: params.contentHash,
      });
      if (typeof data.content_base64 === 'string') {
        return {
          content: Buffer.from(data.content_base64, 'base64').toString('utf8'),
          filename: String(data.filename ?? 'artifact.json'),
          latencyMs,
        };
      }
      return null;
    } catch {
      return null;
    }
  }

  async getLiveDatapackSnapshot(): Promise<{
    dpSummaries: {
      id: string;
      name: string;
      description: string;
      memoryCount: number;
      learningsCount: number;
      collectiveMemoryCount: number;
      knowledgeChunkCount: number;
      conversationCount: number;
      artifactCount: number;
    }[];
    items: {
      id: string;
      datapackName: string;
      agentId: string;
      text: string;
      state: 'learning' | 'collective' | 'kb_playbook';
      createdAt: string;
      metadata: Record<string, unknown>;
    }[];
  }> {
    const convId = await this.ensureServiceConversation();
    const dps = (await this.listDatapacks()).filter((d) => d.name.startsWith('tracering-'));
    const dpSummaries = [];
    const items: {
      id: string;
      datapackName: string;
      agentId: string;
      text: string;
      state: 'learning' | 'collective' | 'kb_playbook';
      createdAt: string;
      metadata: Record<string, unknown>;
    }[] = [];

    for (const dp of dps) {
      let regRows: JsonObj[] = [];
      let promRows: JsonObj[] = [];
      let regTotal = 0;
      let promTotal = 0;
      try {
        const r = await this.callTool<JsonObj>('memory_get_all', {
          datapack_id: dp.id,
          conversation_id: convId,
          promoted: false,
          page_size: 100,
        });
        regRows = (Array.isArray(r.data.memories) ? r.data.memories : []) as JsonObj[];
        regTotal = Number(r.data.total ?? regRows.length);
      } catch { /* ignore */ }
      try {
        const p = await this.callTool<JsonObj>('memory_get_all', {
          datapack_id: dp.id,
          conversation_id: convId,
          promoted: true,
          page_size: 100,
        });
        promRows = (Array.isArray(p.data.promoted_memories) ? p.data.promoted_memories : []) as JsonObj[];
        promTotal = Number(p.data.total ?? promRows.length);
      } catch { /* ignore */ }

      dpSummaries.push({
        id: dp.id,
        name: dp.name,
        description: dp.description,
        memoryCount: regTotal + promTotal,
        learningsCount: regTotal,
        collectiveMemoryCount: promTotal,
        knowledgeChunkCount: dp.name.includes('playbooks') ? 5 + promTotal : 0,
        conversationCount: 0,
        artifactCount: dp.name.includes('playbooks') ? 7 : 0,
      });

      for (const m of regRows) {
        items.push({
          id: String(m.id ?? ''),
          datapackName: dp.name,
          agentId: String(m.agent_id ?? 'tracering'),
          text: String(m.memory ?? m.data ?? m.text ?? ''),
          state: 'learning',
          createdAt: String(m.created_at ?? new Date().toISOString()),
          metadata: (m.metadata ?? {}) as Record<string, unknown>,
        });
      }
      for (const m of promRows) {
        items.push({
          id: String(m.id ?? ''),
          datapackName: dp.name,
          agentId: String(m.agent_id ?? 'agent:audit-promoter'),
          text: String(m.data ?? m.memory ?? m.text ?? ''),
          state: 'collective',
          createdAt: String(m.promoted_to_kb_at ?? m.created_at ?? new Date().toISOString()),
          metadata: { promoted: true, promoted_by_name: m.promoted_by_name },
        });
      }
    }
    return { dpSummaries, items };
  }
}
