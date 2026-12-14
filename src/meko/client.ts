import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { MekoSearchHit } from '../types.js';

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

  constructor(private readonly config: MekoClientConfig) {}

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
    if (existing) return { id: existing.id, name: existing.name };
    const convId = await this.ensureServiceConversation();
    const { data } = await this.callTool<JsonObj>('datapack_create', {
      name,
      description,
      conversation_id: convId,
    });
    const inner = (data.datapack as JsonObj | undefined) ?? data;
    return {
      id: String(inner.datapack_id ?? inner.id),
      name: String(inner.datapack_name ?? inner.name ?? name),
    };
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
      content_base64: buf.toString('base64'),
      content_text: params.contentText,
    });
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
  }): Promise<ContextSearchResult> {
    const { data, latencyMs } = await this.callTool<JsonObj>('context_search', {
      datapack_id: params.datapackId,
      conversation_id: params.conversationId,
      agent_id: params.agentId,
      query: params.query,
      limit: params.limit ?? 6,
      force_source: params.forceSource ?? 'auto',
    });

    const results = (data.results ?? {}) as JsonObj;
    const hits: MekoSearchHit[] = [];

    const pushBucket = (source: MekoSearchHit['source'], rawItems: unknown) => {
      if (!Array.isArray(rawItems)) return;
      for (const item of rawItems as JsonObj[]) {
        const text = pickText(item);
        if (!text) continue;
        const meta = (item.metadata ?? item.metadata_filters ?? {}) as Record<string, unknown>;
        hits.push({
          id: String(item.id ?? ''),
          source,
          text,
          score: Number(pickScore(item).toFixed(4)),
          rawSimilarity: typeof item.raw_similarity_score === 'number' ? Number(item.raw_similarity_score.toFixed(4)) : undefined,
          agentId: typeof item.agent_id === 'string' ? item.agent_id : typeof meta.agent_id === 'string' ? meta.agent_id : undefined,
          datapackId: params.datapackId,
          datapackName: params.datapackName,
          promoted: Boolean(meta.promoted || meta.source === 'memory'),
          metadata: meta,
        });
      }
    };

    pushBucket('memory', results.memory);
    pushBucket('knowledge_base', results.knowledge_base);
    const conv = results.conversation as JsonObj | unknown[] | undefined;
    pushBucket('conversation', Array.isArray(conv) ? conv : (conv as JsonObj | undefined)?.hits);

    const savings = (data.token_savings ?? {}) as JsonObj;
    const tokensSent = Number(savings.tokens_sent ?? 0);
    const tokensSaved = Number(savings.tokens_saved ?? 0);
    const tokensBaseline = Number(savings.baseline ?? 10000);
    const savedPct = Number(savings.saved_pct ?? (tokensBaseline > 0 ? (tokensSaved / tokensBaseline) * 100 : 0));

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
}
