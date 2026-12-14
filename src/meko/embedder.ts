import { createHash } from 'node:crypto';
import path from 'node:path';

export interface EmbedderInfo {
  model: string;
  dims: number;
  mode: 'minilm-onnx' | 'deterministic-lexical-384';
}

export interface LocalEmbedder {
  info(): EmbedderInfo;
  embed(text: string): Promise<Float32Array>;
  embedBatch(texts: string[]): Promise<Float32Array[]>;
}

const DEFAULT_DIMS = 384;

function l2Normalize(vec: Float32Array): Float32Array {
  let normSq = 0;
  for (let i = 0; i < vec.length; i++) normSq += vec[i] * vec[i];
  const norm = Math.sqrt(normSq);
  if (norm > 1e-12) {
    for (let i = 0; i < vec.length; i++) vec[i] /= norm;
  }
  return vec;
}

export function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  const n = Math.min(a.length, b.length);
  let dot = 0;
  for (let i = 0; i < n; i++) dot += a[i] * b[i];
  return Math.max(-1, Math.min(1, dot));
}

/**
 * Deterministic 384-dim hashed token + char-trigram + domain-synonym semantic projector.
 * Used ONLY as an explicit fallback if Xenova/all-MiniLM-L6-v2 ONNX cannot load offline.
 */
const SYNONYM_CLUSTERS: Record<string, string[]> = {
  proxy: ['proxy', 'vpn', 'split-asn', 'asn', 'residential', 'tor', 'anonymizer'],
  takeover: ['takeover', 'ato', 'hijack', 'drain', 'compromise', 'fraud', 'attacker'],
  reset: ['reset', 'password', 'mfa', 'webauthn', 'downgrade', 'totp', 'sim', 'phone'],
  probe: ['micro', 'probe', 'voucher', 'gift', 'card', 'test', 'small', 'auth', '1.19', '1.29'],
  transfer: ['wire', 'payout', 'transfer', 'beneficiary', 'drain', 'withdrawal', 'instant'],
  ring: ['ring', 'canvas', 'fingerprint', 'device', 'mule', 'subnet', 'shared', 'cluster'],
  travel: ['travel', 'corporate', 'airline', 'hotel', 'approved', 'benign', 'legitimate'],
  stuffing: ['credential', 'stuffing', 'burst', 'failed', 'brute', 'impossible'],
};

const WORD_TO_CLUSTERS = new Map<string, string[]>();
for (const [cluster, words] of Object.entries(SYNONYM_CLUSTERS)) {
  for (const w of words) {
    const arr = WORD_TO_CLUSTERS.get(w) ?? [];
    arr.push(cluster);
    WORD_TO_CLUSTERS.set(w, arr);
  }
}

export function deterministicLexicalEmbed(text: string): Float32Array {
  const vec = new Float32Array(DEFAULT_DIMS);
  const clean = text.toLowerCase().replace(/[^a-z0-9._:/$-]+/g, ' ').trim();
  const tokens = clean.split(/\s+/).filter((t) => t.length >= 2);
  const addFeature = (feat: string, weight: number) => {
    const h = createHash('sha256').update(feat).digest();
    const idx1 = h.readUInt16BE(0) % DEFAULT_DIMS;
    const idx2 = h.readUInt16BE(2) % DEFAULT_DIMS;
    const sign1 = (h[4] & 1) === 0 ? 1 : -1;
    const sign2 = (h[5] & 1) === 0 ? 1 : -1;
    vec[idx1] += sign1 * weight;
    vec[idx2] += sign2 * weight * 0.7;
  };
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    addFeature(`w:${tok}`, 1.0);
    if (i + 1 < tokens.length) addFeature(`bg:${tok}_${tokens[i + 1]}`, 0.65);
    const clusters = WORD_TO_CLUSTERS.get(tok);
    if (clusters) {
      for (const c of clusters) addFeature(`sem:${c}`, 1.35);
    }
    if (tok.length >= 4) {
      for (let j = 0; j <= Math.min(tok.length - 3, 6); j++) {
        addFeature(`tri:${tok.slice(j, j + 3)}`, 0.25);
      }
    }
  }
  return l2Normalize(vec);
}

/**
 * Official Meko-aligned local embedder: loads Xenova/all-MiniLM-L6-v2 (384D, q8) via
 * @huggingface/transformers (same model as yugabyte/meko context_engine), with caching
 * and transparent fallback if offline/unavailable.
 */
export async function createLocalEmbedder(options?: {
  forceFastFallback?: boolean;
  cacheDir?: string;
}): Promise<LocalEmbedder> {
  const cache = new Map<string, Float32Array>();
  if (options?.forceFastFallback || process.env.TRACERING_FAST_EMBEDDER === '1') {
    const info: EmbedderInfo = {
      model: 'deterministic-lexical-384 (explicit test mode)',
      dims: DEFAULT_DIMS,
      mode: 'deterministic-lexical-384',
    };
    return {
      info: () => info,
      async embed(text: string) {
        const hit = cache.get(text);
        if (hit) return hit;
        const v = deterministicLexicalEmbed(text);
        cache.set(text, v);
        return v;
      },
      async embedBatch(texts: string[]) {
        return texts.map((t) => {
          const hit = cache.get(t);
          if (hit) return hit;
          const v = deterministicLexicalEmbed(t);
          cache.set(t, v);
          return v;
        });
      },
    };
  }

  try {
    const transformers = await import('@huggingface/transformers');
    if (options?.cacheDir) {
      transformers.env.cacheDir = path.resolve(options.cacheDir);
    }
    transformers.env.allowLocalModels = true;
    const extractor = await transformers.pipeline(
      'feature-extraction',
      'Xenova/all-MiniLM-L6-v2',
      { dtype: 'q8' },
    );
    const info: EmbedderInfo = {
      model: 'Xenova/all-MiniLM-L6-v2 (q8, 384d)',
      dims: DEFAULT_DIMS,
      mode: 'minilm-onnx',
    };

    const runEmbed = async (text: string): Promise<Float32Array> => {
      const hit = cache.get(text);
      if (hit) return hit;
      const out = await extractor(text.slice(0, 1500), { pooling: 'mean', normalize: true });
      const data = out.data as Float32Array;
      const vec = new Float32Array(data.length);
      vec.set(data);
      cache.set(text, vec);
      return vec;
    };

    return {
      info: () => info,
      embed: runEmbed,
      async embedBatch(texts: string[]) {
        const res: Float32Array[] = [];
        for (const t of texts) {
          res.push(await runEmbed(t));
        }
        return res;
      },
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`[embedder] Xenova/all-MiniLM-L6-v2 unavailable (${msg}); falling back to deterministic-lexical-384.`);
    const info: EmbedderInfo = {
      model: 'deterministic-lexical-384 (fallback)',
      dims: DEFAULT_DIMS,
      mode: 'deterministic-lexical-384',
    };
    return {
      info: () => info,
      async embed(text: string) {
        const hit = cache.get(text);
        if (hit) return hit;
        const v = deterministicLexicalEmbed(text);
        cache.set(text, v);
        return v;
      },
      async embedBatch(texts: string[]) {
        return texts.map((t) => {
          const hit = cache.get(t);
          if (hit) return hit;
          const v = deterministicLexicalEmbed(t);
          cache.set(t, v);
          return v;
        });
      },
    };
  }
}
