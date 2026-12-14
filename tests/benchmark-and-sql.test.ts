import { describe, expect, it } from 'vitest';
import path from 'node:path';
import os from 'node:os';
import { generateSyntheticDataset } from '../src/data/synthetic-stream.js';
import { RelationalEntityGraph } from '../src/db/relational-graph.js';
import { runFullBenchmark } from '../src/benchmark/run-benchmark.js';

describe('Synthetic Dataset, SQL Entity Graph & 3-Way Meko Benchmark', () => {
  it('generates a deterministic 1,800-event synthetic stream with 24 ATO chains and 180 hard decoys', () => {
    const ds1 = generateSyntheticDataset(20261214);
    const ds2 = generateSyntheticDataset(20261214);
    expect(ds1.events.length).toBe(1800);
    expect(ds1.stats.totalAttacks).toBe(24);
    expect(ds1.stats.wave1Attacks).toBe(12);
    expect(ds1.stats.wave2Attacks).toBe(12);
    expect(ds1.stats.hardBenignDecoys).toBe(180);
    expect(ds1.events[42]).toEqual(ds2.events[42]);
    // Verify synthetic IP hygiene (no real public routable IPs outside RFC-5737 / RFC-1918 / RFC-2544)
    for (const e of ds1.events) {
      expect(e.ipAddress).toMatch(/^(10\.|192\.0\.2\.|198\.18\.|198\.19\.|198\.51\.100\.|203\.0\.113\.)/);
    }
  });

  it('blends SQL relational fraud-ring correlation across distinct accounts', () => {
    const ds = generateSyntheticDataset(20261214);
    const graph = new RelationalEntityGraph(':memory:');
    graph.seedAccounts(ds.accounts);

    const w1Ring = ds.events.find((e) => e.groundTruth.attackId === 'ATO-W1-04' && e.groundTruth.attackStepIndex === 1)!;
    const w2Ring = ds.events.find((e) => e.groundTruth.attackId === 'ATO-W2-02' && e.groundTruth.attackStepIndex === 1)!;
    expect(w1Ring.accountId).not.toBe(w2Ring.accountId);

    // Before flagging Wave 1, no ring link exists
    expect(graph.correlateEvent(w2Ring).some((h) => h.type === 'shared_device_ring')).toBe(false);

    // After flagging Wave 1 ring device, Wave 2 immediately correlates in SQL
    graph.recordObservation(w1Ring, true, 'Confirmed fraud ring');
    const hits = graph.correlateEvent(w2Ring);
    expect(hits.some((h) => h.type === 'shared_device_ring' && h.linkedAccounts.includes(w1Ring.accountId))).toBe(true);
    graph.close();
  });

  it('proves Meko Shared Memory outperforms Siloed & Stuffing baselines with Wave 1->Wave 2 acceleration', async () => {
    const tmpOut = path.join(os.tmpdir(), `tracering-test-bench-${Date.now()}.json`);
    const report = await runFullBenchmark({
      mode: 'local-harness',
      seed: 20261214,
      outputPath: tmpOut,
      forceFastFallback: true,
    });

    const si = report.modes.baseline_siloed;
    const st = report.modes.baseline_full_context;
    const mk = report.modes.meko_shared_memory;

    // 1. Pre-takeover catch rate superiority
    expect(mk.attacksCaughtBeforeTakeover).toBe(24);
    expect(mk.preTakeoverCatchRatePct).toBeGreaterThan(si.preTakeoverCatchRatePct);
    expect(mk.preTakeoverCatchRatePct).toBeGreaterThan(st.preTakeoverCatchRatePct);

    // 2. Zero false positives on 180 hard benign decoys
    expect(mk.falsePositivesTotal).toBe(0);
    expect(st.falsePositivesTotal).toBeGreaterThan(0);

    // 3. Wave 1 -> Wave 2 cross-session learning acceleration via memory_promote
    expect(mk.memoriesPromoted).toBeGreaterThanOrEqual(2);
    expect(mk.wave2.meanStepsEarly).toBeGreaterThan(mk.wave1.meanStepsEarly);

    // 4. Token efficiency vs Naive Full-Context Stuffing (>90% reduction)
    expect(mk.tokenReductionVsStuffingPct).toBeGreaterThan(90);

    // 5. All SAR artifacts cryptographically verified round-trip via artifact_get
    expect(report.artifacts.length).toBeGreaterThanOrEqual(5);
    expect(report.artifacts.every((a) => a.verifiedRoundTrip)).toBe(true);
  }, 60000);
});
