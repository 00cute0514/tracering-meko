import { describe, expect, it, afterAll, beforeAll } from 'vitest';
import { MekoLocalHarness } from '../src/meko/local-harness.js';
import { MekoMcpClient } from '../src/meko/client.js';

describe('Meko Streamable HTTP MCP Protocol Integration', () => {
  let harness: MekoLocalHarness;
  let client: MekoMcpClient;

  beforeAll(async () => {
    harness = new MekoLocalHarness({
      port: 0,
      dbPath: ':memory:',
      authToken: 'test-bearer-token',
      forceFastFallback: true,
    });
    const started = await harness.start();
    client = new MekoMcpClient({ mcpUrl: started.mcpUrl, apiKey: started.token });
  });

  afterAll(async () => {
    await client.close();
    await harness.stop();
  });

  it('enforces governed separate datapacks, cross-agent memory_add, and memory_promote to KB', async () => {
    const dpSig = await client.ensureDatapack('test-live-signals', 'Raw signals');
    const dpPb = await client.ensureDatapack('test-playbooks', 'Confirmed playbooks');
    expect(dpSig.id).not.toBe(dpPb.id);

    const convA = await client.ensureConversation(dpSig.id, 'agent:login-sentinel', 'sess-a', 'Login Session');
    const convB = await client.ensureConversation(dpSig.id, 'agent:device-reset-correlator', 'sess-b', 'Device Session');
    // Idempotence: same session_id returns identical conversation id
    const convA2 = await client.ensureConversation(dpSig.id, 'agent:login-sentinel', 'sess-a', 'Login Session');
    expect(convA2).toBe(convA);

    // Agent A saves a risk signal; Agent B inherits it via context_search
    const added = await client.addMemory({
      datapackId: dpSig.id,
      conversationId: convA,
      agentId: 'agent:login-sentinel',
      text: '[RISK_SIGNAL] acct-999 split_asn_proxy_login residential_proxy fp-ring-x',
    });
    expect(added.id).toMatch(/^[0-9a-f-]{36}$/i);

    const searchRes = await client.contextSearch({
      datapackId: dpSig.id,
      datapackName: dpSig.name,
      conversationId: convB,
      agentId: 'agent:device-reset-correlator',
      query: 'acct-999 split_asn_proxy_login fp-ring-x',
    });
    expect(searchRes.hits.length).toBeGreaterThan(0);
    expect(searchRes.hits[0].text).toContain('acct-999');
    expect(searchRes.tokensBaseline).toBeGreaterThanOrEqual(10000);

    // Promote a verified learning in dpPb -> moves to collective memory + KB chunks
    const auditConv = await client.ensureConversation(dpPb.id, 'agent:audit-promoter', 'sess-audit', 'Audit');
    const learning = await client.addMemory({
      datapackId: dpPb.id,
      conversationId: auditConv,
      agentId: 'agent:audit-promoter',
      text: 'CONFIRMED TACTIC: Split-ASN residential proxy + $1.19 digital voucher probe precedes $4800 drain.',
    });
    const promoted = await client.promoteMemories({
      datapackId: dpPb.id,
      conversationId: auditConv,
      agentId: 'agent:audit-promoter',
      memoryIds: [learning.id],
    });
    expect(promoted.insertedIds).toContain(learning.id);

    // Fresh Agent C session searches dpPb and retrieves promoted learning from Knowledge Base bucket
    const convC = await client.ensureConversation(dpPb.id, 'agent:tx-guardian', 'sess-c', 'Tx Session');
    const kbHit = await client.contextSearch({
      datapackId: dpPb.id,
      datapackName: dpPb.name,
      conversationId: convC,
      agentId: 'agent:tx-guardian',
      query: 'Split-ASN residential proxy digital voucher probe',
    });
    expect(kbHit.hits.some((h) => h.promoted && h.source === 'knowledge_base')).toBe(true);
  });

  it('stores and round-trip verifies SHA-256 content-addressed SAR artifacts via artifact_put/get', async () => {
    const dp = await client.ensureDatapack('test-artifacts', 'Artifacts test');
    const conv = await client.ensureConversation(dp.id, 'agent:audit-promoter', 'sess-art', 'Artifact Conv');
    const payload = JSON.stringify({ traceId: 'ATO-TEST-1', action: 'BLOCK', stepsEarly: 2 });

    const put = await client.putArtifact({
      datapackId: dp.id,
      conversationId: conv,
      agentId: 'agent:audit-promoter',
      filename: 'sar-test.json',
      content: payload,
      contentType: 'application/json',
    });
    expect(put.contentHash).toMatch(/^[0-9a-f]{64}$/);

    const got = await client.getArtifact({
      datapackId: dp.id,
      conversationId: conv,
      agentId: 'agent:audit-promoter',
      contentHash: put.contentHash,
    });
    expect(got).not.toBeNull();
    expect(got!.content).toBe(payload);
  });

  it('records conversation turns with reasoning and plan and rejects agent_id mismatch', async () => {
    const dp = await client.ensureDatapack('test-convs', 'Convs test');
    const conv = await client.ensureConversation(dp.id, 'agent:login-sentinel', 'sess-conv-1', 'Session 1');
    const turn = await client.addConversationTurn({
      datapackId: dp.id,
      conversationId: conv,
      agentId: 'agent:login-sentinel',
      input: 'Check credential stuffing burst',
      output: 'STEP_UP',
      reasoning: 'Isolated login burst recorded to shared memory.',
      plan: ['Search Meko', 'Persist signal'],
      seed: 'evt-test-1',
    });
    expect(turn.messageId.length).toBe(32);

    await expect(
      client.addConversationTurn({
        datapackId: dp.id,
        conversationId: conv,
        agentId: 'agent:tx-guardian',
        input: 'Cross-agent hijack test',
        output: 'FAIL',
        reasoning: 'Should fail',
        plan: [],
        seed: 'evt-test-2',
      }),
    ).rejects.toThrow(/agent_id_mismatch/);
  });
});
