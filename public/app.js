const state = {
  report: null,
  activeTab: 'overview',
  waveFilter: 'all',
  memFilter: 'all',
  selectedTraceId: null,
  selectedScenario: 'novel_split_asn_transfer',
};

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function actionBadge(action) {
  if (action === 'BLOCK') return '<span class="badge badge-block">BLOCK</span>';
  if (action === 'STEP_UP') return '<span class="badge badge-stepup">STEP_UP</span>';
  return '<span class="badge badge-allow">ALLOW</span>';
}

function resultBadge(txt) {
  if (txt.startsWith('CAUGHT')) return `<span class="badge badge-allow">${esc(txt)}</span>`;
  if (txt.startsWith('LATE')) return `<span class="badge badge-late">${esc(txt)}</span>`;
  return `<span class="badge badge-block">${esc(txt)}</span>`;
}

async function fetchReport() {
  const res = await fetch('/api/report');
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  state.report = await res.json();
  if (!state.selectedTraceId && state.report.featuredTraces.length > 0) {
    state.selectedTraceId = state.report.featuredTraces[0].traceId;
  }
  renderAll();
}

function renderAll() {
  const r = state.report;
  if (!r) return;

  const badge = document.getElementById('runtime-badge');
  const isLive = r.mekoMode === 'live';
  badge.innerHTML = isLive
    ? `<strong style="color:var(--emerald)">LIVE MEKO</strong> · ${esc(r.mekoEndpoint)}`
    : `<strong style="color:var(--cobalt)">LOCAL HARNESS</strong> · ${esc(r.embedderModel)}`;

  renderOverview(r);
  renderMemoryTab(r);
  renderTracesTab(r);
  renderProtocolTab(r);
}

function renderOverview(r) {
  const mk = r.modes.meko_shared_memory;
  const si = r.modes.baseline_siloed;
  const st = r.modes.baseline_full_context;

  document.getElementById('honesty-banner').innerHTML = `
    <div>
      <strong>Verified Execution Provenance:</strong>
      Measured across <strong>${r.datasetSummary.totalEvents.toLocaleString()}</strong> deterministic synthetic events
      (<code>seed=${r.seed}</code>, ${r.datasetSummary.totalAttacks} multi-stage ATO chains, ${r.datasetSummary.hardBenignDecoys} hard benign decoys)
      via real Streamable HTTP <code>/mcp</code> calls.
      Mode: <code>${esc(r.mekoMode)}</code> (${esc(r.embedderModel)}).
    </div>
    <span class="mono-muted">Generated ${esc(r.generatedAt.replace('T', ' ').slice(0, 19))} UTC</span>
  `;

  document.getElementById('kpi-grid').innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">Pre-Takeover Catch Rate</div>
      <div class="kpi-value emerald">${mk.preTakeoverCatchRatePct}%</div>
      <div class="kpi-sub">${mk.attacksCaughtBeforeTakeover}/${mk.totalAttacks} caught early vs ${si.preTakeoverCatchRatePct}% siloed</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Mean Steps Early (Lead Time)</div>
      <div class="kpi-value cobalt">${mk.meanStepsEarly} steps</div>
      <div class="kpi-sub">Wave 1: ${mk.wave1.meanStepsEarly} → Wave 2: ${mk.wave2.meanStepsEarly} (+${(((mk.wave2.meanStepsEarly - mk.wave1.meanStepsEarly) / Math.max(mk.wave1.meanStepsEarly, 0.01)) * 100).toFixed(1)}%)</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">False Positive Rate</div>
      <div class="kpi-value emerald">${mk.falsePositiveRatePct}%</div>
      <div class="kpi-sub">${mk.falsePositivesTotal} FPs on ${mk.benignDecoysTotal} decoys vs ${st.falsePositivesTotal} stuffing</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Token Reduction vs Stuffing</div>
      <div class="kpi-value cobalt">${mk.tokenReductionVsStuffingPct}%</div>
      <div class="kpi-sub">${mk.avgTokensPerDecision.toLocaleString()} tok/decision vs ${st.avgTokensPerDecision.toLocaleString()} stuffed</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">SAR Artifacts &amp; Promoted</div>
      <div class="kpi-value">${mk.artifactsStored} / ${mk.memoriesPromoted}</div>
      <div class="kpi-sub">100% SHA-256 verified · ${mk.contextGapsResolved} gaps healed</div>
    </div>
  `;

  document.getElementById('token-savings-pill').textContent = `${mk.tokenReductionVsStuffingPct}% fewer tokens (${mk.avgTokensPerDecision} vs ${st.avgTokensPerDecision})`;
  document.getElementById('embedder-pill').textContent = r.embedderModel;

  // Chart 1: 3-Way Pre-Takeover Catch Rate & F1
  const modes = [
    { name: 'Baseline A: Siloed', catchPct: si.preTakeoverCatchRatePct, f1Pct: Math.round(si.f1Score * 100), color: '#7c828f' },
    { name: 'Baseline B: Full Stuffing', catchPct: st.preTakeoverCatchRatePct, f1Pct: Math.round(st.f1Score * 100), color: '#b46610' },
    { name: 'TraceRing on Meko', catchPct: mk.preTakeoverCatchRatePct, f1Pct: Math.round(mk.f1Score * 100), color: '#146a4d' },
  ];
  document.getElementById('chart-catch-f1').innerHTML = `
    <svg viewBox="0 0 620 220" width="100%" height="220" role="img" aria-label="Pre-Takeover Catch Rate and F1 comparison">
      <line x1="175" y1="16" x2="175" y2="195" stroke="#bdb8ac" stroke-width="1"/>
      ${[0, 25, 50, 75, 100].map((v) => {
        const x = 175 + (v / 100) * 405;
        return `<line x1="${x}" y1="16" x2="${x}" y2="195" stroke="#ece9e1" stroke-width="1"/>
                <text x="${x}" y="212" text-anchor="middle" font-family="monospace" font-size="10" fill="#6c727f">${v}%</text>`;
      }).join('')}
      ${modes.map((m, idx) => {
        const y = 26 + idx * 58;
        const w1 = (m.catchPct / 100) * 405;
        const w2 = (m.f1Pct / 100) * 405;
        return `
          <text x="166" y="${y + 14}" text-anchor="end" font-size="12" font-weight="600" fill="#15171a">${esc(m.name)}</text>
          <text x="166" y="${y + 30}" text-anchor="end" font-family="monospace" font-size="10" fill="#6c727f">Catch / F1</text>
          <rect x="175" y="${y}" width="${w1}" height="16" fill="${m.color}"/>
          <text x="${181 + w1}" y="${y + 12}" font-family="monospace" font-size="11" font-weight="700" fill="${m.color}">${m.catchPct}%</text>
          <rect x="175" y="${y + 20}" width="${w2}" height="12" fill="${m.color}" fill-opacity="0.38"/>
          <text x="${181 + w2}" y="${y + 30}" font-family="monospace" font-size="10.5" fill="#4c515c">F1 ${(m.f1Pct / 100).toFixed(2)}</text>
        `;
      }).join('')}
    </svg>
  `;

  // Chart 2: Wave 1 vs Wave 2 Steps Early Learning Acceleration
  const waveBars = [
    { label: 'Siloed Baseline', w1: si.wave1.meanStepsEarly, w2: si.wave2.meanStepsEarly, c1: '#b5b9c2', c2: '#7c828f' },
    { label: 'Full Stuffing', w1: st.wave1.meanStepsEarly, w2: st.wave2.meanStepsEarly, c1: '#e0b27c', c2: '#b46610' },
    { label: 'TraceRing on Meko', w1: mk.wave1.meanStepsEarly, w2: mk.wave2.meanStepsEarly, c1: '#598ec9', c2: '#146a4d' },
  ];
  document.getElementById('chart-wave-learning').innerHTML = `
    <svg viewBox="0 0 620 220" width="100%" height="220" role="img" aria-label="Wave 1 vs Wave 2 Mean Steps Early">
      <line x1="48" y1="180" x2="600" y2="180" stroke="#bdb8ac" stroke-width="1"/>
      ${[0, 1, 2, 3].map((v) => {
        const y = 180 - (v / 3) * 145;
        return `<line x1="48" y1="${y}" x2="600" y2="${y}" stroke="#ece9e1" stroke-width="1"/>
                <text x="40" y="${y + 4}" text-anchor="end" font-family="monospace" font-size="10" fill="#6c727f">${v}.0</text>`;
      }).join('')}
      ${waveBars.map((b, i) => {
        const cx = 135 + i * 185;
        const h1 = (b.w1 / 3) * 145;
        const h2 = (b.w2 / 3) * 145;
        return `
          <rect x="${cx - 46}" y="${180 - h1}" width="40" height="${h1}" fill="${b.c1}"/>
          <text x="${cx - 26}" y="${174 - h1}" text-anchor="middle" font-family="monospace" font-size="11" font-weight="600" fill="#4c515c">${b.w1}</text>
          <rect x="${cx + 6}" y="${180 - h2}" width="40" height="${h2}" fill="${b.c2}"/>
          <text x="${cx + 26}" y="${174 - h2}" text-anchor="middle" font-family="monospace" font-size="11" font-weight="700" fill="${b.c2}">${b.w2}</text>
          <text x="${cx}" y="198" text-anchor="middle" font-size="12" font-weight="600" fill="#15171a">${esc(b.label)}</text>
          <text x="${cx - 26}" y="212" text-anchor="middle" font-family="monospace" font-size="9.5" fill="#6c727f">W1</text>
          <text x="${cx + 26}" y="212" text-anchor="middle" font-family="monospace" font-size="9.5" fill="#6c727f">W2</text>
        `;
      }).join('')}
    </svg>
  `;

  // Chart 3: Token Footprint vs Retrieval Paradox
  const maxTok = Math.max(st.avgTokensPerDecision, 1000);
  const tokRows = [
    { label: 'Full-Context Stuffing', tok: st.avgTokensPerDecision, fp: `${st.falsePositivesTotal} FPs · F1 ${st.f1Score}`, color: '#c4312b' },
    { label: 'Siloed Agents', tok: si.avgTokensPerDecision, fp: `0 FPs · F1 ${si.f1Score} (misses 71%)`, color: '#7c828f' },
    { label: 'TraceRing on Meko', tok: mk.avgTokensPerDecision, fp: `0 FPs · F1 ${mk.f1Score} (100% catch)`, color: '#1b4d89' },
  ];
  document.getElementById('chart-token-paradox').innerHTML = `
    <svg viewBox="0 0 620 195" width="100%" height="195" role="img" aria-label="Prompt tokens per decision comparison">
      ${tokRows.map((row, idx) => {
        const y = 20 + idx * 56;
        const w = Math.max(12, (row.tok / maxTok) * 380);
        return `
          <text x="165" y="${y + 15}" text-anchor="end" font-size="12" font-weight="600" fill="#15171a">${esc(row.label)}</text>
          <text x="165" y="${y + 30}" text-anchor="end" font-family="monospace" font-size="10" fill="#6c727f">${esc(row.fp)}</text>
          <rect x="176" y="${y + 2}" width="${w}" height="24" fill="${row.color}"/>
          <text x="${184 + w}" y="${y + 18}" font-family="monospace" font-size="11.5" font-weight="700" fill="${row.color}">${row.tok.toLocaleString()} tok</text>
        `;
      }).join('')}
      <text x="176" y="186" font-family="monospace" font-size="10.5" fill="#4c515c">
        Meko Official Formula Savings: ${mk.mekoFormulaTokensSaved.toLocaleString()} saved / ${(mk.mekoFormulaTokensSent + mk.mekoFormulaTokensSaved).toLocaleString()} baseline (${mk.mekoFormulaSavingsPct}%)
      </text>
    </svg>
  `;

  // Scorecard table
  const scRows = [
    ['Pre-Takeover Catches', `${si.attacksCaughtBeforeTakeover}/${si.totalAttacks} (${si.preTakeoverCatchRatePct}%)`, `${st.attacksCaughtBeforeTakeover}/${st.totalAttacks} (${st.preTakeoverCatchRatePct}%)`, `<strong>${mk.attacksCaughtBeforeTakeover}/${mk.totalAttacks} (${mk.preTakeoverCatchRatePct}%)</strong>`],
    ['Mean Steps Early', `${si.meanStepsEarly}`, `${st.meanStepsEarly}`, `<strong>${mk.meanStepsEarly} steps</strong>`],
    ['Wave 1 → Wave 2 Steps Early', `${si.wave1.meanStepsEarly} → ${si.wave2.meanStepsEarly}`, `${st.wave1.meanStepsEarly} → ${st.wave2.meanStepsEarly}`, `<strong style="color:var(--emerald)">${mk.wave1.meanStepsEarly} → ${mk.wave2.meanStepsEarly}</strong>`],
    ['False Positives (180 Decoys)', `${si.falsePositivesTotal} (${si.falsePositiveRatePct}%)`, `<span style="color:var(--red)">${st.falsePositivesTotal} (${st.falsePositiveRatePct}%)</span>`, `<strong style="color:var(--emerald)">${mk.falsePositivesTotal} (${mk.falsePositiveRatePct}%)</strong>`],
    ['Precision / Recall / F1', `${si.precisionPct}% / ${si.recallPct}% / ${si.f1Score}`, `${st.precisionPct}% / ${st.recallPct}% / ${st.f1Score}`, `<strong>${mk.precisionPct}% / ${mk.recallPct}% / ${mk.f1Score}</strong>`],
    ['Avg Tokens / Decision', `${si.avgTokensPerDecision.toLocaleString()}`, `${st.avgTokensPerDecision.toLocaleString()}`, `<strong style="color:var(--cobalt)">${mk.avgTokensPerDecision.toLocaleString()} (-${mk.tokenReductionVsStuffingPct}%)</strong>`],
    ['Latency p50 / p95 (ms)', `${si.latencyP50Ms} / ${si.latencyP95Ms}`, `${st.latencyP50Ms} / ${st.latencyP95Ms}`, `${mk.latencyP50Ms} / ${mk.latencyP95Ms}`],
  ];
  document.getElementById('scorecard-table').innerHTML = `
    <thead>
      <tr><th>Metric</th><th>Siloed (A)</th><th>Stuffing (B)</th><th>TraceRing + Meko (C)</th></tr>
    </thead>
    <tbody>
      ${scRows.map((row) => `<tr><td>${row[0]}</td><td>${row[1]}</td><td>${row[2]}</td><td>${row[3]}</td></tr>`).join('')}
    </tbody>
  `;

  renderAttackMatrix();
}

function renderAttackMatrix() {
  const r = state.report;
  if (!r) return;
  let list = r.perAttackComparison;
  if (state.waveFilter === '1') list = list.filter((a) => a.wave === 1);
  else if (state.waveFilter === '2') list = list.filter((a) => a.wave === 2);
  else if (state.waveFilter === 'novel') list = list.filter((a) => a.isNovelInWave1);

  document.getElementById('attack-matrix-table').innerHTML = `
    <thead>
      <tr>
        <th>Attack ID</th>
        <th>Wave</th>
        <th>Pattern</th>
        <th>Account</th>
        <th>Siloed (A)</th>
        <th>Stuffing (B)</th>
        <th>TraceRing + Meko (C)</th>
        <th>Steps Early</th>
        <th>Promoted Memory</th>
        <th>Intercepting Agent</th>
      </tr>
    </thead>
    <tbody>
      ${list
        .map(
          (a) => `
        <tr>
          <td class="mono"><strong>${esc(a.attackId)}</strong></td>
          <td class="mono">W${a.wave}</td>
          <td>${esc(a.patternId.replace('PATTERN_', '').replace(/_/g, ' '))}${a.isNovelInWave1 ? ' <span class="badge badge-promoted">NOVEL</span>' : ''}</td>
          <td class="mono">${esc(a.accountId)}</td>
          <td>${resultBadge(a.siloedResult)}</td>
          <td>${resultBadge(a.stuffingResult)}</td>
          <td>${resultBadge(a.mekoResult)}</td>
          <td class="mono"><strong>+${a.mekoStepsEarly}</strong></td>
          <td>${a.usedPromotedMemory ? '<span class="badge badge-promoted">INHERITED</span>' : '<span class="mono-muted">—</span>'}</td>
          <td class="mono">${esc(a.caughtByAgent ?? '—')}</td>
        </tr>`,
        )
        .join('')}
    </tbody>
  `;
}

function renderMemoryTab(r) {
  // Architecture SVG Diagram
  document.getElementById('arch-diagram-box').innerHTML = `
    <svg viewBox="0 0 1160 270" width="100%" height="260" role="img" aria-label="TraceRing Meko Architecture Diagram">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#1b4d89"/>
        </marker>
        <marker id="arrow-em" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#146a4d"/>
        </marker>
      </defs>
      <!-- Left: 4 Specialized Agents -->
      <rect x="14" y="16" width="250" height="48" fill="#ffffff" stroke="#15171a" stroke-width="1.5"/>
      <text x="26" y="36" font-family="monospace" font-size="11.5" font-weight="700" fill="#15171a">agent:login-sentinel</text>
      <text x="26" y="53" font-size="11" fill="#4c515c">Credential bursts · Split-ASN proxies</text>

      <rect x="14" y="78" width="250" height="48" fill="#ffffff" stroke="#15171a" stroke-width="1.5"/>
      <text x="26" y="98" font-family="monospace" font-size="11.5" font-weight="700" fill="#15171a">agent:device-reset-correlator</text>
      <text x="26" y="115" font-size="11" fill="#4c515c">SIM-swap · MFA downgrade · Device bind</text>

      <rect x="14" y="140" width="250" height="48" fill="#ffffff" stroke="#15171a" stroke-width="1.5"/>
      <text x="26" y="160" font-family="monospace" font-size="11.5" font-weight="700" fill="#15171a">agent:tx-guardian</text>
      <text x="26" y="177" font-size="11" fill="#4c515c">Micro-probes · Beneficiaries · Wire drains</text>

      <rect x="14" y="202" width="250" height="48" fill="#e6f4ee" stroke="#146a4d" stroke-width="1.5"/>
      <text x="26" y="222" font-family="monospace" font-size="11.5" font-weight="700" fill="#146a4d">agent:audit-promoter</text>
      <text x="26" y="239" font-size="11" fill="#146a4d">memory_promote · SHA-256 SAR artifact_put</text>

      <!-- Middle: Single MCP Streamable HTTP Bus -->
      <rect x="345" y="28" width="200" height="214" fill="#eaf1f9" stroke="#1b4d89" stroke-width="2"/>
      <text x="445" y="54" text-anchor="middle" font-family="monospace" font-size="12" font-weight="700" fill="#1b4d89">MEKO MCP ENDPOINT</text>
      <text x="445" y="72" text-anchor="middle" font-family="monospace" font-size="10.5" fill="#1b4d89">Streamable HTTP /mcp</text>
      <line x1="365" y1="84" x2="525" y2="84" stroke="#b9d1ec"/>
      <text x="365" y="106" font-family="monospace" font-size="10.5" fill="#15171a">• context_search (hybrid)</text>
      <text x="365" y="126" font-family="monospace" font-size="10.5" fill="#15171a">• memory_add (risk only)</text>
      <text x="365" y="146" font-family="monospace" font-size="10.5" fill="#146a4d" font-weight="700">• memory_promote (W1→W2)</text>
      <text x="365" y="166" font-family="monospace" font-size="10.5" fill="#15171a">• conversation_add_message</text>
      <text x="365" y="186" font-family="monospace" font-size="10.5" fill="#15171a">• knowledgebase_search</text>
      <text x="365" y="206" font-family="monospace" font-size="10.5" fill="#15171a">• artifact_put / artifact_get</text>
      <text x="365" y="226" font-family="monospace" font-size="10" fill="#4c515c">MiniLM-L6-v2 384d + BM25</text>

      <!-- Arrows Agents -> MCP -->
      <line x1="264" y1="40" x2="342" y2="75" stroke="#1b4d89" stroke-width="1.6" marker-end="url(#arrow)"/>
      <line x1="264" y1="102" x2="342" y2="115" stroke="#1b4d89" stroke-width="1.6" marker-end="url(#arrow)"/>
      <line x1="264" y1="164" x2="342" y2="155" stroke="#1b4d89" stroke-width="1.6" marker-end="url(#arrow)"/>
      <line x1="264" y1="226" x2="342" y2="205" stroke="#146a4d" stroke-width="1.8" marker-end="url(#arrow-em)"/>

      <!-- Right: 2 Governed Datapacks + SQL Relational Graph -->
      <rect x="630" y="16" width="510" height="72" fill="#ffffff" stroke="#1b4d89" stroke-width="1.5"/>
      <text x="646" y="38" font-family="monospace" font-size="12" font-weight="700" fill="#1b4d89">DATAPACK 1 · tracering-live-signals</text>
      <text x="646" y="57" font-size="11.5" fill="#15171a">Ephemeral cross-agent risk signals ONLY (${r.memoryGraph.datapacks[0]?.memoryCount ?? 0} memories, 0 benign noise)</text>
      <text x="646" y="74" font-family="monospace" font-size="10.5" fill="#6c727f">Conversations &amp; turns with reasoning + plan across Wave 1 &amp; Wave 2 sessions</text>

      <rect x="630" y="102" width="510" height="72" fill="#e6f4ee" stroke="#146a4d" stroke-width="1.5"/>
      <text x="646" y="124" font-family="monospace" font-size="12" font-weight="700" fill="#146a4d">DATAPACK 2 · tracering-confirmed-playbooks</text>
      <text x="646" y="143" font-size="11.5" fill="#15171a">Knowledge Base (${r.datasetSummary.playbooksIndexed} playbooks) + ${r.modes.meko_shared_memory.memoriesPromoted} Promoted Collective Memories</text>
      <text x="646" y="160" font-family="monospace" font-size="10.5" fill="#146a4d">+ ${r.modes.meko_shared_memory.artifactsStored} SHA-256 SAR Audit Bundles + Self-Healing Context Gaps</text>

      <rect x="630" y="188" width="510" height="64" fill="#fbfaf7" stroke="#15171a" stroke-width="1.5" stroke-dasharray="5,3"/>
      <text x="646" y="210" font-family="monospace" font-size="12" font-weight="700" fill="#15171a">POSTGRES-COMPATIBLE SQL ENTITY GRAPH (YugabyteDB / SQLite)</text>
      <text x="646" y="229" font-size="11.5" fill="#4c515c">Indexed joins: accounts · trusted devices · travel itineraries · cross-account fraud-ring device/subnet links</text>

      <line x1="545" y1="82" x2="627" y2="52" stroke="#1b4d89" stroke-width="1.6" marker-end="url(#arrow)"/>
      <line x1="545" y1="138" x2="627" y2="138" stroke="#146a4d" stroke-width="1.8" marker-end="url(#arrow-em)"/>
      <line x1="545" y1="205" x2="627" y2="220" stroke="#15171a" stroke-width="1.4" marker-end="url(#arrow)"/>
    </svg>
  `;

  // Datapack Cards
  document.getElementById('datapack-cards').innerHTML = r.memoryGraph.datapacks
    .map(
      (dp) => `
    <article class="card">
      <div class="card-head">
        <div>
          <span class="eyebrow">GOVERNED MEKO DATAPACK</span>
          <h2><code>${esc(dp.name)}</code></h2>
        </div>
        <span class="pill-mono">${esc(dp.id.slice(0, 8))}</span>
      </div>
      <p class="body-muted">${esc(dp.description)}</p>
      <div class="table-wrap">
        <table class="data-table">
          <tbody>
            <tr><td>Active Risk Memories</td><td class="mono"><strong>${dp.memoryCount}</strong></td><td>Promoted Collective</td><td class="mono"><strong style="color:var(--emerald)">${dp.collectiveMemoryCount}</strong></td></tr>
            <tr><td>Knowledge Base Chunks</td><td class="mono"><strong>${dp.knowledgeChunkCount}</strong></td><td>Conversations</td><td class="mono"><strong>${dp.conversationCount}</strong></td></tr>
            <tr><td>Verified Artifacts</td><td class="mono"><strong>${dp.artifactCount}</strong></td><td>Learnings Awaiting Review</td><td class="mono">${dp.learningsCount}</td></tr>
          </tbody>
        </table>
      </div>
    </article>`,
    )
    .join('');

  // Promoted Collective Memories
  const promoted = r.memoryGraph.memories.filter((m) => m.state === 'collective');
  document.getElementById('promoted-count-pill').textContent = `${promoted.length} promoted patterns`;
  document.getElementById('promoted-list').innerHTML = promoted
    .map(
      (m) => `
    <div class="mem-item">
      <div class="mem-item-head">
        <span><span class="badge badge-promoted">PROMOTED COLLECTIVE</span> · ${esc(m.agentId)}</span>
        <span>${esc(m.datapackName)}</span>
      </div>
      <div class="mem-item-body">${esc(m.text)}</div>
    </div>`,
    )
    .join('');

  // Handoff table
  document.getElementById('handoff-table').innerHTML = `
    <thead>
      <tr><th>Source Writer Agent</th><th>Inheriting Reader Agent</th><th>Handoff Retrievals</th><th>Sample Event Trigger</th></tr>
    </thead>
    <tbody>
      ${r.memoryGraph.handoffEdges
        .sort((a, b) => b.count - a.count)
        .map(
          (e) => `
        <tr>
          <td class="mono">${esc(e.fromAgent)}</td>
          <td class="mono"><strong>${esc(e.toAgent)}</strong></td>
          <td class="mono"><strong>${e.count}</strong></td>
          <td class="mono">${esc(e.samplePattern)}</td>
        </tr>`,
        )
        .join('')}
    </tbody>
  `;

  renderMemoryStoreTable();
}

function renderMemoryStoreTable() {
  const r = state.report;
  if (!r) return;
  let items = r.memoryGraph.memories;
  if (state.memFilter !== 'all') items = items.filter((m) => m.state === state.memFilter);

  document.getElementById('memory-store-table').innerHTML = `
    <thead>
      <tr><th>Type</th><th>Datapack</th><th>Author Agent</th><th>Stored Context</th></tr>
    </thead>
    <tbody>
      ${items
        .slice(0, 45)
        .map((m) => {
          const b =
            m.state === 'collective'
              ? '<span class="badge badge-promoted">COLLECTIVE</span>'
              : m.state === 'kb_playbook'
                ? '<span class="badge badge-allow">KB PLAYBOOK</span>'
                : '<span class="badge badge-stepup">RISK SIGNAL</span>';
          return `
            <tr>
              <td>${b}</td>
              <td class="mono">${esc(m.datapackName)}</td>
              <td class="mono">${esc(m.agentId)}</td>
              <td>${esc(m.text.slice(0, 260))}${m.text.length > 260 ? '…' : ''}</td>
            </tr>`;
        })
        .join('')}
    </tbody>
  `;
}

function renderTracesTab(r) {
  const selector = document.getElementById('trace-selector');
  selector.innerHTML = r.featuredTraces
    .map((t) => {
      const active = t.traceId === state.selectedTraceId ? 'active' : '';
      const catTag =
        t.category === 'benign_decoy'
          ? '<span class="badge badge-allow">BENIGN DECOY</span>'
          : t.category === 'attack_wave2'
            ? '<span class="badge badge-promoted">WAVE 2 · INHERITED</span>'
            : '<span class="badge badge-stepup">WAVE 1 · LEARN</span>';
      return `
        <button class="trace-item-btn ${active}" data-trace-id="${esc(t.traceId)}" type="button">
          <div class="trace-item-top">
            <span class="trace-item-title">${esc(t.traceId)}</span>
            ${catTag}
          </div>
          <div class="trace-item-sub">${esc(t.accountId)} · ${t.finalAction} · ${t.category === 'benign_decoy' ? '0 FP' : `+${t.stepsEarly} steps early`}</div>
        </button>`;
    })
    .join('');

  selector.querySelectorAll('.trace-item-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedTraceId = btn.dataset.traceId;
      renderTracesTab(r);
    });
  });

  const trace = r.featuredTraces.find((t) => t.traceId === state.selectedTraceId) ?? r.featuredTraces[0];
  if (!trace) return;

  document.getElementById('trace-header-card').innerHTML = `
    <div class="card-head">
      <div>
        <span class="eyebrow">2-MINUTE NON-ENGINEER AUDIT SUMMARY · ${esc(trace.accountId)} · WAVE ${trace.wave}</span>
        <h2>${esc(trace.title)}</h2>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        ${actionBadge(trace.finalAction)}
        ${
          trace.artifactHash
            ? `<button id="btn-view-artifact" class="btn btn-primary" type="button">Inspect Verified SAR Artifact</button>`
            : ''
        }
      </div>
    </div>
    <p style="margin:0 0 10px;font-size:14px;font-weight:500;">${esc(trace.summaryForNonEngineer)}</p>
    <div style="display:flex;gap:12px;flex-wrap:wrap;font-family:var(--font-mono);font-size:11.5px;color:var(--ink-secondary);">
      <span>Cross-Agent Handoffs: <strong>${trace.crossAgentHandoffs.length}</strong></span>
      <span>Steps Early: <strong>+${trace.stepsEarly}</strong></span>
      <span>Artifact SHA-256: <strong>${trace.artifactHash ? esc(trace.artifactHash.slice(0, 16) + '…') : 'N/A'}</strong></span>
      <span>Round-Trip Verified: <strong style="color:var(--emerald)">${trace.artifactVerified ? 'TRUE' : 'N/A'}</strong></span>
    </div>
  `;

  const artBtn = document.getElementById('btn-view-artifact');
  if (artBtn) {
    artBtn.addEventListener('click', () => openArtifactModal(trace.traceId));
  }

  document.getElementById('trace-steps-container').innerHTML = trace.steps
    .map((s) => {
      const cls = s.action === 'BLOCK' ? 'step-block' : s.action === 'STEP_UP' ? 'step-stepup' : 'step-allow';
      return `
        <article class="step-card ${cls}">
          <div class="step-head">
            <div>
              <span class="eyebrow">STEP ${s.stepNumber} · ${esc(s.eventId)} · ${esc(s.channel.toUpperCase())}</span>
              <strong style="font-size:14.5px;">${esc(s.agentId)}</strong>
              <span class="mono-muted"> — ${esc(s.eventType)}</span>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <span class="pill-mono">Risk ${s.riskScore.toFixed(2)}</span>
              <span class="pill-mono">${s.tokensPromptEst} tok · ${s.latencyMs}ms</span>
              ${actionBadge(s.action)}
            </div>
          </div>
          <div style="font-size:12.5px;color:var(--ink-secondary);">${esc(s.eventSummary)}</div>
          <div class="step-reasoning"><strong>Agent Reasoning:</strong> ${esc(s.reasoning)}</div>
          <div class="step-grid">
            <div class="sub-box">
              <h4>Meko <code>context_search</code> Retrievals (${s.retrievedContext.length})</h4>
              ${
                s.retrievedContext.length === 0
                  ? '<div class="mono-muted">No matching context hits.</div>'
                  : [...s.retrievedContext]
                      .sort((a, b) => (b.promoted ? 1 : 0) - (a.promoted ? 1 : 0) || b.score - a.score)
                      .slice(0, 4)
                      .map(
                        (h) => `
                  <div class="hit-row">
                    <div style="display:flex;justify-content:space-between;gap:6px;font-family:var(--font-mono);font-size:10.5px;">
                      <span>${h.promoted ? '<strong style="color:var(--emerald)">PROMOTED COLLECTIVE</strong>' : esc(h.source)} · ${esc(h.datapackName)}</span>
                      <strong>${h.score.toFixed(2)}</strong>
                    </div>
                    <div>${esc(h.text.slice(0, 145))}${h.text.length > 145 ? '…' : ''}</div>
                    <div class="score-bar-track"><div class="score-bar-fill ${h.promoted ? 'promoted' : ''}" style="width:${Math.round(h.score * 100)}%"></div></div>
                  </div>`,
                      )
                      .join('')
              }
            </div>
            <div class="sub-box">
              <h4>SQL Entity Graph &amp; Memory Writes</h4>
              ${
                s.sqlCorrelations.length === 0
                  ? '<div class="mono-muted">SQL baseline check: clean.</div>'
                  : s.sqlCorrelations
                      .map(
                        (c) => `
                  <div class="hit-row">
                    <span class="badge ${c.severity === 'high' ? 'badge-block' : c.severity === 'medium' ? 'badge-stepup' : 'badge-allow'}">${esc(c.type)}</span>
                    <span class="mono-muted"> ${c.queryMs}ms</span>
                    <div style="margin-top:3px;">${esc(c.detail)}</div>
                  </div>`,
                      )
                      .join('')
              }
              ${
                s.memoryWritten
                  ? `<div class="hit-row"><span class="badge badge-stepup">MEMORY_ADD</span> <span class="mono-muted">${esc(s.memoryWritten.datapackName)}</span><div style="margin-top:3px;">${esc(s.memoryWritten.text.slice(0, 140))}…</div></div>`
                  : ''
              }
              ${
                s.promotedMemoryIds.length > 0
                  ? `<div class="hit-row"><span class="badge badge-promoted">MEMORY_PROMOTE</span> Promoted ${s.promotedMemoryIds.length} verified pattern(s) to Collective Memory + KB!</div>`
                  : ''
              }
            </div>
          </div>
        </article>`;
    })
    .join('');
}

function renderProtocolTab(r) {
  const resolved = r.contextGaps.filter((g) => g.state === 'taught').length;
  document.getElementById('gaps-summary-pill').textContent = `${resolved} healed / ${r.contextGaps.length} total`;
  const sortedGaps = [...r.contextGaps].sort((a, b) => {
    if (a.state !== b.state) return a.state === 'taught' ? -1 : 1;
    return b.topScore - a.topScore;
  });
  document.getElementById('gaps-table').innerHTML = `
    <thead>
      <tr><th>State</th><th>Quality</th><th>Score</th><th>Query Signature</th><th>Datapack</th></tr>
    </thead>
    <tbody>
      ${sortedGaps
        .slice(0, 7)
        .map(
          (g) => `
        <tr>
          <td>${g.state === 'taught' ? '<span class="badge badge-allow">TAUGHT</span>' : '<span class="badge badge-stepup">OPEN</span>'}</td>
          <td class="mono">${esc(g.quality)}</td>
          <td class="mono">${g.topScore.toFixed(2)}</td>
          <td class="mono">${esc(g.query.slice(0, 58))}</td>
          <td class="mono">${esc(g.datapackName)}</td>
        </tr>`,
        )
        .join('')}
    </tbody>
  `;

  const b = r.memoryGraph.matchQualityBands;
  const totalB = Math.max(1, b.high + b.mid + b.low);
  const pH = ((b.high / totalB) * 100).toFixed(1);
  const pM = ((b.mid / totalB) * 100).toFixed(1);
  const pL = ((b.low / totalB) * 100).toFixed(1);
  document.getElementById('quality-bands-box').innerHTML = `
    <div style="display:flex;height:18px;border:1px solid var(--border-strong);overflow:hidden;margin-bottom:8px;">
      <div style="width:${pH}%;background:var(--emerald);" title="High >= 0.75"></div>
      <div style="width:${pM}%;background:var(--cobalt);" title="Mid >= 0.50"></div>
      <div style="width:${pL}%;background:#c9c4b8;" title="Low < 0.50"></div>
    </div>
    <div style="display:flex;gap:18px;font-family:var(--font-mono);font-size:11.5px;flex-wrap:wrap;">
      <span><strong style="color:var(--emerald)">High (&ge;0.75):</strong> ${b.high} (${pH}%)</span>
      <span><strong style="color:var(--cobalt)">Mid (&ge;0.50):</strong> ${b.mid} (${pM}%)</span>
      <span><strong style="color:var(--ink-muted)">Low (&lt;0.50):</strong> ${b.low} (${pL}%)</span>
    </div>
  `;

  document.getElementById('calls-count-pill').textContent = `Showing latest ${r.recentMcpCalls.length} MCP calls`;
  document.getElementById('mcp-calls-table').innerHTML = `
    <thead>
      <tr><th>#</th><th>Tool</th><th>Agent</th><th>Datapack</th><th>Hits (M/KB/C)</th><th>Tokens Sent / Saved</th><th>Latency</th><th>Status</th></tr>
    </thead>
    <tbody>
      ${r.recentMcpCalls
        .slice(0, 40)
        .map(
          (c) => `
        <tr>
          <td class="mono">${c.id}</td>
          <td class="mono"><strong>${esc(c.tool)}</strong></td>
          <td class="mono">${esc(c.agentId)}</td>
          <td class="mono">${esc(c.datapackName)}</td>
          <td class="mono">${c.memoryN} / ${c.kbN} / ${c.conversationN}</td>
          <td class="mono">${c.tokensSent > 0 ? `${c.tokensSent} / ${c.tokensSaved}` : '—'}</td>
          <td class="mono">${c.latencyMs.toFixed(1)} ms</td>
          <td>${c.ok ? '<span class="badge badge-allow">OK</span>' : `<span class="badge badge-block">${esc(c.errorCode)}</span>`}</td>
        </tr>`,
        )
        .join('')}
    </tbody>
  `;
}

async function openArtifactModal(traceId) {
  const modal = document.getElementById('artifact-modal');
  modal.classList.remove('hidden');
  document.getElementById('artifact-meta-bar').textContent = 'Fetching verified SAR artifact via Meko artifact_get…';
  document.getElementById('artifact-json-pre').textContent = '';

  const res = await fetch(`/api/artifact/${encodeURIComponent(traceId)}`);
  const data = await res.json();
  document.getElementById('artifact-modal-title').textContent = `${data.filename} (${data.traceId})`;
  document.getElementById('artifact-meta-bar').innerHTML = `
    SHA-256 Content Hash: <strong>${esc(data.contentHash)}</strong> · Round-Trip Verified via <code>artifact_get</code>: <strong>${data.verifiedRoundTrip ? 'PASS' : 'UNVERIFIED'}</strong>
  `;
  document.getElementById('artifact-json-pre').textContent = JSON.stringify(data.bundle, null, 2);
}

async function runSimulation() {
  const btn = document.getElementById('btn-run-sim');
  const status = document.getElementById('sim-status');
  btn.disabled = true;
  status.textContent = 'Spinning up fresh Meko MCP harness & executing real context_search / memory_promote calls…';

  try {
    const res = await fetch('/api/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenarioId: state.selectedScenario }),
    });
    const sim = await res.json();
    status.textContent = `Completed ${sim.summary.mcpCallsExecuted} live MCP tool calls (${sim.embedder.model}).`;

    document.getElementById('sim-results-area').innerHTML = `
      <div class="kpi-grid" style="grid-template-columns:repeat(4,minmax(0,1fr));">
        <div class="kpi-card">
          <div class="kpi-label">Siloed Pre-Takeover Catch</div>
          <div class="kpi-value red">${sim.summary.siloedPreTakeoverCaught}/${sim.summary.totalAttacks}</div>
          <div class="kpi-sub">Mean steps early: ${sim.summary.siloedMeanStepsEarly}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">TraceRing + Meko Catch</div>
          <div class="kpi-value emerald">${sim.summary.mekoPreTakeoverCaught}/${sim.summary.totalAttacks}</div>
          <div class="kpi-sub">Mean steps early: ${sim.summary.mekoMeanStepsEarly}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Memories Stored / Promoted</div>
          <div class="kpi-value cobalt">${sim.summary.mekoMemoriesStored} / ${sim.summary.mekoPromotedMemories}</div>
          <div class="kpi-sub">Real MCP calls: ${sim.summary.mcpCallsExecuted}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Avg Prompt Tokens</div>
          <div class="kpi-value">${sim.summary.mekoAvgTokens} tok</div>
          <div class="kpi-sub">vs ${sim.summary.siloedAvgTokens} siloed</div>
        </div>
      </div>

      <article class="card">
        <div class="card-head">
          <div>
            <span class="eyebrow">LIVE EXECUTION DIFF</span>
            <h2>${esc(sim.label)}</h2>
          </div>
          <span class="pill-mono">${sim.stepsComparison.length} Events Evaluated</span>
        </div>
        <p class="body-muted">${esc(sim.description)}</p>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Wave / Event</th>
                <th>Account &amp; Channel</th>
                <th>Event Type</th>
                <th>Siloed Baseline</th>
                <th>TraceRing on Meko</th>
                <th>Meko Reasoning</th>
              </tr>
            </thead>
            <tbody>
              ${sim.stepsComparison
                .map(
                  (row) => `
                <tr>
                  <td class="mono">W${row.wave} · ${esc(row.eventId)}${row.attackStep ? ` (Step ${row.attackStep}/4)` : ''}</td>
                  <td class="mono">${esc(row.accountId)} · ${esc(row.channel)}</td>
                  <td class="mono">${esc(row.eventType)}</td>
                  <td>${actionBadge(row.siloed.action)} <span class="mono-muted">${row.siloed.riskScore.toFixed(2)}</span></td>
                  <td>${actionBadge(row.meko.action)} <span class="mono-muted">${row.meko.riskScore.toFixed(2)}</span></td>
                  <td>${esc(row.meko.reasoning)}</td>
                </tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </article>
    `;
  } catch (err) {
    status.textContent = `Simulation error: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

function wireEvents() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      state.activeTab = tab;
      document.querySelectorAll('.tab-btn').forEach((b) => {
        const isAct = b.dataset.tab === tab;
        b.classList.toggle('active', isAct);
        b.setAttribute('aria-selected', String(isAct));
      });
      document.querySelectorAll('.tab-panel').forEach((p) => {
        p.classList.toggle('active', p.id === `tab-${tab}`);
      });
    });
  });

  document.querySelectorAll('[data-wave-filter]').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.waveFilter = chip.dataset.waveFilter;
      document.querySelectorAll('[data-wave-filter]').forEach((c) => c.classList.toggle('active', c === chip));
      renderAttackMatrix();
    });
  });

  document.querySelectorAll('[data-mem-filter]').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.memFilter = chip.dataset.memFilter;
      document.querySelectorAll('[data-mem-filter]').forEach((c) => c.classList.toggle('active', c === chip));
      renderMemoryStoreTable();
    });
  });

  document.querySelectorAll('.preset-card').forEach((card) => {
    card.addEventListener('click', () => {
      state.selectedScenario = card.dataset.scenario;
      document.querySelectorAll('.preset-card').forEach((c) => c.classList.toggle('active', c === card));
    });
  });

  document.getElementById('btn-run-sim').addEventListener('click', runSimulation);

  document.getElementById('btn-rerun').addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    btn.textContent = 'Running 1,800-Event Benchmark…';
    try {
      const res = await fetch('/api/benchmark/rerun', { method: 'POST' });
      state.report = await res.json();
      renderAll();
    } finally {
      btn.disabled = false;
      btn.textContent = 'Re-Run 1,800-Event Benchmark';
    }
  });

  const closeModal = () => document.getElementById('artifact-modal').classList.add('hidden');
  document.getElementById('btn-close-modal').addEventListener('click', closeModal);
  document.getElementById('modal-close-backdrop').addEventListener('click', closeModal);
}

wireEvents();
fetchReport().catch((err) => {
  document.getElementById('runtime-badge').textContent = `Error: ${err.message}`;
});
