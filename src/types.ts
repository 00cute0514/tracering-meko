export type MekoMode = 'live' | 'local-harness';

export type EventChannel = 'login' | 'device_reset' | 'transaction';

export type EventType =
  | 'login_ok'
  | 'login_failed_burst'
  | 'impossible_travel_login'
  | 'split_asn_proxy_login'
  | 'device_bind'
  | 'password_reset'
  | 'mfa_downgrade'
  | 'support_phone_change'
  | 'normal_tx'
  | 'micro_probe_tx'
  | 'beneficiary_add'
  | 'high_value_transfer';

export type DecisionAction = 'ALLOW' | 'STEP_UP' | 'BLOCK';

export type AttackPatternId =
  | 'NONE'
  | 'PATTERN_A_CRED_STUFFING'
  | 'PATTERN_B_SIM_SWAP'
  | 'PATTERN_C_NOVEL_SPLIT_ASN_VOUCHER'
  | 'PATTERN_D_NOVEL_FRAUD_RING';

export interface AccountProfile {
  accountId: string;
  customerAlias: string;
  homeCountry: string;
  homeAsn: string;
  trustedDeviceFp: string;
  avgTxAmountUsd: number;
  travelApprovedCountry?: string;
}

export interface SyntheticEvent {
  eventId: string;
  seq: number;
  wave: 1 | 2;
  timestampIso: string;
  accountId: string;
  channel: EventChannel;
  eventType: EventType;
  country: string;
  ipAddress: string;
  ipSubnet: string;
  asn: string;
  asnType: 'residential_isp' | 'corporate' | 'mobile_carrier' | 'residential_proxy' | 'datacenter_vpn';
  deviceFp: string;
  isTrustedDevice: boolean;
  amountUsd: number;
  merchantCategory: string;
  summary: string;
  /** Ground truth labels strictly for evaluation (never read by agents!) */
  groundTruth: {
    isAttack: boolean;
    attackId: string | null;
    patternId: AttackPatternId;
    attackStepIndex: number; // 0 if benign, 1..4 for attack stages
    attackTotalSteps: number; // 4 for ATO chains (step 4 = takeover completion)
    isTakeoverCompletion: boolean;
    benignDecoyType: 'none' | 'travel_benign' | 'legit_device_upgrade' | 'legit_micro_purchase' | 'legit_forgot_pw';
  };
}

export interface MekoSearchHit {
  id: string;
  source: 'memory' | 'knowledge_base' | 'conversation';
  text: string;
  score: number;
  rawSimilarity?: number;
  agentId?: string;
  datapackId: string;
  datapackName: string;
  promoted?: boolean;
  metadata?: Record<string, unknown>;
}

export interface SqlCorrelationHit {
  type: 'shared_device_ring' | 'shared_subnet_ring' | 'account_baseline_anomaly' | 'travel_approved';
  severity: 'info' | 'medium' | 'high';
  detail: string;
  linkedAccounts: string[];
  queryMs: number;
}

export interface TraceStep {
  stepNumber: number;
  eventId: string;
  timestampIso: string;
  agentId: string;
  channel: EventChannel;
  eventType: EventType;
  eventSummary: string;
  action: DecisionAction;
  riskScore: number;
  reasoning: string;
  plan: string[];
  mekoCalls: {
    tool: string;
    datapackName: string;
    latencyMs: number;
    resultsCount: number;
    topScore: number | null;
    tokensSent: number;
    tokensSaved: number;
    tokensBaseline: number;
  }[];
  retrievedContext: MekoSearchHit[];
  sqlCorrelations: SqlCorrelationHit[];
  memoryWritten: {
    id: string;
    datapackName: string;
    text: string;
  } | null;
  promotedMemoryIds: string[];
  artifactHash: string | null;
  tokensPromptEst: number;
  latencyMs: number;
}

export interface DecisionTraceRecord {
  traceId: string;
  title: string;
  category: 'attack_wave1' | 'attack_wave2' | 'benign_decoy';
  attackId: string | null;
  patternId: AttackPatternId;
  accountId: string;
  wave: 1 | 2;
  caughtBeforeTakeover: boolean;
  stepsEarly: number;
  finalAction: DecisionAction;
  falsePositive: boolean;
  summaryForNonEngineer: string;
  crossAgentHandoffs: string[];
  artifactHash: string | null;
  artifactVerified: boolean;
  steps: TraceStep[];
}

export interface ModeMetrics {
  modeId: 'baseline_siloed' | 'baseline_full_context' | 'meko_shared_memory';
  label: string;
  totalEvents: number;
  totalAttacks: number;
  attacksCaughtBeforeTakeover: number;
  attacksCaughtAtTakeover: number;
  attacksMissed: number;
  preTakeoverCatchRatePct: number;
  overallCatchRatePct: number;
  meanStepsEarly: number;
  benignEventsTotal: number;
  benignDecoysTotal: number;
  falsePositivesTotal: number;
  falsePositiveBlocksOnDecoys: number;
  falsePositiveRatePct: number;
  precisionPct: number;
  recallPct: number;
  f1Score: number;
  totalPromptTokensEst: number;
  avgTokensPerDecision: number;
  tokenReductionVsStuffingPct: number;
  mekoFormulaTokensSent: number;
  mekoFormulaTokensSaved: number;
  mekoFormulaSavingsPct: number;
  memoriesStored: number;
  memoriesPromoted: number;
  artifactsStored: number;
  contextGapsDetected: number;
  contextGapsResolved: number;
  latencyP50Ms: number;
  latencyP95Ms: number;
  totalRuntimeMs: number;
  wave1: {
    attacks: number;
    caughtBeforeTakeover: number;
    preTakeoverCatchRatePct: number;
    meanStepsEarly: number;
    novelAttacksCaughtEarly: number;
    novelAttacksTotal: number;
  };
  wave2: {
    attacks: number;
    caughtBeforeTakeover: number;
    preTakeoverCatchRatePct: number;
    meanStepsEarly: number;
    novelAttacksCaughtEarly: number;
    novelAttacksTotal: number;
  };
}

export interface McpCallLogEntry {
  id: number;
  at: string;
  tool: string;
  datapackId: string;
  datapackName: string;
  agentId: string;
  conversationId: string;
  ok: boolean;
  errorCode: string;
  latencyMs: number;
  memoryN: number;
  kbN: number;
  conversationN: number;
  scoreHigh: number;
  scoreMid: number;
  scoreLow: number;
  tokensSent: number;
  tokensSaved: number;
  tokensBaseline: number;
}

export interface ContextGapRecord {
  key: string;
  query: string;
  datapackName: string;
  quality: 'empty' | 'weak';
  topScore: number;
  asks: number;
  agents: string[];
  state: 'open' | 'taught';
  taughtText: string | null;
  firstAt: string;
  lastAt: string;
}

export interface MemoryGraphSnapshot {
  datapacks: {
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
  memories: {
    id: string;
    datapackName: string;
    agentId: string;
    text: string;
    state: 'learning' | 'collective' | 'kb_playbook';
    createdAt: string;
    metadata: Record<string, unknown>;
  }[];
  handoffEdges: {
    fromAgent: string;
    toAgent: string;
    count: number;
    samplePattern: string;
  }[];
  matchQualityBands: {
    high: number;
    mid: number;
    low: number;
  };
}

export interface BenchmarkReport {
  generatedAt: string;
  seed: number;
  mekoMode: MekoMode;
  mekoEndpoint: string;
  embedderModel: string;
  embedderDims: number;
  datasetSummary: {
    totalEvents: number;
    totalAccounts: number;
    totalAttacks: number;
    wave1Attacks: number;
    wave2Attacks: number;
    hardBenignDecoys: number;
    playbooksIndexed: number;
  };
  modes: {
    baseline_siloed: ModeMetrics;
    baseline_full_context: ModeMetrics;
    meko_shared_memory: ModeMetrics;
  };
  perAttackComparison: {
    attackId: string;
    wave: 1 | 2;
    patternId: AttackPatternId;
    isNovelInWave1: boolean;
    accountId: string;
    siloedResult: string;
    siloedStepsEarly: number;
    stuffingResult: string;
    stuffingStepsEarly: number;
    mekoResult: string;
    mekoStepsEarly: number;
    caughtByAgent: string | null;
    usedPromotedMemory: boolean;
  }[];
  featuredTraces: DecisionTraceRecord[];
  memoryGraph: MemoryGraphSnapshot;
  recentMcpCalls: McpCallLogEntry[];
  contextGaps: ContextGapRecord[];
  artifacts: {
    contentHash: string;
    filename: string;
    sizeBytes: number;
    traceId: string;
    accountId: string;
    verifiedRoundTrip: boolean;
  }[];
}
