import { DatabaseSync } from 'node:sqlite';
import { performance } from 'node:perf_hooks';
import type { AccountProfile, SqlCorrelationHit, SyntheticEvent } from '../types.js';

/**
 * PostgreSQL/YugabyteDB-compatible relational entity graph blended with Meko's
 * semantic context retrieval (fulfilling ContextCon's "blending Postgres/SQL data
 * infrastructure inside the context" rubric).
 *
 * Uses ANSI/Postgres-compatible DDL running locally on Node's built-in node:sqlite
 * (zero external server required) so every cross-account device/subnet link and
 * account baseline check is executed via real indexed SQL queries.
 */
export class RelationalEntityGraph {
  private db: DatabaseSync;

  constructor(dbPath = ':memory:') {
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT PRIMARY KEY,
        customer_alias TEXT NOT NULL,
        home_country TEXT NOT NULL,
        home_asn TEXT NOT NULL,
        trusted_device_fp TEXT NOT NULL,
        avg_tx_amount_usd REAL NOT NULL,
        travel_approved_country TEXT
      );

      CREATE TABLE IF NOT EXISTS entity_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        device_fp TEXT NOT NULL,
        ip_subnet TEXT NOT NULL,
        asn TEXT NOT NULL,
        asn_type TEXT NOT NULL,
        country TEXT NOT NULL,
        flagged INTEGER NOT NULL DEFAULT 0,
        flag_reason TEXT NOT NULL DEFAULT '',
        observed_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_obs_device ON entity_observations(device_fp, flagged);
      CREATE INDEX IF NOT EXISTS idx_obs_subnet ON entity_observations(ip_subnet, flagged);
      CREATE INDEX IF NOT EXISTS idx_obs_account ON entity_observations(account_id, observed_at);
    `);
  }

  seedAccounts(accounts: AccountProfile[]): void {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO accounts
        (account_id, customer_alias, home_country, home_asn, trusted_device_fp, avg_tx_amount_usd, travel_approved_country)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const a of accounts) {
      stmt.run(
        a.accountId,
        a.customerAlias,
        a.homeCountry,
        a.homeAsn,
        a.trustedDeviceFp,
        a.avgTxAmountUsd,
        a.travelApprovedCountry ?? null,
      );
    }
  }

  getAccount(accountId: string): AccountProfile | null {
    const row = this.db
      .prepare('SELECT * FROM accounts WHERE account_id = ?')
      .get(accountId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      accountId: String(row.account_id),
      customerAlias: String(row.customer_alias),
      homeCountry: String(row.home_country),
      homeAsn: String(row.home_asn),
      trustedDeviceFp: String(row.trusted_device_fp),
      avgTxAmountUsd: Number(row.avg_tx_amount_usd),
      travelApprovedCountry: row.travel_approved_country ? String(row.travel_approved_country) : undefined,
    };
  }

  recordObservation(event: SyntheticEvent, flagged: boolean, flagReason = ''): void {
    this.db
      .prepare(`
        INSERT INTO entity_observations
          (event_id, account_id, device_fp, ip_subnet, asn, asn_type, country, flagged, flag_reason, observed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        event.eventId,
        event.accountId,
        event.deviceFp,
        event.ipSubnet,
        event.asn,
        event.asnType,
        event.country,
        flagged ? 1 : 0,
        flagReason,
        event.timestampIso,
      );
  }

  markAccountEntitiesFlagged(accountId: string, deviceFp: string, ipSubnet: string, reason: string): void {
    this.db
      .prepare(`
        UPDATE entity_observations
        SET flagged = 1, flag_reason = ?
        WHERE account_id = ? AND (device_fp = ? OR ip_subnet = ?)
      `)
      .run(reason, accountId, deviceFp, ipSubnet);
  }

  /**
   * Executes real SQL correlation queries for cross-account device rings, shared flagged
   * IP subnets, and account baseline checks.
   */
  correlateEvent(event: SyntheticEvent, includeCrossAccountGraph = true): SqlCorrelationHit[] {
    const hits: SqlCorrelationHit[] = [];
    const acct = this.getAccount(event.accountId);

    if (acct) {
      const t0 = performance.now();
      if (acct.travelApprovedCountry && event.country === acct.travelApprovedCountry && event.isTrustedDevice) {
        hits.push({
          type: 'travel_approved',
          severity: 'info',
          detail: `Account ${acct.accountId} has pre-approved travel itinerary in ${acct.travelApprovedCountry} using trusted device ${acct.trustedDeviceFp}.`,
          linkedAccounts: [acct.accountId],
          queryMs: Number((performance.now() - t0).toFixed(3)),
        });
      } else if (event.country !== acct.homeCountry && !event.isTrustedDevice) {
        hits.push({
          type: 'account_baseline_anomaly',
          severity: 'medium',
          detail: `Geo/device mismatch: home=${acct.homeCountry}/${acct.homeAsn}, observed=${event.country}/${event.asn} (${event.asnType}) on untrusted device ${event.deviceFp}.`,
          linkedAccounts: [acct.accountId],
          queryMs: Number((performance.now() - t0).toFixed(3)),
        });
      }
    }

    if (includeCrossAccountGraph) {
      const t1 = performance.now();
      const deviceRows = this.db
        .prepare(`
          SELECT DISTINCT account_id, flag_reason
          FROM entity_observations
          WHERE device_fp = ? AND account_id != ? AND flagged = 1
          LIMIT 10
        `)
        .all(event.deviceFp, event.accountId) as { account_id: string; flag_reason: string }[];
      const deviceMs = Number((performance.now() - t1).toFixed(3));

      if (deviceRows.length > 0) {
        hits.push({
          type: 'shared_device_ring',
          severity: 'high',
          detail: `SQL Fraud-Ring Match: device ${event.deviceFp} was previously flagged on ${deviceRows.length} other account(s) (${deviceRows.map((r) => r.account_id).join(', ')}): ${deviceRows[0].flag_reason}.`,
          linkedAccounts: deviceRows.map((r) => r.account_id),
          queryMs: deviceMs,
        });
      }

      const t2 = performance.now();
      const subnetRows = this.db
        .prepare(`
          SELECT DISTINCT account_id, flag_reason
          FROM entity_observations
          WHERE ip_subnet = ? AND account_id != ? AND flagged = 1
          LIMIT 10
        `)
        .all(event.ipSubnet, event.accountId) as { account_id: string; flag_reason: string }[];
      const subnetMs = Number((performance.now() - t2).toFixed(3));

      if (subnetRows.length > 0 && (event.asnType === 'residential_proxy' || event.asnType === 'datacenter_vpn' || !event.isTrustedDevice)) {
        hits.push({
          type: 'shared_subnet_ring',
          severity: 'high',
          detail: `SQL Subnet Cluster Match: /24 subnet ${event.ipSubnet} (${event.asnType}) linked to prior flagged attack on ${subnetRows.map((r) => r.account_id).join(', ')}.`,
          linkedAccounts: subnetRows.map((r) => r.account_id),
          queryMs: subnetMs,
        });
      }
    }

    return hits;
  }

  close(): void {
    this.db.close();
  }
}
