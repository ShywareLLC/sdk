const { Pool } = require("pg");
const {
  UNINITIALIZED_VERSION,
  createMigrationRegistry,
  runMigrations
} = require("../migration/engine.cjs");

let SDK_VERSION = "0.0.0";
try {
  SDK_VERSION = require("../../package.json").version || SDK_VERSION;
} catch (_) {}

const COCKROACH_COMPONENT = "cockroach-store";
const COCKROACH_SCHEMA_VERSION = "2026-08-31.5";

const SCHEMA_SQL = `
-- Scytale's old mailbox tables (scytale_mailboxes, scytale_dispatches,
-- scytale_receipts, scytale_checkpoints) were dropped 2026-12-30.
CREATE TABLE IF NOT EXISTS console_deployments (
  operator_uid        TEXT        NOT NULL,
  id                  TEXT        NOT NULL,
  name                TEXT        NOT NULL,
  domain              TEXT        NOT NULL,
  contract            TEXT        NOT NULL,
  default_posture     TEXT        NOT NULL DEFAULT 'recoverable',
  deployment_tier     TEXT        NOT NULL DEFAULT 'stack4',
  ledger_operator     TEXT        NOT NULL DEFAULT 'shyware',
  ra_operator         TEXT        NOT NULL DEFAULT 'operator',
  posture_override    TEXT        NULL,
  posture_reason      TEXT        NULL,
  posture_updated_at  TIMESTAMPTZ NULL,
  posture_updated_by  TEXT        NULL,
  country_rules       JSONB       NOT NULL DEFAULT '[]'::jsonb,
  country_rules_updated_at TIMESTAMPTZ NULL,
  country_rules_updated_by TEXT   NULL,
  stripe_customer_id  TEXT        NULL,
  stripe_subscription_id TEXT     NULL,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (operator_uid, id)
);

`;

const MIGRATION_STATE_SQL = `
CREATE TABLE IF NOT EXISTS shyware_migration_state (
  component TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  sdk_version TEXT NULL,
  status TEXT NOT NULL DEFAULT 'ready',
  stack TEXT NULL,
  ledger_role TEXT NULL,
  source_ledger TEXT NULL,
  target_ledger TEXT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS shyware_migration_steps (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  component TEXT NOT NULL,
  migration_id TEXT NOT NULL,
  from_version TEXT NOT NULL,
  to_version TEXT NOT NULL,
  sdk_version TEXT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS shyware_migration_steps_component_idx
  ON shyware_migration_steps (component, applied_at DESC);
`;

function createCockroachMigrationStateStore(pool) {
  let ensurePromise = null;
  async function ensure() {
    if (!ensurePromise) ensurePromise = pool.query(MIGRATION_STATE_SQL);
    await ensurePromise;
  }
  return {
    async getComponentState(component) {
      await ensure();
      const { rows } = await pool.query(
        `SELECT component, version, sdk_version, status, stack, ledger_role,
                source_ledger, target_ledger, metadata, updated_at
           FROM shyware_migration_state
          WHERE component = $1`,
        [component]
      );
      const row = rows[0];
      if (!row) return null;
      return {
        component: row.component,
        version: row.version,
        sdkVersion: row.sdk_version,
        status: row.status,
        stack: row.stack,
        ledgerRole: row.ledger_role,
        sourceLedger: row.source_ledger,
        targetLedger: row.target_ledger,
        metadata: row.metadata || {},
        updatedAt: row.updated_at?.toISOString?.() || row.updated_at
      };
    },
    async setComponentState(state) {
      await ensure();
      await pool.query(
        `UPSERT INTO shyware_migration_state (
           component, version, sdk_version, status, stack, ledger_role,
           source_ledger, target_ledger, metadata, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, now())`,
        [
          state.component,
          state.version,
          state.sdkVersion || null,
          state.status || "ready",
          state.stack || null,
          state.ledgerRole || null,
          state.sourceLedger || null,
          state.targetLedger || null,
          JSON.stringify(state.metadata || {})
        ]
      );
    },
    async recordMigrationStep(step) {
      await ensure();
      await pool.query(
        `INSERT INTO shyware_migration_steps (
           component, migration_id, from_version, to_version, sdk_version,
           type, status, metadata
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
        [
          step.component,
          step.migrationId,
          step.fromVersion,
          step.toVersion,
          step.sdkVersion || null,
          step.type || "additive",
          step.status || "applied",
          JSON.stringify(step.metadata || {})
        ]
      );
    },
    async listMigrationSteps(component) {
      await ensure();
      const { rows } = await pool.query(
        `SELECT component, migration_id, from_version, to_version, sdk_version,
                type, status, metadata, applied_at
           FROM shyware_migration_steps
          WHERE component = $1
          ORDER BY applied_at ASC`,
        [component]
      );
      return rows.map(row => ({
        component: row.component,
        migrationId: row.migration_id,
        fromVersion: row.from_version,
        toVersion: row.to_version,
        sdkVersion: row.sdk_version,
        type: row.type,
        status: row.status,
        metadata: row.metadata || {},
        appliedAt: row.applied_at?.toISOString?.() || row.applied_at
      }));
    }
  };
}

const cockroachMigrationRegistry = createMigrationRegistry({
  component: COCKROACH_COMPONENT,
  migrations: [
    {
      id: "cockroach-store:bootstrap-2026-06-16.1",
      fromVersion: UNINITIALIZED_VERSION,
      toVersion: "2026-06-16.1",
      type: "additive",
      description: "Create or repair the core Shyware CockroachDB schema.",
      canAutoRun: true,
      up: async ({ pool }) => {
        await pool.query(SCHEMA_SQL);
      },
      validate: async ({ pool }) => {
        await pool.query("SELECT 1 FROM console_deployments LIMIT 1");
      }
    },
    {
      id: "cockroach-store:console-deployments-2026-06-19.1",
      fromVersion: "2026-06-16.1",
      toVersion: "2026-06-19.1",
      type: "additive",
      description: "Add console_deployments table for operator-scoped deployment registry.",
      canAutoRun: true,
      up: async ({ pool }) => {
        await pool.query(`
          CREATE TABLE IF NOT EXISTS console_deployments (
            operator_uid        TEXT        NOT NULL,
            id                  TEXT        NOT NULL,
            name                TEXT        NOT NULL,
            domain              TEXT        NOT NULL,
            contract            TEXT        NOT NULL,
            default_posture     TEXT        NOT NULL DEFAULT 'recoverable',
            deployment_tier     TEXT        NOT NULL DEFAULT 'stack4',
            ra_operator         TEXT        NOT NULL DEFAULT 'operator',
            posture_override    TEXT        NULL,
            posture_reason      TEXT        NULL,
            posture_updated_at  TIMESTAMPTZ NULL,
            posture_updated_by  TEXT        NULL,
            country_rules       JSONB       NOT NULL DEFAULT '[]'::jsonb,
            country_rules_updated_at TIMESTAMPTZ NULL,
            country_rules_updated_by TEXT   NULL,
            stripe_customer_id  TEXT        NULL,
            stripe_subscription_id TEXT     NULL,
            created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
            PRIMARY KEY (operator_uid, id)
          );
        `);
      },
      validate: async ({ pool }) => {
        await pool.query("SELECT 1 FROM console_deployments LIMIT 1");
      }
    },
    {
      id: "cockroach-store:console-ledger-operator-2026-06-19.2",
      fromVersion: "2026-06-19.1",
      toVersion: "2026-06-19.2",
      type: "additive",
      description: "Add ledger_operator to console deployments.",
      canAutoRun: true,
      up: async ({ pool }) => {
        await pool.query(`
          ALTER TABLE console_deployments
            ADD COLUMN IF NOT EXISTS ledger_operator TEXT NOT NULL DEFAULT 'shyware';
        `);
      },
      validate: async ({ pool }) => {
        await pool.query("SELECT ledger_operator FROM console_deployments LIMIT 1");
      }
    },
    {
      id: "cockroach-store:populist-core-2026-08-30.1",
      fromVersion: "2026-06-19.2",
      toVersion: "2026-08-30.1",
      type: "additive",
      description:
        "Add devices, users, user_votes, bill_votes, user_bookmarks tables (Populist Firestore migration, Stage 1).",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    },
    {
      id: "cockroach-store:devices-revocation-metadata-2026-08-30.2",
      fromVersion: "2026-08-30.1",
      toVersion: "2026-08-30.2",
      type: "additive",
      description: "Add revocation metadata columns to devices.",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    },
    {
      id: "cockroach-store:populist-marketplace-2026-08-31.1",
      fromVersion: "2026-08-30.2",
      toVersion: "2026-08-31.1",
      type: "additive",
      description:
        "Add registered_campaigns, user_solicitation_prefs, contact_transactions tables (Populist Firestore migration, Stage 2).",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    },
    {
      id: "cockroach-store:populist-social-2026-08-31.2",
      fromVersion: "2026-08-31.1",
      toVersion: "2026-08-31.2",
      type: "additive",
      description:
        "Add organization_messages, forum_posts, events, event_attendees tables (Populist Firestore migration, Stage 3).",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    },
    {
      id: "cockroach-store:populist-permission-batches-2026-08-31.3",
      fromVersion: "2026-08-31.2",
      toVersion: "2026-08-31.3",
      type: "additive",
      description:
        "Add permission_batches table (Populist Firestore migration, Stage 4).",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    },
    {
      id: "cockroach-store:populist-forum-interactions-2026-08-31.4",
      fromVersion: "2026-08-31.3",
      toVersion: "2026-08-31.4",
      type: "additive",
      description:
        "Add forum_comments and forum_reports tables -- forum_posts already carries like_count/liked_by for likes, but had no comment storage at all (comment_count existed with nothing to back it), and no report/flag path existed anywhere. Also add permission_batches.comments so minor-consent batching covers comments alongside posts/messages.",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    },
    {
      id: "cockroach-store:populist-organizations-2026-08-31.5",
      fromVersion: "2026-08-31.4",
      toVersion: "2026-08-31.5",
      type: "additive",
      description:
        "Add organizations and organization_members tables -- organization_messages.organization_id was free text with no parent row, no FK, and no membership check, so any authed user could read/write any org's chat by guessing/reusing an id, and the iOS client had no durable org id at all (regenerated a random UUID every launch).",
      canAutoRun: true,
      up: async () => {
        // No-op: this migration formerly created tables that were exclusively
        // used by the Populist consumer app. They have moved to
        // Consumers/POP-U-LIST/populistStore.cjs, which manages them via its own
        // migration chain against the same physical database (idempotent
        // CREATE TABLE IF NOT EXISTS there is safe against data already created
        // here). This entry is kept -- not deleted -- so the shared version
        // chain (UNINITIALIZED_VERSION -> current) stays traversable both for
        // databases that already recorded reaching this version, and for any
        // brand-new shared-SDK consumer walking the full chain from scratch.
      }
    }
  ]
});

async function runCockroachStoreMigrations(pool, {
  currentVersion,
  targetVersion = COCKROACH_SCHEMA_VERSION,
  sdkVersion = SDK_VERSION,
  stack = process.env.SHYWARE_STACK ||
    process.env.STACK_NUM ||
    process.env.FABRIC_MODE ||
    "stack-agnostic",
  dryRun = false,
  allowManual = false,
  allowDestructive = false,
  allowWithoutBackup = false,
  backupVerified = false,
  ledgerRole = process.env.SHYWARE_LEDGER_ROLE || "operator",
  sourceLedger = process.env.SHYWARE_SOURCE_LEDGER || null,
  targetLedger = process.env.SHYWARE_TARGET_LEDGER || null
} = {}) {
  const summary = await runMigrations({
    registry: cockroachMigrationRegistry,
    store: createCockroachMigrationStateStore(pool),
    component: COCKROACH_COMPONENT,
    currentVersion,
    targetVersion,
    sdkVersion,
    stack,
    context: { pool },
    dryRun,
    allowManual,
    allowDestructive,
    allowWithoutBackup,
    backupVerified,
    ledgerRole,
    sourceLedger,
    targetLedger
  });
  if (!dryRun && summary.applied.length === 0 && summary.fromVersion === summary.toVersion) {
    await pool.query(SCHEMA_SQL);
  }
  return summary;
}

function createCockroachStore({
  connectionString = process.env.COCKROACH_URL ||
    process.env.DATABASE_URL ||
    "",
  ssl = process.env.COCKROACH_SSL_MODE === "disable"
    ? false
    : {
        rejectUnauthorized:
          process.env.COCKROACH_SSL_REJECT_UNAUTHORIZED === "true"
      }
} = {}) {
  let pool = null;
  let initPromise = null;

  function isConfigured() {
    return Boolean(connectionString);
  }

  function requireConfigured() {
    if (!isConfigured()) {
      throw new Error("CockroachDB is not configured. Set COCKROACH_URL.");
    }
  }

  async function init() {
    requireConfigured();
    if (initPromise) return initPromise;
    pool = new Pool({
      connectionString,
      ssl,
      max: Number(process.env.COCKROACH_POOL_MAX || 10)
    });
    initPromise = runCockroachStoreMigrations(pool);
    await initPromise;
  }

  async function query(text, params = []) {
    await init();
    return pool.query(text, params);
  }

  async function getMigrationStatus() {
    await init();
    const store = createCockroachMigrationStateStore(pool);
    const state = await store.getComponentState(COCKROACH_COMPONENT);
    return {
      component: COCKROACH_COMPONENT,
      currentVersion: state?.version || UNINITIALIZED_VERSION,
      targetVersion: COCKROACH_SCHEMA_VERSION,
      sdkVersion: state?.sdkVersion || SDK_VERSION,
      status: state?.status || "ready",
      stack: state?.stack || null,
      ledgerRole: state?.ledgerRole || null,
      sourceLedger: state?.sourceLedger || null,
      targetLedger: state?.targetLedger || null,
      updatedAt: state?.updatedAt || null
    };
  }

  async function listMigrationHistory() {
    await init();
    return createCockroachMigrationStateStore(pool).listMigrationSteps(COCKROACH_COMPONENT);
  }

  return {
    isConfigured,
    init,
    query,
    getMigrationStatus,
    listMigrationHistory,

    // ── Console deployment registry ────────────────────────────────────────────

    async getConsoleDeployments(operatorUid) {
      const result = await query(
        `SELECT * FROM console_deployments WHERE operator_uid = $1 ORDER BY created_at ASC`,
        [operatorUid]
      );
      return result.rows.map(mapConsoleDeploymentRow);
    },

    async upsertConsoleDeployment(operatorUid, d) {
      await query(
        `INSERT INTO console_deployments (
           operator_uid, id, name, domain, contract,
           deployment_tier, ledger_operator, ra_operator,
           stripe_customer_id, stripe_subscription_id, updated_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now())
         ON CONFLICT (operator_uid, id) DO UPDATE SET
           name = EXCLUDED.name,
           domain = EXCLUDED.domain,
           contract = EXCLUDED.contract,
           deployment_tier = EXCLUDED.deployment_tier,
           ledger_operator = EXCLUDED.ledger_operator,
           ra_operator = EXCLUDED.ra_operator,
           stripe_customer_id = EXCLUDED.stripe_customer_id,
           stripe_subscription_id = EXCLUDED.stripe_subscription_id,
           updated_at = now()`,
        [
          operatorUid, d.id, d.name, d.domain, d.contract,
          d.deployment_tier ?? "stack4",
          d.ledger_operator ?? "shyware",
          d.ra_operator ?? "operator",
          d.stripe_customer_id ?? null,
          d.stripe_subscription_id ?? null,
        ]
      );
    },

    async updateConsoleDeploymentPosture(operatorUid, id, { posture, reason, updatedBy }) {
      await query(
        `UPDATE console_deployments
            SET posture_override = $3,
                posture_reason = $4,
                posture_updated_at = now(),
                posture_updated_by = $5,
                updated_at = now()
          WHERE operator_uid = $1 AND id = $2`,
        [operatorUid, id, posture ?? null, reason ?? null, updatedBy ?? null]
      );
    },

    async updateConsoleDeploymentCountryRules(operatorUid, id, { rules, updatedBy }) {
      await query(
        `UPDATE console_deployments
            SET country_rules = $3::jsonb,
                country_rules_updated_at = now(),
                country_rules_updated_by = $4,
                updated_at = now()
          WHERE operator_uid = $1 AND id = $2`,
        [operatorUid, id, JSON.stringify(rules ?? []), updatedBy ?? null]
      );
    },
  };
}

function mapConsoleDeploymentRow(row) {
  const effectivePosture = row.posture_override ?? "recoverable";
  return {
    id: row.id,
    name: row.name,
    domain: row.domain,
    contract: row.contract,
    deployment_tier: row.deployment_tier,
    ledger_operator: row.ledger_operator ?? "shyware",
    ra_operator: row.ra_operator,
    effective_posture: effectivePosture,
    source: row.posture_override ? "operator" : "default",
    posture_updated_at: row.posture_updated_at?.toISOString?.() ?? null,
    posture_reason: row.posture_reason ?? null,
    country_rules: row.country_rules ?? [],
    stripe_customer_id: row.stripe_customer_id ?? null,
    stripe_subscription_id: row.stripe_subscription_id ?? null,
  };
}

module.exports = {
  createCockroachStore,
  createCockroachMigrationStateStore,
  cockroachMigrationRegistry,
  runCockroachStoreMigrations,
  COCKROACH_COMPONENT,
  COCKROACH_SCHEMA_VERSION
};
