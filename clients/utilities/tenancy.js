// tenancy.js -- where a deployment's scopes live, read from its manifest.
// Callers only, no UI. The same rule as sdk-android (VoterClient tenant) and
// sdk-ios (ShyConfig.ledgerTenant).
//
// A deployment on a shared ledger (deployment.ledger_tenancy "shared", e.g.
// Seda Haqq on the community ledger) is a tenant there: its ballot keys are
// attested for "<app.id>/voting/<poll>" on that ledger, the scope its tenant
// relay checks. A dedicated chain (Thumbprint: no tenancy) scopes by the
// poll id alone, as before.

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;

/** {tenant, ledger} for a shared-ledger deployment, else null. */
export function ledgerTenant(manifest) {
  const d = manifest?.deployment ?? {};
  if (d.ledger_tenancy !== "shared") return null;
  const tenant = manifest?.app?.id;
  if (!TENANT.test(tenant ?? "")) throw new Error("A shared-ledger manifest needs a valid app.id (its tenant id)");
  // The ledger's name at the enclave (its TWO_LIST_LEDGERS): the community
  // tier's is "community".
  const ledger = d.ledger_name ?? (d.deployment_tier === "community" ? "community" : null);
  if (!ledger) throw new Error("A shared-ledger manifest needs deployment.deployment_tier \"community\" or deployment.ledger_name");
  return { tenant, ledger };
}

/** The scope a poll's keys are attested for (and recovery reads sign over). */
export function voteScope(manifest, pollId) {
  const t = ledgerTenant(manifest);
  return t ? `${t.tenant}/voting/${pollId}` : pollId;
}
