// This browser, approved by the person's phone (every tenant).
//
// A browser has no device attestation: it can't prove its code is unmodified
// or where it is. So a tenant whose manifest names its app takes a browser's
// write only under a web session the app approved (core api/guard/websession.go,
// Claim 45). The browser opens a session and shows a two-digit code; the person
// opens the app, which lists the account's waiting browsers, and enters the
// code. The app's approval carries the phone's attestation and presence
// verdict. A phone outside the restricted regions makes this tab recoverable
// (it may read back what it wrote); a phone inside one makes it write-only.
//
// The session's secret stays in this tab's memory only. Every write the one
// submitter (twoListClient.js) makes carries the current approval, and a write
// refused for want of one asks the registered gate (setApprovalGate, or the
// built-in prompt) and is sent again once.

let approval = null; // {id, secret, approvedUntil, writeOnly, base}
let gate = null;

const live = () => approval && approval.approvedUntil * 1000 > Date.now() + 15_000;

/** The current approval ({id, secret, writeOnly}), if still good. */
export function currentWebSession() {
  return live() ? { id: approval.id, secret: approval.secret, writeOnly: approval.writeOnly } : null;
}

/** The body field a write carries: {web_session: {id, secret}}, or {} with no approval. */
export function webSessionField() {
  const s = currentWebSession();
  return s ? { web_session: { id: s.id, secret: s.secret } } : {};
}

export function forgetWebSession() { approval = null; }

/**
 * Registers the UI that approves this browser: called with a session from
 * openWebSession ({code, expiresAt, wait()}) and resolves once wait() does.
 * Without one, approveThisBrowser shows the built-in prompt.
 */
export function setApprovalGate(fn) { gate = typeof fn === "function" ? fn : null; }

/**
 * Opens a session on the consumer's server (twoListRoutes' <base>/web-sessions,
 * behind its sign-in). Returns {id, code, expiresAt, status(), wait({signal})}.
 */
export async function openWebSession({ base = "/api/ledger", fetchImpl = globalThis.fetch, getHeaders } = {}) {
  const root = base.replace(/\/$/, "");
  const post = async (path, body) => {
    const res = await fetchImpl(root + path, { method: "POST", headers: { "Content-Type": "application/json", ...(getHeaders ? await getHeaders() : {}) }, body: JSON.stringify(body ?? {}) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out?.error || `HTTP ${res.status}`), { status: res.status });
    return out;
  };
  const opened = await post("/web-sessions", {});
  const id = opened.session_id, secret = opened.secret;
  const status = () => post("/web-sessions/status", { session_id: id, secret });
  /** Polls until the app approves (resolves the approval) or the session ends (rejects). */
  async function wait({ signal, intervalMs = 2000 } = {}) {
    for (;;) {
      if (signal?.aborted) throw Object.assign(new Error("Approval cancelled."), { name: "AbortError" });
      const s = await status();
      if (s.state === "approved") {
        approval = { id, secret, approvedUntil: Number(s.approved_until), writeOnly: Boolean(s.write_only), base: root };
        return currentWebSession();
      }
      if (s.state === "denied") throw new Error("The app declined this browser.");
      if (s.state === "expired") throw new Error("The code expired. Start again.");
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }
  return { id, code: opened.code, expiresAt: Number(opened.expires_at), status, wait };
}

/**
 * An approval to write with: the current one, or a new one the person gives in
 * the app (through the registered gate, or the built-in prompt).
 */
export async function approveThisBrowser({ base = "/api/ledger", fetchImpl, getHeaders, appName = "the app" } = {}) {
  const existing = currentWebSession();
  if (existing) return existing;
  const session = await openWebSession({ base, fetchImpl, getHeaders });
  if (gate) await gate(session);
  else await builtInPrompt(session, appName);
  const fresh = currentWebSession();
  if (!fresh) throw new Error("This browser wasn't approved.");
  return fresh;
}

/** Whether a refusal asks for a browser approval (the ledger API's 401 without attestation). */
export function needsWebSession(err) {
  return err?.status === 401 && /web session|X-Attest-Token|approve/i.test(String(err?.message || ""));
}

// The built-in prompt: a modal <dialog> with the code, for pages that don't
// register their own gate. Plain DOM, styled by the page's own font and colors.
async function builtInPrompt(session, appName) {
  if (typeof document === "undefined") throw new Error(`Approve this browser in ${appName}: code ${session.code}.`);
  const dialog = document.createElement("dialog");
  dialog.setAttribute("aria-labelledby", "shyware-approve-title");
  dialog.style.cssText = "max-width:22rem;border:1px solid currentColor;border-radius:12px;padding:1.5rem;font:inherit;color:inherit;background:Canvas;text-align:center";
  const title = Object.assign(document.createElement("h2"), { id: "shyware-approve-title", textContent: "Approve this browser" });
  title.style.cssText = "margin:0 0 .5rem;font-size:1.15rem";
  const lead = Object.assign(document.createElement("p"), { textContent: `Open ${appName} on your phone and enter this code:` });
  lead.style.cssText = "margin:0 0 1rem";
  const code = Object.assign(document.createElement("p"), { textContent: session.code });
  code.setAttribute("aria-live", "polite");
  code.style.cssText = "margin:0 0 1rem;font-size:2.5rem;font-weight:600;letter-spacing:.3em;font-variant-numeric:tabular-nums";
  const note = Object.assign(document.createElement("p"), { textContent: "Nothing is saved in this browser. The approval lasts an hour." });
  note.style.cssText = "margin:0 0 1rem;font-size:.85rem;opacity:.75";
  const cancel = Object.assign(document.createElement("button"), { type: "button", textContent: "Cancel" });
  cancel.style.cssText = "font:inherit;padding:.5rem 1.25rem;border-radius:8px;border:1px solid currentColor;background:transparent;color:inherit;cursor:pointer";
  dialog.append(title, lead, code, note, cancel);
  document.body.append(dialog);
  const controller = new AbortController();
  cancel.addEventListener("click", () => controller.abort());
  dialog.addEventListener("cancel", () => controller.abort());
  dialog.showModal();
  try {
    await session.wait({ signal: controller.signal });
  } finally {
    dialog.close();
    dialog.remove();
  }
}
