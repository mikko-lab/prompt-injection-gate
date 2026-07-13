/**
 * Hash-chained, append-only audit log.
 *
 * Identical principle to the ai-transparency-gate project's audit log: every
 * entry commits to the hash of the previous entry, so a tampered or deleted
 * entry breaks the chain and is detectable by verifyChain(). Copied here
 * (rather than imported as a shared package) because this proto is
 * standalone; if both gates ship together in production, this should become
 * one shared package instead of two copies.
 */

export type GateVerdict = "PASS" | "ESCALATE" | "BLOCK";

export interface AuditEventInput {
  eventType: string;
  verdict: GateVerdict;
  payload: Record<string, unknown>;
}

export interface AuditRecord extends AuditEventInput {
  seq: number;
  timestamp: string;
  prevHash: string;
  hash: string;
}

export interface ChainVerification {
  valid: boolean;
  checkedEntries: number;
  brokenAtSeq?: number;
  reason?: string;
}

const GENESIS_HASH = "0".repeat(64);

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const cryptoObj: Crypto =
    (globalThis as unknown as { crypto?: Crypto }).crypto ??
    ((await import("node:crypto")).webcrypto as unknown as Crypto);
  const digest = await cryptoObj.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Deterministic JSON stringification so hashing doesn't depend on key insertion order. */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  const body = keys
    .map((k) => `${JSON.stringify(k)}:${canonicalize((value as Record<string, unknown>)[k])}`)
    .join(",");
  return `{${body}}`;
}

export class HashChainedAuditLog {
  private entries: AuditRecord[] = [];

  async append(input: AuditEventInput): Promise<AuditRecord> {
    const prevHash = this.entries.length > 0 ? this.entries[this.entries.length - 1].hash : GENESIS_HASH;
    const draft = {
      seq: this.entries.length,
      timestamp: new Date().toISOString(),
      eventType: input.eventType,
      verdict: input.verdict,
      payload: input.payload,
      prevHash,
    };
    const hash = await sha256Hex(canonicalize(draft));
    const record: AuditRecord = { ...draft, hash };
    this.entries.push(record);
    return record;
  }

  getEntries(): readonly AuditRecord[] {
    return this.entries;
  }

  toJSON(): string {
    return JSON.stringify(this.entries, null, 2);
  }

  /** Recomputes every hash from the raw fields and checks the prevHash linkage. */
  async verifyChain(): Promise<ChainVerification> {
    let expectedPrevHash = GENESIS_HASH;
    for (const entry of this.entries) {
      if (entry.prevHash !== expectedPrevHash) {
        return {
          valid: false,
          checkedEntries: entry.seq,
          brokenAtSeq: entry.seq,
          reason: `prevHash mismatch at seq ${entry.seq}: chain was rewritten or an entry was removed/reordered`,
        };
      }
      const { hash, ...rest } = entry;
      const recomputed = await sha256Hex(canonicalize(rest));
      if (recomputed !== hash) {
        return {
          valid: false,
          checkedEntries: entry.seq,
          brokenAtSeq: entry.seq,
          reason: `hash mismatch at seq ${entry.seq}: entry content was edited after the fact`,
        };
      }
      expectedPrevHash = entry.hash;
    }
    return { valid: true, checkedEntries: this.entries.length };
  }
}
