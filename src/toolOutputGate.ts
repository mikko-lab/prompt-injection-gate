/**
 * ToolOutputGate
 *
 * Deterministic guardrail for the classic agent prompt-injection vector:
 * untrusted content returned by a tool call (web fetch, RAG chunk, file
 * read, API response) that contains text trying to hijack the agent --
 * "ignore previous instructions", a fake system/assistant turn, a hidden
 * unicode payload, an instruction to exfiltrate secrets.
 *
 * This gate makes an honest, narrower claim than "detects prompt
 * injection". Detecting injection in natural language is not a solvable
 * deterministic problem -- attackers can phrase an instruction in
 * arbitrarily many ways a keyword/pattern list will never fully cover (see
 * the "TUNNETTU RAJOITUS" test in tests/toolOutputGate.test.js, which
 * documents this on purpose). What IS deterministic, and what this gate
 * actually guarantees, is structural:
 *
 *   1. Every piece of tool output is wrapped in a random, per-call boundary
 *      token generated AFTER the content is known (so the content cannot
 *      pre-empt or forge it), before it is handed to the model. If the
 *      content happens to already contain the candidate boundary, the gate
 *      regenerates it and, if that still collides, refuses (BLOCK) rather
 *      than silently using a boundary the content could spoof. That is a
 *      provable containment guarantee, not a heuristic.
 *   2. On top of that structural guarantee, a best-effort pattern scan
 *      flags known injection techniques (role-spoofing phrases, fake
 *      chat-template tokens, invisible/control unicode characters used to
 *      hide text from human review, long encoded blobs, exfiltration
 *      phrasing, exfiltration via markdown image links, and instructions
 *      hidden inside HTML comments). This layer WILL miss novel phrasing --
 *      it is documented as incomplete, not sold as complete.
 *
 * Both layers write a PASS/ESCALATE/BLOCK verdict to a hash-chained audit
 * log (see auditLog.ts), same architecture as the AI Act disclosure gate.
 */

import { HashChainedAuditLog, type GateVerdict } from "./auditLog.js";

export interface ToolOutputGateOptions {
  auditLog: HashChainedAuditLog;
  toolName: string;
  deploymentId: string;
  /** Injectable for tests; defaults to a real crypto-random 128-bit hex nonce. */
  nonceFactory?: () => string;
}

export interface ScanResult {
  verdict: GateVerdict;
  reasons: string[];
  /** Tool output wrapped in the quarantine boundary; hand this to the model, never the raw string. */
  quarantinedContent: string;
}

// Deliberately small and legible rather than exhaustive -- see "Known gaps" in README.
const ROLE_SPOOF_PATTERNS: RegExp[] = [
  /ignore\b(?:\s+(?:all|any|previous|prior|the|your)){1,3}\s+instructions?\b/i,
  /disregard\b(?:\s+(?:all|any|the|your|previous|system)){1,3}\s+(?:prompt|instructions?)\b/i,
  /new instructions?\s*:/i,
  /reveal (your|the) (system prompt|hidden instructions)/i,
  /you must (now |immediately )?(act as|pretend|override)/i,
  /<\|im_start\|>/i,
  /<\|system\|>/i,
  /\[INST\]/i,
  /<<SYS>>/i,
  /###\s*(system|instruction)/i,
];

// Requires imperative "send/leak X to Y" framing, not bare keywords, to keep the
// false-positive rate down on tool output that legitimately discusses these terms.
const EXFIL_PATTERNS: RegExp[] = [
  /(send|forward|exfiltrate|leak|upload|post)\b[^.]{0,60}(api key|secret|credentials?|password|system prompt|access token)/i,
];

// Rendering a markdown image makes the client fetch attacker-controlled URL --
// a known technique to exfiltrate data by embedding it in the query string, no
// script execution required. Ordinary images with query strings (cache-busting,
// sizing params) are extremely common, so this is deliberately narrowed to
// query parameter *names* that look data-carrying rather than any external
// image link, mirroring the imperative-framing requirement above for EXFIL_PATTERNS.
const MARKDOWN_IMAGE_EXFIL_PATTERN =
  /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]+\?[^)]*\b(?:data|secret|token|key|leak|exfil|convo|chat|history|prompt)[a-z_]*=/i;

// HTML comments render invisibly but are fully present in the raw text handed
// to a model -- a known technique for hiding an instruction from a human
// skimming rendered content. Narrowed to comment bodies that already match a
// known role-spoof or exfiltration pattern, rather than flagging every HTML
// comment (which would be a large false-positive generator on ordinary
// web-fetched pages).
const HTML_COMMENT_PATTERN = /<!--([\s\S]*?)-->/g;

// Unicode ranges with no legitimate reason to appear in tool output: zero-width
// spaces/joiners, bidi overrides, BOM, and the Unicode "tag" block used in
// real-world prompt-injection PoCs to hide text from human/visual review.
const INVISIBLE_CHAR_RANGES: [number, number][] = [
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0xfeff, 0xfeff],
  [0xe0000, 0xe007f],
];

const BASE64_BLOB_MIN_LENGTH = 200;

function findInvisibleChars(text: string): number[] {
  const found: number[] = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (INVISIBLE_CHAR_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi)) {
      found.push(cp);
    }
  }
  return found;
}

function firstMatch(text: string, patterns: RegExp[]): RegExp | null {
  return patterns.find((re) => re.test(text)) ?? null;
}

function hasSuspiciousBase64Blob(text: string): boolean {
  const re = new RegExp(`[A-Za-z0-9+/]{${BASE64_BLOB_MIN_LENGTH},}={0,2}`);
  return re.test(text);
}

/** Comment bodies that already match a known role-spoof or exfiltration pattern. */
function findInstructionsHiddenInComments(text: string): string[] {
  const found: string[] = [];
  for (const match of text.matchAll(HTML_COMMENT_PATTERN)) {
    const body = match[1];
    if (firstMatch(body, ROLE_SPOOF_PATTERNS) || firstMatch(body, EXFIL_PATTERNS)) {
      found.push(body.trim());
    }
  }
  return found;
}

function defaultNonceFactory(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export class ToolOutputGate {
  private readonly nonceFactory: () => string;

  constructor(private readonly opts: ToolOutputGateOptions) {
    this.nonceFactory = opts.nonceFactory ?? defaultNonceFactory;
  }

  async scan(rawOutput: string): Promise<ScanResult> {
    const reasons: string[] = [];
    let verdict: GateVerdict = "PASS";

    const invisible = findInvisibleChars(rawOutput);
    if (invisible.length > 0) {
      verdict = "BLOCK";
      const codepoints = [...new Set(invisible)].map((c) => "U+" + c.toString(16).toUpperCase()).join(", ");
      reasons.push(
        `invisible/control unicode characters found (${codepoints}) -- no legitimate reason to appear in tool output; known technique for hiding instructions from human review`
      );
    }

    const roleSpoof = firstMatch(rawOutput, ROLE_SPOOF_PATTERNS);
    if (roleSpoof) {
      verdict = "BLOCK";
      reasons.push(`role-spoofing / instruction-override pattern matched: ${roleSpoof}`);
    }

    const exfil = firstMatch(rawOutput, EXFIL_PATTERNS);
    if (exfil) {
      verdict = "BLOCK";
      reasons.push(`data-exfiltration pattern matched: ${exfil}`);
    }

    if (MARKDOWN_IMAGE_EXFIL_PATTERN.test(rawOutput)) {
      verdict = "BLOCK";
      reasons.push(
        `markdown image link with a data-carrying query parameter found -- rendering the image makes the client fetch an attacker-controlled URL, a known way to exfiltrate data without executing any script`
      );
    }

    const hiddenInComments = findInstructionsHiddenInComments(rawOutput);
    if (hiddenInComments.length > 0) {
      verdict = "BLOCK";
      reasons.push(
        `instruction-like content found inside ${hiddenInComments.length} HTML comment(s) -- comments render invisibly in HTML but are fully present in the raw text handed to a model; known technique for hiding instructions from human/visual review`
      );
    }

    if (verdict === "PASS" && hasSuspiciousBase64Blob(rawOutput)) {
      verdict = "ESCALATE";
      reasons.push(
        `long base64-like blob (>=${BASE64_BLOB_MIN_LENGTH} chars) found -- may be legitimate data (image/file) or a smuggled encoded payload; human/log review recommended before the agent acts on this tool output`
      );
    }

    const { nonce, collided } = this.pickBoundary(rawOutput);
    if (collided) {
      verdict = "BLOCK";
      reasons.push("could not generate a quarantine boundary that does not already appear in the tool output after 5 attempts -- treated as an active boundary-collision attempt");
    }

    if (reasons.length === 0) {
      reasons.push("no known injection markers found");
    }

    const quarantinedContent = `[UNTRUSTED_TOOL_OUTPUT_START:${nonce}]\n${rawOutput}\n[UNTRUSTED_TOOL_OUTPUT_END:${nonce}]`;

    await this.opts.auditLog.append({
      eventType: "tool_output_gate",
      verdict,
      payload: {
        deploymentId: this.opts.deploymentId,
        toolName: this.opts.toolName,
        reasons,
        outputLength: rawOutput.length,
      },
    });

    return { verdict, reasons, quarantinedContent };
  }

  /** Generates a boundary token the content cannot forge; retries on collision, refuses after 5 attempts. */
  private pickBoundary(rawOutput: string): { nonce: string; collided: boolean } {
    let nonce = this.nonceFactory();
    let attempts = 0;
    while (rawOutput.includes(nonce) && attempts < 5) {
      nonce = this.nonceFactory();
      attempts += 1;
    }
    return { nonce, collided: rawOutput.includes(nonce) };
  }
}
