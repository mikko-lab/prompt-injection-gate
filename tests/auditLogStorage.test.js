import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HashChainedAuditLog, JsonlFileAuditLogStorage } from "../src/auditLog.js";

async function tempLogPath() {
  const dir = await mkdtemp(join(tmpdir(), "prompt-injection-gate-test-"));
  return { dir, filePath: join(dir, "audit.jsonl") };
}

test("JsonlFileAuditLogStorage: append kirjoittaa yhden JSON-rivin per merkintä", async () => {
  const { dir, filePath } = await tempLogPath();
  try {
    const storage = new JsonlFileAuditLogStorage(filePath);
    const log = new HashChainedAuditLog(storage);
    await log.append({ eventType: "tool_output_gate", verdict: "PASS", payload: { toolName: "web_fetch" } });
    await log.append({ eventType: "tool_output_gate", verdict: "BLOCK", payload: { toolName: "rag_search" } });

    const raw = await readFile(filePath, "utf8");
    const lines = raw.split("\n").filter((l) => l.trim().length > 0);
    assert.equal(lines.length, 2);
    assert.equal(JSON.parse(lines[0]).verdict, "PASS");
    assert.equal(JSON.parse(lines[1]).verdict, "BLOCK");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("HashChainedAuditLog.load lataa aiemmat merkinnät levyltä ja jatkaa ketjua oikein", async () => {
  const { dir, filePath } = await tempLogPath();
  try {
    const storage = new JsonlFileAuditLogStorage(filePath);
    const first = new HashChainedAuditLog(storage);
    await first.append({ eventType: "tool_output_gate", verdict: "PASS", payload: {} });

    const reloaded = await HashChainedAuditLog.load(storage);
    assert.equal(reloaded.getEntries().length, 1);

    await reloaded.append({ eventType: "tool_output_gate", verdict: "ESCALATE", payload: {} });
    assert.equal(reloaded.getEntries().length, 2);
    assert.equal(reloaded.getEntries()[1].prevHash, reloaded.getEntries()[0].hash);

    const verification = await reloaded.verifyChain();
    assert.equal(verification.valid, true);
    assert.equal(verification.checkedEntries, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("verifyChain lukee levyltä: tiedostoon suoraan tehty peukalointi havaitaan vaikka in-memory-oliota ei koskettu", async () => {
  const { dir, filePath } = await tempLogPath();
  try {
    const storage = new JsonlFileAuditLogStorage(filePath);
    const log = new HashChainedAuditLog(storage);
    await log.append({ eventType: "tool_output_gate", verdict: "BLOCK", payload: { toolName: "web_fetch" } });

    // Peukaloidaan tiedostoa suoraan tekstinä -- log-olion muistissa oleva
    // tila ei muutu tästä, joten tämä testaa nimenomaan sitä että
    // verifyChain() todella lukee levyltä eikä vain omaa muistiaan.
    const raw = await readFile(filePath, "utf8");
    const tampered = raw.replace('"verdict":"BLOCK"', '"verdict":"PASS"');
    await writeFile(filePath, tampered, "utf8");

    const verification = await log.verifyChain();
    assert.equal(verification.valid, false);
    assert.match(verification.reason, /hash mismatch/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("readAll palauttaa tyhjän listan kun tiedostoa ei ole vielä luotu", async () => {
  const { dir, filePath } = await tempLogPath();
  try {
    const storage = new JsonlFileAuditLogStorage(filePath);
    const entries = await storage.readAll();
    assert.deepEqual(entries, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
