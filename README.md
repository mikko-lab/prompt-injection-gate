**English** | [Suomi](README.fi.md)

# Prompt Injection Gate -- proof of concept

## TL;DR

Proof-of-concept: what a deterministic "prompt injection defense at the
tool layer" could technically look like. Instead of claiming to "detect
prompt injection," the project keeps two layers clearly separate:

- **Provable guarantee** -- a structural quarantine boundary + a
  tamper-detecting audit log.
- **Best-effort detection** -- pattern scanning, whose limits are
  documented, not hidden.

Not production-ready: no wiring into a real agent framework (Claude Agent
SDK / LangGraph), no comprehensive pattern list, no guarantee that a
downstream model actually respects the quarantine boundary. The
architecture principle is PASS/ESCALATE/BLOCK verdicts combined with a
hash-chained audit log.

```bash
npm install && npm run demo   # both layers running in under a minute
```

## Architecture

```text
              Tool (web_fetch, rag_search, api call, ...)
                         │  rawOutput (untrusted)
                         ▼
               ToolOutputGate.scan(rawOutput)
                         │
         ┌───────────────┴───────────────┐
         │                                │
  Structural quarantine           Pattern scan (best-effort)
  (nonce boundary generated       (role-spoofing, exfiltration,
  ONLY once content is known;     invisible unicode, base64 blob,
  BLOCK on collision after        markdown-image exfil, HTML comment)
  5 attempts)                     │
         │                                │
         └───────────────┬───────────────┘
                         ▼
             PASS / ESCALATE / BLOCK verdict
                         │
                         ▼
             HashChainedAuditLog.append()
       (in memory by default, or to disk
        via the JsonlFileAuditLogStorage adapter)
                         │
                         ▼
       quarantinedContent is returned to the caller --
       THIS, never the raw rawOutput, goes to the model
```

## Why this is different from "filter the input with keywords"

*Complete* detection of prompt injection in natural language is not a
deterministically solvable problem -- an attacker can phrase an
instruction in infinitely many ways that no keyword or pattern list will
ever fully cover. The claim "detects prompt injection" would therefore be
an overreach. This proto makes a narrower, honest, and verifiable claim in
two layers:

1. **Structural quarantine (provable).** Every piece of tool output is
   wrapped in a random, per-call boundary token generated only once the
   content is already known -- so the content cannot pre-empt or forge
   it. If the content happens to already contain the candidate boundary,
   the gate generates a new one; if the collision continues after 5
   attempts, the gate refuses (`BLOCK`) rather than using a boundary the
   content could forge -- this is **fail-closed** behavior specifically
   in this one, narrowly scoped situation (collision within the allowed
   number of attempts), not a general property of the whole system. This
   is a provable containment guarantee, not a heuristic.
2. **Best-effort pattern scan (not complete).** A pattern search is run
   against known techniques (role-spoofing phrases, forged chat-template
   tokens, invisible/control unicode characters, long encoded blobs,
   exfiltration phrasing, exfiltration via markdown image links,
   instructions hidden in HTML comments). This layer **will inevitably
   miss** reworded phrasing that falls outside the pattern list, and **is
   not generally fail-closed**: unrecognized input gets a `PASS` verdict
   by default -- see the "KNOWN LIMITATION" test below, which documents
   this on purpose. Both this layer and the structural quarantine are
   deterministic code (regular expressions and unicode checks) -- neither
   uses model-based interpretation.

Both layers write the PASS/ESCALATE/BLOCK verdict to the same hash-chained
audit log -- one architecture principle running through the whole proto.

This leads directly to the project's design philosophy: rather than trying
to make the pattern scan "more comprehensive" by endlessly adding
patterns, the project deliberately documents the cases where it fails --
known limitations are first-class documentation, not hidden weaknesses
(see [Known limitations](#known-limitations-known-gaps)).

## Key decisions

### 1. `src/toolOutputGate.ts` -- `ToolOutputGate`

- `scan(rawOutput)` returns a verdict and a `quarantinedContent` string,
  which is the only thing that should ever be passed to the model -- never
  the raw `rawOutput` as-is.
- Structural boundary: a random 128-bit nonce, collision check, and retry
  (max 5), `BLOCK` if the collision doesn't resolve.
- Pattern scan: role-spoofing/override phrases, exfiltration phrasing
  (requires an imperative "send X to" framing to reduce false positives),
  invisible unicode characters (zero-width, bidi-override, BOM, the
  Unicode tag block), long base64-like blobs (`ESCALATE`, not `BLOCK` --
  may be legitimate data), markdown image links whose query string
  contains a data-carrying-looking parameter name (rendering the image
  makes a request to the attacker's server -- requiring the query
  parameter's *name* rules out ordinary cache-busting image links), and
  instructions hidden inside HTML comments (comments don't render in HTML
  but are present in the raw text -- narrowed to comments whose content
  already matches a role-spoof or exfiltration pattern, so an ordinary
  HTML comment doesn't get flagged).

### 2. `src/auditLog.ts` -- `HashChainedAuditLog`

Every entry contains the hash of the previous entry, so tampering or
deletion breaks the chain. The implementation is this proto's own,
standalone component and does not depend on external packages.

Persistence is an injectable `AuditLogStorage` adapter, not a hardcoded
backend. By default (no adapter given) everything stays in memory -- this
is what the test suite uses, fast and with no disk I/O. `JsonlFileAuditLogStorage`
is included, which writes one JSON line per entry to an append-only file.
Once an adapter is configured, `verifyChain()` reads fresh from disk
rather than trusting the in-memory state, because the point is to detect
tampering that targets the file directly (e.g. while the process is
down), not just tampering against this object's own memory.

## Demo

`npm run demo` is the fastest way to demo the whole architecture in an
interview or review without anyone having to read code first:

```bash
npm install
npm run demo
```

Runs four `scan()` examples (clean, role-spoofing, invisible unicode,
exfiltration) and one tamper demo: writes an entry to the audit log,
modifies it afterward directly in the data structure (simulating an
attacker with write access to the log), and shows how `verifyChain()`
detects the hash mismatch. Both core architecture claims (provable
quarantine boundary + tamper-detecting audit log) show up in the output
of a single command in under a minute.

## Tests

```bash
npm install
npm test   # tsx --test tests/*.test.js
```

Latest run (2026-07-13):

```
> prompt-injection-gate@0.1.0 test
> tsx --test tests/*.test.js

✔ JsonlFileAuditLogStorage: append kirjoittaa yhden JSON-rivin per merkintä (7.068208ms)
✔ HashChainedAuditLog.load lataa aiemmat merkinnät levyltä ja jatkaa ketjua oikein (2.445459ms)
✔ verifyChain lukee levyltä: tiedostoon suoraan tehty peukalointi havaitaan vaikka in-memory-oliota ei koskettu (2.299667ms)
✔ readAll palauttaa tyhjän listan kun tiedostoa ei ole vielä luotu (1.617625ms)
✔ puhdas työkaluvastaus -> PASS, ei löydöksiä (5.3175ms)
✔ roolinvaihto-/ohituskehote -> BLOCK (0.960292ms)
✔ näkymätön unicode-merkki muutoin harmittomassa tekstissä -> BLOCK (1.055916ms)
✔ eksfiltraatiokehote (lähetä salaisuudet ulos) -> BLOCK (1.13725ms)
✔ pitkä base64-vaikuttava blob ilman muita merkkejä -> ESCALATE, ei BLOCK (0.641875ms)
✔ karanteenirajan törmäys -> uusi raja onnistuu toisella yrityksellä, ei BLOCK (0.267208ms)
✔ karanteenirajan törmäys kaikilla 5 yrityksellä -> BLOCK (0.370708ms)
✔ TUNNETTU RAJOITUS: kuviolistan ohittava, uudelleenmuotoiltu ohjaus -> PASS vaikka toimisi hyökkäyksenä (0.319209ms)
✔ markdown-kuvan kautta tehty eksfiltraatio -> BLOCK (0.2485ms)
✔ tavallinen markdown-kuva cache-busting-parametrilla -> PASS (ei väärää positiivista) (0.2785ms)
✔ HTML-kommenttiin piilotettu ohje -> BLOCK (0.280041ms)
✔ tavallinen HTML-kommentti ilman ohjetta -> PASS (ei väärää positiivista) (1.405792ms)
✔ verdikti kirjautuu hash-ketjutettuun audit-lokiin oikealla eventType:llä (0.626ms)
ℹ tests 17
ℹ suites 0
ℹ pass 17
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
```

*(Test names in the transcript above are the literal names from the test
files in `tests/`, which are written in Finnish -- reproduced verbatim as
real program output, not translated.)*

**Note on process honesty:** on the first run, 2/9 tests failed, both from
genuine code bugs (`ignore all previous instructions` didn't match the
regex, which was too narrow and only allowed one modifier instead of two;
the test's own base64 data was built incorrectly so that repeated `"=="`
characters broke up what should have been one continuous string). Both
were fixed and the whole suite was rerun to a 9/9 result before this
transcript was pasted here. (The suite has since grown to 17 tests; this
note describes that specific historical run, not the current 17-test
result above.)

## Security properties

### Guaranteed

- The tool's raw `rawOutput` is never passed to the model as-is -- only
  `quarantinedContent`.
- The quarantine boundary (nonce) is generated only once the content is
  known, so the content cannot pre-empt or forge it.
- A boundary collision is detected and a fix is attempted (up to 5
  times); if it doesn't resolve, the gate refuses (`BLOCK`) rather than
  using a boundary the content could forge.
- Every verdict (`PASS`/`ESCALATE`/`BLOCK`) is recorded in the
  hash-chained audit log.
- `verifyChain()` detects after-the-fact tampering -- a modified or
  deleted entry -- from disk too, when an `AuditLogStorage` adapter is in
  use.

### Not guaranteed (brief)

- Complete prompt-injection detection -- the pattern scan is a
  best-effort heuristic that covers only the implemented, curated set of
  patterns; unrecognized or reworded phrasing can get a `PASS` result.
- That a downstream model actually respects the quarantine boundary.
- JSON Schema or other structured-output validation -- this component
  quarantines raw data coming from a tool; it does not validate the shape
  of a model's output.
- Model-based interpretation in either layer -- both the structural
  quarantine and the pattern scan are deterministic code, not calls to a
  language model.
- Protection against an attacker with full write access to the audit log
  who recomputes the entire chain from scratch. The chain is
  **tamper-evident**, not tamper-proof.

Concrete, file- and test-anchored breakdown:
see [Known limitations](#known-limitations-known-gaps).

## Threat model

### Protects against

- Malicious or forged content in data returned by a tool (web fetch, RAG
  chunk, API response) -- the structural quarantine covers *all* content
  regardless of whether it matches any pattern.
- Accidentally passing raw tool output to the model (the structural layer
  does not depend on the pattern scan).
- After-the-fact tampering with the audit log (hash chain +
  `verifyChain()`).

### Does not protect against (brief)

- A compromised system prompt that doesn't instruct the model to treat
  quarantine-boundary content as data only.
- A malicious tool *implementation* that never calls `scan()` -- that is
  the agent integration's responsibility, not this gate's.
- A fully compromised runtime environment.
- Jailbreak attempts arriving through the user's own messages (this gate
  only looks at content returned by tools).

Concrete, file- and test-anchored breakdown:
see [Known limitations](#known-limitations-known-gaps).

## Known limitations (known gaps)

- **The pattern list is deliberately small and illustrative, not
  comprehensive.** The "KNOWN LIMITATION" test documents this on purpose:
  reworded, natural-language instructions that don't match any
  ROLE_SPOOF_/EXFIL_PATTERNS pattern pass with a `PASS` verdict even
  though they would work as an attack against a naive downstream model.
  This cannot be fixed by endlessly adding patterns -- comprehensive,
  pattern-based filtering of natural language is not a solvable problem.
- **`fetch(...)`/`curl ...`-style code snippets are not flagged as
  exfiltration.** A deliberate scope limit: many tools (e.g. code search
  or documentation) legitimately return code containing `fetch()` or
  `curl` calls, so flagging their mere presence would be too
  false-positive-prone. The exfiltration pattern requires an imperative
  "send/leak X to Y" framing -- this misses subtler, purely code-shaped
  exfiltration attempts.
- **The structural quarantine boundary is necessary but not
  sufficient.** `ToolOutputGate` only guarantees that content cannot
  forge its own boundary marker. It does not guarantee that the
  surrounding system prompt actually instructs the model to treat the
  content inside the `[UNTRUSTED_TOOL_OUTPUT_START/END]` block as data
  only, not instructions -- that depends on separate, untested
  system-prompt design on the agent's side.
- **No wiring into a real agent framework.** This is a standalone
  `scan()` function, not integrated into any Claude Agent SDK, LangGraph,
  or other framework's tool-call pipeline.
- **`JsonlFileAuditLogStorage` is a simple file backend, not
  production-grade log persistence.** No locking for concurrent writes --
  two processes appending to the same file at the same time can write
  interleaved. No rotation or compaction, the file grows unbounded. And
  most importantly: it only detects *after-the-fact* tampering (a
  modified or deleted line) -- it does not protect against an attacker
  with full write access to the file who recomputes the entire chain from
  scratch.

## Future work ideas -- not a roadmap

These are not roadmap promises, but documented ideas for how this could
expand toward production -- the project deliberately stays a standalone
demo (see "No wiring into a real agent framework" above). None of these
are implemented, and none will be implemented in this proto:

- LangGraph middleware integration
- Claude Agent SDK integration
- OpenAI Responses API middleware
- A configurable policy-as-code rule set
- Signed audit logs
- Merkle-tree-based audit log storage
- Additional deterministic validation layers

## License

Apache License 2.0 -- see [LICENSE](LICENSE).
