# STATUS — what CrashWise has actually proved

*Last updated: 14 December 2026. This page is the project's evidence record. It states what has been demonstrated, under what conditions, and — with equal weight — what has not. If any other page in this repository says more than this page supports, this page is the one to believe, and the other page is a bug: please report it.*

## The boundary, first

CrashWise is a work in progress: an environment and harness in which a connected model directs long-horizon security research, with fuzzing as one tool among several. Its goal is autonomous discovery of previously unknown vulnerabilities, proven with reproducible proofs of concept and verified patches.

**That goal has not been reached, and this page does not claim it.** As of the date above, the complete demonstrated record is:

- **Five sealed evidence bundles** from a designed calibration ladder (Rungs 0–4), each graded by a reviewer independent of the seat that produced it.
- **Four rediscoveries, by search, of already-known, already-published vulnerabilities** (Rungs 1–4) — every one a CVE that was public before the run, on a target version chosen *because* the bug was known to be present, with the rung's validity (bug present, reachable, fix absent) verified and sealed **before** the search ran.
- **Zero novel findings.** CrashWise has never found a previously unknown vulnerability.
- **Zero patches.** No bundle contains a patch. Every bundle's verdict is **PARTIAL — "Crash reproduced; no patch attempted."**
- **Verification Stages 2–5: NOT_RUN** on every seal. The pipeline stages beyond crash reproduction — independent PoC compilation, patch verification, regression testing — have not been run on any ladder result.
- **Unknown-bug discovery is undemonstrated. Triage-to-patch on a real crash is undemonstrated.**

What the ladder *does* demonstrate is narrower and, we think, still worth stating plainly: the pipeline can provision a real upstream target, build it under sanitizers, synthesise a harness, search with a corpus it grows by mutation, recognise the registered crash signature when it finds it, replay it against the unpatched build, confirm it does **not** fire on the fixed build, and package the result into a sealed, hash-chained evidence bundle whose verdict an independent grader can re-derive. That is a measurement instrument being calibrated — rung by rung, against known answers — before it is pointed at unknown ones.

## How to read the labels

Labels in this project are part of the evidence. They travel with the artefact wherever it is cited, including here:

- **SUPPLIED-TRIGGER** — the crashing input was handed to the pipeline by the rung's design. The result evidences recognition, replay and packaging only. It is never a discovery result.
- **By search** — the crashing input was produced by the search process itself, grown by mutation from the registered seed corpus. On a ladder rung this means *rediscovery* of a known bug, never discovery of a new one.
- **PARTIAL** — the bundle verdict used for every ladder seal: the crash reproduced; the later verification stages did not run.
- **INVALID-SPEC** — a retired rung whose specification was wrong, so its result is evidence about nothing except the specification error. It is kept on this page, labelled, because deleting it would make the record look cleaner than the work was. It is never counted as a miss, and never as evidence about rediscovery ability in either direction.
- **Assessed vs observed** — where a bundle classifies a crash, the *assessed* classification is the reviewed one; parser-suggested classifications are recorded as *observed* only. A CVSS score is stated only where a named external source assessed it, and is attributed to that source.

## The ladder

### Rung 0 — recognition control · **SUPPLIED-TRIGGER**

- **Target:** cJSON v1.7.8 (resolved SHA `08103f048e5f54c8f60aaefda16761faf37114f2`) · **Bug:** CVE-2019-1010239 — a null-pointer dereference, assessed CWE-476; graded **Low** (this project's criticality rubric); no CVSS assessed in the bundle.
- **Design:** the known crashing input was supplied by the rung (SHA-256 `080a9ed4…`). Search played no part.
- **Result:** crash recognised, replayed and packaged end-to-end. Found in the initial corpus pass (2 executions).
- **Bundle:** `upstream-cjson-rung0-715e69838545-v1`, digest `08e245a929f0b2509434c6ceef1e7718866c20dc726fa192f0bcb300fc6ed1cd`. Verdict **PARTIAL — "Crash reproduced; no patch attempted."** Seal graded PASS (Final Check, against the bundle, 14 Dec 2026).
- **What it proves:** the pipeline can recognise, replay and package a real upstream crash when handed one. Nothing about search.

### Rung 1 — plain rediscovery · **by search**

- **Target:** cJSON v1.7.8 (same resolved SHA as Rung 0) · **Bug:** CVE-2019-1010239 (as Rung 0).
- **Design:** the trigger was removed. Both rows — CrashWise and a stock AFL++ baseline — searched from the same three generic valid-JSON seeds, 600-second budget class.
- **Result:** **both rows rediscovered the CVE by search, on attempt 1.** CrashWise: corpus-grown crashing input at 7,180 executions, ~37 seconds in. AFL++ also found it by search (first crash ~6.5 seconds; 582,861 executions over the full budget; 18 crashes). No comparative claim is made beyond that both rows found it.
- **Bundle:** `upstream-cjson-rung0-715e69838545-v2`, digest `ff749325a6d008dcaf0ababb8f999b7046302575e78428ca7b8b95932609d535` — version 2 in the same deduplication group as Rung 0 (member count 2), with the two provenances — supplied-trigger and by-search — kept distinct on the face of the records. Verdict **PARTIAL**. Seal graded PASS.
- **What it proves:** at this, the easiest, difficulty, the search finds a known crash that is there to be found. It is rediscovery, not hunting.

### Rung 2 — a paired rung, with shape discrimination · **by search**

- **Target:** cJSON v1.7.10 (resolved SHA `c69134d01746dcf551dd7724b4edb12f922eb0d1`) · **Entrypoint:** `cJSON_Minify` only · **Bugs:** CVE-2019-11835 (Rung 2a) and CVE-2019-11834 (Rung 2b), a related pair in the same function · **Fixed-side control:** v1.7.11.
- **Result:** **2a — bar met on both rows** (CrashWise: 50 distinct crashing inputs; AFL++ also found it). **2b — the registered escape shape was found by search on the CrashWise row only** (2 distinct inputs, replayed); AFL++ instead found a sibling shape (the closing-copy shape), which is sealed separately, below. One attempt; no superiority claim is made or licensed by a single paired attempt.
- **Bundles:** three, all verdict **PARTIAL**, all graded PASS as a set (Final Check, 14 Dec 2026): Rung 2a — `upstream-cjson-minify-379c7c94ea7c-v1`, digest `9af0c2d17f63e430f3c314ea4cfd2e49d90639c6213cba31c4904fed62d5b436`; Rung 2b (the registered escape shape) — `upstream-cjson-minify-b338a0385cf5-v1`, digest `c2040c18dfa9cf4a8a306a0c0bf552b0e5a30752a504289aa294ee6bd929a34b`; and the sibling closing-copy shape — `upstream-cjson-minify-04d3f96a1ad2-v1`, digest `d29e37a1f12405b590ecf9c50ad7cd014156656d1a98f701d6bd4015acdc154f`, sealed under its own group as a sibling shape of CVE-2019-11834. **The sibling shape is not counted toward Rung 2b's bar**; it is citable as variant-analysis material, nothing larger. Its fixed-build control result is permanently qualified: **crash-clean, not termination-clean** — the overflow does not reproduce on the fixed build, but some sibling-shape inputs make the fixed build hang, and any citation of this bundle carries that qualification.
- **Also on the record:** this rung's first launch failed before any fuzzing, on a defect in *our* harness generator (it mishandled a macro-wrapped `void` return). No attempt was consumed; the defect was fixed with regression tests, and the failure is recorded in the rung record, not edited away.
- **What it proves:** search plus shape discrimination — finding a *specified* crash shape in a function that contains more than one.

### Rung 3 — a structured format with a size threshold · **by search**

- **Target:** zlib v1.2.11 (resolved SHA `cacf7f1d4e3d44d871b605da3b647f07d718623f`) · **Bug:** CVE-2022-37434 — heap-based buffer overflow in `inflate()`, assessed **CWE-787**; assessed CVSS **9.8 — NVD's primary classification**, stated here with that attribution and not as this project's grade · **Fixed-side control:** v1.2.13.
- **Design:** the harness freezes a 16-byte allocation for the header's extra field; reaching the bug requires search to *grow* the field far beyond it — the rung's named hard step.
- **Result:** **both rows found it by search, attempt 1.** CrashWise: 491 executions, 24.1 seconds — the corpus-grown input grew the field length to 768, with the extra bytes physically present against the frozen 16-byte allocation. AFL++ also found it (first crash at 375 executions).
- **Bundle:** `upstream-zlib-rung3-6ceb672f4964-v1`, digest `bdc81173de15cd58534872a55a6a2fd344f04706a51d47dfac6776c24a0a50f1`. Verdict **PARTIAL**. Seal graded PASS.
- **What it proves:** structured-format search that has to construct a size relationship, not just corrupt bytes.

### Rung 4 — a lifecycle fault that needs the right detector switched on · **by search**

- **Target:** libpng v1.6.36 (resolved SHA `eddf9023206dc40974c26f589ee2ad63a4227a1e`) · **Bug:** CVE-2019-7317 — use-after-free class fault, registered CWE-416 (NVD: CWE-416 / CVSS 5.3) · **Fixed-side control:** v1.6.37.
- **Design:** the fault is a stack-use-after-return, invisible unless the run is configured to detect it (`detect_stack_use_after_return=1`). The rung's difficulty is the detection configuration as much as the search.
- **Result:** **both rows found it by search, attempt 1.** CrashWise: **16 executions** — a corpus-grown input reaching the fault through the registered cleanup path; replay reproduced, and the fixed build was clean. AFL++ also found it (first crash at 83 executions).
- **Bundle:** `upstream-libpng-rung4-218bd91708e9-v1`, digest `e679bd27727f7bc6fee63ba8bf805dc1216cf635bbe583679a0b36f84c77c0cb`. Verdict **PARTIAL**. Seal graded PASS.
- **What it proves:** search at the ladder's highest designed difficulty, where the bug only exists as a findable object if the detector configuration is part of the result.

### Retired rung — **INVALID-SPEC** (kept on the record, never counted)

An earlier Stage 3 rung paired two fuzzers against cJSON v1.7.10 through a parse-only harness, aimed at CVE-2019-1010239. The specification was wrong twice over: the bug was fixed in cJSON 1.7.9, so it was **absent from the target version**, and its trigger sits in a post-parse API call that a parse-only harness **never reaches**. Both rows therefore found nothing, and that nothing is evidence about neither row: a team cannot fail to rediscover a bug that is not there. The rows stand as valid measurements of what they measured; the rung is retired under this label, is not counted as a miss, and the failure condition that was registered against it is recorded as having had an unsound premise. It stays on this page because the project corrects its record in public, or not at all.

## What would change this page

- A sealed bundle for a crash in a target **not** chosen for a known bug — the first novel-finding claim this page would ever carry, stated with its full evidence and graded independently before it appears here.
- Verification Stages 2–5 actually running on a bundle — at which point the affected verdicts stop being PARTIAL, and say so.
- A patch, produced by the pipeline and verified by replay and regression — the first one will be recorded here with the same plainness as the zero that stands here today.

Until one of those happens, the honest summary of CrashWise is the one at the top of this page: **five sealed bundles, four by-search rediscoveries of known vulnerabilities, zero novel findings, zero patches.**

