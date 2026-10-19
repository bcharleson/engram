# OpenShart: Production Hardening Implementation Plan

**Date**: 2026-02-17
**Status**: Recommendation — Pending Approval
**Prepared by**: Security Engineering
**Estimated Total Effort**: ~47 developer-hours (~6 developer-days)

---

## Executive Summary

OpenShart is a security framework for AI agent memory management that provides encrypted storage via Shamir's Secret Sharing and AES-256-GCM. A comprehensive security assessment identified **critical data integrity gaps** that allow silent data corruption, along with several cryptographic and compliance issues.

This document presents a phased implementation plan to transform OpenShart from its current state into a production-ready, security-hardened framework. The plan is organized into four phases, prioritized by severity and effort.

## Fast-Track Rollout Strategy (Theoretical + Easy to Implement)

To maximize speed without weakening security posture, use a strict **gate model**:

### Gate A — Integrity Core (must ship first)
- Implement Phase 0.
- Implement Phase 1A (R-1), 1B (R-3), 1C (R-4).
- Add minimal access-control normalization in `openshart.ts`/`access-control.ts` so `recall`, `search`, `list`, `export`, and `forget` never skip authorization checks.
- Add one policy entrypoint: fail-closed if identity/tenant context is missing or malformed.

### Gate B — Abuse + Compliance Baseline
- Implement Phase 2A (QW-1), 2B (QW-2), 2C (QW-3), 2E (QW-5), 2D (QW-4).
- Add practical rate limiting at API ingress for `search`, `recall`, `export`, `forget`.
- Add audit logging of auth failures + integrity failures and alert thresholds.
- This is the minimum viable "enterprise preview" state for internal pilots.

### Gate C — Protocol & Evidence
- Implement Phase 3 (ChainLock validation/integration) and targeted parts of Phase 4 (integrity, crypto, chainlock, attacks).
- Establish evidence outputs needed for SOC2/NIST-style reviews: tamper event reports, rotation logs, failed auth/replay/deletion traces.

### Gate D — Deferred MT/LT hard items (next sprint)
- MT-1/MT-2 mandatory access model clarification (MAC in recall/search), LT-2 real HSM/KMS, LT-3 signed audit export.
- Treat these as explicit architecture workstreams and do not begin normal feature expansion until at least one is assigned per sprint.

### Why this ordering is theoretically robust
- Gate A closes silent corruption classes first (hard security failure mode).
- Gate B stops exploitability and reduces evidence gaps (operational security).
- Gate C proves behavior under adversarial edge conditions.
- Gate D handles harder architectural controls once core controls are stable.

### Current State

| Dimension | Status | Detail |
|---|---|---|
| **Data Integrity** | ❌ Critical gaps | No content hash, no share HMAC, no metadata integrity protection |
| **Crypto Correctness** | ⚠️ Mostly correct | AES-GCM is solid; hand-rolled timing comparisons and modulo bias present |
| **Compliance** | ⚠️ Partially real | SOC2 CC8.1 hardcoded as PASS; PII values exposed in detection results |
| **ChainLock Protocol** | ⚠️ Functional, unvalidated | No tests; content hash not integrated into protocol path |
| **Test Coverage** | ❌ Zero tests | Vitest configured but no test files exist |

### Key Risk

> **Today, if an attacker has write access to the storage layer and modifies `meta.threshold`, the system returns fabricated content with zero detection.** Phase 1A eliminates this entire class of attack in approximately 4 hours of development effort.

---

## Phase 0: Foundation (~2 hours)

**Goal**: Establish a working build, test infrastructure, and a green baseline.

### Tasks

| # | Task | Detail |
|---|---|---|
| 0.1 | Install dependencies | `npm install` — all deps are currently UNMET |
| 0.2 | Verify build | `npx tsc --noEmit` must pass cleanly |
| 0.3 | Create vitest config | `vitest.config.ts` at repo root |
| 0.4 | Create baseline smoke test | `test/smoke.test.ts` — store → recall roundtrip |
| 0.5 | Verify test runs | `npx vitest run` — 1 test passes |

### Success Criteria

- `npm test` passes with 1 green smoke test
- `tsc --noEmit` reports zero errors

---

## Phase 1: Critical Integrity Fixes (~12 hours)

**Goal**: Eliminate all silent data corruption paths. After this phase, no form of storage-layer tampering can produce wrong content without detection.

### Phase 1A: R-1 — Content Hash Verification (CRITICAL)

**The single most impactful change in the entire plan.**

| Property | Value |
|---|---|
| **Severity** | CRITICAL |
| **Effort** | ~4 hours |
| **Lines changed** | ~35 across 5 files |
| **Breaking changes** | None — optional field, backward compatible |

#### Problem

There is currently **zero mechanism** to verify that reconstructed content matches the original. Shamir reconstruction silently produces wrong output on corrupted shares. A tampered `meta.threshold` causes reconstruction with the wrong polynomial degree — wrong content, zero detection.

#### Solution

Compute `SHA-256(content)` during `store()`, save it in `MemoryMeta.contentHash`. After reconstruction in `recall()`, recompute and compare. Throw `OpenShartIntegrityError` on mismatch.

#### Files to Modify

| File | Change |
|---|---|
| `src/core/types.ts` | Add `contentHash?: string` to `MemoryMeta` interface |
| `src/core/openshart.ts` | Import `createHash`; compute hash in `store()`; verify in `recall()`; add `OpenShartIntegrityError` class |
| `src/storage/sqlite.ts` | Add `content_hash TEXT` column to `memory_meta` table; update `putMeta()` and `rowToMeta()` |
| `src/storage/memory.ts` | No changes needed (stores full `MemoryMeta` object) |
| `src/index.ts` | Export `OpenShartIntegrityError` |



#### What This Catches

| Attack | Previously Detected? | Now Detected? |
|---|---|---|
| Tampered `meta.threshold` | ❌ Silent wrong output | ✅ Hash mismatch → throw |
| Corrupted Shamir shares | ❌ Silent wrong output | ✅ Hash mismatch → throw |
| UTF-8 decoding errors | ⚠️ U+FFFD replacement chars | ✅ Hash mismatch → throw |
| Fragment replay (old version) | ❌ Old content returned | ✅ Hash mismatch → throw |
| Bit-flip in storage | ❌ or AES-GCM catches | ✅ Hash mismatch → throw |

#### Migration

- `contentHash` is optional (`?:` in the interface)
- Existing memories without `contentHash` skip verification (graceful degradation)
- New memories get full verification automatically
- **Zero breaking changes to the public API**

---

### Phase 1B: R-3 — AES-GCM Error Wrapping

| Property | Value |
|---|---|
| **Severity** | HIGH |
| **Effort** | ~1 hour |
| **Lines changed** | ~15 across 2 files |
| **Breaking changes** | None |

#### Problem

`reconstructContent()` in `fragment-engine.ts` propagates raw OpenSSL errors (`Error: Unsupported state or unable to authenticate data`). The ChainLock path catches and wraps these (line 200-208 of `protocol.ts`) but the standard path does not.

#### Solution

Wrap `aesDecrypt()` calls in try/catch in both `fragment-engine.ts` (lines 106-111) and `protocol.ts` `bypassRecall()` (line 303). Throw `OpenShartIntegrityError` with descriptive message including memory ID and fragment index.

#### Files to Modify

| File | Change |
|---|---|
| `src/fragments/fragment-engine.ts` | Wrap `aesDecrypt` in try/catch (lines 106-111); throw `OpenShartIntegrityError` |
| `src/chainlock/protocol.ts` | Wrap `aesDecrypt` in `bypassRecall()` (line 303); throw `ChainLockError('DECRYPTION')` for consistency |

---

### Phase 1C: R-4 — Meta Threshold Integrity

| Property | Value |
|---|---|
| **Severity** | CRITICAL |
| **Effort** | ~4 hours |
| **Lines changed** | ~25 across 3 files |
| **Breaking changes** | None — optional field, backward compatible |

#### Problem

An attacker with storage access can modify `meta.threshold` to cause reconstruction with the wrong number of shares. This produces silently wrong output (caught by R-1 content hash, but R-4 catches it *before* reconstruction even starts).

#### Solution

Compute `HMAC-SHA256(encryptionKey, id + ":" + threshold + ":" + fragmentCount)` during `store()`, save as `MemoryMeta.metaIntegrityTag`. Verify in `recall()` before using `meta.threshold` for reconstruction. Throw `OpenShartIntegrityError` on mismatch.

#### Files to Modify

| File | Change |
|---|---|
| `src/core/types.ts` | Add `metaIntegrityTag?: string` to `MemoryMeta` interface |
| `src/core/openshart.ts` | Compute HMAC in `store()`; verify in `recall()` before reconstruction |
| `src/storage/sqlite.ts` | Add `meta_integrity_tag TEXT` column; update `putMeta()` and `rowToMeta()` |

#### Defense-in-Depth

R-4 (meta HMAC) and R-1 (content hash) provide **two independent layers** of protection:
- R-4 catches metadata tampering *before* reconstruction (fast, cheap)
- R-1 catches *any* corruption including novel attacks *after* reconstruction (comprehensive)

---

### Phase 1 Success Criteria

The following tests must pass after Phase 1 is complete:

1. **Tampered content detected** — modify a fragment's ciphertext in storage → `recall()` throws `OpenShartIntegrityError`
2. **Threshold tampering detected** — modify `meta.threshold` in storage → `recall()` throws `OpenShartIntegrityError` (R-4 catches before reconstruction; R-1 catches after)
3. **AES-GCM errors wrapped** — tamper with auth tag → typed `OpenShartIntegrityError`, not raw OpenSSL error
4. **Backward compatibility preserved** — memories stored without `contentHash`/`metaIntegrityTag` still recall successfully

---

## Phase 2: Quick Security Wins (~14 hours)

**Goal**: Fix all known cryptographic and compliance issues that require < 50 lines each.

### Phase 2A: QW-1 — Replace Hand-Rolled Timing Comparisons

| Property | Value |
|---|---|
| **Severity** | MEDIUM (timing side-channel) |
| **Effort** | ~2 hours |
| **Lines changed** | ~8 per file (2 files) |
| **Breaking changes** | None |

#### Problem

Both `src/chainlock/temporal.ts` (lines 76-87) and `src/keys/hsm.ts` (lines 127-132) implement manual constant-time comparison via XOR accumulation. While functionally correct, this approach is fragile — compiler optimizations or JIT behavior could introduce timing variance.

#### Solution

Replace with Node.js `crypto.timingSafeEqual()` which delegates to OpenSSL's constant-time implementation.

#### Files to Modify

| File | Lines | Change |
|---|---|---|
| `src/chainlock/temporal.ts` | 76-87 | Replace manual XOR loop with `timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signed.signature, 'hex'))` |
| `src/keys/hsm.ts` | 127-132 | Replace manual comparison with `timingSafeEqual(expected, signature)` |

---

### Phase 2B: QW-2 — Fisher-Yates Rejection Sampling

| Property | Value |
|---|---|
| **Severity** | LOW (modulo bias in sequence generation) |
| **Effort** | ~2 hours |
| **Lines changed** | ~15 |
| **Breaking changes** | None |

#### Problem

`src/chainlock/sequence.ts` lines 39-40 use `randomBytes(4).readUInt32BE(0) % (i + 1)` which introduces modulo bias. For security-critical sequence ordering, any bias is unacceptable.

#### Solution

Implement rejection sampling: compute the largest multiple of `range` that fits in a `uint32`, discard random values ≥ that limit, retry. This produces exactly uniform output.

```
const range = i + 1;
const limit = Math.floor(0x100000000 / range) * range;
let rand: number;
do { rand = randomBytes(4).readUInt32BE(0); } while (rand >= limit);
const j = rand % range;
```

#### File to Modify

| File | Lines | Change |
|---|---|---|
| `src/chainlock/sequence.ts` | 39-40 | Replace modulo with rejection sampling loop |

---

### Phase 2C: QW-3 — Real SOC2 CC8.1 Verification

| Property | Value |
|---|---|
| **Severity** | HIGH (compliance blocker) |
| **Effort** | ~3 hours |
| **Lines changed** | ~20 |
| **Breaking changes** | None |

#### Problem

`src/compliance/soc2.ts` lines 81-86 hardcode CC8.1 (encryption at rest) as `PASS` without actually verifying anything. This makes the SOC2 report meaningless for this control.

#### Solution

Replace with real verification: sample a random fragment from storage and confirm it has valid AES-256-GCM envelope fields (non-empty ciphertext, 12-byte IV, 16-byte auth tag). Return `WARNING` if no stored data to verify, `FAIL` if crypto fields are missing.

#### File to Modify

| File | Lines | Change |
|---|---|---|
| `src/compliance/soc2.ts` | 81-86 | Replace hardcoded PASS with actual fragment sampling and verification |

---

### Phase 2D: QW-4 — Redact PII Values in Detection Results

| Property | Value |
|---|---|
| **Severity** | MEDIUM (data exposure) |
| **Effort** | ~2 hours |
| **Lines changed** | ~10 |
| **Breaking changes** | ⚠️ `PIIDetection.value` changes from raw to masked |

#### Problem

`src/pii/detector.ts` line 98 includes the raw PII value (e.g., actual SSN `123-45-6789`) in `PIIDetection.value`. This value appears in audit logs and is returned to callers, defeating the purpose of PII detection.

#### Solution

Add a `maskValue()` helper that masks detected PII values based on type:
- SSN/Credit Card: `***6789` (last 4 only)
- Email: `j***@example.com`
- Default: first and last character visible

#### File to Modify

| File | Lines | Change |
|---|---|---|
| `src/pii/detector.ts` | ~93-99 | Add `maskValue()` helper; apply to detection results |

#### Breaking Change Note

`PIIDetection.value` will contain masked text instead of raw text. The `redactPII()` function uses `start`/`end` offsets (not `.value`), so it continues to work correctly. Callers that depend on raw `.value` must switch to using offset-based extraction.

---

### Phase 2E: QW-5 — SecureBuffer for Master Key

| Property | Value |
|---|---|
| **Severity** | MEDIUM (key hygiene) |
| **Effort** | ~3 hours |
| **Lines changed** | ~15 |
| **Breaking changes** | ⚠️ Input buffer zeroed after `init()` |

#### Problem

The master encryption key in `src/core/openshart.ts` line 90 is stored as a plain `Buffer`. The existing `SecureBuffer` class (`src/keys/destruction.ts`) provides DoD 5220.22-M 3-pass destruction, but it is not used for the most important key in the system.

#### Solution

Wrap `encryptionKey` in `SecureBuffer` in the constructor. Update all references to use `.value`. Call `.destroy()` in `close()`.

#### File to Modify

| File | Change |
|---|---|
| `src/core/openshart.ts` | Change `encryptionKey: Buffer` → `encryptionKey: SecureBuffer`; wrap in constructor; use `.value` at all crypto call sites; destroy in `close()` |

#### Breaking Change Note

`SecureBuffer` zeroes the source buffer on construction. This means the `Buffer` passed to `OpenShart.init({ encryptionKey })` will be zeroed after initialization. Callers must not reuse the buffer. This is actually desirable — it prevents key material lingering in the caller's scope.

---

### Phase 2 Success Criteria

1. **QW-1**: `verifyTimestamp()` and `HSMProvider.verify()` use `crypto.timingSafeEqual` — no hand-rolled XOR loops
2. **QW-2**: `generateSequence()` produces statistically uniform output (chi-squared test, p > 0.01 over 10,000 runs)
3. **QW-3**: SOC2 CC8.1 returns `WARNING` on empty backend, verified `PASS` on backend with stored data
4. **QW-4**: `detectPII('SSN 123-45-6789')` returns `value: '***6789'`, not `'123-45-6789'`
5. **QW-5**: Master key buffer is zeroed after `close()` — `key.every(b => b === 0)` is true

---

## Phase 3: ChainLock Validation & Integration (~8 hours)

**Goal**: Verify ChainLock's claimed security properties, integrate integrity fixes, ensure consistency across both recall paths.

### 3.1 Security Property Verification

ChainLock claims three security properties. Assessment based on source code review:

| Claimed Property | Implementation | Verdict |
|---|---|---|
| **Temporal binding** — each step must complete within a time window | `checkStepWindow()` uses `process.hrtime.bigint()` (monotonic clock) with HMAC-signed timestamps. Enforced on every step. | ✅ **Valid** — monotonic clock prevents time manipulation, HMAC prevents timestamp forgery |
| **Sequence secrecy** — fragment decryption order is cryptographically random and secret | Sequence generated via Fisher-Yates (QW-2 fixes bias), encrypted with AES-GCM using HKDF-derived key, rotated after each recall. | ✅ **Valid** — knowing the order requires the master key. Rotation prevents replay. |
| **Chain token linkage** — each step's token depends on the previous step's output | `produceChainToken()` takes `previousTokenValue` as input. First step seeds from `sessionNonce`. HMAC chain: `HMAC(shareBuffer \|\| step \|\| hrtime \|\| prevToken \|\| nonce)`. | ✅ **Valid** — breaking the chain requires skipping a step, which requires the previous token. |

### 3.2 Critical Limitation

> **ChainLock operates at the protocol level** (which fragments, in what order, within what timeframe) **but does NOT verify the content of reconstructed data.** It prevents unauthorized access patterns but not storage-layer corruption.

This means **R-1 (content hash) is essential even for ChainLock-protected memories.** The current architecture correctly handles this: ChainLock returns content to `openshart.ts recall()`, which then runs the hash check. No additional wiring needed.

### 3.3 Integration Tasks

| Task | Detail |
|---|---|
| Verify R-3 error wrapping in `bypassRecall()` | Ensure `protocol.ts` `bypassRecall()` wraps AES-GCM errors as `ChainLockError('DECRYPTION')` consistently with the full protocol path |
| Verify content hash flows through ChainLock | Confirm `openshart.ts recall()` runs content hash check on ChainLock-returned content (it does — no changes needed) |
| Add ChainLock-specific tests | Protocol flow, temporal violations, lockdown triggers, sequence rotation, timing anomaly detection |

### 3.4 ChainLock Test Scenarios

1. **Temporal violation** — configure `stepWindowMs: 1` → recall should throw `ChainLockError('TEMPORAL')`
2. **Wrong key** — attempt recall with different master key → `ChainLockError('DECRYPTION')` or `ChainLockError('SEQUENCE')`
3. **Lockdown trigger** — cause 3 failures → `isLockedDown()` returns true → subsequent recall blocked
4. **Sequence rotation** — successful recall increments `rotatedSequence.version`
5. **Content integrity through ChainLock** — tamper with storage → `OpenShartIntegrityError` (from hash check after ChainLock completes)
6. **Timing anomaly** — uniform step timings detected as automated attack; natural variance passes

---

## Phase 4: Comprehensive Test Suite (~16 hours)

**Goal**: Provide proof that the framework is secure through a test suite that exercises every integrity check, error path, and attack scenario.

### 4.1 Recommended Test Structure

```
test/
├── smoke.test.ts                   # Phase 0 — basic roundtrip
├── integrity/
│   ├── content-hash.test.ts        # R-1 hash verification
│   ├── error-wrapping.test.ts      # R-3 proper error types
│   ├── meta-integrity.test.ts      # R-4 HMAC on metadata
│   └── backward-compat.test.ts     # Old data graceful degradation
├── crypto/
│   ├── timing-safe.test.ts         # QW-1 timingSafeEqual
│   ├── fisher-yates.test.ts        # QW-2 uniformity
│   ├── aes-gcm.test.ts             # Encryption correctness
│   └── shamir.test.ts              # Secret sharing correctness
├── compliance/
│   ├── soc2.test.ts                # QW-3 real verification
│   ├── pii-redaction.test.ts       # QW-4 masking
│   └── key-hygiene.test.ts         # QW-5 SecureBuffer
├── chainlock/
│   ├── protocol.test.ts            # Full protocol flow
│   ├── breach-detection.test.ts    # Lockdown + anomaly
│   └── sequence.test.ts            # Sequence generation + rotation
├── attacks/
│   ├── storage-tampering.test.ts   # Direct DB modification attacks
│   ├── threshold-attack.test.ts    # Threshold manipulation
│   ├── fragment-swap.test.ts       # Cross-memory fragment injection
│   └── replay-attack.test.ts       # Fragment replay detection
└── e2e/
    ├── store-recall.test.ts        # Full lifecycle
    ├── search.test.ts              # Search + access control
    └── forget.test.ts              # Secure deletion verification
```

### 4.2 Critical Attack Scenario Tests

These tests prove the system is secure by demonstrating that specific attacks **fail**:

| Attack Scenario | Expected Outcome |
|---|---|
| Modify ciphertext in storage | Detected by AES-GCM auth tag → `OpenShartIntegrityError` |
| Modify auth tag in storage | Detected by AES-GCM → `OpenShartIntegrityError` |
| Modify IV in storage | Detected by AES-GCM → `OpenShartIntegrityError` |
| Lower `meta.threshold` | Detected by R-4 HMAC (before reconstruction) and R-1 content hash (after reconstruction) |
| Swap fragment from memory A into memory B | Detected by HKDF key derivation (key includes memoryId → wrong key → AES-GCM fails) |
| Replay old fragments after update | Detected by R-1 content hash (old content hash ≠ new content hash) |
| Uniform timing in ChainLock steps | Detected by `BreachDetector.detectTimingAnomaly()` |

### 4.3 Coverage Targets

| Module | Target | Rationale |
|---|---|---|
| `fragments/*` | 95%+ | Core crypto pipeline — every path matters |
| `core/openshart.ts` | 90%+ | Main API — all error paths exercised |
| `chainlock/*` | 85%+ | Security protocol — all violation types tested |
| `compliance/*` | 80%+ | Compliance claims must be verifiable |
| `storage/*` | 75%+ | Backend correctness |
| `pii/*` | 80%+ | PII detection accuracy |

---

## Summary: Phased Execution Plan

| Phase | Focus | Effort | Success Criteria | Breaking Changes |
|---|---|---|---|---|
| **0** | Foundation | ~2h | `npm test` passes 1 smoke test | None |
| **1A** | R-1: Content hash | ~4h | Tampered data detected, old data still works | None (optional field) |
| **1B** | R-3: Error wrapping | ~1h | AES-GCM errors throw typed errors | None |
| **1C** | R-4: Meta integrity | ~4h | Threshold tampering detected before reconstruction | None (optional field) |
| **2A** | QW-1: timingSafeEqual | ~2h | Timing comparisons use stdlib | None |
| **2B** | QW-2: Fisher-Yates | ~2h | Chi-squared uniformity test passes | None |
| **2C** | QW-3: SOC2 CC8.1 | ~3h | Empty backend → WARNING, real data → verified PASS | None |
| **2D** | QW-4: PII redaction | ~2h | `detectPII()` returns masked values | ⚠️ `PIIDetection.value` changes |
| **2E** | QW-5: SecureBuffer | ~3h | Key zeroed after `close()` | ⚠️ Input buffer zeroed on init |
| **3** | ChainLock validation | ~8h | Protocol properties tested, integrity wired in | None |
| **4** | Full test suite | ~16h | 90%+ coverage, all attack scenarios fail | None |

**Total**: ~47 hours (~6 developer-days)

---

## Recommended Sprint Plan

### Sprint 1 (Week 1): Foundation + Critical Integrity

**Phases 0 + 1 (A, B, C)**

- Install dependencies, establish build and test infrastructure
- Implement content hash verification (R-1)
- Implement AES-GCM error wrapping (R-3)
- Implement meta threshold integrity (R-4)

**End state**: All silent data corruption paths eliminated. Test infrastructure established. **This is the minimum viable security milestone.**

### Sprint 2 (Week 2): Quick Security Wins

**Phase 2 (A through E)**

- Replace hand-rolled timing comparisons (QW-1)
- Fix Fisher-Yates modulo bias (QW-2)
- Implement real SOC2 CC8.1 verification (QW-3)
- Redact PII values in detection results (QW-4)
- Wrap master key in SecureBuffer (QW-5)

**End state**: All known cryptographic and compliance issues fixed.

### Sprint 3 (Week 3): Validation + Test Suite

**Phases 3 + 4**

- Validate ChainLock security properties with tests
- Build comprehensive test suite with attack scenarios
- Achieve 90%+ coverage on critical modules

**End state**: ChainLock validated. Comprehensive attack scenario tests proving security claims.

---

## Post-Implementation: Enterprise Readiness Checklist

After all 4 phases are complete, the framework can make the following claims with supporting evidence:

| Claim | Evidence |
|---|---|
| ✅ No silent data corruption | R-1 content hash + R-4 meta HMAC + AES-GCM auth tags |
| ✅ Tamper detection at every layer | Storage → AES-GCM; Metadata → HMAC; Content → SHA-256 |
| ✅ Correct cryptographic primitives | `timingSafeEqual`, rejection sampling, standard Node.js `crypto` |
| ✅ Real compliance verification | SOC2 CC8.1 actually tests fragment encryption |
| ✅ PII never exposed in logs | Masked values in `PIIDetection.value` |
| ✅ Key material hygiene | SecureBuffer + DoD 5220.22-M destruction on `close()` |
| ✅ ChainLock protocol validated | Temporal binding, sequence secrecy, chain linkage all tested |
| ✅ Attack scenarios proven to fail | 10+ specific attack tests in the suite |

---

## Appendix: Findings Not Addressed in This Plan

The following items from the full security assessment are **not covered** by this plan but should be addressed in future work:

| Item | Severity | Why Deferred |
|---|---|---|
| **MT-1: Mandatory access control** | CRITICAL | Requires architectural discussion — access control in `recall()` and `search()` is conditional on `role && department` being provided; omitting these fields silently skips ALL access control |
| **MT-2: Bell-LaPadula NRU in recall** | HIGH | NWD is wired into `store()`, but NRU is NOT wired into `recall()` — requires design decision on enforcement model |
| **MT-3: Rate limiting** | MEDIUM | Infrastructure concern — needs decision on per-agent vs per-memory vs global limits |
| **MT-4: Postgres TLS enforcement** | HIGH | Requires deployment infrastructure — `PostgresBackend` does not enforce `ssl: { rejectUnauthorized: true }` |
| **MT-5: Share HMAC integrity** | MEDIUM | Shamir share-level HMAC would catch corruption *before* reconstruction (defense-in-depth beyond R-1) — deferred due to format-breaking change |
| **LT-1: Agent authentication** | CRITICAL | Requires full identity system design — no agent authentication exists today |
| **LT-2: Real HSM/KMS integration** | HIGH | Requires cloud infrastructure — current `SoftwareHSMProvider` is a placeholder |
| **LT-3: Signed audit + SIEM export** | MEDIUM | Requires SIEM infrastructure selection and integration |

**Estimated total effort for deferred items**: ~320 developer-hours (~8 developer-weeks)
