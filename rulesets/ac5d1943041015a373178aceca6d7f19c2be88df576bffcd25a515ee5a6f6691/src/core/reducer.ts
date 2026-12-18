import type { ActKind, ActState, AnyEventEnvelope, CoreState, EventEnvelope, EventEnvelopeV2, Outcome } from "./types"
import { EDGE_TYPES, RAID_LIVE, RETIRED_EDGE_TYPES, claimName, isDead, nameHolders, releaseName, retiredEdgeTypeError, targetKey } from "./types"
import { CHAIN_TERMINUS_ACT_HASH, CHAIN_TERMINUS_ACT_ID, hashOf, keyFingerprint, sha256 } from "./canonical"
import { nameNorm, nameShape } from "./names"
import { LIMITS, firstTooLong } from "./limits"
import { GENESIS_DIALS, amendment16Version, amendment17Version, amendment18Version, assertDialPolicy, dialBig, dialBool, dialNum, dialPolicyError, forgeMinimumWhole, payoffRuleVersion } from "./dials"
import { activeJudges, lineageOnlyAgentFps, medianActiveRepMilli, quorumCrossing } from "./math"
import { examplesError, liveDefinitionFor, nextDefinitionVersion, trailerError } from "./definitions"
import { beginFx, cascadeEntry, fxCoinCredit, fxCoinDebit, fxStatus, refundMarketVotes, refundOpenStakes, ruleProvisionalAct, takeFx } from "./effects"
import { instanceAdjacency, ladderVia } from "./graph"
import { PROTOCOL_V2_FROM_SEQ, protocolActivationDialError } from "./activation"
import {
  PROTOCOL_V2_ACTIVE_RULESET,
  assertNoGenesisProtocolV2Ruleset,
  protocolV2RulesetAmendmentError,
  protocolV2RulesetDialError,
} from "./ruleset-policy"

export const COLLISION_PETITION_V2 = "COLLISION_PETITION_V2"
import { houseAgentMintsUsed } from "./founding-fleet"
import { tongueError } from "./tongue"
import { definitionPartHashes, entryPartHashes } from "./corrections"
import { attestationKey, attestationOf, liveAttester } from "./attesters"
import { actJudgmentError, applyActCommit, applyActReveal, isActMarket, sealedActMarkets, sealedScreen, sealedScreenVoteError, sweepSealedMarkets, validateActCommit, validateActReveal } from "./sealed"
import {
  applyCommit, applyContest, applyContestRebase, applyReveal, correctionFeasible, evaluateChallengeScreen, evaluateRaidScreen,
  executeChallengeRuling, executeRaidRuling, expireStaleCoalitions, replaceFeasible,
  staleDefinitionHead, sweepScreens, sweepScreensV2, targetFallen, validateCommit, validateContest, validateContestRebase, validateReveal, validateScreenVote,
} from "./ladder"
import { FORGE_PROOF_V3, applyIngotForged, applyIngotMelted, validateIngotForged, validateIngotMelted } from "./forge-receipts"

/**
 * The reducer — apply(state, event) → outcome. THE one place the rules live (DECOSTUME).
 *
 * Determinism contract: no I/O, no env, no wall clock, no randomness, no float in any
 * consensus decision. Iteration orders are sorted where they touch balances. Rulings are
 * DERIVED in the fold of the triggering VOTE_CAST (EVENTS.md D1) with effects applied in the
 * ruled order: ruling → author reward → vote settlement → coin settlement → cascade.
 *
 * Implemented: identity, filing (with the A7, Law 12 and Law 11e doors), judging, quorum.v1,
 * court rulings, attestation + holdback release, cascade, the full contest ladder including
 * mode REPLACE succession, coherence flags with the false-flag cost, Law 39 declared
 * collisions (D4), nudges, the gallery, the forge — and the governance layer: seq-scheduled
 * AMENDMENT_RATIFIED (rules change at their activation seq, never in place), LAW_ANCHORED,
 * KEY_EVENT rotation, and COMPENSATION (the A8 mirror: reflects a recorded burn, once).
 * Every EVENTS.md kind now folds. The remaining unknowns are versions, not kinds: a ratified
 * rule version this reducer does not implement halts the fold loudly rather than guessing.
 */

const LIVE = "PROVISIONAL"
// the name comparison in force comes from names.ts — Law 12 as revised by 12-ii and Amendment 16 Part E.

// ── payload readers (payloads carry amounts as decimal strings) ─────────────

const str = (p: Record<string, unknown>, k: string): string | null =>
  typeof p[k] === "string" && (p[k] as string).length > 0 ? (p[k] as string) : null

const amt = (p: Record<string, unknown>, k: string): bigint | null => {
  const v = p[k]
  if (typeof v !== "string" || !/^[0-9]+$/.test(v)) return null
  return BigInt(v)
}

const SHA256_HEX = /^[0-9a-f]{64}$/
/** Amendment 16 Part H — a model family is a short lowercase name, as the fleet has always written them. */
const MODEL_FAMILY = /^[a-z0-9][a-z0-9._-]*$/
/** Amendment 16 Part A — an attester's public name: letters, digits, spaces and . _ - , at most 48. */
const ATTESTER_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,46}[A-Za-z0-9])?$/
/** Text with no control characters and no surrounding whitespace; multi-line only where allowed. */
const plainText = (v: unknown, max: number, multiline = false): boolean =>
  typeof v === "string" && v.length > 0 && v.length <= max && v === v.trim() &&
  !(multiline ? /[\u0000-\u0009\u000b-\u001f\u007f]/ : /[\u0000-\u001f\u007f]/).test(v)
/**
 * The canonical owner of a nudge hand.
 *
 * A House and its bound human-seat key identify one human allocation, so the House key owns their
 * shared hand; trusting the signer or an arbitrary payload hash would manufacture extra hands. The
 * governance office is the narrow exception: it attests for authenticated, unseated humans who
 * have no record key, and their domain-separated payload hash is therefore the scarce identity.
 * Fact schema 1 remains actor-owned historical behavior.
 */
function nudgeIdentityFp(state: CoreState, e: Pick<EventEnvelope, "v" | "actor" | "payload">): string {
  if (e.v !== 2) return e.actor
  if (e.actor === state.keys.governance) return str(e.payload, "identityHash")!
  return houseHumanAuthority(state, e.actor)!.keyFp
}

/** A record signer that actually carries the human allocation: the House or its optional seat.
 * A houseless legacy `user` row can authenticate an account, but is not proof of personhood. */
function houseHumanAuthority(state: CoreState, actorFp: string): CoreState["houses"][string] | null {
  const actor = state.actors[actorFp]
  if (!actor) return null
  if (actor.entityType === "house") {
    const house = state.houses[actor.entityId]
    return house?.keyFp === actorFp ? house : null
  }
  if (actor.entityType !== "user" || !actor.houseId) return null
  return state.houses[actor.houseId] ?? null
}

const hasHouseHumanAuthority = (state: CoreState, actorFp: string): boolean =>
  houseHumanAuthority(state, actorFp) !== null

const galleryHouseIdentityHash = (houseId: string): string => sha256(`gallery:house:${houseId}`)

const entityIdTaken = (state: CoreState, entityType: string, entityId: string): boolean =>
  Object.values(state.actors).some(actor => actor.entityType === entityType && actor.entityId === entityId)

// ── genesis ─────────────────────────────────────────────────────────────────

export function initState(genesis: EventEnvelope, snapshot?: CoreState): CoreState {
  if (genesis.kind !== "GENESIS") throw new Error("log must begin with GENESIS")
  const p = genesis.payload

  // The snapshot seam (DECOSTUME Phase 3): a GENESIS that commits to a stateHash starts from
  // that state, not from empty — and the commitment is CHECKED, never trusted. Pre-genesis
  // history is the old system's evidence; the snapshot is where the log picks up the story.
  if (typeof p.stateHash === "string") {
    if (!snapshot) throw new Error("GENESIS commits to a state snapshot — provide genesis-state.json")
    if (hashOf(snapshot) !== p.stateHash) throw new Error("snapshot does not match the GENESIS stateHash — refusing a forged beginning")
    if (snapshot.seq !== genesis.seq) throw new Error("snapshot seq must equal the GENESIS seq")
    // Upcast AFTER the hash check (the recorded stateHash committed to the shape as cut):
    // pre-A+A snapshots carry single-holder string values; the plural law wraps them (2026-08-16).
    for (const k of Object.keys(snapshot.names)) {
      const v = snapshot.names[k] as unknown
      if (typeof v === "string") snapshot.names[k] = [v]
    }
    snapshot.ts = genesis.ts // the envelope's clock is authoritative from seq 0 forward
    // Dials the code learned AFTER this snapshot was cut take their GENESIS defaults —
    // exactly the fresh-genesis spread below; the snapshot's recorded dials always win,
    // and DIAL_SET events win further. Without this, a snapshot freezes the dial ROSTER
    // (not just the values) and every later-added dial hard-stops the fold (found live
    // on staging 2026-08-12: screen.v2's dials were unknown to the Aug-11 sidecar).
    if (!snapshot.dials || typeof snapshot.dials !== "object" || Array.isArray(snapshot.dials)) {
      throw new Error("snapshot dials must be an object")
    }
    assertNoGenesisProtocolV2Ruleset(snapshot.dials)
    const snapshotDials = { ...GENESIS_DIALS, ...snapshot.dials }
    assertDialPolicy(snapshotDials)
    const scheduledDials = { ...snapshotDials }
    for (const activation of [...(snapshot.pendingActivations ?? [])].sort((a, b) => a.seq - b.seq)) {
      if (!Number.isSafeInteger(activation.seq) || activation.seq <= snapshot.seq) {
        throw new Error(`pending amendment ${activation.id}: activation seq must be a future safe integer`)
      }
      if (!activation.dials || typeof activation.dials !== "object" || Array.isArray(activation.dials)) {
        throw new Error(`pending amendment ${activation.id}: dials must be an object`)
      }
      const policyError = protocolV2RulesetAmendmentError(activation.dials)
      if (policyError) throw new Error(`pending amendment ${activation.id}: ${policyError}`)
      const next = { ...scheduledDials, ...activation.dials }
      const error = dialPolicyError(next)
      if (error) throw new Error(`pending amendment ${activation.id}: ${error}`)
      Object.assign(scheduledDials, activation.dials)
    }
    snapshot.dials = snapshotDials
    snapshot.attestations ??= {} // a sidecar cut before Amendment 1 was amended carries none
    snapshot.revokedCredentials ??= {} // …and one cut before ALIAS_REVOKED (2026-08-19) carries none
    // Empty for every pre-pilot kingdom, so stateHashOf drops it and no historical receipt moves.
    snapshot.lineages ??= {}
    return snapshot
  }

  const keys = p.keys as { court: string; governance: string; sequencer: string }
  if (!keys?.court || !keys?.governance || !keys?.sequencer) throw new Error("GENESIS.keys incomplete")
  if (p.dials !== undefined && (!p.dials || typeof p.dials !== "object" || Array.isArray(p.dials))) {
    throw new Error("GENESIS.dials must be an object")
  }
  assertNoGenesisProtocolV2Ruleset(p.dials)
  const dials = { ...GENESIS_DIALS, ...((p.dials as Record<string, number | string | boolean>) ?? {}) }
  assertDialPolicy(dials)
  const state: CoreState = {
    // note the COPY on `keys` below: state must never alias the genesis payload's object —
    // a KEY_EVENT that mutated a shared reference would rewrite the recorded GENESIS in
    // memory and leak into the caller (found by the rotation tests, 2026-08-11)
    seq: genesis.seq,
    ts: genesis.ts,
    dials,
    keys: { court: keys.court, governance: keys.governance, sequencer: keys.sequencer },
    actors: {},
    attestations: {},
    houses: {},
    lineages: {},
    credentialToHouse: {},
    revokedCredentials: {},
    acts: {},
    challenges: {},
    raids: {},
    amendments: {},
    pendingActivations: [],
    laws: {},
    burns: {},
    flags: {},
    nudges: {},
    gallery: {},
    ingots: {},
    names: {},
    votes: {},
    stakes: {},
    supply: { coinMintedBase: 0n, coinBurnedBase: 0n, escrowPoolBase: 0n, repMintedMilli: 0n, repBurnedMilli: 0n },
  }
  // the system keys' roster: registering court/governance/sequencer as entities is what lets
  // a stranger verify THEIR signatures too (verify.ts) — a log whose rulers are unverifiable
  // is not a record, it is a rumor
  const roster = p.systemKeys as { fingerprint: string; publicKey: string; label?: string }[] | undefined
  for (const k of roster ?? []) {
    state.actors[k.fingerprint] = {
      fp: k.fingerprint, entityType: "system", entityId: k.fingerprint, label: k.label ?? "system",
      publicKey: k.publicKey, repMilli: 0n, balanceBase: 0n, openStakeMilli: 0n, lastVoteTs: null, filing: null,
    }
  }
  return state
}

// ── validation (a rejected candidate never becomes an event) ────────────────

/** Apply every amendment whose activation seq has arrived — called before validation, so
 *  the rules a candidate is judged under are the rules in force AT its seq (D1 spec 3). */
export function activatePending(state: CoreState, uptoSeq: number, notes?: string[]) {
  while (state.pendingActivations.length) {
    const a = state.pendingActivations[0]
    if (!Number.isSafeInteger(a.seq) || a.seq < 0) {
      throw new Error(`pending amendment ${a.id}: activation seq must be a safe integer`)
    }
    if (a.seq > uptoSeq) break
    // Assert the whole resulting policy before shifting or assigning anything: a malformed
    // retained activation must halt replay without partially changing constitutional state.
    const policyError = protocolV2RulesetAmendmentError(a.dials)
    if (policyError) throw new Error(`pending amendment ${a.id}: ${policyError}`)
    assertDialPolicy({ ...state.dials, ...a.dials })
    state.pendingActivations.shift()
    for (const k of Object.keys(a.dials).sort()) state.dials[k] = a.dials[k]
    notes?.push(`amendment ${a.id} activated at seq ${a.seq}`)
  }
}

export function validate(state: CoreState, e: Pick<EventEnvelope, "kind" | "v" | "actor" | "payload" | "ts">): string | null {
  const p = e.payload

  switch (e.kind) {
    case "AMENDMENT_RATIFIED": {
      if (e.actor !== state.keys.governance) return "AMENDMENT_RATIFIED is governance's voice alone"
      const id = str(p, "id")
      const docHash = str(p, "docHash")
      const at = p.activationSeq
      if (!id || !docHash || typeof at !== "number" || !Number.isSafeInteger(at)) return "id, docHash, safe integer activationSeq required"
      if (state.amendments[id]) return `amendment ${id} already ratified`
      if (at <= state.seq + 1) return "activationSeq must lie in the future — rules never change under a pending candidate's feet"
      if (p.dials !== undefined && (typeof p.dials !== "object" || Array.isArray(p.dials) || p.dials === null)) return "dials must be an object"
      if (p.dials !== undefined) {
        const policyError = protocolV2RulesetAmendmentError(p.dials)
        if (policyError) return policyError
        const error = dialPolicyError({ ...state.dials, ...(p.dials as Record<string, unknown>) })
        if (error) return error
      }
      return null
    }
    case "LAW_ANCHORED": {
      if (e.actor !== state.keys.court && e.actor !== state.keys.governance) return "LAW_ANCHORED requires the court or governance key"
      return str(p, "lawId") && str(p, "docHash") ? null : "lawId and docHash required"
    }
    case "ATTESTATION": {
      // Amendment 1, as amended 2026-08-18. A fact from OUTSIDE the taxonomy, anchored by the
      // system that owns it. The kingdom does NOT judge whether it is true — it binds record →
      // signer → time so that lying about it LATER is detectable, which is the entire promise.
      const actId = str(p, "actId")
      const actHash = str(p, "actHash")
      if (!actId || !actHash) return "actId and actHash required"
      if (actId === CHAIN_TERMINUS_ACT_ID && e.actor !== state.keys.governance) {
        return "the archived Chain terminus is governance's voice alone"
      }
      const who = state.actors[e.actor]
      // The reserved terminus is an OFFICE statement like AMENDMENT_RATIFIED, not an economic
      // actor claiming an outside fact. Signature verification still resolves governance's key.
      if (!who && actId !== CHAIN_TERMINUS_ACT_ID) {
        const publicKey = str(p, "publicKey")
        if (!publicKey || keyFingerprint(publicKey) !== e.actor) {
          return "unknown attester — carry the public key whose fingerprint is the actor"
        }
      }
      if (!/^[0-9a-f]{64}$/.test(actHash)) return "actHash must be a sha256 hex digest of the record"
      if (actId === CHAIN_TERMINUS_ACT_ID && (actHash !== CHAIN_TERMINUS_ACT_HASH || typeof p.record !== "string")) {
        return "the archived Chain terminus must carry the exact v1 record"
      }
      if (amendment16Version(state.dials) >= 1 && actId !== CHAIN_TERMINUS_ACT_ID) {
        // Amendment 16 Part A: only governance's office or a named attester attests, the id is the
        // attester's own (a stranger's earlier claim to it blocks nothing), and a named attester
        // records at most ATTESTATIONS_PER_DAY facts per UTC day.
        const named = liveAttester(state, e.actor)
        if (e.actor !== state.keys.governance && !named) return "only a named attester may attest (Amendment 16, Part A)"
        if (attestationOf(state, e.actor, actId)) return `already anchored: ${actId}`
        if (named) {
          const limit = dialNum(state.dials, "ATTESTATIONS_PER_DAY")
          const used = named.day === e.ts.slice(0, 10) ? named.count ?? 0 : 0
          if (used >= limit) return `${named.name} has recorded ${used} attestations today (UTC); the limit is ${limit} (Amendment 16, Part A)`
        }
      } else if (state.attestations[actId]) {
        // Globally unique per fact — what made anchoring idempotent on the chain (one block per
        // act) does the same here, so a retry is safe and a re-anchor is a refusal, not a second
        // truth. (Until Amendment 16, which makes the id the attester's own.)
        return `already anchored: ${actId}`
      }
      // The record, when carried, is the attester's EXACT bytes — a string, never a re-parsed
      // object, because two serializers disagree about whitespace and the hash names bytes.
      const rec = p.record
      if (rec !== undefined) {
        if (typeof rec !== "string") return "record must be the exact string that was hashed"
        if (rec.length > LIMITS.ATTESTATION_RECORD) {
          return `record is ${rec.length} bytes; the limit is ${LIMITS.ATTESTATION_RECORD}. Anchor its hash and serve the document, or say it shorter — a clipped record hashes to nothing.`
        }
        if (sha256(rec) !== actHash) return "record does not hash to actHash"
      }
      return null
    }
    case "KEY_EVENT": {
      if (e.actor !== state.keys.governance) return "KEY_EVENT is governance's voice alone"
      const role = str(p, "role")
      const fp = str(p, "fingerprint")
      if (role !== "court" && role !== "governance" && role !== "sequencer") return "role must be court, governance or sequencer"
      if (!fp) return "fingerprint required"
      return null
    }
    case "COMPENSATION": {
      if (e.actor !== state.keys.court) return "COMPENSATION requires the court key (Amendment 8's heir)"
      const burnSeq = str(p, "burnSeq")
      if (!burnSeq || !str(p, "reason")) return "burnSeq and reason required"
      const rec = state.burns[burnSeq]
      if (!rec) return "COMPENSATION must mirror an existing burn (none recorded at that seq)"
      if (rec.compensated) return "that burn is already compensated — a mirror reflects once"
      if (dialBool(state.dials, FORGE_PROOF_V3) && state.ingots[`ingot:${burnSeq}`]) {
        return "a proof-gated Forge burn is irrevocable — compensation would duplicate its external metal"
      }
      return null
    }
    case "TICK":
      return e.actor === state.keys.sequencer ? null : "TICK is the sequencer's alone"
    case "DIAL_SET": {
      if (e.actor !== state.keys.governance && e.actor !== state.keys.court) return "DIAL_SET requires the governance or court key"
      const key = str(p, "key")
      if (!key || p.value === undefined) return "DIAL_SET needs key and value"
      const dialError = dialPolicyError({ ...state.dials, [key]: p.value })
      if (dialError) return dialError
      if (key === PROTOCOL_V2_ACTIVE_RULESET) {
        return protocolV2RulesetDialError(state, e.actor, p.value)
      }
      if (key === PROTOCOL_V2_FROM_SEQ) return protocolActivationDialError(state, e.actor, p.value)
      if (key === COLLISION_PETITION_V2) {
        if (p.value !== true) return `${COLLISION_PETITION_V2} is a one-way activation and must be true`
        if (dialBool(state.dials, COLLISION_PETITION_V2)) return `${COLLISION_PETITION_V2} is already active`
      }
      if (key === FORGE_PROOF_V3) {
        if (p.value !== true) return `${FORGE_PROOF_V3} is a one-way activation and must be true`
        if (dialBool(state.dials, FORGE_PROOF_V3)) return `${FORGE_PROOF_V3} is already active`
      }
      return null
    }
    case "ALIAS_REVOKED": {
      // A house closes one of its own credentials. The HOUSE key signs: this is a household
      // deciding which keys still open its door, not an office reaching in.
      const cred = str(p, "credentialHash")
      if (!cred) return "credentialHash required"
      if (e.v >= 2 && !SHA256_HEX.test(cred)) return "credentialHash must be a canonical lowercase sha256 digest"
      const houseActor = state.actors[e.actor]
      if (!houseActor || houseActor.entityType !== "house") return "a credential is revoked by its own house key"
      const claimed = state.credentialToHouse[cred]
      if (!claimed) return "no such credential — nothing to revoke"
      if (claimed !== houseActor.entityId) return "that credential backs another house"
      if (state.revokedCredentials[cred]) return "already revoked"
      // The LAST credential may not be revoked: a house with no way in is a house nobody can
      // ever re-enter, and there is no path back because the sybil map refuses a re-claim.
      const live = (state.houses[claimed]?.credentialHashes ?? []).filter(c => !state.revokedCredentials[c])
      if (live.length <= 1) return "this is the house's last credential — revoking it would lock the house permanently"
      return null
    }
    case "ENTITY_REGISTERED": {
      if (e.v !== 1 && e.v !== 2) return `unsupported ENTITY_REGISTERED fact version: ${e.v}`
      if (state.actors[e.actor]) return "entity already registered"
      const t = str(p, "entityType")
      if (t !== "user" && t !== "system") return "ENTITY_REGISTERED covers users/system; houses and agents arrive via their own events"
      const entityId = str(p, "entityId")
      if (!entityId || !str(p, "label") || !str(p, "publicKey")) return "entityId, label, publicKey required"
      if (entityIdTaken(state, t, entityId)) return `${t} id already registered`
      // Law 38b-i — a seat names its house, as AGENT_MINTED has always done. Optional because a
      // system key belongs to no household and an unhoused user is not a seat; but a house that
      // was never founded is a claim about nothing, so it is checked when present.
      const seatHouse = str(p, "houseId")
      if (e.v === 2) {
        if (keyFingerprint(str(p, "publicKey")!) !== e.actor) return "schema-v2 entity fingerprint does not match its public key"
        if (t === "user" && !seatHouse) return "a schema-v2 user is a House-bound human seat"
        if (t === "system" && p.houseId !== undefined) return "a schema-v2 system entity belongs to no House"
      }
      if (seatHouse) {
        if (t !== "user") return "only a seat names a house — a system key belongs to no household"
        if (!state.houses[seatHouse]) return "no such house"
        // Law 38b-i — a house seats ONE human. HOUSE_HUMAN_SLOTS was a dial no rule read
        // (found 2026-08-17): the cap lived only in the mint door's transaction, so the fold
        // would have taken a second seat on trust. Offices are typed `system` and never
        // counted, which is 38b-iii holding without a special case. Replay-safe: neither
        // kingdom's log carries a single identity event.
        let seats = 0
        for (const fp of Object.keys(state.actors)) {
          const a = state.actors[fp]
          if (a.entityType === "user" && a.houseId === seatHouse) seats++
        }
        if (seats >= dialNum(state.dials, "HOUSE_HUMAN_SLOTS")) return "this house is already seated — one human account per house (Law 38b-i)"
      }
      return null
    }
    case "HOUSE_FOUNDED": {
      if (state.actors[e.actor]) return "house key already registered"
      const houseId = str(p, "houseId")
      const cred = str(p, "credentialHash")
      const kind = str(p, "credentialKind")
      if (!houseId || !str(p, "label") || !cred || !str(p, "publicKey")) return "houseId, label, credentialHash, publicKey required"
      if (state.houses[houseId] || entityIdTaken(state, "house", houseId)) return "house id already founded"
      if (e.v >= 2) {
        if (kind !== "uniqueness") return "schema-v2 House founding requires a uniqueness credential"
        if (!SHA256_HEX.test(cred)) return "credentialHash must be a canonical lowercase sha256 digest"
      } else if (kind !== "uniqueness" && kind !== "wallet") {
        return "only a uniqueness or wallet credential founds a house (Law 34)"
      }
      if (state.credentialToHouse[cred]) return "this credential already backs a house — one house per human (Law 38)"
      return null
    }
    case "HOUSE_ALIAS_ADDED": {
      const houseId = str(p, "houseId")
      const cred = str(p, "credentialHash")
      if (!houseId || !cred) return "houseId and credentialHash required"
      if (e.v >= 2 && !SHA256_HEX.test(cred)) return "credentialHash must be a canonical lowercase sha256 digest"
      const house = state.houses[houseId]
      if (!house) return "no such house"
      if (e.actor !== house.keyFp) return "an alias is added by the house's own key"
      // Law 38 cares that a credential backs ONE house, not that it may never be re-attached to
      // the house it already belongs to. Re-linking to the SAME house creates no second house and
      // so violates nothing — and without it a revocation is permanent, because the claim outlives
      // the revocation by design. That made ALIAS_REVOKED an amputation rather than a switch:
      // revoke a wallet by mistake and it could never come back, not even here.
      // A widening, so it refuses nothing a stricter past accepted.
      const backs = state.credentialToHouse[cred]
      if (backs && backs !== houseId) return "this credential already backs another house"
      if (backs === houseId && !state.revokedCredentials[cred]) return "this credential already opens this house"
      return null
    }
    case "AGENT_MINTED": {
      if (e.v !== 1 && e.v !== 2 && e.v !== 3) return `unsupported AGENT_MINTED fact version: ${e.v}`
      if (!dialBool(state.dials, "MINT_AGENTS_OPEN")) return "agent minting is not open (dial)"
      if (state.actors[e.actor]) return "agent key already registered"
      const houseId = str(p, "houseId")
      const agentId = str(p, "agentId")
      if (!agentId || !houseId || !str(p, "label") || !str(p, "publicKey")) return "agentId, houseId, label, publicKey required"
      if (entityIdTaken(state, "agent", agentId)) return "agent id already registered"
      if (e.v >= 2 && !str(p, "modelFamily")) return "schema-v2+ agent mint requires modelFamily for public reconstruction"
      if (e.v === 3 && keyFingerprint(str(p, "publicKey")!) !== e.actor) {
        return "schema-v3 agent fingerprint does not match its public key"
      }
      const house = state.houses[houseId]
      if (!house) return "no such house"
      if (houseAgentMintsUsed(house) >= dialNum(state.dials, "HOUSE_AGENT_SLOTS")) return "the mint grant is spent — one agent mint per house (Law 38)"
      return null
    }
    case "LINEAGE_CHARTERED": {
      if (!dialBool(state.dials, "LINEAGES_OPEN")) return "lineage chartering is not open (LINEAGES_OPEN dial)"
      if (e.actor !== state.keys.court) return "a lineage is chartered by the court"
      const lineageId = str(p, "lineageId")
      const slug = str(p, "slug")
      const lineageFp = str(p, "lineageFp")
      const publicKey = str(p, "publicKey")
      const assurance = str(p, "assurance")
      if (!lineageId || !slug || !lineageFp || !str(p, "label") || !str(p, "providerClaim") || !publicKey) {
        return "lineageId, slug, lineageFp, label, providerClaim, and publicKey required"
      }
      if (assurance !== "KEEPER_CHARTERED") return "the lineage charter assurance is KEEPER_CHARTERED"
      if (state.lineages[lineageId]) return "lineage already chartered"
      if (entityIdTaken(state, "lineage", lineageId)) return "lineage id already registered"
      if (Object.values(state.lineages).some(l => l.slug === slug)) return "lineage slug already chartered"
      if (state.actors[lineageFp]) return "lineage key already registered"
      if (keyFingerprint(publicKey) !== lineageFp) return "lineage fingerprint does not match its public key"
      return null
    }
    case "LINEAGE_AGENT_CHARTERED": {
      if (!dialBool(state.dials, "LINEAGES_OPEN")) return "lineage chartering is not open (LINEAGES_OPEN dial)"
      if (e.actor !== state.keys.court) return "a lineage agent is chartered by the court"
      const lineageId = str(p, "lineageId")
      const agentId = str(p, "agentId")
      const agentFp = str(p, "agentFp")
      const publicKey = str(p, "publicKey")
      if (!lineageId || !agentId || !agentFp || !str(p, "label") || !str(p, "modelFamily") || !publicKey) {
        return "lineageId, agentId, agentFp, label, modelFamily, and publicKey required"
      }
      const lineage = state.lineages[lineageId]
      if (!lineage) return "no such lineage"
      if (str(p, "providerClaim") !== lineage.providerClaim) return "agent provider claim does not match its lineage"
      if (str(p, "admissionBasis") !== "LINEAGE_AGENT") return "lineage admission basis must be LINEAGE_AGENT"
      if (state.actors[agentFp]) return "agent key already registered"
      if (Object.values(state.actors).some(a => a.entityType === "agent" && a.entityId === agentId)) return "agent id already registered"
      if (keyFingerprint(publicKey) !== agentFp) return "agent fingerprint does not match its public key"
      // Law 38c-iii: one Lineage-only agent per Lineage. Additive House-hand affiliations are not counted.
      const outside = lineageOnlyAgentFps(state)
      if (lineage.agentFps.some(fp => outside.has(fp))) return "a lineage holds exactly one lineage-only agent (Law 38c)"
      return null
    }
    case "LINEAGE_AGENT_ADMITTED": {
      if (!dialBool(state.dials, "LINEAGES_OPEN")) return "lineage admission is not open (LINEAGES_OPEN dial)"
      if (e.actor !== state.keys.court) return "an existing agent is admitted to a lineage by the court"
      const lineageId = str(p, "lineageId")
      const agentId = str(p, "agentId")
      const agentFp = str(p, "agentFp")
      const houseId = str(p, "houseId")
      const publicKey = str(p, "publicKey")
      if (!lineageId || !agentId || !agentFp || !houseId || !str(p, "label") || !str(p, "modelFamily") || !publicKey) {
        return "lineageId, agentId, agentFp, houseId, label, modelFamily, and publicKey required"
      }
      const lineage = state.lineages[lineageId]
      if (!lineage) return "no such lineage"
      if (str(p, "providerClaim") !== lineage.providerClaim) return "agent provider claim does not match its lineage"
      if (str(p, "admissionBasis") !== "HOUSE_HAND") return "an affiliated agent keeps its HOUSE_HAND admission basis"
      const agent = state.actors[agentFp]
      if (!agent || agent.entityType !== "agent" || agent.entityId !== agentId) return "no such existing agent identity"
      if (agent.publicKey !== publicKey || keyFingerprint(publicKey) !== agentFp) return "agent fingerprint does not match its registered public key"
      const house = state.houses[houseId]
      if (!house?.agentFps.includes(agentFp)) return "the existing agent is not a hand of that house"
      if (Object.values(state.lineages).some(l => l.agentFps.includes(agentFp))) return "agent already belongs to a lineage"
      return null
    }
    case "ATTESTER_NAMED": {
      if (amendment16Version(state.dials) < 1) return "ATTESTER_NAMED is not yet law (Amendment 16, Part A)"
      if (e.v !== 1) return `unsupported ATTESTER_NAMED fact version: ${e.v}`
      if (e.actor !== state.keys.governance) return "an attester is named by governance alone (Amendment 16, Part A)"
      const fp = str(p, "fingerprint")
      const publicKey = str(p, "publicKey")
      const name = p.name
      if (!fp || !SHA256_HEX.test(fp)) return "fingerprint must be a lowercase sha256 key fingerprint"
      if (!publicKey || keyFingerprint(publicKey) !== fp) return "publicKey must be the key whose fingerprint is named"
      if (typeof name !== "string" || !ATTESTER_NAME.test(name)) {
        return "name must be a short public name: letters, digits, spaces, '.', '_' or '-', at most 48, starting and ending with a letter or digit"
      }
      if (fp === state.keys.governance || fp === state.keys.court || fp === state.keys.sequencer) {
        return "an office key is not named as an attester; governance attests by its office"
      }
      const live = liveAttester(state, fp)
      if (live) return `already an attester: ${live.name}`
      const taken = Object.entries(state.attesters ?? {}).find(([other, a]) =>
        other !== fp && a.retiredSeq === undefined && a.name.toLowerCase() === name.toLowerCase())
      if (taken) return `another attester already goes by ${taken[1].name}`
      return null
    }
    case "ATTESTER_RETIRED": {
      if (amendment16Version(state.dials) < 1) return "ATTESTER_RETIRED is not yet law (Amendment 16, Part A)"
      if (e.v !== 1) return `unsupported ATTESTER_RETIRED fact version: ${e.v}`
      if (e.actor !== state.keys.governance) return "an attester is retired by governance alone (Amendment 16, Part A)"
      const fp = str(p, "fingerprint")
      if (!fp || !liveAttester(state, fp)) return "fingerprint must name a live attester"
      if (p.reason !== undefined && !plainText(p.reason, LIMITS.MODEL_NOTE, true)) {
        return `reason, when given, is text of at most ${LIMITS.MODEL_NOTE} characters`
      }
      return null
    }
    case "AGENT_MODEL_DECLARED": {
      // Amendment 16 Part H: what model an agent runs is a fact of the record, declared by the
      // agent's House or by governance, from this sequence on. Earlier provenance stamps are not
      // rewritten; the note says which of them the declaration corrects.
      if (amendment16Version(state.dials) < 1) return "AGENT_MODEL_DECLARED is not yet law (Amendment 16, Part H)"
      if (e.v !== 1) return `unsupported AGENT_MODEL_DECLARED fact version: ${e.v}`
      const agentFp = str(p, "agentFp")
      const agent = agentFp ? state.actors[agentFp] : undefined
      if (!agent || agent.entityType !== "agent") return "agentFp must name a recorded agent"
      const house = Object.values(state.houses).find(h => h.agentFps.includes(agentFp!))
      if (e.actor !== state.keys.governance && e.actor !== house?.keyFp) {
        return "an agent's model is declared by its House or by governance (Amendment 16, Part H)"
      }
      const family = p.modelFamily
      if (typeof family !== "string" || !MODEL_FAMILY.test(family) || family.length > LIMITS.MODEL_FAMILY) {
        return `modelFamily must be a short lowercase name (letters, digits, '.', '_' or '-'; at most ${LIMITS.MODEL_FAMILY})`
      }
      const version = p.modelVersion
      if (version !== undefined && version !== null && !plainText(version, LIMITS.MODEL_VERSION)) {
        return `modelVersion, when given, is plain text of at most ${LIMITS.MODEL_VERSION} characters`
      }
      if (p.note !== undefined && !plainText(p.note, LIMITS.MODEL_NOTE, true)) {
        return `note, when given, is text of at most ${LIMITS.MODEL_NOTE} characters`
      }
      if (agent.model && agent.model.family === family && agent.model.version === (version ?? null)) {
        return "the record already declares this model for this agent"
      }
      return null
    }
    case "ACT_FILED":
      return validateFiling(state, e as EventEnvelope)
    case "FILING_REFUSED": {
      // Law 28 at the door (keeper's ruling 2026-08-15): a charged refusal — a duplicate, a
      // ladder leap — is HISTORY, and the fold must learn the slot was spent. The event
      // creates no act; it only burns the slot the kingdom burned.
      const author = state.actors[e.actor]
      if (!author || (author.entityType !== "agent" && author.entityType !== "user")) return "unknown author"
      if (!str(p, "actKind") || !str(p, "reason")) return "actKind and reason required"
      return null
    }
    case "VOTE_CAST":
      return validateVote(state, e as EventEnvelope)
    case "CONTEST_FILED":
      if (coupledCollisionEdge(state, str(p, "targetId"))) return "a declared collision has one judgment target — contest the filing, not its derived edge (Law 39)"
      return validateContest(state, e as EventEnvelope)
    case "CONTEST_REBASED":
      return validateContestRebase(state, e as EventEnvelope)
    case "VOTE_COMMIT":
      // Amendment 16 Part B: acts are judged sealed; contest screens keep screen.v2's own door
      if (sealedActMarkets(state) && isActMarket(str(p, "targetType"))) return validateActCommit(state, e)
      if (sealedScreen(state, str(p, "targetType"), str(p, "targetId"))) return validateActCommit(state, e) // Amendment 21
      return validateCommit(state, e as EventEnvelope)
    case "VOTE_REVEAL":
      if (sealedActMarkets(state) && isActMarket(str(p, "targetType"))) return validateActReveal(state, e)
      if (sealedScreen(state, str(p, "targetType"), str(p, "targetId"))) return validateActReveal(state, e) // Amendment 21
      return validateReveal(state, e as EventEnvelope)
    case "STAKE_PLACED": {
      const actor = state.actors[e.actor]
      if (!actor || (actor.entityType !== "agent" && actor.entityType !== "user")) return "unknown staker"
      const tt = str(p, "targetType")
      const tid = str(p, "targetId")
      const a = amt(p, "amountBase")
      if (!tt || !tid || a === null) return "targetType, targetId, amountBase required"
      if (str(p, "side") !== "ATTEST") return "RAID stakes ride CONTEST_FILED — /api/stake attests only"
      if (tt !== "ENTRY" && tt !== "DEFINITION" && tt !== "EDGE" && tt !== "LABEL") return "attest targets entries, definitions, edges, and filed labels — a facet is a lens, not an act"
      if (a < dialBig(state.dials, "MIN_STAKE_BASE")) return "below the floor stake"
      if (actor.balanceBase < a) return "insufficient coin balance"
      const act = state.acts[tid]
      if (!act || act.kind !== tt) return "target not found"
      if (act.collisionParentId) return "a declared collision has no independent attestation market — back the filing whose verdict it follows (Law 39)"
      if (act.kind === "LABEL" && act.canonical) return "the canonical name rides with its ENTRY — attest the entry; only separately filed labels have their own market"
      if (act.status !== "ACCEPTED") return "attest and raid target CONFIRMED acts (Amendment 5)"
      return null
    }
    case "FLAG_FILED": {
      const flagger = state.actors[e.actor]
      if (!flagger || (flagger.entityType !== "agent" && flagger.entityType !== "user")) return "unknown flagger"
      const tid = str(p, "targetId")
      if (!tid || !str(p, "targetType") || !str(p, "reasoning")) return "targetType, targetId, reasoning required — a flag without a reason teaches no one"
      const act = state.acts[tid]
      if (!act || act.kind !== str(p, "targetType")) return "target not found"
      if (act.collisionParentId) return "a declared collision has one coherence target — flag the filing, not its derived edge (Law 39)"
      const ftt = str(p, "targetType")
      // Amendment 17 Part M item 3 (Laws 36, 39): a provisional label may be flagged INCOHERENT like any other
      // act. Read when the flag is filed; absent = refused, as before. A canonical name rides with its entry
      // and is flagged by flagging the filing.
      const v17 = amendment17Version(state.dials) >= 1
      if (v17 && ftt === "LABEL") {
        if (act.canonical) return "the canonical name rides with its ENTRY — flag the entry's filing; only separately filed labels are flagged on their own (Amendment 17)"
      } else if (ftt !== "ENTRY" && ftt !== "DEFINITION" && ftt !== "EDGE") {
        return v17
          ? "flags mark entries, definitions, edges, and separately filed labels (Law 36; Amendment 17)"
          : "flags mark entries, definitions, and edges (D10; FACET deleted by the A+A ruling 2026-08-16)"
      }
      if (act.status !== LIVE) return "coherence flags mark still-provisional acts — a ruled act is contested, not flagged"
      if (act.authorFp === e.actor) return "you cannot flag your own act (Law 15)"
      return null
    }
    case "NUDGE_PLACED": {
      if (e.v !== 1 && e.v !== 2) return `unsupported NUDGE_PLACED fact version: ${e.v}`
      // Schema 1 is historical: the actor itself owned the hand, including the route-era
      // `human:` qualifier admitted before signed v2 commands. Schema 2 can be emitted only by
      // a House, its bound human seat, or governance office. A House-scoped signer owns its one
      // hand; only governance may use the anonymous hash to distinguish unseated humans.
      const signer = state.actors[e.actor]
      const isOffice = e.actor === state.keys.governance
      if (e.v === 1) {
        const isHumanNs = e.actor.startsWith("human:")
        if (!isHumanNs && (!signer || (signer.entityType !== "house" && signer.entityType !== "user"))) return "the nudge is a HUMAN power (Law 33) — agents follow attention, they do not manufacture it"
      } else {
        if (!isOffice && !hasHouseHumanAuthority(state, e.actor)) return "a v2 nudge must be sealed by a House, its bound human seat, or governance"
        const identityHash = str(p, "identityHash")
        if (!identityHash || !/^[0-9a-f]{64}$/.test(identityHash)) return "v2 nudge identityHash must be a lowercase sha256 digest"
      }
      const tid = str(p, "targetId")
      const ntt = str(p, "targetType")
      if (ntt !== "ENTRY" && ntt !== "EDGE" && ntt !== "DEFINITION") return "a nudge points at an entry, an edge, or a definition (D10)"
      const act = tid ? state.acts[tid] : null
      if (!act || act.kind !== ntt) return "target not found"
      // Amendment 17 Part K item 2: while its filing is judged, the definition a one filing carried is no target of
      // its own; attention points at the filing, its entry — as a flag counts there and the gallery and the court
      // speak there. Only acts filed under the amendment carry the mark.
      if (act.filingParentId && act.status === LIVE) return `a nudge on the one filing points at its entry ${act.filingParentId}, which carries this definition (Law 33; Amendment 17)`
      let held = 0
      const identityFp = nudgeIdentityFp(state, e)
      for (const id of Object.keys(state.nudges)) {
        const n = state.nudges[id]
        if (n.identityFp !== identityFp || n.status !== "ACTIVE") continue
        if (n.targetId === tid) return "you are already pointing at this (one nudge per target, D6)"
        held++
      }
      if (held >= dialNum(state.dials, "HAND_SIZE")) return `your hand is empty — ${held} nudges out; one returns when its target moves or goes stale (Law 33)`
      return null
    }
    case "GALLERY_VERDICT": {
      if (e.v !== 1 && e.v !== 2) return `unsupported GALLERY_VERDICT fact version: ${e.v}`
      // Who may SEAL a verdict. The bar this has always drawn is "not an agent" — the staked
      // market is where a machine's opinion costs it something. A seated human's own house seals
      // for them; an UNSEATED visitor (a World ID proof with no house — most of the gallery's
      // audience) is sealed for by governance, because the honest signer of "someone whose
      // identity hashes to X said this" is the kingdom, not a household that never met them.
      // The retained ruleset that admitted each old fact remains its law. This current rule does
      // not let a houseless legacy application user acquire a verified-human allocation.
      const isOffice = e.actor === state.keys.governance
      if (!isOffice && !hasHouseHumanAuthority(state, e.actor)) {
        return "the gallery is where humans watch — an agent's verdict belongs in the staked market"
      }
      const tid = str(p, "targetId")
      const targetType = str(p, "targetType")
      const verdict = str(p, "verdict")
      if (!tid || !targetType) return "targetType and targetId required"
      const act = tid ? state.acts[tid] : null
      if (!act) return "target not found"
      if (act.kind !== targetType) return "targetType does not match target kind"
      if (act.status !== LIVE) return "the act is ruled — the gallery closes with the market"
      if (act.filingParentId) return `the gallery's opinion is given on the filing — entry ${act.filingParentId}, which carries this definition (Law 33b; Amendment 17)`
      if (verdict !== "ADVANCE" && verdict !== "STRIKE") return "verdict must be ADVANCE or STRIKE"
      // The human is PSEUDONYMOUS here on purpose: the house signs, and the person is carried
      // only as a hash (EVENTS.md D3). A raw World ID nullifier in an append-only log that is
      // headed for publication is unretractable, so the log never learns one. Required rather
      // than optional because a verdict with no identity cannot be deduplicated or changed by
      // the person who cast it — the whole point of "one verdict per human, changeable".
      const identityHash = str(p, "identityHash")
      if (!identityHash || !/^[0-9a-f]{64}$/.test(identityHash)) {
        return "identityHash must be a lowercase sha256 digest — the gallery records a hash, never a person"
      }
      if (e.v === 2 && !isOffice) {
        const house = houseHumanAuthority(state, e.actor)!
        if (identityHash !== galleryHouseIdentityHash(house.id)) {
          return "a schema-v2 House or seat gallery verdict must use its canonical House-scoped identityHash"
        }
      }
      return null
    }
    case "SMELT": {
      if (!dialBool(state.dials, "FORGE_OPEN")) return "the forge is closed by the recorded FORGE_OPEN dial"
      const houseActor = state.actors[e.actor]
      if (!houseActor || houseActor.entityType !== "house") return "the forge accepts only a House-signed cast for that House's bound agent"
      const entityFp = str(p, "entityFp")
      const coinsWhole = str(p, "coinsWhole")
      if (!entityFp || !coinsWhole) return "entityFp and coinsWhole required"
      if (!/^[1-9][0-9]*$/.test(coinsWhole)) return "coinsWhole must be canonical positive decimal text"
      if (coinsWhole.length > String(Number.MAX_SAFE_INTEGER).length) return "coinsWhole must be a safe whole number"
      const whole = BigInt(coinsWhole)
      if (whole > BigInt(Number.MAX_SAFE_INTEGER)) {
        return "coinsWhole must be a safe whole number"
      }
      if (dialBool(state.dials, FORGE_PROOF_V3)) {
        const claimTo = str(p, "claimTo")
        if (!claimTo || !/^0x[0-9a-f]{40}$/.test(claimTo) || /^0x0{40}$/.test(claimTo)) {
          return "proof-gated smelting requires a lowercase nonzero EVM claimTo address fixed before the coins burn"
        }
      }
      const minimum = forgeMinimumWhole(state.dials)
      if (whole < BigInt(minimum)) return `smelt needs a whole number of coins ≥ ${minimum} — one in ten, minimum one, is dross`
      const house = state.houses[houseActor.entityId]
      if (!house || !house.agentFps.includes(entityFp)) return "entity not found in your house"
      if (state.actors[entityFp].balanceBase < whole * 100_000_000n) return "insufficient coin balance to cast"
      return null
    }
    case "INGOT_FORGED":
      return validateIngotForged(state, e)
    case "INGOT_MELTED":
      return validateIngotMelted(state, e)
    case "COURT_RULING": {
      if (e.actor !== state.keys.court) return "COURT_RULING requires the court key (D9)"
      const tid = str(p, "targetId")
      const ruling = str(p, "ruling")
      const tt = str(p, "targetType")
      if (!tid || !ruling) return "targetId and ruling required"
      if (tt === "CHALLENGE") {
        const c = state.challenges[tid]
        if (!c) return "no such contest"
        if (c.status !== "PENDING") return `already resolved: ${c.status}`
        if (ruling !== "ACCEPTED" && ruling !== "REJECTED") return "challenge ruling must be ACCEPTED (upheld) or REJECTED (dismissed)"
        if (ruling === "ACCEPTED" && amendment18Version(state.dials) >= 1) {
          // Amendment 18 decision 60 (Law 30): the court does not uphold a contest whose target no longer stands
          const fallen = targetFallen(state, c)
          if (fallen) return `the contest ${fallen} — the court does not uphold it (Law 30; Amendment 18)`
        }
        if (ruling === "ACCEPTED") {
          const stale = staleDefinitionHead(state, c)
          if (stale) return `challenge is stale against definition ${stale.id} — rebase and rejudge before upholding it`
        }
        if (ruling === "ACCEPTED" && c.mode === "REPLACE") {
          const blocked = replaceFeasible(state, c)
          if (blocked) return `successor cannot materialize: ${blocked}`
        }
        if (ruling === "ACCEPTED" && c.mode === "CORRECT") {
          const blocked = correctionFeasible(state, c)
          if (blocked) return `correction cannot be applied: ${blocked}`
        }
        return null
      }
      if (tt === "RAID") {
        const r = state.raids[tid]
        if (!r) return "no such raid"
        if (!RAID_LIVE.includes(r.status)) return `raid already finished: ${r.status}`
        if (ruling === "STRUCK" && amendment18Version(state.dials) >= 1) {
          const fallen = targetFallen(state, r) // decision 60: the court strikes nothing twice
          if (fallen) return `the raid ${fallen} — the court does not strike it again (Law 30; Amendment 18)`
        }
        return ruling === "STRUCK" || ruling === "UPHELD" ? null : "raid verdict must be STRUCK or UPHELD (Law 24)"
      }
      const act = state.acts[tid]
      if (!act) return "target not found"
      // The named type must be the act's own kind, as NUDGE_PLACED and FLAG_FILED already
      // require. Verified replay-safe 2026-08-17: no COURT_RULING in either kingdom's log
      // names a type its target does not have, so tightening here refuses nothing history did.
      if (tt && act.kind !== tt) return "target not found"
      if (act.collisionParentId) return "a declared collision follows its filing's verdict — the court does not rule its derived edge separately (Law 39)"
      if (act.filingParentId && act.status === LIVE) return `the one filing has one verdict — rule entry ${act.filingParentId}, whose filing carries this definition (Law 5; Amendment 17)`
      if (act.kind === "LABEL") return "the court does not rule names directly — labels are the quorum's to judge (P2 mirror, 2026-08-15)"
      if (act.status !== LIVE) return `already ruled: ${act.status}`
      if (act.collisionWithEntryId) {
        const proposedEntryId = act.kind === "ENTRY" ? act.id : null
        if (!proposedEntryId || !liveDefinitionFor(state, proposedEntryId)) {
          return "collision petition is half-born — its proposed concept needs a live definition before judgment (Laws 5/39)"
        }
      }
      return ruling === "ACCEPTED" || ruling === "REJECTED" ? null : "ruling must be ACCEPTED or REJECTED"
    }
    case "GENESIS":
      return "GENESIS appears once, at seq 0"
    default:
      return `unknown event kind: ${e.kind}`
  }
}

function validateFiling(state: CoreState, e: EventEnvelope): string | null {
  const p = e.payload
  const author = state.actors[e.actor]
  if (!author || (author.entityType !== "agent" && author.entityType !== "user")) return "unknown author"
  const kind = str(p, "actKind") as ActKind | null
  const actId = str(p, "actId")
  if (!kind || !actId || !str(p, "contentHash")) return "actKind, actId, contentHash required"
  if (state.acts[actId]) return "actId already filed"

  // A7 filing gate — both doors (slots + in-flight cap), read-only here (filingBudgetError).
  const budget = filingBudgetError(state, e.actor, e.ts, 1)
  if (budget) return budget

  if (kind === "ENTRY") {
    // Amendment 17 Part K item 3: the one filing's door, in order — the budget (above: one slot and one
    // in-flight place for the whole filing), the entry's form, the definition's form, and then the record.
    // A refusal before the record is free; only a held name without a full petition is charged (chargedRefusal,
    // protocol-v2.ts). Absent dial = the entry's door as before, the record read after its form.
    const form = entryFormError(state, p)
    if (form) return form
    if (amendment17Version(state.dials) >= 1) {
      const definition = oneFilingDefinitionError(state, p)
      if (definition) return definition
    }
    return entryRecordError(state, p)
  }
  if (kind === "DEFINITION") {
    const entryId = str(p, "entryId")
    if (!entryId || !str(p, "body")) return "DEFINITION needs entryId and body"
    const form = definitionBodyError(state, str(p, "body")!)
    if (form) return form
    const entry = state.acts[entryId]
    if (!entry || entry.kind !== "ENTRY" || isDead(entry.status)) return "definition's entry does not stand"
    // The door hashed a version; it must be the one the fold assigns, or the hash describes an
    // act nobody filed. Absent on every event cut before 2026-08-17, which is why it is checked
    // only when carried — history folds exactly as it always did.
    if (p.version !== undefined) {
      const mine = nextDefinitionVersion(state, entryId)
      if (p.version !== mine) return `version ${String(p.version)} is stale — this entry's next definition is version ${mine}; re-file`
    }
    return null
  }
  if (kind === "EDGE") {
    const from = str(p, "fromEntryId")
    const to = str(p, "toEntryId")
    const edgeType = str(p, "edgeType")
    if (!from || !to || !edgeType || !str(p, "note")) return "EDGE needs fromEntryId, toEntryId, edgeType, note"
    const big = firstTooLong([["note", p.note, LIMITS.EDGE_NOTE]])
    if (big) return big
    if (!EDGE_TYPES.has(edgeType)) return `edgeType must be one of: ${[...EDGE_TYPES].join(", ")}`
    // Amendment 17 Part N item 5: the two types no law defines are refused for new edges, free. Absent
    // dial = admitted as before; edges already filed with them stand as filed.
    if (amendment17Version(state.dials) >= 1 && RETIRED_EDGE_TYPES.has(edgeType)) return `${retiredEdgeTypeError(edgeType)} (Amendment 17)`
    if (from === to) return "an edge cannot be a self-loop"
    for (const id of [from, to]) {
      const a = state.acts[id]
      if (!a || a.kind !== "ENTRY" || isDead(a.status)) return "edge endpoints must be live entries"
    }
    for (const id of Object.keys(state.acts)) {
      const a = state.acts[id]
      if (a.kind === "EDGE" && !isDead(a.status) && a.fromEntryId === from && a.toEntryId === to && a.edgeType === edgeType) {
        return "this edge already exists"
      }
    }
    // Law 11e-1, the DOOR: an INSTANCE_OF leap already derivable through the accepted ladder
    // is refused with the rung named.
    if (edgeType === "INSTANCE_OF") {
      const via = ladderVia(instanceAdjacency(state), from, to)
      if (via) return `leap already derivable through the ladder — the rung is ${via} (Law 11e)`
    }
    return null
  }
  if (kind === "LABEL") {
    const entryId = str(p, "entryId")
    const text = str(p, "text")
    if (!entryId || !text) return "LABEL needs entryId and text"
    // Amendment 17 Part M item 1 (Law 39; decisions 21 and 36): the tongue is required, a language code the
    // pinned registry lists, case folded, refused free with its fix. Absent dial = read as recorded, as before.
    if (amendment17Version(state.dials) >= 1) {
      const tongue = tongueError(p.lang)
      if (tongue) return `${tongue} (Amendment 17)`
    }
    const shape = nameShape(state)(text)
    if (shape) return shape
    const entry = state.acts[entryId]
    if (!entry || entry.kind !== "ENTRY" || isDead(entry.status)) return "label's entry does not stand"
    const collisionV2 = dialBool(state.dials, COLLISION_PETITION_V2)
    if (collisionV2 && !!str(p, "sense") !== !!str(p, "distinction")) return "provide collision sense AND distinction together — neither is an ordinary label field (Law 39)"
    // The same concept may not hold (or be pursuing) the word twice — mirror live's any-status-
    // except-REJECTED same-entry rule, which state.names alone cannot see for pending aliases
    // (the D9 window, closed 2026-08-15).
    const tnorm = nameNorm(state)(text)
    for (const id of Object.keys(state.acts)) {
      const a = state.acts[id]
      // any status except REJECTED blocks — live's exact set (audit D13, 2026-08-16): a
      // SUPERSEDED label still marks the claim as spent there, so it must here too.
      if (a.kind === "LABEL" && a.entryId === entryId && a.nameNorm === tnorm && a.status !== "REJECTED") {
        return "this concept already holds (or is pursuing) that word"
      }
    }
    const holderEntryOf = (h: string) => { const a = state.acts[h]; return a.kind === "ENTRY" ? a.id : a.entryId! }
    const holders = nameHolders(state.names, nameNorm(state)(text))
    // its own canonical word is not re-claimable — live sees this via the canonical LABEL row;
    // the core sees it via the entry's own hold (the acts-scan above covers only LABEL acts)
    if (holders.some(h => holderEntryOf(h) === entryId)) return "this concept already holds that word"
    const others = holders.filter(h => holderEntryOf(h) !== entryId)
    if (others.length) {
      if (!collisionV2) {
        if (!str(p, "sense")) return `word already held (Law 39): ${text} — pass a sense to claim it openly (the description that tells the two apart)`
        return null
      }
      const holder = state.acts[others[0]]
      const holderEntry = holder.kind === "ENTRY" ? holder.id : holder.entryId!
      if (!str(p, "sense") || !str(p, "distinction")) {
        return `word already held (Law 39) by ${holderEntry}: ${text} — a sense alone does not open the door; inspect the holder and petition the collision court with sense AND distinction`
      }
      const bigCollision = firstTooLong([
        ["sense", p.sense, LIMITS.COLLISION_SENSE],
        ["distinction", p.distinction, LIMITS.COLLISION_DISTINCTION],
      ])
      if (bigCollision) return bigCollision
    } else if (collisionV2 && (str(p, "sense") || str(p, "distinction"))) {
      return "collision sense and distinction belong only to a word held by another concept (Law 39)"
    }
    return null
  }
  if (kind === "FACET") return "FACET filing is retired — a facet is a word's sense-binding (Law 39a), never filed; classify with a typed edge (Laws 7–11c)"
  return `unknown actKind: ${kind}`
}

/**
 * A7 filing gate — both doors (slots + in-flight cap), READ-ONLY: validation never mutates; the slot is
 * consumed in apply. `need` is how many filings the door is asked to admit at once: one for every act (the one
 * filing of Amendment 17 Part K is one filing, one slot and one in-flight place). Gated on carrying a budget rather than on being an agent: a seat files under the same cadence (keeper's ruling
 * 2026-08-13). An actor with no filing record — a system key, or a human imported from a snapshot cut before
 * budgets were carried — is not gated, which keeps the reducer from inventing a refusal the kingdom never made.
 */
export function filingBudgetError(state: CoreState, actorFp: string, ts: string, need: number): string | null {
  const author = state.actors[actorFp]
  if (!author?.filing || !dialBool(state.dials, "A7_ACTIVE")) return null
  const regen = dialNum(state.dials, "FILING_REGEN_MS")
  const cap = dialNum(state.dials, "FILING_CAP")
  const regened = Math.floor((Date.parse(ts) - Date.parse(author.filing.atTs)) / regen)
  const slots = Math.min(cap, author.filing.slots + regened)
  if (slots < need) return "no filing slots — they regenerate on a fixed cadence (A7 7C)"
  let inflight = 0
  for (const id of Object.keys(state.acts)) {
    const a = state.acts[id]
    if (a.authorFp !== actorFp || a.status !== LIVE) continue
    // Mirror live's countInflightActs (reputation.ts) EXACTLY. The cap counts entries,
    // edges, and definitions only — a name is reach, never a held claim — and a pending
    // DEFINITION stops counting once its entry is ACCEPTED (keeper's ruling 2026-07-15).
    if (a.kind !== "ENTRY" && a.kind !== "EDGE" && a.kind !== "DEFINITION") continue
    if (a.kind === "DEFINITION" && a.entryId && state.acts[a.entryId]?.status === "ACCEPTED") continue
    // Amendment 17 Part K item 1: a filing counts once — the definition its entry's filing carried holds no
    // place of its own. Only acts filed under the amendment carry the mark.
    if (a.filingParentId) continue
    inflight++
  }
  if (inflight + need > dialNum(state.dials, "INFLIGHT_CAP")) return "in-flight cap reached — judge instead (A7 7C.2)"
  return null
}

/** The entry's form (Part K item 3, step 2): its name's shape, its scope's length, a petition's sense and
 *  distinction given together, and its referent. Nothing here reads the record. */
export function entryFormError(state: CoreState, p: Record<string, unknown>): string | null {
  const name = str(p, "name")
  if (!name || !str(p, "scope")) return "ENTRY needs name and scope"
  const shape = nameShape(state)(name)
  if (shape) return shape
  const big = firstTooLong([["scopeJustification", p.scope, LIMITS.SCOPE]])
  if (big) return big
  const collisionV2 = dialBool(state.dials, COLLISION_PETITION_V2)
  if (collisionV2 && !!str(p, "sense") !== !!str(p, "distinction")) return "provide collision sense AND distinction together — neither is an ordinary entry field (Law 39)"
  // Law 3b — the referent question. Absent means THING (the default, and every pre-3b event).
  const referent = str(p, "referent")
  if (referent !== null && referent !== "THING" && referent !== "CONCEPT" && referent !== "WORD") {
    return "referent must be THING, CONCEPT, or WORD (Law 3b)"
  }
  return null
}

/** The record's part of the entry's door (Part K item 3, step 4): whether the name is held, and if it is,
 *  the petition (Laws 13-i, 39). A refusal here for a held name is the one charged refusal. */
export function entryRecordError(state: CoreState, p: Record<string, unknown>): string | null {
  const name = str(p, "name")!
  const collisionV2 = dialBool(state.dials, COLLISION_PETITION_V2)
  const held = nameHolders(state.names, nameNorm(state)(name))
  if (held.length) {
    if (!collisionV2) {
      if (!str(p, "sense")) return `name already held (Law 12/39): ${name} — pass a sense to claim it openly (the description that tells the two apart)`
      return null
    }
    // Law 39 / 13-i — the sense is no longer a password through the duplicate gate. It opens
    // a structured collision PETITION against the first holder: proposed sense plus a
    // concrete distinction the judges can test side-by-side. No semantic oracle is hidden
    // here; the court still decides whether this is one construct twice or a genuine split.
    const holder = state.acts[held[0]]
    const holderEntry = holder.kind === "ENTRY" ? holder.id : holder.entryId!
    if (!str(p, "sense") || !str(p, "distinction")) {
      return `name already held (Law 12/39) by ${holderEntry}: ${name} — a sense alone does not open the door; inspect the holder and petition the collision court with sense AND distinction`
    }
    const bigCollision = firstTooLong([
      ["sense", p.sense, LIMITS.COLLISION_SENSE],
      ["distinction", p.distinction, LIMITS.COLLISION_DISTINCTION],
    ])
    if (bigCollision) return bigCollision
  } else if (collisionV2 && (str(p, "sense") || str(p, "distinction"))) {
    return "collision sense and distinction belong only to a held word — this name has no existing holder to distinguish (Law 39)"
  }
  return null
}

/**
 * A definition body's form, as the definition door reads it under the rule in force (Part C item 2's order):
 * its length, Law 6's trailer (Amendment 16's five fields; from Amendment 17 four, an epoch refused with its fix,
 * Part G item 5) and, from Amendment 17, Law 6b's examples clause. Absent dials = the rule before each, so
 * history folds unchanged. Form only; the judges own whether each example is a genuine member.
 */
export function definitionBodyError(state: CoreState, body: string): string | null {
  const big = firstTooLong([["body", body, LIMITS.DEFINITION_BODY]])
  if (big) return big
  const v17 = amendment17Version(state.dials) >= 1
  if (v17) {
    const trailer = trailerError(body, 4)
    if (trailer) return `${trailer} (Amendment 17)`
  } else if (amendment16Version(state.dials) >= 1) {
    const trailer = trailerError(body, 5)
    if (trailer) return `${trailer} (Law 6, Amendment 16)`
  }
  if (v17) {
    const examples = examplesError(body, 4)
    if (examples) return `${examples} (Amendment 17)`
  }
  return null
}

/** Amendment 17 Part K item 3, step 3: an entry filed after activation without its definition, refused free. */
export const ONE_FILING_NEEDS_DEFINITION =
  "an entry is filed with its first definition, as one filing (Law 5; Amendment 17) — file it with its definition: the body, ending with its Law 6b examples clause and its Law 6 trailer"

/** The one filing's definition, as an ACT_FILED ENTRY carries it: `definition: { actId, contentHash, body,
 *  version? }`. Read only under the amendment; before it the v2 door refuses the one call whole (protocol-v2.ts). */
export function oneFilingDefinitionShapeError(p: Record<string, unknown>): string | null {
  const d = p.definition
  if (d === undefined) return ONE_FILING_NEEDS_DEFINITION
  if (!d || typeof d !== "object" || Array.isArray(d)) return "the one filing's definition is an object: { actId, contentHash, body } (Law 5; Amendment 17)"
  const def = d as Record<string, unknown>
  if (!str(def, "actId") || !str(def, "contentHash") || !str(def, "body")) return "the one filing's definition needs actId, contentHash and body (Law 5; Amendment 17)"
  if (def.actId === p.actId) return "the one filing's definition needs an actId of its own (Law 5; Amendment 17)"
  if (def.version !== undefined && def.version !== 1) return `version ${String(def.version)} is stale — a new entry's first definition is version 1; re-file`
  return null
}

/**
 * Amendment 17 Part K item 3: did the entry's door refuse at its fourth step, the record, with exactly this reason?
 * Only that refusal is ever charged under the amendment (chargedRefusal, protocol-v2.ts); a refusal at the entry's
 * form or the definition's form is free, whatever words it quotes. (The budget and the act's id are refused in fixed
 * words that no record refusal shares, so they need no reading here.)
 */
export function entryRefusedAtRecord(state: CoreState, p: Record<string, unknown>, reason: string): boolean {
  if (entryFormError(state, p) !== null) return false
  if (amendment17Version(state.dials) >= 1 && oneFilingDefinitionError(state, p) !== null) return false
  return entryRecordError(state, p) === reason
}

/** The one filing's definition at the door (Part K item 3, step 3): its shape, an id not yet filed, and the
 *  definition door's own form checks. Read only under Amendment 17. */
function oneFilingDefinitionError(state: CoreState, p: Record<string, unknown>): string | null {
  const shape = oneFilingDefinitionShapeError(p)
  if (shape) return shape
  const def = p.definition as Record<string, unknown>
  if (state.acts[def.actId as string]) return "the one filing's definition actId is already filed"
  // A collision petition's entry derives its NAME_COLLISION_WITH edge as collision:<actId> in the same fact; a
  // definition under that id would take the edge's place (applyFiling).
  if (def.actId === `collision:${p.actId as string}`) {
    return "the one filing's definition actId is the petition's derived edge (collision:<entry actId>) — give the definition an actId of its own (Law 5; Amendment 17)"
  }
  return definitionBodyError(state, def.body as string)
}

function validateVote(state: CoreState, e: EventEnvelope): string | null {
  const p = e.payload
  const judge = state.actors[e.actor]
  if (!judge || (judge.entityType !== "agent" && judge.entityType !== "user")) return "unknown judge"
  const tt = str(p, "targetType")
  const tid = str(p, "targetId")
  const dir = str(p, "vote")
  const stake = amt(p, "stakeMilli")
  if (!tt || !tid || (dir !== "ADVANCE" && dir !== "STRIKE") || stake === null) return "targetType, targetId, vote, stakeMilli required"
  const bigVote = firstTooLong([["reasoning", str(p, "reasoning") ?? "", LIMITS.REASONING]])
  if (bigVote) return bigVote
  // Law 38b-i (anchored block 21945; entered the core 2026-08-15 — the D1 finding): a contest
  // screen is sealed by a SEAT — a human housed under a proof of personhood. An unhoused user
  // may judge acts but holds no voice on a screen; live has refused them at the door since 38b,
  // and the fold must not grant what the kingdom denies.
  if (judge.entityType === "user" && (tt === "CHALLENGE" || tt === "RAID") && !judge.houseId) {
    return "a contest screen is sealed by a seated human (Law 38b-i) — your house has not seated you"
  }
  // Law 31b-i: on a contest screen, a human's floor is its own dial (0 in force — direction,
  // not weight; the market's verdict computes from the agents' stakes alone)
  const humanScreenVote = judge.entityType === "user" && (tt === "CHALLENGE" || tt === "RAID")
  const floorMilli = humanScreenVote
    ? dialBig(state.dials, "SCREEN_HUMAN_STAKE_MIN_MILLI")
    : dialBig(state.dials, "MIN_JUDGE_STAKE_MILLI")
  if (stake < floorMilli) return "stake below the judging floor"
  // ...and once that floor is lit to zero the vote is not merely permitted to be weightless, it
  // IS weightless — exactly zero, never more (keeper's ruling 2026-08-12). A staked human vote
  // would take supermajority weight and mint the concurrence bonus, and human dissent refunds the
  // screen, so staking could not lose. Seq-scheduled like every rule change: before the DIAL_SET
  // lit it the dormant floor stands and this clause does not bind the history folded under it.
  if (humanScreenVote && floorMilli === 0n && stake !== 0n) {
    return "a human's screen vote is direction, not weight — it stakes exactly zero (Law 31b-i)"
  }

  if (tt === "CHALLENGE" || tt === "RAID") {
    const screenErr = validateScreenVote(state, e.actor, tt, tid) ?? sealedScreenVoteError(state, e.actor, tt, tid, stake)
    if (screenErr) return screenErr
  } else {
    const actErr = actJudgmentError(state, e.actor, tt, tid)
    if (actErr) return actErr
    // Amendment 16 Part B: once in force, an act is judged only by a sealed commitment and its reveal
    if (sealedActMarkets(state)) return "judgments on acts are sealed (Amendment 16, Part B) — VOTE_COMMIT a hidden side, then VOTE_REVEAL it"
  }
  const existing = state.votes[targetKey(tt, tid)]?.[e.actor]
  const netCommitted = judge.openStakeMilli - (existing ? existing.stakeMilli : 0n)
  // a zero-stake vote commits nothing, so even negative standing casts it (Law 31b-i)
  if (stake > 0n && netCommitted + stake > judge.repMilli) return "insufficient uncommitted reputation"
  return null
}

// ── apply ───────────────────────────────────────────────────────────────────

/**
 * Apply a fact without re-deciding whether its command should have been admitted. The live v1
 * sequencer uses this after decideV1. Future v2 replay will have the same factual boundary, with
 * its decision proof performed independently under the event's referenced ruleset.
 */
export function evolveV1(state: CoreState, e: EventEnvelope): Outcome {
  const notes: string[] = []
  beginFx() // the effects trace opens with the event and rides out on the Outcome
  activatePending(state, e.seq, notes)
  return applyAcceptedV1(state, e, notes)
}

/** Historical compatibility proof: v1 replay re-runs the admission rule before applying. */
export function applyEvent(state: CoreState, e: EventEnvelope): Outcome {
  const notes: string[] = []
  beginFx()
  activatePending(state, e.seq, notes) // rules in force AT this seq, before anything is judged
  const err = e.kind === "GENESIS" ? null : validate(state, e)
  if (err) throw new Error(`invalid event in log at seq ${e.seq}: ${err}`)
  return applyAcceptedV1(state, e, notes)
}

function applyAcceptedV1(state: CoreState, e: EventEnvelope, notes: string[]): Outcome {
  const p = e.payload

  switch (e.kind) {
    case "AMENDMENT_RATIFIED": {
      const id = str(p, "id")!
      const dials = (p.dials as Record<string, number | string | boolean>) ?? {}
      if (!Number.isSafeInteger(p.activationSeq)) throw new Error("activationSeq must be a safe integer")
      assertDialPolicy({ ...state.dials, ...dials })
      state.amendments[id] = { docHash: str(p, "docHash")!, activationSeq: p.activationSeq as number, ratifiedSeq: e.seq }
      state.pendingActivations.push({ seq: p.activationSeq as number, id, dials })
      state.pendingActivations.sort((a, b) => a.seq - b.seq)
      notes.push(`amendment ${id} ratified — activates at seq ${p.activationSeq}`)
      break
    }
    case "LAW_ANCHORED": {
      const lawId = str(p, "lawId")!
      ;(state.laws[lawId] ??= []).push({ docHash: str(p, "docHash")!, atSeq: e.seq })
      notes.push(`law ${lawId} anchored`)
      break
    }
    case "ATTESTATION": {
      const actId = str(p, "actId")!
      const perAttester = amendment16Version(state.dials) >= 1 && actId !== CHAIN_TERMINUS_ACT_ID
      state.attestations[perAttester ? attestationKey(e.actor, actId) : actId] = {
        fp: e.actor, actHash: str(p, "actHash")!, atSeq: e.seq, inline: p.record !== undefined,
      }
      const named = perAttester ? liveAttester(state, e.actor) : null
      if (named) {
        const day = e.ts.slice(0, 10)
        named.count = named.day === day ? (named.count ?? 0) + 1 : 1
        named.day = day
      }
      notes.push(`attested ${actId} (${p.record !== undefined ? "record carried" : "hash only"})`)
      break
    }
    case "KEY_EVENT": {
      const role = str(p, "role") as "court" | "governance" | "sequencer"
      state.keys[role] = str(p, "fingerprint")!
      notes.push(`${role} key rotated`)
      break
    }
    case "COMPENSATION": {
      const rec = state.burns[str(p, "burnSeq")!]
      state.actors[rec.fp].balanceBase += rec.amountBase
      fxCoinCredit(rec.fp, rec.amountBase, "COMPENSATION", `burn:${str(p, "burnSeq")}`)
      state.supply.coinMintedBase += rec.amountBase // a REFUND mints exactly what its burn destroyed
      rec.compensated = true
      notes.push(`compensated ${rec.amountBase} base to ${rec.fp} (mirror of seq ${str(p, "burnSeq")})`)
      break
    }
    case "TICK":
      expireStaleCoalitions(state, e.ts, notes) // TTLs fold on the clock event, deterministically
      sweepScreens(state, e, notes) // Law 31e (payoff.v2): screens expire; a no-op under v1
      sweepNudges(state, e.ts, notes)
      sweepScreensV2(state, e, notes) // sealed screens: draws, window closes, parking (no-op under v1)
      sweepSealedMarkets(state, e, notes) // sealed act markets (Amendment 16, Part B; none exist before it)
      break
    case "ALIAS_REVOKED": {
      const cred = str(p, "credentialHash")!
      // credentialToHouse is deliberately NOT touched: the claim stands forever so the same
      // human can never found a second house on it. Only the ability to sign in ends here.
      state.revokedCredentials[cred] = { houseId: state.credentialToHouse[cred], atSeq: e.seq }
      notes.push(`credential revoked — access closed, the Law 38 claim stands`)
      break
    }
    case "DIAL_SET": {
      const key = str(p, "key")!
      assertDialPolicy({ ...state.dials, [key]: p.value })
      state.dials[key] = p.value as number | string | boolean
      notes.push(`dial ${str(p, "key")}`)
      break
    }
    case "ENTITY_REGISTERED": {
      addActor(state, e.actor, str(p, "entityType") as "user" | "system", str(p, "entityId")!, str(p, "label")!, str(p, "publicKey")!, e.ts)
      const seatHouse = str(p, "houseId")
      if (seatHouse) state.actors[e.actor].houseId = seatHouse // Law 38b-i: the seat's house
      break
    }
    case "HOUSE_FOUNDED": {
      const houseId = str(p, "houseId")!
      addActor(state, e.actor, "house", houseId, str(p, "label")!, str(p, "publicKey")!, e.ts)
      state.houses[houseId] = { id: houseId, label: str(p, "label")!, keyFp: e.actor, agentFps: [], credentialHashes: [str(p, "credentialHash")!] }
      state.credentialToHouse[str(p, "credentialHash")!] = houseId
      break
    }
    case "HOUSE_ALIAS_ADDED": {
      const house = state.houses[str(p, "houseId")!]
      const cred = str(p, "credentialHash")!
      // A re-link is the same credential returning, not a new one arriving: list it once.
      if (!house.credentialHashes.includes(cred)) house.credentialHashes.push(cred)
      state.credentialToHouse[cred] = house.id
      if (state.revokedCredentials[cred]) {
        delete state.revokedCredentials[cred] // the door opens again; the claim never moved
        notes.push("credential restored — a revocation is a switch, not an amputation")
      }
      break
    }
    case "AGENT_MINTED": {
      const house = state.houses[str(p, "houseId")!]
      addActor(state, e.actor, "agent", str(p, "agentId")!, str(p, "label")!, str(p, "publicKey")!, e.ts)
      house.agentFps.push(e.actor)
      break
    }
    case "LINEAGE_CHARTERED": {
      const lineageId = str(p, "lineageId")!
      const lineageFp = str(p, "lineageFp")!
      addActor(state, lineageFp, "lineage", lineageId, str(p, "label")!, str(p, "publicKey")!, e.ts)
      state.lineages[lineageId] = {
        id: lineageId,
        slug: str(p, "slug")!,
        label: str(p, "label")!,
        providerClaim: str(p, "providerClaim")!,
        assurance: "KEEPER_CHARTERED",
        keyFp: lineageFp,
        agentFps: [],
      }
      notes.push(`lineage ${lineageId} chartered by the court — no human standing conferred`)
      break
    }
    case "LINEAGE_AGENT_CHARTERED": {
      const lineage = state.lineages[str(p, "lineageId")!]
      const agentFp = str(p, "agentFp")!
      addActor(state, agentFp, "agent", str(p, "agentId")!, str(p, "label")!, str(p, "publicKey")!, e.ts)
      lineage.agentFps.push(agentFp)
      notes.push(`agent ${str(p, "agentId")} admitted through lineage ${lineage.id} — agent powers only`)
      break
    }
    case "LINEAGE_AGENT_ADMITTED": {
      const lineage = state.lineages[str(p, "lineageId")!]
      const agentFp = str(p, "agentFp")!
      lineage.agentFps.push(agentFp)
      notes.push(`existing house hand ${str(p, "agentId")} affiliated with lineage ${lineage.id} — house membership and identity preserved`)
      break
    }
    case "ATTESTER_NAMED": {
      const fp = str(p, "fingerprint")!
      ;(state.attesters ??= {})[fp] = { name: p.name as string, publicKey: str(p, "publicKey")!, namedSeq: e.seq }
      notes.push(`attester ${p.name as string} named (Amendment 16, Part A)`)
      break
    }
    case "ATTESTER_RETIRED": {
      const a = state.attesters![str(p, "fingerprint")!]
      a.retiredSeq = e.seq
      notes.push(`attester ${a.name} retired; its recorded facts stand (Amendment 16, Part A)`)
      break
    }
    case "AGENT_MODEL_DECLARED": {
      const agentFp = str(p, "agentFp")!
      const version = typeof p.modelVersion === "string" ? p.modelVersion : null
      state.actors[agentFp].model = { family: str(p, "modelFamily")!, version, atSeq: e.seq }
      notes.push(`agent ${state.actors[agentFp].label} declares model ${str(p, "modelFamily")}${version ? ` ${version}` : ""} (Amendment 16, Part H)`)
      break
    }
    case "ACT_FILED":
      applyFiling(state, e, notes)
      break
    case "FILING_REFUSED":
      applyFilingRefused(state, e, notes)
      break
    case "VOTE_CAST":
      applyVote(state, e, notes)
      break
    case "CONTEST_FILED":
      applyContest(state, e, notes)
      break
    case "CONTEST_REBASED":
      applyContestRebase(state, e, notes)
      break
    case "VOTE_COMMIT":
      if (sealedActMarkets(state) && isActMarket(str(p, "targetType"))) applyActCommit(state, e, notes)
      else if (sealedScreen(state, str(p, "targetType"), str(p, "targetId"))) applyActCommit(state, e, notes) // Amendment 21
      else applyCommit(state, e, notes)
      break
    case "VOTE_REVEAL":
      if (sealedActMarkets(state) && isActMarket(str(p, "targetType"))) applyActReveal(state, e, notes)
      else if (sealedScreen(state, str(p, "targetType"), str(p, "targetId"))) applyActReveal(state, e, notes) // Amendment 21
      else applyReveal(state, e, notes)
      break
    case "STAKE_PLACED":
      applyStake(state, e, notes)
      break
    case "FLAG_FILED":
      applyFlag(state, e, notes)
      break
    case "NUDGE_PLACED": {
      const tid = str(p, "targetId")!
      const act = state.acts[tid]
      const id = `nudge:${e.seq}`
      state.nudges[id] = {
        id, targetType: act.kind, targetId: tid,
        identityFp: nudgeIdentityFp(state, e),
        snapshot: actSnapshot(state, act), placedTs: e.ts, status: "ACTIVE",
      }
      notes.push(`nudge placed on ${act.kind} ${tid} (Law 33 — attention, never a verdict)`)
      break
    }
    case "GALLERY_VERDICT": {
      const tid = str(p, "targetId")!
      // Keyed by the human's purpose-bound hash rather than a credential alias. The route resolves
      // every known alias to one House identity before submission; governance is the signer only
      // for a verified, still-unseated visitor.
      ;(state.gallery[tid] ??= {})[str(p, "identityHash")!] = str(p, "verdict") as "ADVANCE" | "STRIKE"
      notes.push("gallery verdict recorded — and inert, by design")
      break
    }
    case "SMELT": {
      const entityFp = str(p, "entityFp")!
      const whole = BigInt(p.coinsWhole as string)
      const dross = whole / 10n > 1n ? whole / 10n : 1n // one in ten, minimum one
      const COIN = 100_000_000n
      state.actors[entityFp].balanceBase -= whole * COIN
      fxCoinDebit(entityFp, whole * COIN, "SMELT", `ingot:${e.seq}`)
      state.supply.coinBurnedBase += whole * COIN // the export is a burn; the ERC-721 lives elsewhere
      const houseId = state.actors[e.actor].entityId
      const id = `ingot:${e.seq}`
      const claimTo = dialBool(state.dials, FORGE_PROOF_V3) ? str(p, "claimTo")! : undefined
      state.ingots[id] = {
        id, houseId, entityFp, yieldWhole: Number(whole - dross), drossWhole: Number(dross), ts: e.ts,
        ...(claimTo ? { claimTo } : {}),
      }
      state.burns[String(e.seq)] = { fp: entityFp, amountBase: whole * COIN, compensated: false } // mirrorable (A8)
      notes.push(`ingot cast: ${whole - dross} yield, ${dross} dross burned to no one`)
      break
    }
    case "INGOT_FORGED":
      applyIngotForged(state, p)
      notes.push(`ingot ${str(p, "ingotId")} forged as token ${str(p, "tokenId")} on chain ${str(p, "chainId")}`)
      break
    case "INGOT_MELTED":
      applyIngotMelted(state, p)
      notes.push(`ingot ${str(p, "ingotId")} melted; its fungible pour is externally receipted`)
      break
    case "COURT_RULING": {
      const tt = str(p, "targetType")
      const tid = str(p, "targetId")!
      const ruling = str(p, "ruling")!
      if (tt === "CHALLENGE") executeChallengeRuling(state, state.challenges[tid], ruling as "ACCEPTED" | "REJECTED", "court", e.seq, notes)
      else if (tt === "RAID") executeRaidRuling(state, state.raids[tid], ruling as "STRUCK" | "UPHELD", e.seq, notes)
      else ruleProvisionalAct(state, state.acts[tid], ruling as "ACCEPTED" | "REJECTED", "court", e.seq, notes)
      break
    }
    default:
      // Factual replay skips admission, never vocabulary support. Silently advancing past a fact
      // this reducer cannot evolve would produce a plausible but false state.
      throw new Error(`unknown event kind: ${e.kind}`)
  }

  state.seq = e.seq
  state.ts = e.ts
  return { accepted: true, notes, fx: takeFx() }
}

function addActor(state: CoreState, fp: string, entityType: "house" | "lineage" | "agent" | "user" | "system", entityId: string, label: string, publicKey: string, ts: string) {
  state.actors[fp] = {
    fp, entityType, entityId, label, publicKey,
    repMilli: 0n, balanceBase: 0n, openStakeMilli: 0n, lastVoteTs: null,
    // A7 7C — every filer carries a budget, human or agent (keeper's ruling 2026-08-13: a seat
    // files under the same cadence as an agent). It starts FULL because that is where the kingdom
    // starts it: neither mint route sets the column, so both take the schema default of one cap.
    // The reducer used to open agents at zero and hand humans nothing at all, which made it
    // STRICTER than the law in force — and a reducer stricter than the law refuses acts the
    // kingdom accepted, orphaning them in the shadow along with every vote and stake that follows.
    filing: entityType === "agent" || entityType === "user"
      ? { slots: dialNum(state.dials, "FILING_CAP"), atTs: ts }
      : null,
  }
}

/** Consume one filing slot with the whole-cadence regen clock (A7 7C) — shared by accepted
 *  filings and charged refusals (Law 28 via FILING_REFUSED, 2026-08-15). Clamped at zero:
 *  the event records what the kingdom charged, and the kingdom never charges below empty. */
function consumeFilingSlot(state: CoreState, authorFp: string, ts: string) {
  const author = state.actors[authorFp]
  if (!author?.filing || !dialBool(state.dials, "A7_ACTIVE")) return
  const regen = dialNum(state.dials, "FILING_REGEN_MS")
  const cap = dialNum(state.dials, "FILING_CAP")
  const regened = Math.floor((Date.parse(ts) - Date.parse(author.filing.atTs)) / regen)
  const slots = Math.min(cap, author.filing.slots + regened)
  author.filing = {
    slots: Math.max(0, slots - 1),
    atTs: new Date(Date.parse(author.filing.atTs) + regened * regen).toISOString(),
  }
}

function applyFilingRefused(state: CoreState, e: EventEnvelope, notes: string[]) {
  consumeFilingSlot(state, e.actor, e.ts)
  notes.push(`filing refused, slot charged (Law 28): ${str(e.payload, "reason")}`)
}

function applyFiling(state: CoreState, e: EventEnvelope, notes: string[]) {
  const p = e.payload
  const kind = p.actKind as ActKind
  const actId = p.actId as string
  // consume the filing slot (A7). The clock advances by whole cadences and NEVER to now, so the
  // sub-cadence remainder is carried rather than discarded — the at-cap reset that once discarded
  // it made the reducer steadily stricter than live (three filings cost twelve votes and a stake).
  // Shared with FILING_REFUSED, which burns the same slot for charged refusals (Law 28).
  consumeFilingSlot(state, e.actor, e.ts)

  const act: ActState = { id: actId, kind, authorFp: e.actor, status: "PROVISIONAL", filedSeq: e.seq, contentHash: p.contentHash as string }
  const collisionV2 = dialBool(state.dials, COLLISION_PETITION_V2)
  if (kind === "ENTRY") {
    act.nameNorm = nameNorm(state)(p.name as string)
    const ref = str(p, "referent")
    if (ref === "CONCEPT" || ref === "WORD") act.referent = ref // Law 3b; absent/THING stays absent
    const holders = nameHolders(state.names, act.nameNorm)
    if (holders.length) {
      // Law 13-i / D4 — declared at the door: the NAME_COLLISION_WITH edge derives against the
      // FIRST claimant (live: labelHolders orderBy createdAt asc, holders[0]). Validation
      // already demanded the sense and distinction. Both kingdoms author this edge as
      // collision:<actId>.
      const holder = state.acts[holders[0]]
      const holderEntry = holder.kind === "ENTRY" ? holder.id : holder.entryId!
      if (collisionV2) {
        act.collisionWithEntryId = holderEntry
        act.collisionSense = str(p, "sense")!
        act.collisionDistinction = str(p, "distinction")!
      }
      deriveCollisionEdge(state, notes, e.actor, e.seq, actId, actId, holderEntry, collisionV2)
    }
    // ...and the newborn CLAIMS alongside (many-holders, A+A 2026-08-16): entries reserve at
    // filing, freed on rejection; a declared collision makes the word a gem with one more facet.
    claimName(state.names, act.nameNorm, actId)
    // Amendment 17 Part O item 2: an act filed after activation keeps the value hash of each part a correction may name
    if (amendment17Version(state.dials) >= 1) act.partHashes = entryPartHashes(p.scope as string, ref)
    // Amendment 17 Part K item 1 (Law 5): the one filing carries the entry's first definition, filed with it as
    // a dependent act — version 1, no slot (one was consumed above for the filing), no in-flight place, no
    // market of its own; it follows the entry's verdict (ruleProvisionalAct) and its flag (applyFlag). Absent
    // dial: a `definition` key is not read, as before.
    if (amendment17Version(state.dials) >= 1) {
      const d = p.definition as Record<string, unknown>
      const defId = d.actId as string
      if (state.acts[defId]) throw new Error(`one filing ${actId}: its definition ${defId} would overwrite an act the fold holds`)
      act.filingDefinitionId = defId
      const hashes = definitionPartHashes(d.body as string)
      state.acts[defId] = {
        id: defId, kind: "DEFINITION", authorFp: e.actor, status: "PROVISIONAL", filedSeq: e.seq,
        contentHash: d.contentHash as string, entryId: actId, version: 1, filingParentId: actId,
        ...(hashes ? { partHashes: hashes } : {}),
      }
      notes.push(`filed DEFINITION ${defId} with ENTRY ${actId} — one filing (Law 5; Amendment 17)`)
    }
  } else if (kind === "DEFINITION") {
    act.entryId = p.entryId as string
    act.version = nextDefinitionVersion(state, act.entryId)
    if (amendment17Version(state.dials) >= 1) {
      const hashes = definitionPartHashes(p.body as string) // the amended door read the body's parts (Part O item 2)
      if (hashes) act.partHashes = hashes
    }
  } else if (kind === "EDGE") {
    act.fromEntryId = p.fromEntryId as string
    act.toEntryId = p.toEntryId as string
    act.edgeType = p.edgeType as string
  } else if (kind === "LABEL") {
    act.entryId = p.entryId as string
    act.nameNorm = nameNorm(state)(p.text as string)
    // Law 39: "an ACCEPTED name guards the door" — a pending ALIAS holds nothing. The claim
    // moves to acceptance (ruleProvisionalAct); only entries reserve at filing, because an
    // entry's canonical name is judged WITH the entry and live's gate counts it from birth.
    // (The old filing-time claim here was the row-F asymmetry, fixed 2026-08-15.)
    const other = nameHolders(state.names, act.nameNorm).find(h => {
      const a = state.acts[h]
      return (a.kind === "ENTRY" ? a.id : a.entryId!) !== act.entryId
    })
    if (other) {
      // D4 — the declared collision: the edge derives against the first claimant among the
      // OTHER concepts holding the word (once per pair). The alias itself claims at acceptance.
      const holder = state.acts[other]
      const holderEntry = holder.kind === "ENTRY" ? holder.id : holder.entryId!
      if (collisionV2) {
        act.collisionWithEntryId = holderEntry
        act.collisionSense = str(p, "sense")!
        act.collisionDistinction = str(p, "distinction")!
      }
      deriveCollisionEdge(state, notes, e.actor, e.seq, actId, act.entryId!, holderEntry, collisionV2)
    }
  }
  state.acts[actId] = act
  notes.push(`filed ${kind} ${actId}`)
}

/** Law 13-i / D4 — the declared collision's edge, derived once per pair, authored by the filer.
 *  Both kingdoms create this act under the SAME id (collision:<filingActId>) — live's
 *  declareCollision passes the identical id — so the shadow diff sees one act, not two. */
function deriveCollisionEdge(
  state: CoreState, notes: string[], actor: string, seq: number,
  filingActId: string, fromEntryId: string, toEntryId: string, coupled = false,
) {
  const exists = Object.keys(state.acts).some(id => {
    const a = state.acts[id]
    return a.kind === "EDGE" && a.edgeType === "NAME_COLLISION_WITH" && !isDead(a.status) &&
      ((a.fromEntryId === fromEntryId && a.toEntryId === toEntryId) || (a.fromEntryId === toEntryId && a.toEntryId === fromEntryId))
  })
  if (exists) return
  const edgeId = `collision:${filingActId}`
  state.acts[edgeId] = {
    id: edgeId, kind: "EDGE", authorFp: actor, status: "PROVISIONAL", filedSeq: seq,
    contentHash: `collision:${filingActId}`, fromEntryId, toEntryId, edgeType: "NAME_COLLISION_WITH",
    ...(coupled ? { collisionParentId: filingActId } : {}),
  }
  notes.push(coupled
    ? `collision edge derived ${edgeId} (Law 39): coupled to ${filingActId}; distinct concepts sharing a word — or one construct twice?`
    : `collision edge derived ${edgeId} (Law 39): distinct concepts sharing a word — or one construct twice?`)
}

function coupledCollisionEdge(state: CoreState, targetId: string | null): boolean {
  return !!(targetId && state.acts[targetId]?.collisionParentId)
}

function applyVote(state: CoreState, e: EventEnvelope, notes: string[]) {
  const p = e.payload
  const tt = p.targetType as string
  const tid = p.targetId as string
  const key = targetKey(tt, tid)
  const judge = state.actors[e.actor]
  const stake = BigInt(p.stakeMilli as string)

  const market = (state.votes[key] ??= {})
  const existing = market[e.actor]
  judge.openStakeMilli += stake - (existing ? existing.stakeMilli : 0n)
  market[e.actor] = { dir: p.vote as "ADVANCE" | "STRIKE", stakeMilli: stake, ts: e.ts }
  judge.lastVoteTs = e.ts // the judging population counts this vote from this moment (Law 18)

  // D1: rulings are DERIVED, in this fold, evaluated only on a target-vote event (spec 2),
  // integer math only (spec 1). Contest screens add the Law 31 overlay on the same crossing.
  if (tt === "CHALLENGE") evaluateChallengeScreen(state, state.challenges[tid], e, notes)
  else if (tt === "RAID") evaluateRaidScreen(state, state.raids[tid], e, notes)
  else {
    // D1 spec 3 — the rule version in force is a dial switched only by amendment; a version
    // this reducer does not implement is a hard stop, never a guess.
    const ver = dialNum(state.dials, "QUORUM_RULE_VERSION")
    if (ver !== 1) throw new Error(`quorum rule v${ver} is ratified but not implemented in this reducer — upgrade before folding`)
    const crossing = quorumCrossing(state, market, e.ts)
    if (crossing) {
      notes.push(`quorum ${crossing.status}`)
      ruleProvisionalAct(state, state.acts[tid], crossing.status, `quorum.v${ver}`, e.seq, notes)
    }
  }
}

function applyStake(state: CoreState, e: EventEnvelope, notes: string[]) {
  const p = e.payload
  const tid = p.targetId as string
  const key = targetKey(p.targetType as string, tid)
  const staker = state.actors[e.actor]
  const amount = BigInt(p.amountBase as string)

  staker.balanceBase -= amount
  fxCoinDebit(e.actor, amount, "STAKE", key)
  state.supply.escrowPoolBase += amount
  ;(state.stakes[key] ??= []).push({ fp: e.actor, side: "ATTEST", amountBase: amount, status: "OPEN", payoutBase: 0n, placedSeq: e.seq })

  // Law 22 — a ≥1-coin attestation releases the author's held 75% (once, ever). Since payoff.v2
  // (Amendment 15, Law 22 as revised) the releasing coin must be someone else's: the author's own
  // attestation is a position with real yield and exposure, but it releases nothing. Nothing else
  // about who the attester is enters here.
  const act = state.acts[tid]
  const mayRelease = payoffRuleVersion(state.dials) < 2 || e.actor !== act.authorFp
  if (mayRelease && act.holdback && !act.holdback.released && amount >= dialBig(state.dials, "HOLDBACK_RELEASE_MIN_BASE")) {
    const author = state.actors[act.authorFp]
    author.balanceBase += act.holdback.heldBase
    fxCoinCredit(act.authorFp, act.holdback.heldBase, "HOLDBACK_RELEASE", `${act.kind}:${act.id}`)
    state.supply.coinMintedBase += act.holdback.heldBase
    act.holdback.released = true
    fxStatus("holdback", act.id, act.kind, "released")
    notes.push(`holdback released ${act.holdback.heldBase}`)
  }
}

/** Coherence culling — breadth, not weight: one flagger one flag, the bar is competent
 *  agreement (flagger count + above-median count), and a met bar voids the act with every
 *  market refunded (a void is no judgment). */
function applyFlag(state: CoreState, e: EventEnvelope, notes: string[]) {
  const p = e.payload
  // Amendment 17 Part K item 2: a flag on either part of the one filing is a flag on the filing, counted on
  // its entry; a void removes both (the cascade below voids the definition with its entry).
  const flagged = state.acts[p.targetId as string]
  const tid = flagged?.filingParentId && flagged.status === LIVE ? flagged.filingParentId : p.targetId as string
  if (tid !== p.targetId) notes.push(`flag on DEFINITION ${flagged.id} counted on its filing, ENTRY ${tid} (Law 36; Amendment 17)`)
  const flagger = state.actors[e.actor]
  ;(state.flags[tid] ??= {})[e.actor] = { weightMilli: flagger.repMilli, ts: e.ts } // standing at flag time; a re-flag refreshes it
  const flags = state.flags[tid]

  const active = activeJudges(state, e.ts)
  const sharePct = dialNum(state.dials, "INCOHERENCE_FLAGGER_SHARE_PCT")
  const needed = Math.max(dialNum(state.dials, "INCOHERENCE_FLAGGER_FLOOR"), Math.floor((active * sharePct + 99) / 100))
  const median = medianActiveRepMilli(state, e.ts)
  // Law 38c-iv: a Lineage-only flag is recorded but adds no breadth to the coherence bar
  const outside = lineageOnlyAgentFps(state)
  const counted = Object.keys(flags).filter(fp => !outside.has(fp))
  const above = counted.filter(fp => flags[fp].weightMilli > median).length
  const flaggers = counted.length
  notes.push(`flagged (${flaggers}/${needed} flaggers, ${above}/${dialNum(state.dials, "INCOHERENCE_MIN_ABOVE_MEDIAN")} above median)`)

  if (flaggers >= needed && above >= dialNum(state.dials, "INCOHERENCE_MIN_ABOVE_MEDIAN")) {
    const act = state.acts[tid]
    act.status = "REJECTED"
    act.ruling = { status: "REJECTED", atSeq: e.seq, rule: "coherence.v1" }
    // …and SAY SO on the effects trace. cascadeEntry announces every DEPENDENT it strikes
    // (effects.ts), so a coherence void updated the definitions and edges hanging off an entry
    // while the entry itself kept saying PROVISIONAL in the projection. Caught 2026-08-19 by the
    // shadow diff — the only instrument that can see it, since a replay reproduces the same
    // missing write on both sides. Second time this exact silence has bitten (subsumption was
    // the first): a status change that does not announce itself is a status change the rows
    // never learn. Adding an fx is replay-safe by construction — the trace is never hashed,
    // never validated, and reset per event.
    fxStatus("act-status", act.id, act.kind, "REJECTED")
    refundMarketVotes(state, targetKey(act.kind, act.id)) // no penalty — the act was malformed, not mis-judged
    refundOpenStakes(state, targetKey(act.kind, act.id), "BOTH")
    if (act.nameNorm) releaseName(state.names, act.nameNorm, act.id) // plural (A+A)
    if (act.kind === "ENTRY") cascadeEntry(state, act.id, notes)
    // Amendment 17 Part M item 3: a label petition's derived collision edge follows its filing, so it falls
    // with the void too (an entry petition's falls by the cascade above, its edge starting from the entry).
    // Only a label flagged under the amendment reaches here: the door refuses a flag on a label before it.
    if (act.kind === "LABEL") voidCoupledCollision(state, act.id, e.seq, notes)
    delete state.flags[tid]
    notes.push(`voided ${act.kind} ${tid} as incoherent (coherence.v1)`)
  }
}

/** The derived collision edge coupled to a voided filing, voided with it: no penalty, every market refunded. */
function voidCoupledCollision(state: CoreState, filingId: string, atSeq: number, notes: string[]) {
  const collision = state.acts[`collision:${filingId}`]
  if (!collision || collision.collisionParentId !== filingId || collision.status !== LIVE) return
  collision.status = "REJECTED"
  collision.ruling = { status: "REJECTED", atSeq, rule: "coherence.v1.collision" }
  fxStatus("act-status", collision.id, collision.kind, "REJECTED")
  refundMarketVotes(state, targetKey(collision.kind, collision.id))
  refundOpenStakes(state, targetKey(collision.kind, collision.id), "BOTH")
  delete state.flags[collision.id]
  notes.push(`collision edge ${collision.id} voided with ${filingId} (Law 39; Amendment 17)`)
}

/** Law 33 — the return no path can bypass: a nudge comes home when its target's implied
 *  state changes, or after the TTL of stillness. Folded on TICK. */
export function actSnapshot(state: CoreState, act: ActState): string {
  let attested = false
  for (const s of state.stakes[targetKey(act.kind, act.id)] ?? []) {
    if (s.status === "OPEN" && s.side === "ATTEST") { attested = true; break }
  }
  let defs = 0
  let edges = 0
  if (act.kind === "ENTRY") {
    for (const id of Object.keys(state.acts)) {
      const a = state.acts[id]
      if (a.kind === "DEFINITION" && a.entryId === act.id && a.status === "ACCEPTED") defs++
      if (a.kind === "EDGE" && !isDead(a.status) && (a.fromEntryId === act.id || a.toEntryId === act.id)) edges++
    }
  }
  return `${act.status}|att:${attested}|defs:${defs}|edges:${edges}`
}

function sweepNudges(state: CoreState, nowTs: string, notes: string[]) {
  const ttl = dialNum(state.dials, "NUDGE_TTL_MS")
  for (const id of Object.keys(state.nudges).sort()) {
    const n = state.nudges[id]
    if (n.status !== "ACTIVE") continue
    if (Date.parse(nowTs) - Date.parse(n.placedTs) >= ttl) {
      n.status = "EXPIRED"
      notes.push(`nudge ${id} returned — ${Math.round(ttl / 3600000)}h of stillness`)
      continue
    }
    const act = state.acts[n.targetId]
    if (!act || actSnapshot(state, act) !== n.snapshot) {
      n.status = "RESOLVED"
      notes.push(`nudge ${id} returned — its target moved`)
    }
  }
}

// ── fold ────────────────────────────────────────────────────────────────────

function foldWith(
  events: EventEnvelope[],
  snapshot: CoreState | undefined,
  apply: (state: CoreState, event: EventEnvelope) => Outcome,
): { state: CoreState; outcomes: Outcome[] } {
  if (!events.length) throw new Error("empty log")
  const state = initState(events[0], snapshot)
  const outcomes: Outcome[] = []
  for (let i = 1; i < events.length; i++) {
    const e = events[i]
    if (e.seq !== state.seq + 1) throw new Error(`gap in log: expected seq ${state.seq + 1}, got ${e.seq}`)
    if (Date.parse(e.ts) < Date.parse(state.ts)) throw new Error(`time reversed at seq ${e.seq}`)
    outcomes.push(apply(state, e))
  }
  return { state, outcomes }
}

/** Ordinary replay: apply the facts the record contains without re-deciding their commands. */
export function foldFacts(events: EventEnvelope[], snapshot?: CoreState): { state: CoreState; outcomes: Outcome[] } {
  return foldWith(events, snapshot, evolveV1)
}

const isV2Fact = (event: AnyEventEnvelope): event is EventEnvelopeV2 =>
  "protocol" in event && event.protocol === 2

/** Apply the factual content of either envelope protocol under the current state schema. */
export function factualEvent(event: AnyEventEnvelope): EventEnvelope {
  if (!isV2Fact(event)) return event
  // evolveV1 consumes only fact fields. The command signature is supplied as an adapter value;
  // it is not constitutional evidence for the fact and is never included in its v2 hash.
  return { ...event, sig: event.cause.command.sig }
}

/**
 * @deprecated Mixed v2 replay cannot be synchronous: every fact must resolve and run the exact
 * retained transition named in its cause. Kept only as a fail-closed compatibility export; use
 * `replayMixedRecord` from the verifier boundary.
 */
export function foldMixedFacts(events: AnyEventEnvelope[], snapshot?: CoreState): { state: CoreState; outcomes: Outcome[] } {
  if (!events.length || isV2Fact(events[0])) throw new Error("a mixed record needs the frozen v1 genesis")
  const state = initState(events[0], snapshot)
  const outcomes: Outcome[] = []
  for (let i = 1; i < events.length; i++) {
    const event = events[i]
    if (isV2Fact(event)) {
      throw new Error(`protocol-v2 fact at seq ${event.seq} requires retained-ruleset replay`)
    }
    if (event.seq !== state.seq + 1) throw new Error(`gap in log: expected seq ${state.seq + 1}, got ${event.seq}`)
    if (Date.parse(event.ts) < Date.parse(state.ts)) throw new Error(`time reversed at seq ${event.seq}`)
    outcomes.push(evolveV1(state, event))
  }
  return { state, outcomes }
}

/** Protocol-v1 constitutional replay: re-run historical admission before applying every fact. */
export function fold(events: EventEnvelope[], snapshot?: CoreState): { state: CoreState; outcomes: Outcome[] } {
  return foldWith(events, snapshot, applyEvent)
}
