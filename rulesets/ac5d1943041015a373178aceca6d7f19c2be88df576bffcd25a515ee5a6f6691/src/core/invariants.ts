import type { CoreState } from "./types"
import { RAID_LIVE, targetKey } from "./types"
import { dialNum } from "./dials"

/**
 * The invariant suite — asserted after every fold in tests and fuzzing, sampled in prod
 * later (DECOSTUME). Each returns a violation string or null. These are the properties the
 * whole architecture exists to make unbreakable; a fuzzer that runs millions of random
 * events without tripping one is the Phase 1 exit criterion.
 */

type Check = (s: CoreState) => string | null

const coinConservation: Check = s => {
  let sum = 0n
  for (const fp of Object.keys(s.actors)) sum += s.actors[fp].balanceBase
  const rhs = s.supply.coinMintedBase - s.supply.coinBurnedBase
  const lhs = sum + s.supply.escrowPoolBase
  return lhs === rhs ? null : `coin conservation: balances+escrow ${lhs} ≠ minted-burned ${rhs}`
}

const repConservation: Check = s => {
  let sum = 0n
  for (const fp of Object.keys(s.actors)) sum += s.actors[fp].repMilli
  const rhs = s.supply.repMintedMilli - s.supply.repBurnedMilli
  return sum === rhs ? null : `rep conservation: Σrep ${sum} ≠ minted-burned ${rhs}`
}

const noNegativeBalances: Check = s => {
  for (const fp of Object.keys(s.actors)) {
    if (s.actors[fp].balanceBase < 0n) return `negative coin balance on ${fp}`
    if (s.actors[fp].openStakeMilli < 0n) return `negative committed rep on ${fp}`
  }
  return s.supply.escrowPoolBase < 0n ? "negative escrow pool" : null
}

const noOpenMarketOnRuledActs: Check = s => {
  for (const id of Object.keys(s.acts)) {
    const a = s.acts[id]
    if (a.noVerdict && a.status !== "REJECTED") return `act ${id} is marked noVerdict but is ${a.status}` // Amendment 18 decision 66
    if (a.status === "PROVISIONAL") continue
    const key = targetKey(a.kind, a.id)
    if (s.votes[key] && Object.keys(s.votes[key]).length) return `open votes on ruled act ${id}`
    if (a.status === "REJECTED" || a.status === "SUPERSEDED") {
      for (const st of s.stakes[key] ?? []) if (st.status === "OPEN") return `open stake on dead act ${id}`
    }
  }
  // Amendment 16 Part B: a sealed round exists only on a still-provisional act — or, under Amendment 21, on a
  // sealed contest screen still open (a pending challenge, a raid at its screen), and only there waits for a seal
  for (const key of Object.keys(s.sealed ?? {})) {
    const id = key.slice(key.indexOf(":") + 1)
    if (key.startsWith("CHALLENGE:") || key.startsWith("RAID:")) {
      const screen = key.startsWith("CHALLENGE:") ? s.challenges[id] : s.raids[id]
      if (!screen?.sealedVotes) return `sealed market ${key} on a screen not filed under Amendment 21`
      if (key.startsWith("CHALLENGE:") ? (screen as { status: string }).status !== "PENDING" : (screen as { status: string }).status !== "SCREEN") return `sealed round open on concluded screen ${id}`
      if (s.sealed![key].freshReveal && s.sealed![key].round < 2) return `sealed market ${key} is stamped freshReveal in round ${s.sealed![key].round}`
      continue
    }
    if (s.sealed![key].phase === "SEAL") return `act market ${key} waits for a seal — only a screen does (Amendment 21)`
    const a = s.acts[id]
    if (!a || targetKey(a.kind, a.id) !== key) return `sealed market ${key} names no act`
    if (a.status !== "PROVISIONAL") return `sealed round open on ruled act ${id}`
    // Amendment 18 decision 61: the fresh-reveal stamp belongs to a round after the first
    if (s.sealed![key].freshReveal && s.sealed![key].round < 2) return `sealed market ${key} is stamped freshReveal in round ${s.sealed![key].round}`
  }
  // screens settle when they resolve: a decided challenge or a raid past SCREEN keeps no market
  for (const id of Object.keys(s.challenges)) {
    if (s.challenges[id].status === "PENDING") continue
    const k = targetKey("CHALLENGE", id)
    if (s.votes[k] && Object.keys(s.votes[k]).length) return `open votes on resolved challenge ${id}`
  }
  for (const id of Object.keys(s.raids)) {
    if (s.raids[id].status === "SCREEN") continue
    const k = targetKey("RAID", id)
    if (s.votes[k] && Object.keys(s.votes[k]).length) return `open votes on advanced/finished raid ${id}`
  }
  return null
}

const contestLifecycle: Check = s => {
  const pendingByTarget = new Map<string, number>()
  for (const id of Object.keys(s.challenges)) {
    const c = s.challenges[id]
    if (c.status === "PENDING") pendingByTarget.set(c.targetId, (pendingByTarget.get(c.targetId) ?? 0) + 1)
  }
  for (const [t, n] of pendingByTarget) if (n > 1) return `${n} live challenges on ${t} — one live contest per target`
  const liveRaidTargets = new Map<string, number>()
  for (const id of Object.keys(s.raids)) {
    const r = s.raids[id]
    if (RAID_LIVE.includes(r.status)) liveRaidTargets.set(r.targetId, (liveRaidTargets.get(r.targetId) ?? 0) + 1)
  }
  for (const [t, n] of liveRaidTargets) if (n > 1) return `${n} live raids on ${t}`
  // one live contest of any kind per target (Law 30 as Amendment 17 states it; the door has always kept it)
  for (const t of pendingByTarget.keys()) if (liveRaidTargets.has(t)) return `a live challenge and a live raid both on ${t} — one live contest per target`
  // a correction carries its part and value (Amendment 17 Part O item 2)
  for (const id of Object.keys(s.challenges)) {
    const c = s.challenges[id]
    if ((c.mode === "CORRECT") !== !!c.correction) return `challenge ${id} is mode ${c.mode} ${c.correction ? "with" : "without"} a correction`
  }
  // Amendment 18 decision 60: a contest stamped for the amendment carries Part P rider 1's stamp too, and while it is
  // live its target stands — every fall voids it in the same fact
  for (const id of Object.keys(s.challenges)) {
    const c = s.challenges[id]
    if (!c.voidsOnAnyFall) continue
    if (!c.voidsWithTarget) return `challenge ${id} is stamped voidsOnAnyFall without voidsWithTarget`
    if (c.status === "PENDING" && s.acts[c.targetId]?.status !== "ACCEPTED") return `challenge ${id} is live on a fallen target ${c.targetId} (Amendment 18)`
  }
  for (const id of Object.keys(s.raids)) {
    const r = s.raids[id]
    if (r.voidsOnAnyFall && !r.voidsWithTarget) return `raid ${id} is stamped voidsOnAnyFall without voidsWithTarget`
    if (r.voidsOnAnyFall && RAID_LIVE.includes(r.status) && s.acts[r.targetId]?.status !== "ACCEPTED") return `raid ${id} is live on a fallen target ${r.targetId} (Amendment 18)`
  }
  // a finished raid leaves no RAID coins open on its target (unless a NEW raid reopened it)
  for (const id of Object.keys(s.raids)) {
    const r = s.raids[id]
    if (RAID_LIVE.includes(r.status) || liveRaidTargets.has(r.targetId)) continue
    for (const st of s.stakes[targetKey(r.targetType, r.targetId)] ?? []) {
      if (st.status === "OPEN" && st.side === "RAID") return `open RAID stake behind finished raid ${id}`
    }
  }
  return null
}

const committedRepMatchesOpenVotes: Check = s => {
  const committed: Record<string, bigint> = {}
  for (const key of Object.keys(s.votes)) {
    for (const fp of Object.keys(s.votes[key])) {
      committed[fp] = (committed[fp] ?? 0n) + s.votes[key][fp].stakeMilli
    }
  }
  // Amendment 16 Part B: a sealed commitment escrows its stake until it is revealed or forfeited
  for (const key of Object.keys(s.sealed ?? {})) {
    for (const [fp, c] of Object.entries(s.sealed![key].commits)) committed[fp] = (committed[fp] ?? 0n) + c.stakeMilli
  }
  for (const fp of Object.keys(s.actors)) {
    const expect = committed[fp] ?? 0n
    if (s.actors[fp].openStakeMilli !== expect) {
      return `committed-rep drift on ${fp}: tracked ${s.actors[fp].openStakeMilli}, open votes and sealed commitments sum ${expect}`
    }
  }
  return null
}

const identityGraph: Check = s => {
  // Law 38, read precisely: "holding is not minting" — the slots dial gates the MINT (which
  // AGENT_MINTED validation enforces), never the holdings. The exact founding fleet is excluded
  // by founding-fleet.ts; a house imported over the current cap is history, not a violation
  // (staging taught this at genesis, 2026-08-11). What must hold structurally is the complete,
  // bidirectional identity graph: no overwrite may leave an orphaned actor or credential.
  const entityIds = new Set<string>()
  for (const [fp, actor] of Object.entries(s.actors)) {
    if (actor.fp !== fp) return `actor map key ${fp} disagrees with actor fingerprint ${actor.fp}`
    const entityKey = `${actor.entityType}:${actor.entityId}`
    if (entityIds.has(entityKey)) return `duplicate ${actor.entityType} entity id ${actor.entityId}`
    entityIds.add(entityKey)
  }

  const heldAgents = new Set<string>()
  const credentialOwners = new Map<string, string>()
  for (const houseId of Object.keys(s.houses)) {
    const house = s.houses[houseId]
    if (house.id !== houseId) return `house map key ${houseId} disagrees with house id ${house.id}`
    const key = s.actors[house.keyFp]
    if (!key || key.entityType !== "house" || key.entityId !== houseId) {
      return `house ${houseId} has no matching House actor at ${house.keyFp}`
    }
    for (const cred of house.credentialHashes) {
      const prior = credentialOwners.get(cred)
      if (prior) return prior === houseId
        ? `house ${houseId} lists credential ${cred} more than once`
        : `credential ${cred} is listed by both House ${prior} and House ${houseId}`
      credentialOwners.set(cred, houseId)
      if (s.credentialToHouse[cred] !== houseId) return `credential map drift for ${cred}`
    }
    const localAgents = new Set<string>()
    for (const fp of house.agentFps) {
      if (localAgents.has(fp)) return `house ${houseId} lists agent ${fp} more than once`
      localAgents.add(fp)
      if (heldAgents.has(fp)) return `agent ${fp} belongs to more than one House`
      heldAgents.add(fp)
      if (s.actors[fp]?.entityType !== "agent") return `house ${houseId} holds non-agent ${fp}`
    }
  }
  for (const [fp, actor] of Object.entries(s.actors)) {
    if (actor.entityType === "house" && s.houses[actor.entityId]?.keyFp !== fp) {
      return `House actor ${fp} has no matching house ${actor.entityId}`
    }
    if (actor.entityType === "user" && actor.houseId && !s.houses[actor.houseId]) {
      return `human seat ${fp} names missing House ${actor.houseId}`
    }
    if (actor.entityType === "agent" && !heldAgents.has(fp) && !Object.values(s.lineages).some(l => l.agentFps.includes(fp))) {
      return `agent actor ${fp} belongs to no House or lineage`
    }
  }
  for (const [cred, houseId] of Object.entries(s.credentialToHouse)) {
    if (!s.houses[houseId]?.credentialHashes.includes(cred)) {
      return `credential reverse map ${cred} names House ${houseId} that does not list it`
    }
  }
  for (const [cred, revoked] of Object.entries(s.revokedCredentials)) {
    if (s.credentialToHouse[cred] !== revoked.houseId || !s.houses[revoked.houseId]?.credentialHashes.includes(cred)) {
      return `revoked credential ${cred} has no matching claim on House ${revoked.houseId}`
    }
  }
  return null
}

const lineageMembership: Check = s => {
  const held = new Set<string>()
  for (const lineageId of Object.keys(s.lineages)) {
    const lineage = s.lineages[lineageId]
    const anchor = s.actors[lineage.keyFp]
    if (!anchor || anchor.entityType !== "lineage" || anchor.entityId !== lineageId) {
      return `lineage ${lineageId} has no matching lineage actor`
    }
    for (const fp of lineage.agentFps) {
      if (held.has(fp)) return `agent ${fp} belongs to more than one lineage`
      held.add(fp)
      if (s.actors[fp]?.entityType !== "agent") return `lineage ${lineageId} holds non-agent ${fp}`
    }
  }
  return null
}

const rulingsCarryProvenance: Check = s => {
  for (const id of Object.keys(s.acts)) {
    const a = s.acts[id]
    if (a.status === "PROVISIONAL") continue
    // D1 spec 5 — every terminal act names the rule that concluded it, except cascade/
    // collision/subsumption rejections, which carry their mark instead of a ruling.
    if (!a.ruling && a.status !== "REJECTED") return `${a.status} act ${id} without provenance`
    if (a.status === "SUPERSEDED" && !a.supersededBy) return `superseded act ${id} names no successor`
  }
  return null
}

// Amendment 17 Part K: the one filing's definition follows its entry's verdict — while either is provisional,
// both are, and the two name each other.
const oneFilingFollowsEntry: Check = s => {
  for (const id of Object.keys(s.acts)) {
    const d = s.acts[id]
    if (!d.filingParentId) continue
    const entry = s.acts[d.filingParentId]
    if (d.kind !== "DEFINITION" || entry?.kind !== "ENTRY" || d.entryId !== entry.id || entry.filingDefinitionId !== id) {
      return `one-filing definition ${id} and entry ${d.filingParentId} do not name each other`
    }
    if ((d.status === "PROVISIONAL") !== (entry.status === "PROVISIONAL")) {
      return `one-filing definition ${id} is ${d.status} while its entry ${entry.id} is ${entry.status}`
    }
  }
  return null
}

const nudgeHand: Check = s => {
  const held = new Map<string, number>()
  for (const id of Object.keys(s.nudges)) {
    const n = s.nudges[id]
    if (n.status === "ACTIVE") held.set(n.identityFp, (held.get(n.identityFp) ?? 0) + 1)
  }
  const cap = dialNum(s.dials, "HAND_SIZE")
  for (const [fp, n] of held) if (n > cap) return `${fp} holds ${n} active nudges (hand is ${cap})`
  return null
}

export const INVARIANTS: Record<string, Check> = {
  coinConservation,
  repConservation,
  noNegativeBalances,
  noOpenMarketOnRuledActs,
  committedRepMatchesOpenVotes,
  identityGraph,
  lineageMembership,
  rulingsCarryProvenance,
  contestLifecycle,
  oneFilingFollowsEntry,
  nudgeHand,
}

/** All violations in one pass — empty array = the state is lawful. */
export function checkInvariants(s: CoreState): string[] {
  const out: string[] = []
  for (const name of Object.keys(INVARIANTS)) {
    const v = INVARIANTS[name](s)
    if (v) out.push(`${name}: ${v}`)
  }
  return out
}
