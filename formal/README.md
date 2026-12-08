# Formal TLA+ Models for `humoco-sync` Lock Quorums & Rotation (Phase V3)

This directory contains the TLA+ specifications verifying the safety and liveness invariants defined in [`docs/plans/SYNC_LOCKS_UMSETZUNGSPLAN.md`](../../docs/plans/SYNC_LOCKS_UMSETZUNGSPLAN.md) (Phase V3) and [`docs/concepts/sync_double_spend_schutz_plan.md`](../../docs/concepts/sync_double_spend_schutz_plan.md):

- [`SyncLocks.tla`](SyncLocks.tla) / [`SyncLocks.cfg`](SyncLocks.cfg): Write-once slot locks, leap-lock multi-hop prefixes (`<= 3` hops via `forkHop`), PoS Green-Rule quorum intersection (`#receipts >= Q` and `#trusted >= N - Q + 1`) under Byzantine equivocation, and mandatory `DurableIntent` completion (`TypeOK`, `NoDoubleGreenOnSameSlot`, `SameServerDoubleSignImpliesByzantine`, `CompletionDetectsEquivocationOrConflict`).
- [`Rotation.tla`](Rotation.tla) / [`Rotation.cfg`](Rotation.cfg): 3-phase committee rotation (`?lock_freeze` -> `?lock_import` -> `?lock_commit`), 72h timelock and authority veto, expiring pre-proposal freezes, single-proposal locking (`voted_proposal[rev]`), QC-based union import, standby `successors`, and guarantor nomination binding (`NoCommittedQCLockLost`, `UniqueCommittedNextRevision`, `GuarantorNominationBindingPreserved`, `NoPermanentFreezeWithoutProposal`, `RotationEventuallyCompletes`, `PreFreezeEventuallyExpires`).
- [`SyncLocksLaw2.tla`](SyncLocksLaw2.tla) / [`SyncLocksLaw2.cfg`](SyncLocksLaw2.cfg) / [`SyncLocksLaw2_Live.cfg`](SyncLocksLaw2_Live.cfg): Hardened Stage-A Law-2 model verifying 2-of-3 committees with a Byzantine Creator server, arbitrary `Q`-of-`N` rotation snapshots (including lying Byzantine snapshots), branched descendant slots (`s2a`/`s2b`), B1 payload-bound causal signatures, B2 active-revision checks, retention coverage, non-tautological honest-server storage invariants, and adversarial 2-hop liveness with crashes + rotation (see [`docs/plans/CORE_STABILITY_SPEC.md`](../../docs/plans/CORE_STABILITY_SPEC.md)).
- [`RotationLaw3.tla`](RotationLaw3.tla) / [`RotationLaw3.cfg`](RotationLaw3.cfg) / [`RotationLaw3_LiveTakeover.cfg`](RotationLaw3_LiveTakeover.cfg) / [`RotationLaw3_LiveShrink.cfg`](RotationLaw3_LiveShrink.cfg) / [`RotationLaw3_LiveB3TwoStep.cfg`](RotationLaw3_LiveB3TwoStep.cfg): Hardened Stage-A Law-3 model verifying simplified Creator + active-Cosigner rotation without `HolderStandby`/pre-declared `successors`, quantifying over generic proposals across all roles, a Byzantine old server, multi-round vetoes, and proving liveness for 30-day takeover, dead Cosigner shrinking, and 2-step B3 recovery.

## Running TLC

Requires Java (OpenJDK 11+) and [`tla2tools.jar`](https://github.com/tlaplus/tlaplus/releases):

```bash
curl -fL -o /tmp/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar

rm -rf /tmp/tlc-synclocks /tmp/tlc-rotation
java -XX:+UseParallelGC -cp /tmp/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir /tmp/tlc-synclocks -config SyncLocks.cfg SyncLocks.tla
java -XX:+UseParallelGC -cp /tmp/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir /tmp/tlc-rotation -config Rotation.cfg Rotation.tla
```

*(Note: `-deadlock` is passed for `SyncLocks.tla` and `Rotation.tla` because terminal states where both checkouts finished or rotation committed have no further enabled transitions by design.)*
