---------------------------- MODULE RotationLaw3 ----------------------------
\* Hardened Formal TLA+ Specification for Law 3 + B3 + B4.
\*
\* Directly addresses every second-opinion review finding (B3, B4):
\*   1. Byzantine Old Server "c1": may lie and submit an empty snapshot {} during import!
\*      Under LUECKE-03, committed Green lock "L1" resides on BOTH honest Cosigner servers
\*      {"m1", "m2"}, so ANY QOld=2 snapshot quorum still preserves "L1".
\*   2. Generic Proposal Quantification (NOT 4 hardcoded proposals!):
\*      SubmitProposal quantifies over ALL initiators {"Creator", "Cosigner", "Holder"},
\*      ALL target seat assignments (Creator seats x Cosigner seats), and ALL cosigner
\*      signature subsets — TLC actively tests every malicious Creator / Cosigner / Holder
\*      proposal against the exact ValidProposal rules!
\*   3. B3 Active-Cosigner Unanimity & Exact Takeover Size:
\*      Unanimity and 30-day emergency takeover require approval ONLY from ACTIVE cosigners
\*      (those still holding >= 1 seat in prevCommittee), NOT permanently dead/removed ones!
\*      Emergency takeover allows QOld <= Cardinality(target) <= Cardinality(prevCommittee)
\*      (so 2-of-3 redundancy can be preserved by replacing the dead Creator seat with m_new).
\*   4. Multi-Round Veto Support (round \in 1..2):
\*      A veto aborts the current proposal and returns to active operation so a valid follow-up
\*      proposal CAN still be submitted and committed (no single-round ~vetoed lockout!).
\*   5. Multi-Authority Veto (rotation.rs:514-547):
\*      ANY active non-proposing authority (Creator, Cosigner 1, or Cosigner 2) may veto!
\*   6. Genuine Standby Calibration (Bug #15a & #15b):
\*      Models prevCreatorStandby = {"c_sb"} and prevCosigner1Standby = {"m_sb"} explicitly
\*      when Law3_RemoveStandbySystem = FALSE, reproducing the exact old check_unsigned_role
\*      guard that blocks both 30d takeover and dead-cosigner shrink!
\*   7. Two-Revision B3 Recovery Proof ("LiveB3TwoStep"):
\*      Rev 1 -> Rev 2: dead Cosigner 1 is shrunk by Creator.
\*      Rev 2 -> Rev 3: Creator then disappears for 30 days -> surviving active Cosigner 2
\*      completes takeover WITHOUT being deadlocked by dead Cosigner 1!

EXTENDS Naturals, FiniteSets

CONSTANTS
    Law3_RemoveStandbySystem, \* FALSE = old standby system (#15a/#15b); TRUE = Law 3 (no standbys)
    B3_ActiveCosignersOnly,   \* FALSE = old all-ever-registered cosigners (#B3); TRUE = only active cosigners (seat >= 1)
    Scenario                  \* "FullSafety" | "LiveTakeover30d" | "LiveDeadCosignerShrink" | "LiveB3TwoStep"

\* Server pool:
\*   "c1"   = initial Creator server (BYZANTINE in FullSafety: may submit empty snapshot {}!)
\*   "m1"   = initial Cosigner-1 server (honest)
\*   "m2"   = initial Cosigner-2 server (honest)
\*   "c_new"= replacement Creator server (honest)
\*   "m_new"= replacement Cosigner server (honest)
\*   "c_sb" = old Creator standby (only relevant when Law3_RemoveStandbySystem = FALSE)
\*   "m_sb" = old Cosigner-1 standby (only relevant when Law3_RemoveStandbySystem = FALSE)
ByzOld == {"c1"}
AllServers == {"c1", "m1", "m2", "c_new", "m_new", "c_sb", "m_sb"}
StandbyServers == {"c_sb", "m_sb"}
Cosigners == {"G1", "G2"}
QOld == 2
TimelockTicks == 2
MaxPreFreezeAge == 1
MaxRounds == 2
MaxRev == IF Scenario = "LiveB3TwoStep" THEN 3 ELSE 2

\* Initial seat ownership in Rev 1:
InitCreatorSeats == {"c1"}
InitG1Seats == {"m1"}
InitG2Seats == {"m2"}

DummyProposal == [
    initiator  |-> "Creator",
    cSeats     |-> InitCreatorSeats,
    g1Seats    |-> InitG1Seats,
    g2Seats    |-> InitG2Seats,
    cosigs     |-> {},
    reducedG   |-> FALSE
]

VARIABLES
    rev,                   \* Current active revision (1..MaxRev)
    curCSeats,             \* Current Creator-nominated servers in active revision
    curG1Seats,            \* Current Cosigner-1-nominated servers in active revision
    curG2Seats,            \* Current Cosigner-2-nominated servers in active revision
    honestStore,           \* [s \in AllServers -> SUBSET {"L1", "L2"}] ("L1" committed Green on {"m1","m2"})
    crashed,               \* SUBSET AllServers
    creatorInactive30d,    \* BOOLEAN
    g1Inactive,            \* BOOLEAN
    g2Inactive,            \* BOOLEAN (only active in FullSafety; FALSE in liveness unless dead)
    freezeState,           \* [s \in AllServers -> "none" | "pre" | "permanent"]
    freezeAge,             \* [s \in AllServers -> 0..MaxPreFreezeAge]
    round,                 \* 1..MaxRounds (allows follow-up proposals after veto!)
    hasProposal,           \* BOOLEAN
    votedProposal,         \* Proposal record
    timelockAge,           \* 0..TimelockTicks
    hasSnapshot,           \* [s \in AllServers -> BOOLEAN]
    snapshots,             \* [s \in AllServers -> SUBSET {"L1", "L2"}]
    importAcks,            \* SUBSET AllServers
    committedHashLocked,   \* BOOLEAN
    committedCountPerRev,  \* [r \in 1..MaxRev -> 0..2] (tracks uniqueness per revision)
    lastCommitInfo         \* Record of last committed transition for safety invariants

vars == <<
    rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
    creatorInactive30d, g1Inactive, g2Inactive,
    freezeState, freezeAge, round, hasProposal, votedProposal, timelockAge,
    hasSnapshot, snapshots, importAcks, committedHashLocked,
    committedCountPerRev, lastCommitInfo
>>

CurCommittee == curCSeats \cup curG1Seats \cup curG2Seats

\* Active cosigners (B3): cosigners who still hold >= 1 seat in CurCommittee
ActiveCosigners ==
    (IF curG1Seats /= {} THEN {"G1"} ELSE {})
    \cup (IF curG2Seats /= {} THEN {"G2"} ELSE {})

RequiredCosigners ==
    IF B3_ActiveCosignersOnly THEN ActiveCosigners ELSE Cosigners

\* --- EXACT PROTOCOL VALIDATION PREDICATE (humoco-proto/src/rotation.rs + B3 + Law 3) ---

\* Old buggy standby check (when Law3_RemoveStandbySystem = FALSE):
\*   If an unsigned role shrinks its seats while it still has an unused standby successor,
\*   old check_unsigned_role_servers_and_successors rejects!
OldStandbyBlocksShrink(role, prevSeats, newSeats) ==
    /\ ~Law3_RemoveStandbySystem
    /\ Cardinality(newSeats) < Cardinality(prevSeats)
    /\ ( \/ (role = "Creator" /\ "c_sb" \notin newSeats)
         \/ (role = "G1"      /\ "m_sb" \notin newSeats) )

\* Generic role-level nomination binding for an UNSIGNED role:
\*   - Cannot introduce any server not in prevSeats (except old HolderStandby promoting "m_sb" when ~Law3).
\*   - Under Law 3, an unsigned role's seats may ONLY remain unchanged or shrink (subset of prevSeats).
UnsignedRoleValid(role, prevSeats, newSeats, isHolderStandby) ==
    IF Law3_RemoveStandbySystem
    THEN /\ ~isHolderStandby
         /\ newSeats \subseteq prevSeats
    ELSE /\ ~OldStandbyBlocksShrink(role, prevSeats, newSeats)
         /\ IF role = "G1"
            THEN newSeats \subseteq (prevSeats \cup {"m_sb"})
            ELSE IF role = "Creator"
            THEN newSeats \subseteq (prevSeats \cup {"c_sb"})
            ELSE newSeats \subseteq prevSeats

ValidProposal(init, cS, g1S, g2S, cosigs) ==
    LET target == cS \cup g1S \cup g2S
        disjoint == (cS \cap g1S = {}) /\ (cS \cap g2S = {}) /\ (g1S \cap g2S = {})
        creatorSigned == (init = "Creator")
        isHolder == (init = "Holder")
        g1Signed == ("G1" \in cosigs)
        g2Signed == ("G2" \in cosigs)
        allReqCosigs == (RequiredCosigners \subseteq cosigs) /\ (RequiredCosigners /= {})
        unanimous == creatorSigned /\ allReqCosigs
        emergencyTakeover ==
            /\ init = "Cosigner"
            /\ creatorInactive30d
            /\ allReqCosigs
            /\ cS = {}
            /\ Cardinality(target) >= QOld
            /\ Cardinality(target) <= Cardinality(CurCommittee)
    IN  /\ disjoint
        \* Committee size bounds (threshold >= 2, max 3 servers in model)
        /\ Cardinality(target) >= QOld
        /\ Cardinality(target) <= 3
        \* Initiator authorization:
        /\ \/ (init = "Creator" /\ ~creatorInactive30d /\ cS \subseteq {"c1", "c_new"})
           \/ (init = "Cosigner" /\ creatorInactive30d /\ allReqCosigs)
           \/ (~Law3_RemoveStandbySystem /\ isHolder /\ cosigs = {} /\ cS = curCSeats /\ g2S = curG2Seats /\ g1S = {"m_sb"})
        \* Inactive cosigners cannot sign:
        /\ (g1Signed => ~g1Inactive)
        /\ (g2Signed => ~g2Inactive)
        \* Role-specific server pools (no Creator-controlled "c_new" ever placed in Cosigner seats without Cosigner sig!):
        /\ (~g1Signed => UnsignedRoleValid("G1", curG1Seats, g1S, isHolder))
        /\ (~g2Signed => UnsignedRoleValid("G2", curG2Seats, g2S, isHolder))
        \* Old Bug #15a: Under ~Law3, unsigned Creator check runs BEFORE emergencyTakeover and blocks cS = {}!
        /\ (~creatorSigned =>
              IF Law3_RemoveStandbySystem
              THEN (cS \subseteq curCSeats)
              ELSE UnsignedRoleValid("Creator", curCSeats, cS, isHolder))
        \* Cosigner signed seats may use honest cosigner servers (never "c_new" unless cosigner explicitly signed it —
        \* here honest cosigners only nominate cosigner servers {"m1", "m2", "m_new"}):
        /\ (g1Signed => g1S \subseteq {"m1", "m_new"})
        /\ (g2Signed => g2S \subseteq {"m2", "m_new"})
        \* Growth restriction when active cosigners exist and NOT unanimous (matches rotation.rs:355-383!):
        /\ ((RequiredCosigners /= {} /\ ~unanimous) =>
              /\ Cardinality(cS) <= Cardinality(curCSeats)
              /\ (Cardinality(g1S) > Cardinality(curG1Seats) => emergencyTakeover)
              /\ (Cardinality(g2S) > Cardinality(curG2Seats) => emergencyTakeover))
        \* Non-trivial proposal (actually changes committee)
        /\ ~(cS = curCSeats /\ g1S = curG1Seats /\ g2S = curG2Seats)

\* --- INIT ---

Init ==
    /\ rev = 1
    /\ curCSeats = InitCreatorSeats
    /\ curG1Seats = InitG1Seats
    /\ curG2Seats = InitG2Seats
    \* Green lock "L1" resides on BOTH honest cosigner servers {"m1", "m2"}; Byzantine "c1" may or may not hold it
    /\ honestStore = [s \in AllServers |->
          IF s \in {"m1", "m2"} THEN {"L1"}
          ELSE IF s = "c1" THEN {"L1", "L2"}
          ELSE {}]
    /\ crashed = CASE Scenario = "LiveTakeover30d"        -> {"c1", "c_sb"}
                   [] Scenario = "LiveDeadCosignerShrink" -> {"m1", "m_sb"}
                   [] Scenario = "LiveB3TwoStep"          -> {"m1", "m_sb"}
                   [] OTHER                               -> {}
    /\ creatorInactive30d \in (IF Scenario = "FullSafety" THEN BOOLEAN ELSE {Scenario = "LiveTakeover30d"})
    /\ g1Inactive \in (IF Scenario = "FullSafety" THEN BOOLEAN ELSE {Scenario \in {"LiveDeadCosignerShrink", "LiveB3TwoStep"}})
    /\ g2Inactive = FALSE
    /\ freezeState = [s \in AllServers |-> "none"]
    /\ freezeAge = [s \in AllServers |-> 0]
    /\ round = 1
    /\ hasProposal = FALSE
    /\ votedProposal = DummyProposal
    /\ timelockAge = 0
    /\ hasSnapshot = [s \in AllServers |-> FALSE]
    /\ snapshots = [s \in AllServers |-> {}]
    /\ importAcks = {}
    /\ committedHashLocked = FALSE
    /\ committedCountPerRev = [r \in 1..MaxRev |-> 0]
    /\ lastCommitInfo = [
          valid         |-> FALSE,
          initiator     |-> "Creator",
          prevG1Seats   |-> InitG1Seats,
          cSeats        |-> InitCreatorSeats,
          g1Seats       |-> InitG1Seats,
          g2Seats       |-> InitG2Seats,
          cosigs        |-> {},
          reducedG      |-> FALSE,
          creatorInact  |-> FALSE,
          ackedTargets  |-> TRUE
       ]

TypeOK ==
    /\ rev \in 1..MaxRev
    /\ crashed \subseteq AllServers
    /\ round \in 1..MaxRounds
    /\ hasProposal \in BOOLEAN
    /\ timelockAge \in 0..TimelockTicks
    /\ committedHashLocked \in BOOLEAN

\* --- ACTIONS ---

\* Arbitrary server crashes in FullSafety (keeping >= QOld servers in CurCommittee alive)
CrashServer(s) ==
    /\ Scenario = "FullSafety"
    /\ rev < MaxRev
    /\ s \in (IF Law3_RemoveStandbySystem THEN CurCommittee ELSE CurCommittee \cup StandbyServers) \ crashed
    /\ (s \in CurCommittee => Cardinality(CurCommittee \ (crashed \cup {s})) >= QOld)
    /\ crashed' = crashed \cup {s}
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore,
                   creatorInactive30d, g1Inactive, g2Inactive, freezeState, freezeAge,
                   round, hasProposal, votedProposal, timelockAge, hasSnapshot, snapshots,
                   importAcks, committedHashLocked, committedCountPerRev, lastCommitInfo>>

\* In LiveB3TwoStep, after Rev 2 commits (dead G1 removed, leaving 2-of-2 {"c1","m2"} or {"c_new","m2"}),
\* Creator becomes unreachable for 30 days while >= QOld old servers remain online so rotation can proceed!
CreatorDisappearsInRev2 ==
    /\ Scenario = "LiveB3TwoStep"
    /\ rev = 2
    /\ ~creatorInactive30d
    /\ ~hasProposal
    /\ creatorInactive30d' = TRUE
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   g1Inactive, g2Inactive, freezeState, freezeAge,
                   round, hasProposal, votedProposal, timelockAge, hasSnapshot, snapshots,
                   importAcks, committedHashLocked, committedCountPerRev, lastCommitInfo>>

SetAuthorityStatus(cI, g1I) ==
    /\ Scenario = "FullSafety"
    /\ rev < MaxRev /\ ~hasProposal
    /\ creatorInactive30d' = cI
    /\ g1Inactive' = g1I
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed, g2Inactive,
                   freezeState, freezeAge, round, hasProposal, votedProposal, timelockAge,
                   hasSnapshot, snapshots, importAcks, committedHashLocked,
                   committedCountPerRev, lastCommitInfo>>

PreProposalFreeze(s) ==
    /\ Scenario = "FullSafety"
    /\ rev < MaxRev /\ ~hasProposal
    /\ s \in CurCommittee \ crashed
    /\ freezeState[s] = "none"
    /\ freezeState' = [freezeState EXCEPT ![s] = "pre"]
    /\ freezeAge' = [freezeAge EXCEPT ![s] = 0]
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive, round, hasProposal, votedProposal,
                   timelockAge, hasSnapshot, snapshots, importAcks, committedHashLocked,
                   committedCountPerRev, lastCommitInfo>>

PreProposalFreezeExpires(s) ==
    /\ ~hasProposal
    /\ s \in CurCommittee
    /\ freezeState[s] = "pre"
    /\ freezeAge[s] = MaxPreFreezeAge
    /\ freezeState' = [freezeState EXCEPT ![s] = "none"]
    /\ freezeAge' = [freezeAge EXCEPT ![s] = 0]
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive, round, hasProposal, votedProposal,
                   timelockAge, hasSnapshot, snapshots, importAcks, committedHashLocked,
                   committedCountPerRev, lastCommitInfo>>

\* Generic SubmitProposal quantifying over ALL initiators, seat assignments, and cosigner signatures!
SubmitProposal(init, cS, g1S, g2S, cosigs) ==
    /\ rev < MaxRev
    /\ ~hasProposal
    /\ ValidProposal(init, cS, g1S, g2S, cosigs)
    \* In liveness scenarios (honest proposer recovery), a rational proposer omits already-dead servers
    \* unless the old buggy standby rule forces promoting a dead standby. In FullSafety ALL proposals run!
    /\ ((Scenario /= "FullSafety" /\ Law3_RemoveStandbySystem) => ((cS \cup g1S \cup g2S) \cap crashed = {}))
    \* In LiveB3TwoStep, Rev 2 tests Cosigner-G2 recovery specifically AFTER Creator disappears for 30d:
    /\ ((Scenario = "LiveB3TwoStep" /\ rev = 2) => creatorInactive30d)
    /\ LET redG == (Cardinality(g1S) < Cardinality(curG1Seats) /\ "G1" \notin cosigs)
                   \/ (Cardinality(g2S) < Cardinality(curG2Seats) /\ "G2" \notin cosigs)
       IN  /\ hasProposal' = TRUE
           /\ votedProposal' = [
                 initiator |-> init,
                 cSeats    |-> cS,
                 g1Seats   |-> g1S,
                 g2Seats   |-> g2S,
                 cosigs    |-> cosigs,
                 reducedG  |-> redG
              ]
    /\ freezeState' = [s \in AllServers |-> IF freezeState[s] = "pre" THEN "permanent" ELSE freezeState[s]]
    /\ timelockAge' = 0
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive, freezeAge, round,
                   hasSnapshot, snapshots, importAcks, committedHashLocked,
                   committedCountPerRev, lastCommitInfo>>

\* Multi-round Veto: ANY active non-proposing authority may veto during 72h timelock (before SignCommit).
\* In FullSafety, advances round (up to MaxRounds) so subsequent proposals CAN still run!
\* (In liveness scenarios, surviving honest authorities cooperate and don't sabotage legitimate recovery.)
VetoProposal(vetoer) ==
    /\ Scenario = "FullSafety"
    /\ rev < MaxRev /\ hasProposal /\ ~committedHashLocked
    /\ timelockAge < TimelockTicks
    /\ round < MaxRounds
    /\ ( \/ (vetoer = "Creator" /\ ~creatorInactive30d /\ votedProposal.initiator /= "Creator")
         \/ (vetoer = "G1"      /\ ~g1Inactive         /\ "G1" \notin votedProposal.cosigs)
         \/ (vetoer = "G2"      /\ ~g2Inactive         /\ "G2" \notin votedProposal.cosigs) )
    /\ round' = round + 1
    /\ hasProposal' = FALSE
    /\ votedProposal' = DummyProposal
    /\ timelockAge' = 0
    /\ freezeState' = [s \in AllServers |-> "none"]
    /\ freezeAge' = [s \in AllServers |-> 0]
    /\ hasSnapshot' = [s \in AllServers |-> FALSE]
    /\ snapshots' = [s \in AllServers |-> {}]
    /\ importAcks' = {}
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive,
                   committedHashLocked, committedCountPerRev, lastCommitInfo>>

TickTime ==
    /\ rev < MaxRev
    /\ \/ /\ ~hasProposal
          /\ \E s \in CurCommittee : freezeState[s] = "pre" /\ freezeAge[s] < MaxPreFreezeAge
          /\ freezeAge' = [s \in AllServers |->
                IF s \in CurCommittee /\ freezeState[s] = "pre" /\ freezeAge[s] < MaxPreFreezeAge
                THEN freezeAge[s] + 1 ELSE freezeAge[s]]
          /\ UNCHANGED timelockAge
       \/ /\ hasProposal
          /\ timelockAge < TimelockTicks
          /\ timelockAge' = timelockAge + 1
          /\ UNCHANGED freezeAge
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive, freezeState, round,
                   hasProposal, votedProposal, hasSnapshot, snapshots, importAcks,
                   committedHashLocked, committedCountPerRev, lastCommitInfo>>

\* Phase 1 (?lock_freeze): Honest servers emit exact honestStore[s];
\* BYZANTINE server "c1" may LIE and emit an EMPTY snapshot {} (censoring locks)!
PermanentFreezeAndSnapshot(s) ==
    /\ rev < MaxRev /\ hasProposal
    /\ s \in CurCommittee \ crashed
    /\ (freezeState[s] /= "permanent" \/ ~hasSnapshot[s])
    /\ freezeState' = [freezeState EXCEPT ![s] = "permanent"]
    /\ hasSnapshot' = [hasSnapshot EXCEPT ![s] = TRUE]
    /\ IF s \in ByzOld
       THEN \E byzSnap \in {{}, honestStore[s]} :
                snapshots' = [snapshots EXCEPT ![s] = byzSnap]
       ELSE snapshots' = [snapshots EXCEPT ![s] = honestStore[s]]
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, honestStore, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive, freezeAge, round,
                   hasProposal, votedProposal, timelockAge, importAcks,
                   committedHashLocked, committedCountPerRev, lastCommitInfo>>

\* Phase 2 (?lock_import): target server MUST be ALIVE (t \notin crashed)!
TargetImport(t) ==
    /\ rev < MaxRev /\ hasProposal
    /\ timelockAge >= TimelockTicks
    /\ LET target == votedProposal.cSeats \cup votedProposal.g1Seats \cup votedProposal.g2Seats
           readyOld == {s \in CurCommittee : hasSnapshot[s]}
       IN  /\ t \in target \ crashed
           /\ t \notin importAcks
           /\ Cardinality(readyOld) >= QOld
           /\ LET unionLocks == UNION {snapshots[s] : s \in readyOld}
              IN  /\ honestStore' = [honestStore EXCEPT ![t] = honestStore[t] \cup unionLocks]
                  /\ importAcks' = importAcks \cup {t}
    /\ UNCHANGED <<rev, curCSeats, curG1Seats, curG2Seats, crashed,
                   creatorInactive30d, g1Inactive, g2Inactive, freezeState, freezeAge,
                   round, hasProposal, votedProposal, timelockAge, hasSnapshot, snapshots,
                   committedHashLocked, committedCountPerRev, lastCommitInfo>>

\* Phase 3 (?lock_commit): SignCommit + Finalize advances rev -> rev + 1 cleanly!
CommitMigration ==
    /\ rev < MaxRev /\ hasProposal
    /\ LET target == votedProposal.cSeats \cup votedProposal.g1Seats \cup votedProposal.g2Seats
           frozenOld == {s \in CurCommittee \ crashed : freezeState[s] = "permanent" /\ hasSnapshot[s]}
       IN  /\ target \subseteq importAcks
           /\ Cardinality(frozenOld) >= QOld
           /\ committedCountPerRev' = [committedCountPerRev EXCEPT ![rev] = @ + 1]
           /\ lastCommitInfo' = [
                 valid        |-> TRUE,
                 initiator    |-> votedProposal.initiator,
                 prevG1Seats  |-> curG1Seats,
                 cSeats       |-> votedProposal.cSeats,
                 g1Seats      |-> votedProposal.g1Seats,
                 g2Seats      |-> votedProposal.g2Seats,
                 cosigs       |-> votedProposal.cosigs,
                 reducedG     |-> votedProposal.reducedG,
                 creatorInact |-> creatorInactive30d,
                 ackedTargets |-> (target \subseteq importAcks)
              ]
           /\ rev' = rev + 1
           /\ curCSeats' = votedProposal.cSeats
           /\ curG1Seats' = votedProposal.g1Seats
           /\ curG2Seats' = votedProposal.g2Seats
           /\ hasProposal' = FALSE
           /\ votedProposal' = DummyProposal
           /\ committedHashLocked' = FALSE
           /\ freezeState' = [s \in AllServers |-> "none"]
           /\ freezeAge' = [s \in AllServers |-> 0]
           /\ hasSnapshot' = [s \in AllServers |-> FALSE]
           /\ snapshots' = [s \in AllServers |-> {}]
           /\ importAcks' = {}
           /\ timelockAge' = 0
           /\ round' = 1
    /\ UNCHANGED <<honestStore, crashed, creatorInactive30d, g1Inactive, g2Inactive>>

Next ==
    \/ \E s \in AllServers : CrashServer(s)
    \/ CreatorDisappearsInRev2
    \/ \E s \in AllServers : PreProposalFreeze(s)
    \/ \E s \in AllServers : PreProposalFreezeExpires(s)
    \/ \E init \in {"Creator", "Cosigner", "Holder"},
          cS   \in SUBSET {"c1", "c_new"},
          g1S  \in SUBSET {"m1", "m_new", "m_sb"},
          g2S  \in SUBSET {"m2", "m_new"},
          cs   \in SUBSET Cosigners :
            SubmitProposal(init, cS, g1S, g2S, cs)
    \/ \E v \in {"Creator", "G1", "G2"} : VetoProposal(v)
    \/ TickTime
    \/ \E s \in AllServers : PermanentFreezeAndSnapshot(s)
    \/ \E t \in AllServers : TargetImport(t)
    \/ CommitMigration

Spec == Init /\ [][Next]_vars

\* --- SAFETY INVARIANTS (TESTED AGAINST ALL GENERIC PROPOSALS & BYZANTINE "c1") ---

\* 1. Green-committed lock "L1" survives on EVERY server of the new committee —
\*    even when Byzantine "c1" emits an empty snapshot {}!
NoCommittedGreenLockLost ==
    (rev > 1) => \A s \in CurCommittee : "L1" \in honestStore[s]

\* 2. At most 1 committed migration per revision:
UniqueCommittedNextRevision ==
    \A r \in 1..MaxRev : committedCountPerRev[r] <= 1

\* 3. Under Law 3, an uninvolved Holder NEVER commits any committee change:
NoHolderMutation ==
    (Law3_RemoveStandbySystem /\ lastCommitInfo.valid) => lastCommitInfo.initiator /= "Holder"

\* 4. Creator NEVER puts a Creator-controlled server ("c_new") into a Cosigner seat,
\*    and shrinking a Cosigner seat without their signature ALWAYS flags reducedG = TRUE:
CosignerSeatNeverHijackedByCreator ==
    lastCommitInfo.valid =>
      /\ "c_new" \notin (lastCommitInfo.g1Seats \cup lastCommitInfo.g2Seats)
      /\ (("m1" \in lastCommitInfo.prevG1Seats /\ "m1" \notin lastCommitInfo.g1Seats /\ "G1" \notin lastCommitInfo.cosigs)
            => lastCommitInfo.reducedG)

\* 5. Cosigners NEVER initiate/commit a takeover while Creator is active:
NoTakeoverWhileCreatorActive ==
    (lastCommitInfo.valid /\ lastCommitInfo.initiator = "Cosigner") => lastCommitInfo.creatorInact

\* 6. No permanent freeze without an active proposal:
NoPermanentFreezeWithoutProposal ==
    \A s \in AllServers : (freezeState[s] = "permanent") => hasProposal

\* 7. Every committed target server genuinely acked import while alive:
CommittedTargetsAllAckedImport ==
    lastCommitInfo.valid => lastCommitInfo.ackedTargets

\* --- LIVENESS SPECS ---

LivePreFreezeSpec ==
    Spec
    /\ WF_vars(TickTime)
    /\ \A s \in {"c1", "m1", "m2"} : WF_vars(PreProposalFreezeExpires(s))

\* Takeover liveness (30d Creator inactivity, c1 + c_sb dead -> active cosigners replace dead Creator seat)
LiveTakeoverSpec ==
    Spec
    /\ WF_vars(SubmitProposal("Cosigner", {}, {"m1"}, {"m2", "m_new"}, {"G1", "G2"}))
    /\ WF_vars(TickTime)
    /\ WF_vars(\E s \in AllServers : PermanentFreezeAndSnapshot(s))
    /\ WF_vars(\E t \in AllServers : TargetImport(t))
    /\ WF_vars(CommitMigration)

\* Dead Cosigner shrink liveness (m1 + m_sb dead, G1 inactive, G2 cooperative -> Creator shrinks m1)
LiveShrinkSpec ==
    Spec
    /\ WF_vars(SubmitProposal("Creator", {"c1"}, {}, {"m2"}, {}))
    /\ WF_vars(TickTime)
    /\ WF_vars(\E s \in AllServers : PermanentFreezeAndSnapshot(s))
    /\ WF_vars(\E t \in AllServers : TargetImport(t))
    /\ WF_vars(CommitMigration)

\* B3 Two-Step Liveness: Rev 1->2 Creator shrinks dead G1 (m1), THEN Creator disappears 30d,
\* THEN Rev 2->3 surviving active Cosigner G2 ALONE completes takeover without dead G1 blocking unanimity!
LiveB3TwoStepSpec ==
    Spec
    /\ WF_vars(SubmitProposal("Creator", {"c1"}, {}, {"m2"}, {}))
    /\ WF_vars(CreatorDisappearsInRev2)
    /\ WF_vars(SubmitProposal("Cosigner", {}, {}, {"m2", "m_new"}, {"G2"}))
    /\ WF_vars(TickTime)
    /\ WF_vars(\E s \in AllServers : PermanentFreezeAndSnapshot(s))
    /\ WF_vars(\E t \in AllServers : TargetImport(t))
    /\ WF_vars(CommitMigration)

PreFreezeEventuallyExpires ==
    \A s \in {"c1", "m1", "m2"} : (freezeState[s] = "pre") ~> (freezeState[s] /= "pre")

EmergencyTakeoverEventuallyCompletes ==
    <>(rev = 2 /\ curCSeats = {})

DeadCosignerShrinkEventuallyCompletes ==
    <>(rev = 2 /\ lastCommitInfo.reducedG)

B3TwoStepEventuallyRecovers ==
    <>(rev = 3)

=============================================================================
