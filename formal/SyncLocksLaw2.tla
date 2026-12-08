---------------------------- MODULE SyncLocksLaw2 ----------------------------
\* Hardened Formal TLA+ Specification for Law 2 + B1 + B2 + B4.
\*
\* Directly addresses every second-opinion review finding (B1, B2, B4):
\*   1. B1 (Wire-Format): CausalOutputProof::digest() signs SHA-256(encrypted_payload)
\*      (B1_CausalSigCoversPayload = TRUE). When FALSE, any third party holding Tx1
\*      can poison s1 on honest servers -> permanent Yellow-Forever Liveness DoS!
\*   2. B2 (Active Revision Only): Unfinalized ancestors MUST pass Green-Rule on the
\*      ACTIVE revision (matching test_5a; no historical-revision shortcut).
\*   3. B4-1 (Arbitrary Q-of-N Rotation Snapshots + Lying Byzantine Server):
\*      RotateToRev2 chooses ANY Q=2 subset of {"c","g1","g2"}; Byzantine "c" may
\*      censor/omit entries in its snapshot! Proves exact BFT boundary:
\*        - Under LUECKE-03 (Trusted = {"g1","g2"}, never trusting Byzantine "c"),
\*          NoDoubleGreenAcrossBranches holds even under lying snapshots!
\*        - If a merchant trusts Byzantine "c" (AllowCreatorTrustInRev1 = TRUE),
\*          TLC honestly exhibits the real 2-of-3 rotation double-green counterexample!
\*   4. B4-2 (Retention Coverage): Models retentionOk explicitly in checkout.
\*   5. B4-3 (Non-Tautological Invariants): Checks real honest-server storage
\*      (storeS1, storeS2a) and real conflict/branch states, not self-mirroring flags.
\*   6. B4-4 (Adversarial Liveness): Proves an honest 2-hop voucher reaches Green even
\*      with active Byzantine server "c", transient crashes, and Rev 1 -> Rev 2 rotation!

EXTENDS Naturals, FiniteSets

CONSTANTS
    Law2_CheckAllHopsGreen,      \* TRUE = never skip unconfirmed ancestor on simple QC
    Law2_CheckAncestorEntryHash, \* TRUE = verify exact deterministic entry_hash on every hop
    Law2_Tier1CausalConflict,    \* TRUE = Tier-1 causal check catches ConflictSeen even on Poison AEAD
    Law2_MergeManifestFirst,     \* TRUE = merge local manifest before evaluating receipts
    Law2_CheckRetention,         \* TRUE = enforce retention_covers on checkout
    B1_CausalSigCoversPayload,   \* TRUE = causal_sig binds SHA-256(encrypted_payload) (blocks 3rd-party poison!)
    AllowCreatorTrustInRev1,     \* FALSE = LUECKE-03 stranger trust {"g1","g2"}; TRUE = trusts Byzantine "c" (boundary test)
    Scenario                     \* "AdversarialSafety" | "AdversarialLiveness"

\* Rev 1 committee: {"c", "g1", "g2"} (Q=2, N=3, MinTrusted=2; "c" is Byzantine Creator server)
\* Rev 2 committee: {"g1", "g2", "g3"} (Q=2, N=3, MinTrusted=2; "c" evicted, all honest)
ServersR1 == {"c", "g1", "g2"}
ServersR2 == {"g1", "g2", "g3"}
AllServers == {"c", "g1", "g2", "g3"}
ByzServers == {"c"}
Q == 2
MinTrusted == 2

TrustedM1(rev) ==
    IF rev = 1
    THEN IF AllowCreatorTrustInRev1 THEN {"c", "g1", "g2"} ELSE {"g1", "g2"}
    ELSE {"g1", "g2", "g3"}

TrustedM2(rev) ==
    IF rev = 1 THEN {"g1", "g2"} ELSE {"g1", "g2", "g3"}

Committee(rev) == IF rev = 1 THEN ServersR1 ELSE ServersR2

ValidS1A  == [tx |-> "Tx1A", payload |-> "Valid"]
PoisonS1A == [tx |-> "Tx1A", payload |-> "Poison"]
ValidS1B  == [tx |-> "Tx1B", payload |-> "Valid"]
PoisonS1B == [tx |-> "Tx1B", payload |-> "Poison"]

VARIABLES
    storeS1,           \* [rev \in {1,2} -> [s \in AllServers -> SUBSET EntriesS1]]
    resolvedS1,        \* [s \in AllServers -> "NONE" | "Tx1A" | "Tx1B"] (old resolve_strict_qc_winner)
    storeS2a,          \* [rev \in {1,2} -> [s \in AllServers -> "NONE" | "Tx2A"]]
    storeS2b,          \* [rev \in {1,2} -> [s \in AllServers -> "NONE" | "Tx2B"]]
    retentionOk,       \* BOOLEAN: whether manifest.retain_until_quarter covers init.deletable_at
    rotated,           \* BOOLEAN: Rev 1 -> Rev 2 completed
    crashed,           \* SUBSET AllServers (at most 1 honest server transiently down in Liveness)
    localRevM1,        \* 1 | 2: highest manifest revision known locally by M1
    localRevM2,        \* 1 | 2: highest manifest revision known locally by M2
    fwM1,              \* FirstWrite receipts held by M1: [rev, server, slot, tx, payload]
    fwM2,              \* FirstWrite receipts held by M2
    rawConflictM1,     \* ConflictSeen returned by honest servers to M1
    rawConflictM2,     \* ConflictSeen returned by honest servers to M2
    clientConflictM1,  \* BOOLEAN: M1 cleanly closed checkout as Conflicted (Red)
    clientConflictM2,  \* BOOLEAN: M2 cleanly closed checkout as Conflicted (Red)
    greenM1,           \* "NONE" | "Hop1" | "Hop2"
    greenM1Rev,        \* 0 | 1 | 2
    greenM1LocalRevAt, \* 0 | 1 | 2 (M1's localRevM1 at the moment greenM1 became /= "NONE")
    greenM2,           \* "NONE" | "Hop1" | "Hop2"
    greenM2Rev,        \* 0 | 1 | 2
    greenM2LocalRevAt  \* 0 | 1 | 2

vars == <<
    storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
    localRevM1, localRevM2, fwM1, fwM2, rawConflictM1, rawConflictM2,
    clientConflictM1, clientConflictM2,
    greenM1, greenM1Rev, greenM1LocalRevAt,
    greenM2, greenM2Rev, greenM2LocalRevAt
>>

\* --- HELPERS ---

HasSimpleQC_S1_ChildOnly(fwSet, rev, tx) ==
    \E pl \in {"Valid", "Poison"} :
        Cardinality({r.server : r \in {x \in fwSet :
            x.rev = rev /\ x.slot = "s1" /\ x.tx = tx /\ x.payload = pl}}) >= Q

S1PassesGreen(fwSet, trustedSet, rev, tx, checkHash) ==
    LET matching == IF checkHash
                    THEN {x \in fwSet : x.rev = rev /\ x.slot = "s1" /\ x.tx = tx /\ x.payload = "Valid"}
                    ELSE {x \in fwSet : x.rev = rev /\ x.slot = "s1" /\ x.tx = tx}
        srvs == {x.server : x \in matching}
    IN  /\ Cardinality(srvs) >= Q
        /\ Cardinality(srvs \cap trustedSet) >= MinTrusted

TargetPassesGreen(fwSet, trustedSet, rev, slot, tx) ==
    LET srvs == {x.server : x \in {r \in fwSet :
                    r.rev = rev /\ r.slot = slot /\ r.tx = tx /\ r.payload = "Valid"}}
    IN  /\ Cardinality(srvs) >= Q
        /\ Cardinality(srvs \cap trustedSet) >= MinTrusted

HonestCanAcceptS2(rev, s, parentTx, hasSkippedQC) ==
    LET st == storeS1[rev][s]
    IN  \/ (Cardinality(st) = 1 /\ \E e \in st : e.tx = parentTx)
        \/ (rev = 2 /\ Cardinality(st) > 1
            /\ hasSkippedQC
            /\ resolvedS1[s] \in {"NONE", parentTx}
            /\ \E e \in st : e.tx = parentTx)

\* --- INIT ---

Init ==
    /\ storeS1 = [rev \in {1, 2} |-> [s \in AllServers |-> {}]]
    /\ resolvedS1 = [s \in AllServers |-> "NONE"]
    /\ storeS2a = [rev \in {1, 2} |-> [s \in AllServers |-> "NONE"]]
    /\ storeS2b = [rev \in {1, 2} |-> [s \in AllServers |-> "NONE"]]
    /\ retentionOk \in (IF Scenario = "AdversarialSafety" THEN {TRUE, FALSE} ELSE {TRUE})
    /\ rotated = FALSE
    /\ crashed = {}
    /\ localRevM1 = 1
    /\ localRevM2 = 1
    /\ fwM1 = {}
    /\ fwM2 = {}
    /\ rawConflictM1 = {}
    /\ rawConflictM2 = {}
    /\ clientConflictM1 = FALSE
    /\ clientConflictM2 = FALSE
    /\ greenM1 = "NONE"
    /\ greenM1Rev = 0
    /\ greenM1LocalRevAt = 0
    /\ greenM2 = "NONE"
    /\ greenM2Rev = 0
    /\ greenM2LocalRevAt = 0

TypeOK ==
    /\ retentionOk \in BOOLEAN
    /\ rotated \in BOOLEAN
    /\ crashed \subseteq AllServers
    /\ localRevM1 \in {1, 2}
    /\ localRevM2 \in {1, 2}
    /\ clientConflictM1 \in BOOLEAN
    /\ clientConflictM2 \in BOOLEAN
    /\ greenM1 \in {"NONE", "Hop1", "Hop2"}
    /\ greenM1Rev \in {0, 1, 2}
    /\ greenM1LocalRevAt \in {0, 1, 2}
    /\ greenM2 \in {"NONE", "Hop1", "Hop2"}
    /\ greenM2Rev \in {0, 1, 2}
    /\ greenM2LocalRevAt \in {0, 1, 2}

\* --- ADVERSARIAL ACTIONS ---

\* B1 Third-Party Poison Attack (possible ONLY when B1_CausalSigCoversPayload = FALSE!):
\* Even when the sender of Tx1A is 100% HONEST (e.g., Scenario = "AdversarialLiveness"),
\* any downstream holder possessing Tx1A + causal_sig can replace encrypted_payload with
\* garbage ("Poison") and write it to honest servers BEFORE checkout -> Yellow-Forever DoS!
ThirdPartyPoisonS1(rev, s) ==
    /\ ~B1_CausalSigCoversPayload
    /\ (rev = 1 \/ rotated)
    /\ (rev = 1) => ~rotated
    /\ s \in Committee(rev) \ ByzServers
    /\ s \notin crashed
    /\ storeS1[rev][s] = {}
    /\ storeS1' = [storeS1 EXCEPT ![rev][s] = {PoisonS1A}]
    /\ UNCHANGED <<resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

\* Malicious Sender Poison Attack (only in AdversarialSafety, where sender itself cheats!):
\* Even with B1 = TRUE, a cheating sender holding sender_ephemeral_sk can sign PoisonS1A or PoisonS1B!
MaliciousSenderPoisonS1(s, tx) ==
    /\ Scenario = "AdversarialSafety"
    /\ ~rotated
    /\ s \in ServersR1 \ ByzServers
    /\ s \notin crashed
    /\ storeS1[1][s] = {}
    /\ LET entry == [tx |-> tx, payload |-> "Poison"]
       IN  storeS1' = [storeS1 EXCEPT ![1][s] = {entry}]
    /\ UNCHANGED <<resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

\* --- LOCK REQUESTS (Write-Once Honest Servers, Arbitrary Byzantine "c") ---

LockS1_M1(rev, s) ==
    /\ (rev = 1 \/ rotated)
    /\ (rev = 1 /\ s \notin ByzServers) => ~rotated
    /\ s \in Committee(rev) \ crashed
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ ~(\E r \in fwM1 : r.rev = rev /\ r.server = s /\ r.slot = "s1")
    /\ IF s \in ByzServers
       THEN \* Byzantine "c" can lie and sign Valid or Poison receipts arbitrarily
            \E pl \in (IF Scenario = "AdversarialSafety" THEN {"Valid", "Poison"} ELSE {"Valid"}) :
                /\ fwM1' = fwM1 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> pl]}
                /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
       ELSE
            LET st == storeS1[rev][s]
            IN  IF st = {}
                THEN /\ storeS1' = [storeS1 EXCEPT ![rev][s] = {ValidS1A}]
                     /\ fwM1' = fwM1 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> "Valid"]}
                     /\ UNCHANGED <<rawConflictM1, clientConflictM1>>
                ELSE IF st = {ValidS1A}
                THEN \* Idempotent FirstWrite for exact same entry_hash
                     /\ fwM1' = fwM1 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> "Valid"]}
                     /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
                ELSE IF st = {PoisonS1A}
                THEN \* Stored entry has same child_lock (Tx1A) but DIFFERENT entry_hash (Poison)!
                     \* Real humoco-sync server (locks.rs:2256) compares identity_bytes (incl. payload)
                     \* and returns ConflictSeen(Tx1A, Poison) — or caller already holds old Poison FirstWrite receipt!
                     \/ /\ ~Law2_CheckAncestorEntryHash \* models old client accepting attacker-supplied Poison FirstWrite receipt
                        /\ fwM1' = fwM1 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> "Poison"]}
                        /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
                     \/ /\ rawConflictM1' = rawConflictM1 \cup {[rev |-> rev, server |-> s, tx |-> "Tx1A", payload |-> "Poison"]}
                        \* With B1 = TRUE, same-tx different-payload has valid causal_sig => PROVEN sender fraud => RED!
                        \* With B1 = FALSE, Tier-1 ignores same child_lock (to prevent 3rd-party false Red) => Yellow forever!
                        /\ clientConflictM1' = IF B1_CausalSigCoversPayload /\ Law2_Tier1CausalConflict
                                               THEN TRUE ELSE clientConflictM1
                        /\ UNCHANGED <<storeS1, fwM1>>
                ELSE \* Different tx (Tx1B) or LOCK_CONFLICTS (Cardinality > 1) -> server returns ConflictSeen!
                     LET comp == CHOOSE x \in st : x /= ValidS1A
                     IN  /\ rawConflictM1' = rawConflictM1 \cup {[rev |-> rev, server |-> s, tx |-> comp.tx, payload |-> comp.payload]}
                         /\ clientConflictM1' = IF Law2_Tier1CausalConflict \/ comp.payload = "Valid"
                                                THEN TRUE ELSE clientConflictM1
                         /\ UNCHANGED <<storeS1, fwM1>>
    /\ UNCHANGED <<resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM2, rawConflictM2, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

LockS1_M2(rev, s) ==
    /\ Scenario = "AdversarialSafety"
    /\ (rev = 1 \/ rotated)
    /\ (rev = 1 /\ s \notin ByzServers) => ~rotated
    /\ s \in Committee(rev) \ crashed
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ ~(\E r \in fwM2 : r.rev = rev /\ r.server = s /\ r.slot = "s1")
    /\ IF s \in ByzServers
       THEN /\ fwM2' = fwM2 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]}
            /\ UNCHANGED <<storeS1, rawConflictM2, clientConflictM2>>
       ELSE
            LET st == storeS1[rev][s]
            IN  IF st = {}
                THEN /\ storeS1' = [storeS1 EXCEPT ![rev][s] = {ValidS1B}]
                     /\ fwM2' = fwM2 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]}
                     /\ UNCHANGED <<rawConflictM2, clientConflictM2>>
                ELSE IF st = {ValidS1B}
                THEN /\ fwM2' = fwM2 \cup {[rev |-> rev, server |-> s, slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]}
                     /\ UNCHANGED <<storeS1, rawConflictM2, clientConflictM2>>
                ELSE LET comp == CHOOSE x \in st : x /= ValidS1B
                     IN  /\ rawConflictM2' = rawConflictM2 \cup {[rev |-> rev, server |-> s, tx |-> comp.tx, payload |-> comp.payload]}
                         /\ clientConflictM2' = IF Law2_Tier1CausalConflict \/ comp.payload = "Valid"
                                                THEN TRUE ELSE clientConflictM2
                         /\ UNCHANGED <<storeS1, fwM2>>
    /\ UNCHANGED <<resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM1, rawConflictM1, clientConflictM1,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

LockS2a_M1(rev, s) ==
    /\ (rev = 1 \/ rotated)
    /\ (rev = 1 /\ s \notin ByzServers) => ~rotated
    /\ s \in Committee(rev) \ crashed
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ ~(\E r \in fwM1 : r.rev = rev /\ r.server = s /\ r.slot = "s2a")
    /\ LET hasSkippedQC == ~Law2_CheckAllHopsGreen /\
                           (HasSimpleQC_S1_ChildOnly(fwM1, 1, "Tx1A") \/ HasSimpleQC_S1_ChildOnly(fwM1, rev, "Tx1A"))
           submittedS1  == \E r \in fwM1 : r.rev = rev /\ r.server = s /\ r.slot = "s1" /\ r.tx = "Tx1A"
       IN  /\ (submittedS1 \/ hasSkippedQC)
           /\ IF s \in ByzServers
              THEN /\ fwM1' = fwM1 \cup {[rev |-> rev, server |-> s, slot |-> "s2a", tx |-> "Tx2A", payload |-> "Valid"]}
                   /\ UNCHANGED <<storeS2a, resolvedS1>>
              ELSE /\ HonestCanAcceptS2(rev, s, "Tx1A", hasSkippedQC)
                   /\ storeS2a' = [storeS2a EXCEPT ![rev][s] = "Tx2A"]
                   /\ resolvedS1' = IF rev = 2 /\ Cardinality(storeS1[2][s]) > 1 /\ hasSkippedQC
                                    THEN [resolvedS1 EXCEPT ![s] = "Tx1A"]
                                    ELSE resolvedS1
                   /\ fwM1' = fwM1 \cup {[rev |-> rev, server |-> s, slot |-> "s2a", tx |-> "Tx2A", payload |-> "Valid"]}
    /\ UNCHANGED <<storeS1, storeS2b, retentionOk, rotated, crashed, localRevM1, localRevM2,
                   fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

LockS2b_M2(rev, s) ==
    /\ Scenario = "AdversarialSafety"
    /\ (rev = 1 \/ rotated)
    /\ (rev = 1 /\ s \notin ByzServers) => ~rotated
    /\ s \in Committee(rev) \ crashed
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ ~(\E r \in fwM2 : r.rev = rev /\ r.server = s /\ r.slot = "s2b")
    /\ LET hasSkippedQC == ~Law2_CheckAllHopsGreen /\
                           (HasSimpleQC_S1_ChildOnly(fwM2, 1, "Tx1B") \/ HasSimpleQC_S1_ChildOnly(fwM2, rev, "Tx1B"))
           submittedS1  == \E r \in fwM2 : r.rev = rev /\ r.server = s /\ r.slot = "s1" /\ r.tx = "Tx1B"
       IN  /\ (submittedS1 \/ hasSkippedQC)
           /\ IF s \in ByzServers
              THEN /\ fwM2' = fwM2 \cup {[rev |-> rev, server |-> s, slot |-> "s2b", tx |-> "Tx2B", payload |-> "Valid"]}
                   /\ UNCHANGED <<storeS2b, resolvedS1>>
              ELSE /\ HonestCanAcceptS2(rev, s, "Tx1B", hasSkippedQC)
                   /\ storeS2b' = [storeS2b EXCEPT ![rev][s] = "Tx2B"]
                   /\ resolvedS1' = IF rev = 2 /\ Cardinality(storeS1[2][s]) > 1 /\ hasSkippedQC
                                    THEN [resolvedS1 EXCEPT ![s] = "Tx1B"]
                                    ELSE resolvedS1
                   /\ fwM2' = fwM2 \cup {[rev |-> rev, server |-> s, slot |-> "s2b", tx |-> "Tx2B", payload |-> "Valid"]}
    /\ UNCHANGED <<storeS1, storeS2a, retentionOk, rotated, crashed, localRevM1, localRevM2,
                   fwM1, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

\* --- B4-1: ARBITRARY Q-OF-N ROTATION SNAPSHOTS (INCLUDING LYING BYZANTINE "c"!) ---

\* Any Q=2 subset of ServersR1 may supply the rotation snapshots.
\* Honest servers supply their exact storeS1[1][s]; Byzantine "c" may supply {} (censoring!)
\* (or any existing valid entry it wants — censoring {} is the worst-case safety threat!).
RotateToRev2(snapSet) ==
    /\ ~rotated
    /\ snapSet \subseteq ServersR1
    /\ Cardinality(snapSet) = Q
    /\ LET honestSnaps == UNION {storeS1[1][s] : s \in (snapSet \ ByzServers)}
       IN  /\ rotated' = TRUE
           /\ storeS1' = [storeS1 EXCEPT ![2] = [s \in AllServers |-> IF s \in ServersR2 THEN honestSnaps ELSE {}]]
    /\ UNCHANGED <<resolvedS1, storeS2a, storeS2b, retentionOk, crashed, localRevM1, localRevM2,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

LearnRev2_M1 ==
    /\ rotated /\ localRevM1 = 1
    /\ localRevM1' = 2
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed, localRevM2,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

LearnRev2_M2 ==
    /\ Scenario = "AdversarialSafety"
    /\ rotated /\ localRevM2 = 1
    /\ localRevM2' = 2
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed, localRevM1,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

\* Transient crash/recovery in AdversarialLiveness (at most 1 honest server down at a time)
CrashHonest(s) ==
    /\ Scenario = "AdversarialLiveness"
    /\ s \in {"g1", "g2", "g3"}
    /\ crashed = {}
    /\ crashed' = {s}
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, localRevM1, localRevM2,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

RecoverHonest(s) ==
    /\ s \in crashed
    /\ crashed' = crashed \ {s}
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, localRevM1, localRevM2,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM1Rev, greenM1LocalRevAt, greenM2, greenM2Rev, greenM2LocalRevAt>>

\* --- MERCHANT CHECKOUT (B2: ACTIVE REVISION ONLY FOR UNFINALIZED ANCESTORS!) ---

CheckoutHop1_M1(rev) ==
    /\ Scenario = "AdversarialSafety"
    /\ (rev = 1 \/ rotated)
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ (Law2_CheckRetention => retentionOk)
    /\ (Law2_MergeManifestFirst => rev >= localRevM1)
    /\ S1PassesGreen(fwM1, TrustedM1(rev), rev, "Tx1A", TRUE)
    /\ greenM1' = "Hop1"
    /\ greenM1Rev' = rev
    /\ greenM1LocalRevAt' = localRevM1
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM2, greenM2Rev, greenM2LocalRevAt>>

CheckoutHop2_M1(rev) ==
    /\ (rev = 1 \/ rotated)
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ (Law2_CheckRetention => retentionOk)
    /\ (Law2_MergeManifestFirst => rev >= localRevM1)
    /\ TargetPassesGreen(fwM1, TrustedM1(rev), rev, "s2a", "Tx2A")
    \* B2: Ancestor s1 MUST pass Green-Rule on the ACTIVE revision `rev` (no historical shortcut!).
    /\ (Law2_CheckAllHopsGreen =>
           S1PassesGreen(fwM1, TrustedM1(rev), rev, "Tx1A", Law2_CheckAncestorEntryHash))
    /\ greenM1' = "Hop2"
    /\ greenM1Rev' = rev
    /\ greenM1LocalRevAt' = localRevM1
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM2, greenM2Rev, greenM2LocalRevAt>>

CheckoutHop2_M2(rev) ==
    /\ Scenario = "AdversarialSafety"
    /\ (rev = 1 \/ rotated)
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ (Law2_CheckRetention => retentionOk)
    /\ (Law2_MergeManifestFirst => rev >= localRevM2)
    /\ TargetPassesGreen(fwM2, TrustedM2(rev), rev, "s2b", "Tx2B")
    /\ (Law2_CheckAllHopsGreen =>
           S1PassesGreen(fwM2, TrustedM2(rev), rev, "Tx1B", Law2_CheckAncestorEntryHash))
    /\ greenM2' = "Hop2"
    /\ greenM2Rev' = rev
    /\ greenM2LocalRevAt' = localRevM2
    /\ UNCHANGED <<storeS1, resolvedS1, storeS2a, storeS2b, retentionOk, rotated, crashed,
                   localRevM1, localRevM2, fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM1Rev, greenM1LocalRevAt>>

Next ==
    \/ \E rev \in {1, 2}, s \in AllServers : ThirdPartyPoisonS1(rev, s)
    \/ \E s \in ServersR1, tx \in {"Tx1A", "Tx1B"} : MaliciousSenderPoisonS1(s, tx)
    \/ \E rev \in {1, 2}, s \in AllServers : LockS1_M1(rev, s)
    \/ \E rev \in {1, 2}, s \in AllServers : LockS1_M2(rev, s)
    \/ \E rev \in {1, 2}, s \in AllServers : LockS2a_M1(rev, s)
    \/ \E rev \in {1, 2}, s \in AllServers : LockS2b_M2(rev, s)
    \/ \E snap \in SUBSET ServersR1 : RotateToRev2(snap)
    \/ LearnRev2_M1
    \/ LearnRev2_M2
    \/ \E s \in {"g1", "g2", "g3"} : CrashHonest(s)
    \/ \E s \in {"g1", "g2", "g3"} : RecoverHonest(s)
    \/ \E rev \in {1, 2} : CheckoutHop1_M1(rev)
    \/ \E rev \in {1, 2} : CheckoutHop2_M1(rev)
    \/ \E rev \in {1, 2} : CheckoutHop2_M2(rev)

Spec == Init /\ [][Next]_vars

\* --- NON-TAUTOLOGICAL SAFETY INVARIANTS (CHECKING ACTUAL SERVER STORES & PROTOCOL TRUTH) ---

\* 1. Two competing branches NEVER both go Green (under LUECKE-03 honest trusted servers,
\*    even with Byzantine "c" equivocating and censoring rotation snapshots!):
NoDoubleGreenAcrossBranches ==
    ~(greenM1 /= "NONE" /\ greenM2 /= "NONE")

\* 2. Ground-truth storage integrity: Whenever a merchant goes Green on Hop 2 in revision r,
\*    retention MUST cover the voucher AND at least MinTrusted honest trusted servers in Committee(r)
\*    ACTUALLY hold the exact unpoisoned chain ({ValidS1A} + "Tx2A", or {ValidS1B} + "Tx2B") in storage!
\*    (Directly checks real server stores — catches Bug #1, Bug #2a, AND Bug #18!)
GreenMatchesRealHonestStorage ==
    /\ (greenM1 = "Hop2" =>
          /\ retentionOk
          /\ Cardinality({s \in (TrustedM1(greenM1Rev) \ ByzServers) :
                storeS1[greenM1Rev][s] = {ValidS1A} /\ storeS2a[greenM1Rev][s] = "Tx2A"}) >= MinTrusted)
    /\ (greenM2 = "Hop2" =>
          /\ retentionOk
          /\ Cardinality({s \in (TrustedM2(greenM2Rev) \ ByzServers) :
                storeS1[greenM2Rev][s] = {ValidS1B} /\ storeS2b[greenM2Rev][s] = "Tx2B"}) >= MinTrusted)

\* 3. Ground-truth conflict handling: If ANY honest server returned ConflictSeen (even Poison AEAD),
\*    the client MUST cleanly mark Conflicted and NEVER go Green (catches Bug #2b & B1!).
HonestConflictAlwaysCaught ==
    /\ (rawConflictM1 /= {} => (clientConflictM1 /\ greenM1 = "NONE"))
    /\ (rawConflictM2 /= {} => (clientConflictM2 /\ greenM2 = "NONE"))

\* 4. Manifest freshness: A checkout NEVER goes Green against an older revision than locally known (Bug #4):
NoCheckoutBelowKnownRevision ==
    /\ (greenM1 /= "NONE" => greenM1Rev >= greenM1LocalRevAt)
    /\ (greenM2 /= "NONE" => greenM2Rev >= greenM2LocalRevAt)

\* --- ADVERSARIAL LIVENESS (WITH BYZANTINE "c", CRASHES, AND ROTATION!) ---
\* Under B1 = TRUE, an honest 2-hop voucher ALWAYS reaches Green (in Rev 1 or after rotation in Rev 2)
\* even while Byzantine "c" is live, honest servers transiently crash/recover, and arbitrary Q=2 rotation occurs!

AdvLiveSpec ==
    Spec
    /\ WF_vars(\E sr \in {"g1", "g2", "g3"} : RecoverHonest(sr))
    /\ WF_vars(LearnRev2_M1)
    /\ SF_vars(\E r1 \in {1, 2}, s1 \in {"g1", "g2", "g3"} : LockS1_M1(r1, s1))
    /\ SF_vars(\E r2 \in {1, 2}, s2 \in {"g1", "g2", "g3"} : LockS2a_M1(r2, s2))
    /\ WF_vars(\E rc \in {1, 2} : CheckoutHop2_M1(rc))

HonestCheckoutEventuallyGreen ==
    <>(greenM1 = "Hop2")

=============================================================================
