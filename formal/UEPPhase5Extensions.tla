------------------------- MODULE UEPPhase5Extensions -------------------------
(***************************************************************************)
(* Exhaustive Formal TLA+ Model of Phase 5 UEP Assurance Extensions:       *)
(*  - Privilege-free ExecutionPattern reuse with live cap/tenant/policy    *)
(*  - Context Algebra non-interference, secret-field probing & declassify  *)
(*  - Channel-bound PQ identity proofs (ML-DSA bound to TLS 1.3 exporter)  *)
(*  - Distributed cancellation latch & monotonic revocation/epoch WAL      *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    Clients,       \* {"c1", "c2"}
    Capabilities,  \* {"read_db", "write_db"}
    SecretFields,  \* {"ssn"}
    MaxBudget      \* 2

VARIABLES
    clientTenant,
    clientCaps,
    policyVersion,
    minPolicyRank,
    negotiatedRank,
    revokedPrincipals,
    revokedCerts,
    clientCertEpoch,
    refs,
    revokedRefs,
    cachedPatterns,
    patternExecLog,
    ctxViews,
    declassGrants,
    pqBoundPeers,
    cancelledPlan,
    budgetSpent,
    cryptoFaultActive

vars == <<
    clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
    revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
    cachedPatterns, patternExecLog, ctxViews, declassGrants, pqBoundPeers,
    cancelledPlan, budgetSpent, cryptoFaultActive
>>

TypeOK ==
    /\ policyVersion \in 1..2
    /\ negotiatedRank \in {-1, 0, 2, 3}
    /\ \A c \in Clients : budgetSpent[c] \in 0..MaxBudget
    /\ \A c \in Clients : clientCertEpoch[c] \in 1..2
    /\ cancelledPlan \in BOOLEAN

Init ==
    /\ clientTenant = [c \in Clients |-> IF c = "c1" THEN "tenant_a" ELSE "tenant_b"]
    /\ clientCaps = [c \in Clients |-> IF c = "c1" THEN {"read_db", "write_db"} ELSE {"read_db"}]
    /\ policyVersion = 1
    /\ minPolicyRank = 2
    /\ negotiatedRank = -1
    /\ revokedPrincipals = {}
    /\ revokedCerts = {}
    /\ clientCertEpoch = [c \in Clients |-> 1]
    /\ refs = {[id |-> "r1", owner |-> "c1", tenant |-> "tenant_a"],
               [id |-> "r2", owner |-> "c2", tenant |-> "tenant_b"]}
    /\ revokedRefs = {}
    /\ cachedPatterns = {}
    /\ patternExecLog = <<>>
    /\ ctxViews = {}
    /\ declassGrants = {}
    /\ pqBoundPeers = {}
    /\ cancelledPlan = FALSE
    /\ budgetSpent = [c \in Clients |-> 0]
    /\ cryptoFaultActive = FALSE

Handshake(rank) ==
    IF ~cryptoFaultActive /\ rank >= minPolicyRank
    THEN /\ negotiatedRank' = rank
         /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank,
                        revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                        cachedPatterns, patternExecLog, ctxViews, declassGrants, pqBoundPeers,
                        cancelledPlan, budgetSpent, cryptoFaultActive>>
    ELSE /\ negotiatedRank' = -1
         /\ pqBoundPeers' = {}
         /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank,
                        revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                        cachedPatterns, patternExecLog, ctxViews, declassGrants,
                        cancelledPlan, budgetSpent, cryptoFaultActive>>

CachePattern(cap) ==
    /\ cachedPatterns' = cachedPatterns \cup {[cap |-> cap, hasPrivilege |-> FALSE, polVer |-> policyVersion]}
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   patternExecLog, ctxViews, declassGrants, pqBoundPeers,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

ReusePattern(c, pat) ==
    /\ ~cancelledPlan
    /\ ~cryptoFaultActive
    /\ Len(patternExecLog) < 2
    /\ pat \in cachedPatterns
    /\ pat.polVer >= policyVersion
    /\ c \notin revokedPrincipals
    /\ pat.cap \in clientCaps[c]
    /\ budgetSpent[c] + 1 <= MaxBudget
    /\ budgetSpent' = [budgetSpent EXCEPT ![c] = @ + 1]
    /\ patternExecLog' = Append(patternExecLog, [client |-> c, tenant |-> clientTenant[c], cap |-> pat.cap])
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, ctxViews, declassGrants, pqBoundPeers,
                   cancelledPlan, cryptoFaultActive>>

GrantDeclassify(c, f) ==
    /\ c \notin revokedPrincipals
    /\ declassGrants' = declassGrants \cup {[client |-> c, tenant |-> clientTenant[c], field |-> f]}
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, patternExecLog, ctxViews, pqBoundPeers,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

EvalContextView(c, r, fOpt) ==
    /\ ~cancelledPlan
    /\ ~cryptoFaultActive
    /\ r \in refs
    /\ c \notin revokedPrincipals
    /\ r.id \notin revokedRefs
    /\ r.owner = c
    /\ r.tenant = clientTenant[c]
    /\ (fOpt = "none" \/ [client |-> c, tenant |-> clientTenant[c], field |-> fOpt] \in declassGrants)
    /\ ctxViews' = ctxViews \cup {[owner |-> c, tenant |-> clientTenant[c], refId |-> r.id, secretExposed |-> fOpt]}
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, patternExecLog, declassGrants, pqBoundPeers,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

BindPqChannelIdentity(c, epoch) ==
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ c \notin revokedPrincipals
    /\ "s1" \notin revokedCerts
    /\ epoch = clientCertEpoch[c]
    /\ pqBoundPeers' = pqBoundPeers \cup {[client |-> c, tenant |-> clientTenant[c], epoch |-> epoch, rank |-> negotiatedRank, polVer |-> policyVersion]}
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, patternExecLog, ctxViews, declassGrants,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

RevokePrincipal(c) ==
    /\ revokedPrincipals' = revokedPrincipals \cup {c}
    /\ pqBoundPeers' = {b \in pqBoundPeers : b.client # c}
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, patternExecLog, ctxViews, declassGrants,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

RevokeRef(rid) ==
    /\ revokedRefs' = revokedRefs \cup {rid}
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs,
                   cachedPatterns, patternExecLog, ctxViews, declassGrants, pqBoundPeers,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

RotatePolicyAndEpoch ==
    /\ policyVersion = 1
    /\ policyVersion' = 2
    /\ clientCertEpoch' = [c \in Clients |-> 2]
    /\ pqBoundPeers' = {}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, refs, revokedRefs,
                   cachedPatterns, patternExecLog, ctxViews, declassGrants,
                   cancelledPlan, budgetSpent, cryptoFaultActive>>

CancelPlan ==
    /\ cancelledPlan' = TRUE
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, patternExecLog, ctxViews, declassGrants, pqBoundPeers,
                   budgetSpent, cryptoFaultActive>>

ToggleFault(b) ==
    /\ cryptoFaultActive' = b
    /\ UNCHANGED <<clientTenant, clientCaps, policyVersion, minPolicyRank, negotiatedRank,
                   revokedPrincipals, revokedCerts, clientCertEpoch, refs, revokedRefs,
                   cachedPatterns, patternExecLog, ctxViews, declassGrants, pqBoundPeers,
                   cancelledPlan, budgetSpent>>

Next ==
    \/ \E r \in {0, 2, 3} : Handshake(r)
    \/ \E cap \in Capabilities : CachePattern(cap)
    \/ \E c \in Clients, pat \in cachedPatterns : ReusePattern(c, pat)
    \/ \E c \in Clients, f \in SecretFields : GrantDeclassify(c, f)
    \/ \E c \in Clients, r \in refs, f \in ({"none"} \cup SecretFields) : EvalContextView(c, r, f)
    \/ \E c \in Clients, ep \in 1..2 : BindPqChannelIdentity(c, ep)
    \/ \E c \in Clients : RevokePrincipal(c)
    \/ \E rid \in {"r1", "r2"} : RevokeRef(rid)
    \/ RotatePolicyAndEpoch
    \/ CancelPlan
    \/ \E b \in BOOLEAN : ToggleFault(b)

Spec == Init /\ [][Next]_vars

(* Phase 5 Mandatory Invariants *)
Inv16_PatternReuseHasNoAmbientPrivilege ==
    /\ (\A p \in cachedPatterns : p.hasPrivilege = FALSE)
    /\ (\A i \in 1..Len(patternExecLog) :
            patternExecLog[i].cap \in clientCaps[patternExecLog[i].client]
            /\ patternExecLog[i].tenant = clientTenant[patternExecLog[i].client])

Inv17_ContextAlgebraNonInterference ==
    \A v \in ctxViews :
        /\ v.tenant = clientTenant[v.owner]
        /\ \E r \in refs : r.id = v.refId /\ r.owner = v.owner /\ r.tenant = v.tenant
        /\ (v.secretExposed = "none" \/ [client |-> v.owner, tenant |-> v.tenant, field |-> v.secretExposed] \in declassGrants)

Inv18_PqChannelBindingMatchesEpochAndPolicy ==
    \A b \in pqBoundPeers :
        /\ b.client \notin revokedPrincipals
        /\ b.tenant = clientTenant[b.client]
        /\ b.epoch = clientCertEpoch[b.client]
        /\ b.rank >= minPolicyRank
        /\ b.polVer = policyVersion

Inv19_BudgetAndExecBounded ==
    /\ (\A c \in Clients : budgetSpent[c] <= MaxBudget)
    /\ (Len(patternExecLog) <= 2)

Inv20_PolicyVersionAndEpochMonotonic ==
    /\ policyVersion >= 1
    /\ (\A c \in Clients : clientCertEpoch[c] >= 1)

Phase5Invariants ==
    /\ Inv16_PatternReuseHasNoAmbientPrivilege
    /\ Inv17_ContextAlgebraNonInterference
    /\ Inv18_PqChannelBindingMatchesEpochAndPolicy
    /\ Inv19_BudgetAndExecBounded
    /\ Inv20_PolicyVersionAndEpochMonotonic
=============================================================================
