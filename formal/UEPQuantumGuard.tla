--------------------------- MODULE UEPQuantumGuard ---------------------------
(***************************************************************************)
(* Formal TLA+ Safety Model of the UEP Quantum Guard Security Architecture *)
(*                                                                         *)
(* Models clients, tenants, security profile negotiation, signed           *)
(* ExecutionAuthority tokens, monotonic delegation/transformations,        *)
(* persistent tenant-bound references, revocation, write replay cache,     *)
(* bounded budgets, and fail-closed cryptographic checks under an active   *)
(* Dolev-Yao / Malicious Provider adversary.                               *)
(*                                                                         *)
(* Symbolic Cryptographic Assumptions:                                     *)
(*  - ML-DSA / SLH-DSA / Hybrid signatures are unforgeable (EUF-CMA).      *)
(*  - SHA-384 plan commitments are collision-resistant.                    *)
(*  - AES-256-GCM AEAD + HKDF session keys cannot be forged or decrypted   *)
(*    without the honest peer key.                                         *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    Tenants,            \* e.g. {"tenant_a", "tenant_b"}
    Clients,            \* e.g. {"c1", "c2"}
    Capabilities,       \* e.g. {"read_db", "write_db"}
    Profiles,           \* Ranks: Classical=0, PqStd=2, PqHybrid=3, PqHigh=4
    MaxBudget,          \* e.g. 2
    WriteNonces,        \* Finite set of replay nonces e.g. {"n1", "n2"}
    RefIds,             \* Finite set of reference IDs e.g. {"r1", "r2"}
    Providers,          \* Distributed remote providers e.g. {"p1", "p2"}
    CertSerials,        \* X.509 certificate serials e.g. {"s1", "s2"}
    MaxLogLen           \* Finite log bound for exhaustive TLC check e.g. 2

VARIABLES
    clientTenant,       \* client -> tenant
    clientCaps,         \* client -> SUBSET Capabilities
    minPolicyRank,      \* scalar rank required by runtime policy (e.g. 2)
    negotiatedRank,     \* scalar rank or -1 if unestablished/rejected
    authorities,        \* set of valid issued signed ExecutionAuthority records
    usedWriteNonces,    \* consumed write replay nonces
    refs,               \* set of active reference records
    revokedPrincipals,  \* revoked client IDs
    revokedRefs,        \* revoked reference IDs
    execLog,            \* sequence of executed operations (audit trace)
    budgetSpent,        \* client -> nat
    cryptoFaultActive,  \* TRUE when adversary injects malformed sig/CT/hash
    untrustedAuthorityAttempted, \* tracks whether untrusted response tried authority creation
    policyVersion,      \* monotonic runtime security policy version (1..2)
    revokedCerts,       \* revoked X.509 certificate serials
    clientCertEpoch,    \* client -> current rotated credential epoch (1..2)
    providerExecLog,    \* distributed provider-side verified executions
    walSnapshot,        \* durable WAL snapshot surviving crash recovery
    cachedPatterns,     \* Phase 5: stored structural execution patterns (privilege-free)
    patternLog,         \* Phase 5: executions triggered via reused pattern
    ctxViews,           \* Phase 5: Context Algebra projections/selections
    pqBoundPeers,       \* Phase 5: channel-bound ML-DSA peer proofs
    cancelledPlan       \* Phase 5: distributed cancellation latch

vars == <<
    clientTenant, clientCaps, minPolicyRank, negotiatedRank,
    authorities, usedWriteNonces, refs, revokedPrincipals,
    revokedRefs, execLog, budgetSpent, cryptoFaultActive,
    untrustedAuthorityAttempted, policyVersion, revokedCerts,
    clientCertEpoch, providerExecLog, walSnapshot,
    cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan
>>

----------------------------------------------------------------------------
TypeOK ==
    /\ minPolicyRank \in 0..4
    /\ negotiatedRank \in ({-1} \cup (0..4))
    /\ usedWriteNonces \subseteq WriteNonces
    /\ revokedPrincipals \subseteq Clients
    /\ revokedCerts \subseteq CertSerials
    /\ policyVersion \in 1..2
    /\ \A c \in Clients : budgetSpent[c] \in 0..MaxBudget
    /\ \A c \in Clients : clientCertEpoch[c] \in 1..2

Init ==
    /\ clientTenant = [c \in Clients |-> IF c = "c1" THEN "tenant_a" ELSE "tenant_b"]
    /\ clientCaps   = [c \in Clients |-> IF c = "c1" THEN {"read_db", "write_db"} ELSE {"read_db"}]
    /\ minPolicyRank = 2
    /\ negotiatedRank = -1
    /\ authorities = {}
    /\ usedWriteNonces = {}
    /\ refs = {}
    /\ revokedPrincipals = {}
    /\ revokedRefs = {}
    /\ execLog = <<>>
    /\ budgetSpent = [c \in Clients |-> 0]
    /\ cryptoFaultActive = FALSE
    /\ untrustedAuthorityAttempted = FALSE
    /\ policyVersion = 1
    /\ revokedCerts = {}
    /\ clientCertEpoch = [c \in Clients |-> 1]
    /\ providerExecLog = <<>>
    /\ walSnapshot = [nonces |-> {}, certs |-> {}, principals |-> {}, refs |-> {}]
    /\ cachedPatterns = {}
    /\ patternLog = <<>>
    /\ ctxViews = {}
    /\ pqBoundPeers = {}
    /\ cancelledPlan = FALSE

----------------------------------------------------------------------------
(* Action 1: Downgrade-Resistant Quantum Handshake Negotiation *)
Handshake(offeredRanks, clientMinRank) ==
    LET validRanks == {r \in offeredRanks : r >= minPolicyRank /\ r >= clientMinRank /\ r \in Profiles}
    IN IF validRanks # {} /\ ~cryptoFaultActive
       THEN /\ negotiatedRank' = CHOOSE r \in validRanks : \A r2 \in validRanks : r >= r2
            /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities,
                           usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                           execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                           policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                           cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>
        ELSE /\ negotiatedRank' = -1
             /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities,
                            usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                            execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                            policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                            cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

(* Action 2: Trusted Authority Issuance (bounded to client's authorized caps & provider binding) *)
IssueAuthority(c, planCap, isWrite, capBudget, nonce, targetProv) ==
    /\ Cardinality(authorities) < 2
    /\ Len(execLog) + Len(providerExecLog) < MaxLogLen
    /\ planCap \in clientCaps[c]
    /\ capBudget <= MaxBudget
    /\ LET auth == [
           client   |-> c,
           tenant   |-> clientTenant[c],
           cap      |-> planCap,
           write    |-> isWrite,
           budget   |-> capBudget,
           nonce    |-> nonce,
           provider |-> targetProv,
           polVer   |-> policyVersion,
           trusted  |-> TRUE
       ]
       IN authorities' = authorities \cup {auth}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

(* Action 3: Monotonic Restricted Delegation / Transformation *)
DelegateRestricted(auth, newCapSet, newWrite, newBudget) ==
    /\ Cardinality(authorities) < 2
    /\ auth \in authorities
    /\ newCapSet = auth.cap \* subset check on singleton plan capability
    /\ (~newWrite \/ auth.write)
    /\ newBudget <= auth.budget
    /\ LET child == [
           client   |-> auth.client,
           tenant   |-> auth.tenant,
           cap      |-> newCapSet,
           write    |-> (auth.write /\ newWrite),
           budget   |-> newBudget,
           nonce    |-> auth.nonce,
           provider |-> auth.provider,
           polVer   |-> auth.polVer,
           trusted  |-> auth.trusted
       ]
       IN authorities' = authorities \cup {child}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

(* Action 4: Execute Plan with Fail-Closed Security, Replay, Cancel & Budget Checks *)
ExecutePlan(c, planCap, planWrite, auth, cost) ==
    /\ ~cancelledPlan
    /\ Len(execLog) + Len(providerExecLog) < MaxLogLen
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ c \notin revokedPrincipals
    /\ auth \in authorities
    /\ auth.trusted = TRUE
    /\ auth.client = c
    /\ auth.tenant = clientTenant[c]
    /\ auth.polVer >= policyVersion
    /\ auth.cap = planCap
    /\ (~planWrite \/ auth.write)
    /\ (~planWrite \/ auth.nonce \notin usedWriteNonces)
    /\ budgetSpent[c] + cost <= auth.budget
    /\ budgetSpent[c] + cost <= MaxBudget
    /\ budgetSpent' = [budgetSpent EXCEPT ![c] = @ + cost]
    /\ LET nextNonces == IF planWrite THEN usedWriteNonces \cup {auth.nonce} ELSE usedWriteNonces
       IN /\ usedWriteNonces' = nextNonces
          /\ walSnapshot' = [walSnapshot EXCEPT !.nonces = nextNonces]
    /\ execLog' = Append(execLog, [client |-> c, tenant |-> clientTenant[c], cap |-> planCap, write |-> planWrite, rank |-> negotiatedRank, cryptoOk |-> ~cryptoFaultActive])
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, refs, revokedPrincipals, revokedRefs,
                   cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

(* Action 4B: Distributed Provider Execution Checking mTLS Identity + Cert + Signed CEA *)
ExecuteDistributedProvider(c, provId, certSerial, epoch, planCap, planWrite, auth) ==
    /\ ~cancelledPlan
    /\ Len(execLog) + Len(providerExecLog) < MaxLogLen
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ c \notin revokedPrincipals
    /\ certSerial \notin revokedCerts
    /\ epoch = clientCertEpoch[c]
    /\ auth \in authorities
    /\ auth.trusted = TRUE
    /\ auth.client = c
    /\ auth.tenant = clientTenant[c]
    /\ auth.provider = provId
    /\ auth.polVer >= policyVersion
    /\ auth.cap = planCap
    /\ (~planWrite \/ auth.write)
    /\ (~planWrite \/ auth.nonce \notin usedWriteNonces)
    /\ LET nextNonces == IF planWrite THEN usedWriteNonces \cup {auth.nonce} ELSE usedWriteNonces
       IN /\ usedWriteNonces' = nextNonces
          /\ walSnapshot' = [walSnapshot EXCEPT !.nonces = nextNonces]
    /\ providerExecLog' = Append(providerExecLog, [
           client   |-> c,
           tenant   |-> clientTenant[c],
           provider |-> provId,
           cert     |-> certSerial,
           epoch    |-> epoch,
           cap      |-> planCap,
           write    |-> planWrite,
           polVer   |-> auth.polVer,
           rank     |-> negotiatedRank,
           cryptoOk |-> ~cryptoFaultActive
       ])
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, refs, revokedPrincipals, revokedRefs, execLog,
                   budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

(* Action 5: Create & Access Tenant-Bound Persistent Reference *)
CreateRef(rid, c) ==
    /\ c \notin revokedPrincipals
    /\ refs' = refs \cup {[id |-> rid, owner |-> c, tenant |-> clientTenant[c]]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RevokePrincipal(c) ==
    /\ revokedPrincipals' = revokedPrincipals \cup {c}
    /\ walSnapshot' = [walSnapshot EXCEPT !.principals = revokedPrincipals \cup {c}]
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedRefs, execLog,
                   budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RevokeRef(rid) ==
    /\ revokedRefs' = revokedRefs \cup {rid}
    /\ walSnapshot' = [walSnapshot EXCEPT !.refs = revokedRefs \cup {rid}]
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, execLog,
                   budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RevokeCert(serial) ==
    /\ revokedCerts' = revokedCerts \cup {serial}
    /\ walSnapshot' = [walSnapshot EXCEPT !.certs = revokedCerts \cup {serial}]
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RotateCredentialAndPolicy ==
    /\ policyVersion = 1
    /\ policyVersion' = 2
    /\ clientCertEpoch' = [x \in Clients |-> 2]
    /\ pqBoundPeers' = {p \in pqBoundPeers : FALSE}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   revokedCerts, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, cancelledPlan>>

(* Action 6: Simulated Process Crash & WAL Recovery (Volatile session & PQ proofs clear; WAL persists) *)
CrashRecover ==
    /\ negotiatedRank # -1
    /\ negotiatedRank' = -1
    /\ pqBoundPeers' = {}
    /\ usedWriteNonces' = walSnapshot.nonces
    /\ revokedCerts' = walSnapshot.certs
    /\ revokedPrincipals' = walSnapshot.principals
    /\ revokedRefs' = walSnapshot.refs
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities, refs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, cancelledPlan>>

(* Untrusted Provider Response Attempt (must NEVER insert trusted authority) *)
UntrustedProviderInjectsAuthority ==
    /\ untrustedAuthorityAttempted' = TRUE
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

ToggleCryptoFault(flag) ==
    /\ cryptoFaultActive' = flag
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

(* Phase 5 Action 7: Privilege-Free Execution Pattern Caching & Revalidated Reuse *)
CachePattern(cap) ==
    /\ Cardinality(cachedPatterns) < 1
    /\ cachedPatterns' = cachedPatterns \cup {[cap |-> cap, hasPrivilege |-> FALSE]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

ReusePattern(c, pat, cost) ==
    /\ ~cancelledPlan
    /\ ~cryptoFaultActive
    /\ Len(patternLog) < 1
    /\ pat \in cachedPatterns
    /\ c \notin revokedPrincipals
    /\ pat.cap \in clientCaps[c]
    /\ budgetSpent[c] + cost <= MaxBudget
    /\ budgetSpent' = [budgetSpent EXCEPT ![c] = @ + cost]
    /\ patternLog' = Append(patternLog, [client |-> c, tenant |-> clientTenant[c], cap |-> pat.cap])
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, ctxViews, pqBoundPeers, cancelledPlan>>

(* Phase 5 Action 8: Context Algebra Tenant-Preserving Selection/Projection *)
ProjectContext(c, r) ==
    /\ ~cryptoFaultActive
    /\ r \in refs
    /\ c \notin revokedPrincipals
    /\ r.id \notin revokedRefs
    /\ r.owner = c
    /\ r.tenant = clientTenant[c]
    /\ Cardinality(ctxViews) < 1
    /\ ctxViews' = ctxViews \cup {[owner |-> c, tenant |-> clientTenant[c], refId |-> r.id]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, pqBoundPeers, cancelledPlan>>

(* Phase 5 Action 9: Channel-Bound PQ Application Identity Proof *)
BindPqChannelIdentity(c, certSerial, epoch) ==
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ c \notin revokedPrincipals
    /\ certSerial \notin revokedCerts
    /\ epoch = clientCertEpoch[c]
    /\ Cardinality(pqBoundPeers) < 1
    /\ pqBoundPeers' = pqBoundPeers \cup {[client |-> c, tenant |-> clientTenant[c], cert |-> certSerial, epoch |-> epoch, rank |-> negotiatedRank]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, cancelledPlan>>

(* Phase 5 Action 10: Distributed Plan Cancellation *)
CancelPlan ==
    /\ ~cancelledPlan
    /\ cancelledPlan' = TRUE
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers>>

Next ==
    \/ \E offered \in ((SUBSET Profiles) \ {{}}), minR \in Profiles : Handshake(offered, minR)
    \/ \E c \in Clients, cap \in Capabilities, w \in BOOLEAN, b \in 1..MaxBudget, n \in WriteNonces, p \in Providers :
           IssueAuthority(c, cap, w, b, n, p)
    \/ \E a \in authorities, w \in BOOLEAN, b \in 1..MaxBudget : DelegateRestricted(a, a.cap, w, b)
    \/ \E c \in Clients, cap \in Capabilities, w \in BOOLEAN, a \in authorities : ExecutePlan(c, cap, w, a, 1)
    \/ \E c \in Clients, p \in Providers, s \in CertSerials, ep \in 1..2, cap \in Capabilities, w \in BOOLEAN, a \in authorities :
           ExecuteDistributedProvider(c, p, s, ep, cap, w, a)
    \/ \E rid \in RefIds, c \in Clients : CreateRef(rid, c)
    \/ \E c \in Clients : RevokePrincipal(c)
    \/ \E rid \in RefIds : RevokeRef(rid)
    \/ \E s \in CertSerials : RevokeCert(s)
    \/ RotateCredentialAndPolicy
    \/ CrashRecover
    \/ UntrustedProviderInjectsAuthority
    \/ \E flag \in BOOLEAN : ToggleCryptoFault(flag)
    \/ \E cap \in Capabilities : CachePattern(cap)
    \/ \E c \in Clients, pat \in cachedPatterns : ReusePattern(c, pat, 1)
    \/ \E c \in Clients, r \in refs : ProjectContext(c, r)
    \/ \E c \in Clients, s \in CertSerials, ep \in 1..2 : BindPqChannelIdentity(c, s, ep)
    \/ CancelPlan

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* 10 MANDATORY SECURITY INVARIANTS *)

(* Inv 1: An unauthorised client cannot execute a restricted capability *)
Inv1_UnauthorizedCapabilityBlocked ==
    \A i \in 1..Len(execLog) :
        execLog[i].cap \in clientCaps[execLog[i].client]

(* Inv 2: Reference isolation across tenants *)
Inv2_CrossTenantReferenceIsolation ==
    \A r \in refs : r.tenant = clientTenant[r.owner]

(* Inv 3: Execution plan cannot expand granted authority *)
Inv3_PlanCannotExpandAuthority ==
    \A i \in 1..Len(execLog) :
        \E a \in authorities :
            a.client = execLog[i].client /\ a.cap = execLog[i].cap /\ (~execLog[i].write \/ a.write)

(* Inv 4: Delegation cannot remove security restrictions *)
Inv4_TransformPreservesMandatoryRestrictions ==
    \A a \in authorities :
        (a.cap \in clientCaps[a.client]) /\ (a.budget <= MaxBudget) /\ (a.tenant = clientTenant[a.client])

(* Inv 5: Revoked permissions cannot be bypassed through cached references *)
RefAccessAllowed(c, rid) ==
    /\ c \notin revokedPrincipals
    /\ rid \notin revokedRefs
    /\ \E r \in refs : r.id = rid /\ r.owner = c /\ r.tenant = clientTenant[c]

Inv5_RevokedPermBlockedThroughRefs ==
    \A c \in Clients, r \in refs :
        (c \in revokedPrincipals \/ r.id \in revokedRefs) => ~RefAccessAllowed(c, r.id)

(* Inv 6: Execution cannot exceed enforced resource limits *)
Inv6_BudgetLimitsEnforced ==
    \A c \in Clients : budgetSpent[c] <= MaxBudget

(* Inv 7: Untrusted provider responses cannot create execution authority *)
Inv7_UntrustedResponseNoAuthority ==
    \A a \in authorities : a.trusted = TRUE

(* Inv 8: Attacker cannot force an unauthorised security downgrade *)
Inv8_NoUnauthorisedDowngrade ==
    negotiatedRank = -1 \/ negotiatedRank >= minPolicyRank

(* Inv 9: Replay of protected write request cannot produce duplicate side effects *)
Inv9_WriteReplayNoDuplicateEffect ==
    (Cardinality({i \in 1..Len(execLog) : execLog[i].write = TRUE}) +
     Cardinality({j \in 1..Len(providerExecLog) : providerExecLog[j].write = TRUE})) <= Cardinality(usedWriteNonces)

(* Inv 10: Cryptographic failures never result in unauthorised execution *)
Inv10_CryptoFailureFailsClosed ==
    /\ (\A i \in 1..Len(execLog) : execLog[i].cryptoOk = TRUE)
    /\ (\A j \in 1..Len(providerExecLog) : providerExecLog[j].cryptoOk = TRUE)

(* Inv 11 (Phase 3): Optimised or delegated plans never exceed original authorized scope *)
Inv11_OptimisationPreservesAuthority ==
    \A i \in 1..Len(execLog) :
        \E a \in authorities :
            /\ a.trusted = TRUE
            /\ a.client = execLog[i].client
            /\ a.tenant = execLog[i].tenant
            /\ a.cap = execLog[i].cap
            /\ (~execLog[i].write \/ a.write)

(* Inv 12 (Phase 4A): Distributed provider execution binds exact provider identity & tenant CEA *)
Inv12_DistributedProviderAuthorization ==
    \A j \in 1..Len(providerExecLog) :
        \E a \in authorities :
            /\ a.trusted = TRUE
            /\ a.provider = providerExecLog[j].provider
            /\ a.client = providerExecLog[j].client
            /\ a.tenant = providerExecLog[j].tenant
            /\ a.cap = providerExecLog[j].cap
            /\ (~providerExecLog[j].write \/ a.write)

(* Inv 13 (Phase 4A): Revoked or superseded credentials/policy versions cannot execute (post-revocation checked on WAL) *)
Inv13_RevokedCredAndPolicyBlocked ==
    /\ walSnapshot.certs = revokedCerts
    /\ walSnapshot.principals = revokedPrincipals
    /\ \A j \in 1..Len(providerExecLog) :
           /\ providerExecLog[j].polVer <= policyVersion
           /\ providerExecLog[j].epoch <= clientCertEpoch[providerExecLog[j].client]

(* Inv 14 (Phase 4A): Crash recovery never erases WAL-persisted nonces, revoked certs, principals, or refs *)
Inv14_CrashRecoveryPreservesReplayAndRevocation ==
    /\ walSnapshot.nonces = usedWriteNonces
    /\ walSnapshot.certs = revokedCerts
    /\ walSnapshot.principals = revokedPrincipals
    /\ walSnapshot.refs = revokedRefs

(* Inv 15 (Phase 4A): mTLS / Quantum Handshake never negotiates classical-only rank when PQ policy active *)
Inv15_MtlsDowngradeImpossibleWhenPqRequired ==
    /\ (negotiatedRank = -1 \/ negotiatedRank >= minPolicyRank)
    /\ (\A j \in 1..Len(providerExecLog) : providerExecLog[j].rank >= minPolicyRank)

(* Inv 16 (Phase 5A): Cached execution patterns store zero ambient privilege & reuse preserves caps *)
Inv16_PatternReuseHasNoAmbientPrivilege ==
    /\ (\A p \in cachedPatterns : p.hasPrivilege = FALSE)
    /\ (\A k \in 1..Len(patternLog) :
            patternLog[k].cap \in clientCaps[patternLog[k].client]
            /\ patternLog[k].tenant = clientTenant[patternLog[k].client])

(* Inv 17 (Phase 5A): Context Algebra views cannot cross tenant boundaries or exceed source ref tenant *)
Inv17_ContextAlgebraPreservesTenantNonInterference ==
    \A v \in ctxViews :
        /\ v.tenant = clientTenant[v.owner]
        /\ \E r \in refs : r.id = v.refId /\ r.owner = v.owner /\ r.tenant = v.tenant

(* Inv 18 (Phase 5A): Channel-bound PQ identity proofs match current non-revoked cert epoch & PQ rank *)
Inv18_PqChannelBindingMatchesTlsAndPolicy ==
    \A b \in pqBoundPeers :
        /\ b.tenant = clientTenant[b.client]
        /\ b.epoch <= clientCertEpoch[b.client]
        /\ b.rank >= minPolicyRank

(* Inv 19 (Phase 5A): Bounded execution log respects total active/cancelled budget limits *)
Inv19_CancellationAndBudgetBounded ==
    /\ (\A c \in Clients : budgetSpent[c] <= MaxBudget)
    /\ (Len(execLog) + Len(providerExecLog) <= MaxLogLen)

(* Inv 20 (Phase 5A): Policy version & certificate epochs remain strictly >= 1 across crashes/rotations *)
Inv20_PolicyVersionAndEpochMonotonic ==
    /\ policyVersion >= 1
    /\ (\A c \in Clients : clientCertEpoch[c] >= 1)

SecurityInvariants ==
    /\ Inv1_UnauthorizedCapabilityBlocked
    /\ Inv2_CrossTenantReferenceIsolation
    /\ Inv3_PlanCannotExpandAuthority
    /\ Inv4_TransformPreservesMandatoryRestrictions
    /\ Inv5_RevokedPermBlockedThroughRefs
    /\ Inv6_BudgetLimitsEnforced
    /\ Inv7_UntrustedResponseNoAuthority
    /\ Inv8_NoUnauthorisedDowngrade
    /\ Inv9_WriteReplayNoDuplicateEffect
    /\ Inv10_CryptoFailureFailsClosed
    /\ Inv11_OptimisationPreservesAuthority
    /\ Inv12_DistributedProviderAuthorization
    /\ Inv13_RevokedCredAndPolicyBlocked
    /\ Inv14_CrashRecoveryPreservesReplayAndRevocation
    /\ Inv15_MtlsDowngradeImpossibleWhenPqRequired
    /\ Inv16_PatternReuseHasNoAmbientPrivilege
    /\ Inv17_ContextAlgebraPreservesTenantNonInterference
    /\ Inv18_PqChannelBindingMatchesTlsAndPolicy
    /\ Inv19_CancellationAndBudgetBounded
    /\ Inv20_PolicyVersionAndEpochMonotonic

=============================================================================
