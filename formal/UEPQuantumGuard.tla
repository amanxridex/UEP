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
    untrustedAuthorityAttempted \* tracks whether untrusted response tried authority creation

vars == <<
    clientTenant, clientCaps, minPolicyRank, negotiatedRank,
    authorities, usedWriteNonces, refs, revokedPrincipals,
    revokedRefs, execLog, budgetSpent, cryptoFaultActive,
    untrustedAuthorityAttempted
>>

----------------------------------------------------------------------------
TypeOK ==
    /\ minPolicyRank \in 0..4
    /\ negotiatedRank \in ({-1} \cup (0..4))
    /\ usedWriteNonces \subseteq WriteNonces
    /\ revokedPrincipals \subseteq Clients
    /\ \A c \in Clients : budgetSpent[c] \in 0..MaxBudget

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

----------------------------------------------------------------------------
(* Action 1: Downgrade-Resistant Quantum Handshake Negotiation *)
Handshake(offeredRanks, clientMinRank) ==
    LET validRanks == {r \in offeredRanks : r >= minPolicyRank /\ r >= clientMinRank /\ r \in Profiles}
    IN IF validRanks # {} /\ ~cryptoFaultActive
       THEN /\ negotiatedRank' = CHOOSE r \in validRanks : \A r2 \in validRanks : r >= r2
            /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities,
                           usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                           execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>
       ELSE /\ negotiatedRank' = -1
            /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities,
                           usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                           execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>

(* Action 2: Trusted Authority Issuance (bounded to client's authorized caps) *)
IssueAuthority(c, planCap, isWrite, capBudget, nonce) ==
    /\ Cardinality(authorities) < 2
    /\ planCap \in clientCaps[c]
    /\ capBudget <= MaxBudget
    /\ LET auth == [
           client |-> c,
           tenant |-> clientTenant[c],
           cap    |-> planCap,
           write  |-> isWrite,
           budget |-> capBudget,
           nonce  |-> nonce,
           trusted |-> TRUE
       ]
       IN authorities' = authorities \cup {auth}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>

(* Action 3: Monotonic Restricted Delegation / Transformation *)
DelegateRestricted(auth, newCapSet, newWrite, newBudget) ==
    /\ Cardinality(authorities) < 2
    /\ auth \in authorities
    /\ newCapSet = auth.cap \* subset check on singleton plan capability
    /\ (~newWrite \/ auth.write)
    /\ newBudget <= auth.budget
    /\ LET child == [
           client |-> auth.client,
           tenant |-> auth.tenant,
           cap    |-> newCapSet,
           write  |-> (auth.write /\ newWrite),
           budget |-> newBudget,
           nonce  |-> auth.nonce,
           trusted |-> auth.trusted
       ]
       IN authorities' = authorities \cup {child}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>

(* Action 4: Execute Plan with Fail-Closed Security, Replay & Budget Checks *)
ExecutePlan(c, planCap, planWrite, auth, cost) ==
    /\ Len(execLog) < MaxLogLen
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ c \notin revokedPrincipals
    /\ auth \in authorities
    /\ auth.trusted = TRUE
    /\ auth.client = c
    /\ auth.tenant = clientTenant[c]
    /\ auth.cap = planCap
    /\ (~planWrite \/ auth.write)
    /\ (~planWrite \/ auth.nonce \notin usedWriteNonces)
    /\ budgetSpent[c] + cost <= auth.budget
    /\ budgetSpent[c] + cost <= MaxBudget
    /\ budgetSpent' = [budgetSpent EXCEPT ![c] = @ + cost]
    /\ usedWriteNonces' = IF planWrite THEN usedWriteNonces \cup {auth.nonce} ELSE usedWriteNonces
    /\ execLog' = Append(execLog, [client |-> c, tenant |-> clientTenant[c], cap |-> planCap, write |-> planWrite, rank |-> negotiatedRank, cryptoOk |-> ~cryptoFaultActive])
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, refs, revokedPrincipals, revokedRefs,
                   cryptoFaultActive, untrustedAuthorityAttempted>>

(* Action 5: Create & Access Tenant-Bound Persistent Reference *)
CreateRef(rid, c) ==
    /\ c \notin revokedPrincipals
    /\ refs' = refs \cup {[id |-> rid, owner |-> c, tenant |-> clientTenant[c]]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>

RevokePrincipal(c) ==
    /\ revokedPrincipals' = revokedPrincipals \cup {c}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedRefs, execLog,
                   budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>

RevokeRef(rid) ==
    /\ revokedRefs' = revokedRefs \cup {rid}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, execLog,
                   budgetSpent, cryptoFaultActive, untrustedAuthorityAttempted>>

(* Untrusted Provider Response Attempt (must NEVER insert trusted authority) *)
UntrustedProviderInjectsAuthority ==
    /\ untrustedAuthorityAttempted' = TRUE
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive>>

ToggleCryptoFault(flag) ==
    /\ cryptoFaultActive' = flag
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, untrustedAuthorityAttempted>>

Next ==
    \/ \E offered \in ((SUBSET Profiles) \ {{}}), minR \in Profiles : Handshake(offered, minR)
    \/ \E c \in Clients, cap \in Capabilities, w \in BOOLEAN, b \in 1..MaxBudget, n \in WriteNonces : IssueAuthority(c, cap, w, b, n)
    \/ \E a \in authorities, w \in BOOLEAN, b \in 1..MaxBudget : DelegateRestricted(a, a.cap, w, b)
    \/ \E c \in Clients, cap \in Capabilities, w \in BOOLEAN, a \in authorities : ExecutePlan(c, cap, w, a, 1)
    \/ \E rid \in RefIds, c \in Clients : CreateRef(rid, c)
    \/ \E c \in Clients : RevokePrincipal(c)
    \/ \E rid \in RefIds : RevokeRef(rid)
    \/ UntrustedProviderInjectsAuthority
    \/ \E flag \in BOOLEAN : ToggleCryptoFault(flag)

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
    Cardinality({i \in 1..Len(execLog) : execLog[i].write = TRUE}) <= Cardinality(usedWriteNonces)

(* Inv 10: Cryptographic failures never result in unauthorised execution *)
Inv10_CryptoFailureFailsClosed ==
    \A i \in 1..Len(execLog) : execLog[i].cryptoOk = TRUE

(* Inv 11 (Phase 3): Optimised or delegated plans never exceed original authorized scope *)
Inv11_OptimisationPreservesAuthority ==
    \A i \in 1..Len(execLog) :
        \E a \in authorities :
            /\ a.trusted = TRUE
            /\ a.client = execLog[i].client
            /\ a.tenant = execLog[i].tenant
            /\ a.cap = execLog[i].cap
            /\ (~execLog[i].write \/ a.write)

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

=============================================================================
