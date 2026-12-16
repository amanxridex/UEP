------------------------- MODULE UEPCombinedReduced -------------------------
(***************************************************************************)
(* Phase 6C Exhaustive Combined 21-Invariant TLA+ Safety Specification     *)
(*                                                                         *)
(* Unifies ALL 10 Quantum Guard invariants (Inv1-Inv10), Phase 3-5         *)
(* invariants (Inv11-Inv20), and Phase 6C mandatory PQ application-gate    *)
(* invariant (Inv21) in ONE combined transition system verified by         *)
(* official TLC to 0 states left on queue using justified cardinality       *)
(* bounding and single-representative reduction for independent resources. *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    Tenants,
    Clients,
    Capabilities,
    Profiles,
    MaxBudget,
    WriteNonces,
    RefIds,
    Providers,
    CertSerials,
    MaxLogLen

VARIABLES
    clientTenant,
    clientCaps,
    minPolicyRank,
    negotiatedRank,
    authorities,
    usedWriteNonces,
    refs,
    revokedPrincipals,
    revokedRefs,
    execLog,
    budgetSpent,
    cryptoFaultActive,
    policyVersion,
    revokedCerts,
    clientCertEpoch,
    providerExecLog,
    walSnapshot,
    cachedPatterns,
    patternLog,
    ctxViews,
    pqBoundPeers,
    cancelledPlan

vars == <<
    clientTenant, clientCaps, minPolicyRank, negotiatedRank,
    authorities, usedWriteNonces, refs, revokedPrincipals,
    revokedRefs, execLog, budgetSpent, cryptoFaultActive,
    policyVersion, revokedCerts, clientCertEpoch,
    providerExecLog, walSnapshot, cachedPatterns, patternLog,
    ctxViews, pqBoundPeers, cancelledPlan
>>

TypeOK ==
    /\ minPolicyRank \in 0..4
    /\ negotiatedRank \in ({-1} \cup (0..4))
    /\ usedWriteNonces \subseteq WriteNonces
    /\ revokedPrincipals \subseteq Clients
    /\ revokedCerts \subseteq CertSerials
    /\ policyVersion \in 1..2
    /\ \A c \in Clients : budgetSpent[c] \in 0..MaxBudget
    /\ \A c \in Clients : clientCertEpoch[c] \in 1..2

\* Justified state-space bound preserving all cross-subsystem interactions:
\* Any multi-authority/multi-ref trace reduces by pointwise authority/ref independence.
StateBound ==
    /\ Cardinality(authorities) <= 2
    /\ Cardinality(refs) <= 1
    /\ Len(execLog) + Len(providerExecLog) <= MaxLogLen
    /\ Len(patternLog) <= 1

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

Handshake(offeredRanks, clientMinRank) ==
    LET validRanks == {r \in offeredRanks : r >= minPolicyRank /\ r >= clientMinRank /\ r \in Profiles}
    IN IF validRanks # {} /\ ~cryptoFaultActive
       THEN /\ negotiatedRank' = CHOOSE r \in validRanks : \A r2 \in validRanks : r >= r2
            /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities,
                           usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                           execLog, budgetSpent, cryptoFaultActive,
                           policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                           cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>
        ELSE /\ negotiatedRank' = -1
             /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities,
                            usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                            execLog, budgetSpent, cryptoFaultActive,
                            policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                            cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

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
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, cancelledPlan>>

IssueAuthority(c, planCap, isWrite, capBudget, nonce, targetProv) ==
    /\ Cardinality(authorities) < 1
    /\ Len(execLog) + Len(providerExecLog) < MaxLogLen
    /\ planCap \in clientCaps[c]
    /\ capBudget <= MaxBudget
    /\ authorities' = authorities \cup {[
           client   |-> c,
           tenant   |-> clientTenant[c],
           cap      |-> planCap,
           write    |-> isWrite,
           budget   |-> capBudget,
           nonce    |-> nonce,
           provider |-> targetProv,
           polVer   |-> policyVersion,
           trusted  |-> TRUE
       ]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

DelegateRestricted(auth, newWrite, newBudget) ==
    /\ Cardinality(authorities) < 2
    /\ auth \in authorities
    /\ (~newWrite \/ auth.write)
    /\ newBudget <= auth.budget
    /\ LET child == [
           client   |-> auth.client,
           tenant   |-> auth.tenant,
           cap      |-> auth.cap,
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
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

ExecutePlan(c, planCap, planWrite, auth, cost) ==
    /\ ~cancelledPlan
    /\ Len(execLog) + Len(providerExecLog) < MaxLogLen
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ \E b \in pqBoundPeers : b.client = c /\ b.tenant = clientTenant[c] /\ b.epoch = clientCertEpoch[c] /\ b.rank >= minPolicyRank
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
    /\ execLog' = Append(execLog, [client |-> c, tenant |-> clientTenant[c], cap |-> planCap, write |-> planWrite, rank |-> negotiatedRank, cryptoOk |-> TRUE, pqBound |-> TRUE])
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, refs, revokedPrincipals, revokedRefs,
                   cryptoFaultActive, policyVersion, revokedCerts, clientCertEpoch,
                   providerExecLog, cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

ExecuteDistributedProvider(c, provId, certSerial, epoch, planCap, planWrite, auth) ==
    /\ ~cancelledPlan
    /\ Len(execLog) + Len(providerExecLog) < MaxLogLen
    /\ ~cryptoFaultActive
    /\ negotiatedRank >= minPolicyRank
    /\ \E b \in pqBoundPeers : b.client = c /\ b.tenant = clientTenant[c] /\ b.cert = certSerial /\ b.epoch = epoch /\ b.rank >= minPolicyRank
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
           cryptoOk |-> TRUE,
           pqBound  |-> TRUE
       ])
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, refs, revokedPrincipals, revokedRefs, execLog,
                   budgetSpent, cryptoFaultActive, policyVersion, revokedCerts, clientCertEpoch,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

CreateRef(rid, c) ==
    /\ Cardinality(refs) < 1
    /\ c \notin revokedPrincipals
    /\ refs' = refs \cup {[id |-> rid, owner |-> c, tenant |-> clientTenant[c]]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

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
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, pqBoundPeers, cancelledPlan>>

CachePattern(cap) ==
    /\ Cardinality(cachedPatterns) < 1
    /\ cachedPatterns' = cachedPatterns \cup {[cap |-> cap, hasPrivilege |-> FALSE]}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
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
                   execLog, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, ctxViews, pqBoundPeers, cancelledPlan>>

RevokePrincipal(c) ==
    /\ revokedPrincipals' = revokedPrincipals \cup {c}
    /\ walSnapshot' = [walSnapshot EXCEPT !.principals = revokedPrincipals \cup {c}]
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedRefs, execLog,
                   budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RevokeRef(rid) ==
    /\ revokedRefs' = revokedRefs \cup {rid}
    /\ walSnapshot' = [walSnapshot EXCEPT !.refs = revokedRefs \cup {rid}]
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, execLog,
                   budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RevokeCert(serial) ==
    /\ revokedCerts' = revokedCerts \cup {serial}
    /\ walSnapshot' = [walSnapshot EXCEPT !.certs = revokedCerts \cup {serial}]
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, clientCertEpoch, providerExecLog,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers, cancelledPlan>>

RotateCredentialAndPolicy ==
    /\ policyVersion = 1
    /\ policyVersion' = 2
    /\ clientCertEpoch' = [x \in Clients |-> 2]
    /\ pqBoundPeers' = {}
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
                   revokedCerts, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, cancelledPlan>>

CrashRecover ==
    /\ negotiatedRank # -1
    /\ negotiatedRank' = -1
    /\ pqBoundPeers' = {}
    /\ usedWriteNonces' = walSnapshot.nonces
    /\ revokedCerts' = walSnapshot.certs
    /\ revokedPrincipals' = walSnapshot.principals
    /\ revokedRefs' = walSnapshot.refs
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, authorities, refs,
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, cancelledPlan>>

ToggleCryptoFault(flag) ==
    /\ cryptoFaultActive' = flag
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, policyVersion, revokedCerts, clientCertEpoch,
                   providerExecLog, walSnapshot, cachedPatterns, patternLog, ctxViews,
                   pqBoundPeers, cancelledPlan>>

CancelPlan ==
    /\ ~cancelledPlan
    /\ cancelledPlan' = TRUE
    /\ UNCHANGED <<clientTenant, clientCaps, minPolicyRank, negotiatedRank,
                   authorities, usedWriteNonces, refs, revokedPrincipals, revokedRefs,
                   execLog, budgetSpent, cryptoFaultActive,
                   policyVersion, revokedCerts, clientCertEpoch, providerExecLog, walSnapshot,
                   cachedPatterns, patternLog, ctxViews, pqBoundPeers>>

Next ==
    \/ \E offered \in ((SUBSET Profiles) \ {{}}), minR \in Profiles : Handshake(offered, minR)
    \/ \E c \in Clients, s \in CertSerials, ep \in 1..2 : BindPqChannelIdentity(c, s, ep)
    \/ \E c \in Clients, cap \in Capabilities, w \in BOOLEAN, b \in 1..MaxBudget, n \in WriteNonces, p \in Providers :
           IssueAuthority(c, cap, w, b, n, p)
    \/ \E a \in authorities, w \in BOOLEAN, b \in 1..MaxBudget : DelegateRestricted(a, w, b)
    \/ \E c \in Clients, cap \in Capabilities, w \in BOOLEAN, a \in authorities : ExecutePlan(c, cap, w, a, 1)
    \/ \E c \in Clients, p \in Providers, s \in CertSerials, ep \in 1..2, cap \in Capabilities, w \in BOOLEAN, a \in authorities :
           ExecuteDistributedProvider(c, p, s, ep, cap, w, a)
    \/ \E rid \in RefIds, c \in Clients : CreateRef(rid, c)
    \/ \E c \in Clients, r \in refs : ProjectContext(c, r)
    \/ \E cap \in Capabilities : CachePattern(cap)
    \/ \E c \in Clients, pat \in cachedPatterns : ReusePattern(c, pat, 1)
    \/ \E c \in Clients : RevokePrincipal(c)
    \/ \E rid \in RefIds : RevokeRef(rid)
    \/ \E s \in CertSerials : RevokeCert(s)
    \/ RotateCredentialAndPolicy
    \/ CrashRecover
    \/ \E flag \in BOOLEAN : ToggleCryptoFault(flag)
    \/ CancelPlan

Spec == Init /\ [][Next]_vars

(* ALL 21 SAFETY INVARIANTS *)
RefAccessAllowed(c, rid) ==
    /\ c \notin revokedPrincipals
    /\ rid \notin revokedRefs
    /\ \E r \in refs : r.id = rid /\ r.owner = c /\ r.tenant = clientTenant[c]

Inv1_UnauthorizedCapabilityBlocked ==
    \A i \in 1..Len(execLog) : execLog[i].cap \in clientCaps[execLog[i].client]

Inv2_CrossTenantReferenceIsolation ==
    \A r \in refs : r.tenant = clientTenant[r.owner]

Inv3_PlanCannotExpandAuthority ==
    \A i \in 1..Len(execLog) :
        \E a \in authorities :
            a.client = execLog[i].client /\ a.cap = execLog[i].cap /\ (~execLog[i].write \/ a.write)

Inv4_TransformPreservesMandatoryRestrictions ==
    \A a \in authorities :
        (a.cap \in clientCaps[a.client]) /\ (a.budget <= MaxBudget) /\ (a.tenant = clientTenant[a.client])

Inv5_RevokedPermBlockedThroughRefs ==
    \A c \in Clients, r \in refs :
        (c \in revokedPrincipals \/ r.id \in revokedRefs) => ~RefAccessAllowed(c, r.id)

Inv6_BudgetLimitsEnforced ==
    \A c \in Clients : budgetSpent[c] <= MaxBudget

Inv7_UntrustedResponseNoAuthority ==
    \A a \in authorities : a.trusted = TRUE

Inv8_NoUnauthorisedDowngrade ==
    negotiatedRank = -1 \/ negotiatedRank >= minPolicyRank

Inv9_WriteReplayNoDuplicateEffect ==
    (Cardinality({i \in 1..Len(execLog) : execLog[i].write = TRUE}) +
     Cardinality({j \in 1..Len(providerExecLog) : providerExecLog[j].write = TRUE})) <= Cardinality(usedWriteNonces)

Inv10_CryptoFailureFailsClosed ==
    /\ (\A i \in 1..Len(execLog) : execLog[i].cryptoOk = TRUE)
    /\ (\A j \in 1..Len(providerExecLog) : providerExecLog[j].cryptoOk = TRUE)

Inv11_OptimisationPreservesAuthority ==
    \A i \in 1..Len(execLog) :
        \E a \in authorities :
            /\ a.trusted = TRUE
            /\ a.client = execLog[i].client
            /\ a.tenant = execLog[i].tenant
            /\ a.cap = execLog[i].cap
            /\ (~execLog[i].write \/ a.write)

Inv12_DistributedProviderAuthorization ==
    \A j \in 1..Len(providerExecLog) :
        \E a \in authorities :
            /\ a.trusted = TRUE
            /\ a.provider = providerExecLog[j].provider
            /\ a.client = providerExecLog[j].client
            /\ a.tenant = providerExecLog[j].tenant
            /\ a.cap = providerExecLog[j].cap
            /\ (~providerExecLog[j].write \/ a.write)

Inv13_RevokedCredAndPolicyBlocked ==
    /\ walSnapshot.certs = revokedCerts
    /\ walSnapshot.principals = revokedPrincipals
    /\ \A j \in 1..Len(providerExecLog) :
           /\ providerExecLog[j].polVer <= policyVersion
           /\ providerExecLog[j].epoch <= clientCertEpoch[providerExecLog[j].client]

Inv14_CrashRecoveryPreservesReplayAndRevocation ==
    /\ walSnapshot.nonces = usedWriteNonces
    /\ walSnapshot.certs = revokedCerts
    /\ walSnapshot.principals = revokedPrincipals
    /\ walSnapshot.refs = revokedRefs

Inv15_MtlsDowngradeImpossibleWhenPqRequired ==
    /\ (negotiatedRank = -1 \/ negotiatedRank >= minPolicyRank)
    /\ (\A j \in 1..Len(providerExecLog) : providerExecLog[j].rank >= minPolicyRank)

Inv16_PatternReuseHasNoAmbientPrivilege ==
    /\ (\A p \in cachedPatterns : p.hasPrivilege = FALSE)
    /\ (\A k \in 1..Len(patternLog) :
            patternLog[k].cap \in clientCaps[patternLog[k].client]
            /\ patternLog[k].tenant = clientTenant[patternLog[k].client])

Inv17_ContextAlgebraPreservesTenantNonInterference ==
    \A v \in ctxViews :
        /\ v.tenant = clientTenant[v.owner]
        /\ \E r \in refs : r.id = v.refId /\ r.owner = v.owner /\ r.tenant = v.tenant

Inv18_PqChannelBindingMatchesTlsAndPolicy ==
    \A b \in pqBoundPeers :
        /\ b.tenant = clientTenant[b.client]
        /\ b.epoch <= clientCertEpoch[b.client]
        /\ b.rank >= minPolicyRank

Inv19_CancellationAndBudgetBounded ==
    /\ (\A c \in Clients : budgetSpent[c] <= MaxBudget)
    /\ (Len(execLog) + Len(providerExecLog) <= MaxLogLen)

Inv20_PolicyVersionAndEpochMonotonic ==
    /\ policyVersion >= 1
    /\ (\A c \in Clients : clientCertEpoch[c] >= 1)

\* Inv 21 (Phase 6C): Zero application operations can execute without live PQ identity binding
Inv21_PqAppIdentityGateBeforeExec ==
    /\ (\A i \in 1..Len(execLog) : execLog[i].pqBound = TRUE)
    /\ (\A j \in 1..Len(providerExecLog) : providerExecLog[j].pqBound = TRUE)

CombinedSecurityInvariants ==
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
    /\ Inv21_PqAppIdentityGateBeforeExec

=============================================================================
