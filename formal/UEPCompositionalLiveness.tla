----------------------- MODULE UEPCompositionalLiveness -----------------------
(***************************************************************************)
(* Phase 6C Safety & Temporal Liveness Separation Model (`WF_vars`)        *)
(*                                                                         *)
(* Verifies:                                                               *)
(*  1. Safety: Requests reach "Executed" ONLY after PQ channel-binding +   *)
(*     non-revoked authority + cancellation check.                         *)
(*  2. Liveness: Under weak fairness (WF), an initiated session either       *)
(*     completes ("Executed"), cancels ("Cancelled"), or revokes           *)
(*     ("Revoked") — never livelocking indefinitely. Crash recovery        *)
(*     always restores clean "Init" transport state before new operations. *)
(***************************************************************************)
EXTENDS Integers

VARIABLES
    stage,        \* "Init" -> "TlsUp" -> "PqBound" -> "Executed" / "Cancelled" / "Revoked"
    pqVerified,   \* BOOLEAN
    revoked,      \* BOOLEAN
    crashed       \* BOOLEAN

vars == <<stage, pqVerified, revoked, crashed>>

TypeOK ==
    /\ stage \in {"Init", "TlsUp", "PqBound", "Executed", "Cancelled", "Revoked"}
    /\ pqVerified \in BOOLEAN
    /\ revoked \in BOOLEAN
    /\ crashed \in BOOLEAN

Init ==
    /\ stage = "Init"
    /\ pqVerified = FALSE
    /\ revoked = FALSE
    /\ crashed = FALSE

EstablishTls ==
    /\ stage = "Init"
    /\ ~revoked
    /\ stage' = "TlsUp"
    /\ UNCHANGED <<pqVerified, revoked, crashed>>

VerifyPqBind ==
    /\ stage = "TlsUp"
    /\ ~revoked
    /\ pqVerified' = TRUE
    /\ stage' = "PqBound"
    /\ UNCHANGED <<revoked, crashed>>

ExecuteRequest ==
    /\ stage = "PqBound"
    /\ pqVerified = TRUE
    /\ ~revoked
    /\ stage' = "Executed"
    /\ UNCHANGED <<pqVerified, revoked, crashed>>

CancelRequest ==
    /\ stage \in {"TlsUp", "PqBound"}
    /\ stage' = "Cancelled"
    /\ UNCHANGED <<pqVerified, revoked, crashed>>

RevokeIdentity ==
    /\ stage \in {"Init", "TlsUp", "PqBound"}
    /\ revoked' = TRUE
    /\ stage' = "Revoked"
    /\ UNCHANGED <<pqVerified, crashed>>

SimulateCrashAndRecover ==
    /\ stage \in {"TlsUp", "PqBound"}
    /\ ~crashed
    /\ crashed' = TRUE
    /\ pqVerified' = FALSE
    /\ stage' = "Init"
    /\ UNCHANGED <<revoked>>

StutterDone ==
    /\ stage \in {"Executed", "Cancelled", "Revoked"}
    /\ UNCHANGED vars

Next ==
    \/ EstablishTls
    \/ VerifyPqBind
    \/ ExecuteRequest
    \/ CancelRequest
    \/ RevokeIdentity
    \/ SimulateCrashAndRecover
    \/ StutterDone

Fairness ==
    /\ WF_vars(EstablishTls)
    /\ WF_vars(VerifyPqBind)
    /\ WF_vars(ExecuteRequest)

Spec == Init /\ [][Next]_vars /\ Fairness

\* Safety: Executed state strictly implies valid PQ channel bind & non-revocation
ExecutedRequiresPqBind ==
    (stage = "Executed") => (pqVerified = TRUE /\ ~revoked)

\* Liveness: Every active run eventually reaches a terminal state (no livelock)
EventualTermination ==
    <>(stage \in {"Executed", "Cancelled", "Revoked"})

\* Temporal Safety after Revocation: Once revoked, Executed is permanently unreachable
RevokedNeverExecutes ==
    [](revoked => [](stage # "Executed"))

=============================================================================
