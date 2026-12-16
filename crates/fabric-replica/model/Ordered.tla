---------------------------- MODULE Ordered ----------------------------
EXTENDS Naturals, FiniteSets

\* One log position and a fixed predecessor. A ballot's proposer is also
\* its first voter. Each proposal counts one remote partner. Silence models
\* loss or a crash. Higher ballots can begin before old messages arrive.
CONSTANTS LastBallot, Recover
Voters == 0..2
Ballots == 3..LastBallot
Values == {1, 2}
Owner(b) == b % 3
None == 0
NoPeer == 3

VARIABLES promised, accepted, started, partner, reported, offered, chosen
vars == <<promised, accepted, started, partner, reported, offered, chosen>>

Init ==
    /\ promised = [v \in Voters |-> None]
    /\ accepted = [v \in Voters |-> None]
    /\ started = {}
    /\ partner = [b \in Ballots |-> NoPeer]
    /\ reported = [b \in Ballots |-> None]
    /\ offered = [b \in Ballots |-> None]
    /\ chosen = {}

\* A distinct ballot number for each attempt. A voter retains promises
\* and its highest accepted ballot across restarts.
Start(b) ==
    /\ promised[Owner(b)] < b
    /\ promised' = [promised EXCEPT ![Owner(b)] = b]
    /\ started' = started \cup {b}
    /\ UNCHANGED <<accepted, partner, reported, offered, chosen>>

\* Capture exactly what the remote voter reported. The voter may have
\* promised or accepted something newer by the time the response arrives.
Promise(b, v) ==
    /\ b \in started
    /\ v # Owner(b)
    /\ partner[b] = NoPeer
    /\ promised[v] < b
    /\ promised' = [promised EXCEPT ![v] = b]
    /\ reported' = [reported EXCEPT ![b] = accepted[v]]
    /\ partner' = [partner EXCEPT ![b] = v]
    /\ UNCHANGED <<accepted, started, offered, chosen>>

\* The local vote cannot change under this promise before LocalVote.
\* Recover = FALSE deliberately removes the prior-value rule for testing.
LocalVote(b, value) ==
    /\ partner[b] # NoPeer
    /\ offered[b] = None
    /\ promised[Owner(b)] = b
    /\ LET local == accepted[Owner(b)]
           prior == IF local > reported[b] THEN local ELSE reported[b]
       IN IF Recover /\ prior # None THEN value = offered[prior] ELSE TRUE
    /\ accepted' = [accepted EXCEPT ![Owner(b)] = b]
    /\ offered' = [offered EXCEPT ![b] = value]
    /\ UNCHANGED <<promised, started, partner, reported, chosen>>

\* The original local acceptance counts even if a later ballot superseded
\* it. Preserve each chosen value even when the final reply is lost.
RemoteVote(b) ==
    /\ offered[b] # None
    /\ promised[partner[b]] = b
    /\ accepted[partner[b]] # b
    /\ accepted' = [accepted EXCEPT ![partner[b]] = b]
    /\ chosen' = chosen \cup {offered[b]}
    /\ UNCHANGED <<promised, started, partner, reported, offered>>

Next ==
    \E b \in Ballots :
        \/ Start(b)
        \/ \E v \in Voters : Promise(b, v)
        \/ \E x \in Values : LocalVote(b, x)
        \/ RemoteVote(b)

Agreement == Cardinality(chosen) <= 1
DurableVotes ==
    \A v \in Voters :
        /\ accepted[v] <= promised[v]
        /\ accepted[v] # None => offered[accepted[v]] \in Values

=============================================================================
