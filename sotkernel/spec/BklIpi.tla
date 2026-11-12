---------------------------- MODULE BklIpi ----------------------------
(* sotKernel · BKL / IPI-shootdown / ack protocol (roadmap rule I6).

   One big kernel lock; the syscall entry runs with IF=0 (SFMASK), so a CPU spinning on the BKL
   cannot take an interrupt.  `arena_kill` bumps the arena epoch and must get every CPU that may
   hold stale state for the arena to invalidate and ack.  The protocol under test:

     killer :  take BKL -> epoch++ ; state=DYING ; post the mailbox of every frozen CPU
               -> (KillWaits ? wait for all acks : nothing) -> release BKL
     reap   :  later, under the BKL, only when every frozen CPU acked  -> state=FREE
     others :  spin on the BKL with IF=0 (SpinPolls: also poll their own mailbox each iteration);
               in user mode the IPI is taken at any time (VM exit / interrupt) and the CPU acks
               and stops running the arena.

   What it checks:
     ReapSafe   an arena is FREE only if every frozen CPU acked          (no use-after-free)
     NoRunAfter no frozen CPU is still running the dead arena when it is FREE
     no deadlock (TLC is run WITHOUT -deadlock for this model, see tools/tlc.sh)

   The configs pin the design and, as important, the defects that must FAIL:
     BklIpi.cfg             async kill, spin polls            -> passes
     BklIpi-waits-poll.cfg  kill waits for acks, spin polls   -> passes (the other fix)
     BklIpi-defect.cfg      kill waits for acks, spin blind   -> DEADLOCK (the bug in the doc)
     BklIpi-reap.cfg        reap ignores acks                 -> ReapSafe violated
     BklIpi-noepoch.cfg     return-to-user skips the epoch    -> NoRunAfter violated (a CPU that
                            was in the kernel when the arena died resumes the dead arena)   *)
EXTENDS Naturals, FiniteSets

CONSTANTS NCpu, KillWaits, SpinPolls, ReapIgnoresAcks, ReturnChecksEpoch

CPUs   == 1..NCpu
Killer == 1

VARIABLES bkl, pc, mbox, acked, frozen, astate, epoch
vars == <<bkl, pc, mbox, acked, frozen, astate, epoch>>

\* pc: "user" | "spin" | "kernel" | "user_dead" | "done"        (killer: also "kill" "wait" "rel")
Init == /\ bkl = 0
        /\ pc = [c \in CPUs |-> IF c = Killer THEN "spin" ELSE "user"]
        /\ mbox = {}  /\ acked = {}  /\ frozen = {}
        /\ astate = "live"  /\ epoch = 1

Take(c)   == /\ bkl = 0 /\ bkl' = c
Others    == CPUs \ {Killer}

\* A non-killer CPU in user mode may enter the kernel (and then spin on the BKL with IF=0).
Enter(c) == /\ c \in Others /\ pc[c] = "user"
            /\ pc' = [pc EXCEPT ![c] = "spin"]
            /\ UNCHANGED <<bkl, mbox, acked, frozen, astate, epoch>>

\* Interrupts enabled (user mode): the IPI is taken at any time; the CPU acks and stops running
\* the arena (the epoch check on return-to-user / VM re-entry).
UserIpi(c) == /\ pc[c] = "user" /\ c \in mbox
              /\ mbox' = mbox \ {c} /\ acked' = acked \cup {c}
              /\ pc' = [pc EXCEPT ![c] = "user_dead"]
              /\ UNCHANGED <<bkl, frozen, astate, epoch>>

\* The killer and the others spin on the BKL.  IF=0 here: the IPI is invisible unless the spin
\* itself polls the mailbox.
SpinTake(c) == /\ pc[c] = "spin" /\ Take(c)
               /\ pc' = [pc EXCEPT ![c] = IF c = Killer THEN "kill" ELSE "kernel"]
               /\ UNCHANGED <<mbox, acked, frozen, astate, epoch>>
SpinPoll(c) == /\ SpinPolls /\ pc[c] = "spin" /\ bkl # 0 /\ c \in mbox
               /\ mbox' = mbox \ {c} /\ acked' = acked \cup {c}
               /\ UNCHANGED <<bkl, pc, frozen, astate, epoch>>

\* arena_kill under the BKL: bump the epoch, freeze the CPUs that may hold stale state
\* (those in user mode or already spinning: everyone but the killer), publish, do not wait.
Kill == /\ pc[Killer] = "kill"
        /\ epoch' = epoch + 1 /\ astate' = "dying"
        /\ frozen' = Others /\ mbox' = Others /\ acked' = {}
        /\ pc' = [pc EXCEPT ![Killer] = IF KillWaits THEN "wait" ELSE "rel"]
        /\ UNCHANGED bkl

KillWait == /\ pc[Killer] = "wait" /\ acked = frozen
            /\ pc' = [pc EXCEPT ![Killer] = "rel"]
            /\ UNCHANGED <<bkl, mbox, acked, frozen, astate, epoch>>

Release(c) == /\ ((c = Killer /\ pc[c] = "rel") \/ (c \in Others /\ pc[c] = "kernel"))
              /\ bkl = c /\ bkl' = 0
              \* Return to user validates the epoch: a thread of a dying arena is not resumed, and
              \* the exit path drains this CPU's mailbox first (the local invalidation IS the ack).
              /\ LET stale == c \in Others /\ ReturnChecksEpoch /\ astate # "live"
                 IN /\ pc' = [pc EXCEPT ![c] = IF c = Killer THEN "done"
                                                ELSE IF stale THEN "user_dead" ELSE "user"]
                    /\ mbox' = IF stale THEN mbox \ {c} ELSE mbox
                    /\ acked' = IF stale /\ c \in mbox THEN acked \cup {c} ELSE acked
              /\ UNCHANGED <<frozen, astate, epoch>>

\* arena_reap under the BKL: retried until every acked (unless the defect is on).
Reap == /\ astate = "dying" /\ bkl = 0
        /\ (ReapIgnoresAcks \/ frozen \subseteq acked)
        /\ astate' = "free"
        /\ UNCHANGED <<bkl, pc, mbox, acked, frozen, epoch>>

\* Quiescent = nothing left to do: the run finished.  Anything short of this with no enabled
\* action is a deadlock and TLC reports it.
Terminal == /\ \A c \in CPUs : pc[c] \in {"done", "user_dead", "user"}
            /\ (mbox = {} \/ astate = "live")
            /\ (astate = "live" \/ astate = "free")
            /\ UNCHANGED vars

Next == \/ \E c \in CPUs : Enter(c) \/ UserIpi(c) \/ SpinTake(c) \/ SpinPoll(c) \/ Release(c)
        \/ Kill \/ KillWait \/ Reap \/ Terminal

Spec == Init /\ [][Next]_vars

TypeOK == /\ bkl \in 0..NCpu /\ astate \in {"live", "dying", "free"} /\ epoch \in 1..2
ReapSafe   == astate = "free" => frozen \subseteq acked
NoRunAfter == astate = "free" => \A c \in frozen : pc[c] # "user"
=======================================================================
