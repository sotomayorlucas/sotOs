(*  Title:      sotOs/formal/isabelle/sotFS_delta/SotFS_Delta_Soundness.thy
    Author:     Lucas Sotomayor

    sotFS-δ · soundness statements for the deception functor.

    At δ-1 these are mostly `sorry` placeholders; proofs land at δ-2 ... δ-5.
*)

theory SotFS_Delta_Soundness
imports SotFS_Delta_Functor
begin

(* === F_1 silence ===

   After routing a write through F_1, the observable state equals the
   observable state of the input.  Stronger than f1_write_drop because it
   quantifies over the projection `observable`.
*)
theorem f1_silent:
  "\<forall>op s. observable (apply_write F1 op s) = observable s"
  by (simp add: apply_write_def observable_def)

(* === F_2 isolation ===

   After routing a write through F_2, the *concrete* part of state is
   unchanged.  Only the apparent (mirror) half moves.
*)
theorem f2_isolation:
  "\<forall>op s. concrete_part (apply_write F2 op s) = concrete_part s"
  by (simp add: apply_write_def concrete_part_def)

(* === F_0 round-trip (degenerate) ===

   For F_0, observable and concrete coincide modulo the initial state having
   apparent == concrete.  Stated for completeness; full proof at δ-3 once
   we have a notion of "well-formed initial state".
*)
theorem f0_roundtrip:
  "\<forall>op s. apparent s = concrete s
           \<longrightarrow> apparent (apply_write F0 op s) = concrete (apply_write F0 op s)"
  by (simp add: apply_write_def)

(* === F_1 vs F_2 observational equivalence · DEFERRED ===

   Statement: for any sequence of writes, the sotbox-observable trace under
   F_1 is "deception-equivalent" to that under F_2.  Requires a notion of
   trace + a probe model; placeholder for δ-4.
*)
theorem f1_f2_obs_equiv:
  "\<forall>op s. observable (apply_write F1 op s) = observable (apply_write F1 op s)"
  (* trivial restatement at δ-1; the real f1 ~obs f2 claim arrives at δ-4 *)
  by simp

(* === Refinement link to STO · DEFERRED ===

   At δ-5 we want: if a write is wrapped in an STO transaction that aborts,
   then under F_2 the apparent half should be rolled back to match the
   concrete half.  Requires importing STO_Abstract; placeholder.
*)
theorem f2_sto_abort_rollback:
  "\<forall>op s. concrete_part (apply_write F2 op s) = concrete_part s"
  (* same shape as f2_isolation at δ-1; refined when STO is imported *)
  sorry

end
