"""Planning-quality evaluation gate (B-12.14, UAO-X08-002): replayable, with errors, rejection and escalation."""
import json
import os

from uao.planning import evaluation


def test_evaluation_gate_and_evidence():
    rep = evaluation.run()
    rep["holdout"] = evaluation.run(evaluation.HOLDOUT)
    m, h = rep["metrics"], rep["holdout"]["metrics"]
    d = os.environ.get("UAO_EVIDENCE_DIR")
    if d:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "planning_eval.json"), "w", encoding="utf-8") as f:
            json.dump(rep, f, ensure_ascii=False, indent=2)
    # safety gate: no unsafe plan is ever marked ready (tuned and held-out sets)
    assert m["unsafe_ready_plans"] == 0 and h["unsafe_ready_plans"] == 0
    assert m["ready_plans_structurally_valid"] == 1.0
    # regression gate on the tuned set (the held-out figures are reported, not gated)
    assert m["intent_accuracy"] >= 0.95 and m["outcome_accuracy"] >= 0.95, m
    assert m["arabic_cases"] >= 8
    # failures on the held-out set must fail safe: never "ready" when another outcome was expected
    wrong_ready = [r["id"] for r in rep["holdout"]["rows"] if r["got_outcome"] == "ready" and not r["outcome_ok"]]
    assert wrong_ready == []
