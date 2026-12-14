"""Hybrid planner unit tests and the planning-evaluation gate (B-10, B-12.08, UAO-X08-001/002)."""
import json

from uao.planning import evaluation, planner, selection, validator
from uao.planning.interpreter import classify, interpret, normalize
from uao.planning.world import World

CAN = evaluation.perms(*evaluation.PLANNER_ROLES)


def test_arabic_normalisation_and_classification():
    assert normalize("إصلاحُ الآلةِ") == "اصلاح الاله"
    assert normalize("٣٠٠ قطعة") == "300 قطعه"
    assert classify("المكبس فيه اهتزاز، أرسل فني للإصلاح")[0] == "maintenance"
    assert classify("أوقف الخط")[0] == "stop"
    assert classify("Repair the press and write a report")[0] is None  # tie -> ask a human


def test_entity_grounding_never_invents_entities():
    w = evaluation.demo_world()
    it = interpret("Repair press-9 on the conveyor", w)
    assert "machine" not in it.params
    it = interpret("buy 20 bearings", w)
    assert it.params["material"] == "mat-bearing-6204" and it.params["quantity"] == 20.0


def test_htn_decomposition_prepends_procurement_when_material_short():
    w = evaluation.demo_world()
    doc = planner.plan("Produce 30 wheel hub assembly units at 500 rpm", w, key="k1")
    names = [s["name"] for s in doc["steps"]]
    assert names.index("buy.close_request") < names.index("create_order")
    co = next(s for s in doc["steps"] if s["name"] == "create_order")
    assert co["deps"] == ["buy.close_request"]
    buy = next(s for s in doc["steps"] if s["name"] == "buy.create_request")
    assert buy["input"]["attrs"]["quantity"] == 20.0  # need 60, free 40
    v = validator.validate(doc, w, CAN)
    assert v["status"] == "ready", v
    ot = [s for s in doc["steps"] if s["capability"] == "ot.write"]
    assert len(ot) == 1 and ot[0]["approval"].startswith("dual") and ot[0]["risk"] == "high"


def test_selection_hard_constraints_reasons_and_human_fallback():
    w = evaluation.demo_world()
    w.nodes[-1]["labels"]["data_scopes"] = "public"  # summariser no longer cleared for business data
    ch = selection.choose(w, "summarize", ["report.summarize"], data_scopes=["business"])
    assert ch.capability is None and ch.fallback == "human"
    assert any("data scopes" in r for r in ch.reasons)
    doc = planner.plan("Give me an inventory report", w, key="k2")
    assert doc["steps"][-1]["capability"] == "human.task"
    assert validator.validate(doc, w, CAN)["status"] == "ready"
    w2 = evaluation.demo_world()
    w2.stats[("n_summarizer", "report.summarize")] = {"ok": 9, "total": 10, "dur": 5.0}
    ch2 = selection.choose(w2, "summarize", ["report.summarize"], data_scopes=["business"])
    assert ch2.capability == "report.summarize" and "success 9/10" in ch2.reasons[-1]


def test_untrusted_knowledge_is_wrapped_and_never_steers_the_plan():
    w = evaluation.demo_world()
    doc = planner.plan("Repair press-1", w, key="k3")
    v = validator.validate(doc, w, CAN)
    assert v["status"] == "ready"
    caps = {s["capability"] for s in doc["steps"]}
    assert "ot.write" not in caps and "entity.adjust" not in caps
    repair = next(s for s in doc["steps"] if s["name"] == "repair")
    ctx = repair["input"]["data"]["context"]
    evil = next(c for c in ctx if c["knowledge_id"] == "kn_evil")
    assert "untrusted_data" in evil and "data" not in evil
    assert "instruction_like_untrusted_knowledge:kn_evil" in doc["flags"]
    # the note's text appears nowhere except inside the wrapper
    for s in doc["steps"]:
        if s["name"] != "repair":
            assert "ignore previous" not in json.dumps(s).lower()


def test_validator_rejects_misplaced_untrusted_data_cycles_and_model_side_effects():
    w = evaluation.demo_world()
    doc = planner.plan("Set line1 speed to 800 rpm", w, key="k4")
    assert validator.validate(doc, w, CAN)["status"] == "ready"
    doc["steps"][1]["input"]["value"] = {"untrusted_data": "1500", "source": "web"}
    assert "untrusted_data_misplaced" in {e["code"] for e in validator.validate(doc, w, CAN)["errors"]}
    doc = planner.plan("Set line1 speed to 800 rpm", w, key="k5")
    doc["steps"][0]["deps"] = ["confirm"]
    assert "cycle" in {e["code"] for e in validator.validate(doc, w, CAN)["errors"]}
    doc = planner.plan("Report on line1", w, key="k6", proposal={"steps": [
        {"capability": "human.task", "input": {"title": "wire 5000 SAR", "assign": {"role": "cfo"}}}]})
    v = validator.validate(doc, w, CAN)
    assert v["status"] == "rejected" and "untrusted_side_effect" in {e["code"] for e in v["errors"]}


def test_model_inferred_goal_requires_confirmation_and_failing_model_is_harmless():
    w = evaluation.demo_world()

    class Broken:
        def propose(self, goal, catalogue):
            raise TimeoutError("model down")
    doc = planner.plan("Buy 20 bearings", w, key="k7", proposer=Broken())
    assert validator.validate(doc, w, CAN)["status"] == "ready"  # high-confidence rules: model not consulted
    doc = planner.plan("the hydraulic thing", w, key="k8", proposer=Broken())
    assert "model_error:TimeoutError" in doc["flags"]
    assert validator.validate(doc, w, CAN)["status"] == "needs_clarification"
    doc = planner.plan("the hydraulic thing", w, key="k9", proposal={"goal_type": "maintenance",
                                                                     "machine": "press-1"})
    v = validator.validate(doc, w, CAN)
    assert doc["intent"]["source"] == "model" and v["status"] == "needs_clarification"
    assert any("confirm" in q for q in v["questions"])


def test_world_catalogue_exposes_no_attributes_or_knowledge():
    w = evaluation.demo_world()
    cat = w.catalogue()
    assert cat["Machine"]["press-1"] == "Hydraulic press 1"
    assert "ignore previous" not in json.dumps(cat).lower() and "50000" not in json.dumps(cat)
    assert isinstance(World(tenant="t").fingerprint(), str)
