"""Human tasks with accountability, refusal and escalation (B-7, UAO-X06-002, ADR-0018).

A workflow task with capability ``human.task`` is executed by people, not nodes. When it
becomes READY the control plane (fenced partition owner) creates a ``human_tasks`` row and
assigns it to a ``Person`` entity matching role, skills, site and current shift, choosing
the least-loaded candidate. People act through the API with their own credentials
(``human.act``) and only on tasks assigned to them:

* ``accept``   - take responsibility (recorded);
* ``refuse``   - with a mandatory reason; reassigned at the same level excluding everyone
  who refused, otherwise escalated;
* ``complete`` - with output validated against the task's ``form.required`` fields; an
  optional ``fail_on`` rule turns an explicit rejection (e.g. QC fail) into task failure;
* ``escalate`` - by the assignee or a supervisor.

Deadlines (``due_s``) escalate automatically. Escalation levels come from
``input.escalation`` (role/person/skills per level) or, by default, the assignee's
``manager``. When every level is exhausted the task FAILS with an explicit reason - it is
never silently dropped. Every transition is audited and published as an event.

Input::

    {"title": "...", "instructions": "...", "assign": {"role": "qa_inspector", "skills": [..],
     "site": "riyadh-1", "person": "<Person ekey>"}, "due_s": 3600,
     "escalation": [{"role": "qa_lead", "due_s": 1800}], "form": {"required": ["result"]},
     "fail_on": {"field": "result", "equals": "fail"}, "data": {...}}
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..distributed.auth import Principal, require, scope_tenant
from ..distributed.db import Cursor, dumps, loads
from ..distributed.secrets import redact
from ..distributed.service import ApiError

OPEN = ("ASSIGNED", "ACCEPTED")


def validate_spec(p: Principal, tenant: str, t: dict) -> None:
    if t["capability"] != "human.task":
        raise ApiError(400, "unknown_human_capability", "only human.task is supported")
    inp = t.get("input")
    if not isinstance(inp, dict) or not isinstance(inp.get("title"), str) or not isinstance(inp.get("assign"), dict):
        raise ApiError(400, "invalid_human_task", f"task {t['name']}: input needs title and assign")
    for lvl in inp.get("escalation") or []:
        if not isinstance(lvl, dict):
            raise ApiError(400, "invalid_human_task", "escalation levels must be objects")
    t["max_attempts"] = 1  # people are not retried by the scheduler; escalation is the retry path


def _on_shift(person: dict, now: float) -> bool:
    sh = person.get("shift")
    if not sh:
        return True
    tz = timezone(timedelta(hours=float(sh.get("tz_offset_h", 0))))
    d = datetime.fromtimestamp(now, tz)
    if sh.get("days") is not None and d.weekday() not in sh["days"]:
        return False
    hm = d.strftime("%H:%M")
    start, end = sh.get("start", "00:00"), sh.get("end", "24:00")
    return start <= hm < end if start <= end else (hm >= start or hm < end)  # overnight shifts


def _candidates(c: Cursor, tenant: str, want: dict, exclude: set[str], now: float) -> list[dict]:
    rows = c.execute("SELECT ekey, attrs FROM entities WHERE tenant_id=? AND etype='Person' ORDER BY ekey",
                     (tenant,)).all()
    out = []
    for r in rows:
        a = loads(r["attrs"], {})
        if r["ekey"] in exclude or a.get("available") is False:
            continue
        if want.get("person") and r["ekey"] != want["person"]:
            continue
        if want.get("role") and want["role"] not in (a.get("roles") or []):
            continue
        if not set(want.get("skills") or []) <= set(a.get("skills") or []):
            continue
        if want.get("site") and a.get("site") not in (None, want["site"]):
            continue
        if not _on_shift(a, now):
            continue
        load = c.execute("SELECT COUNT(*) FROM human_tasks WHERE tenant_id=? AND assignee=? AND status IN"
                         " ('ASSIGNED','ACCEPTED')", (tenant, r["ekey"])).scalar() or 0
        out.append({"ekey": r["ekey"], "principal": a.get("principal"), "manager": a.get("manager"), "load": load})
    out.sort(key=lambda x: (x["load"], x["ekey"]))
    return out


def _level_spec(spec: dict, level: int, last_assignee_attrs: dict | None) -> dict | None:
    if level == 0:
        return dict(spec.get("assign") or {})
    esc = spec.get("escalation")
    if esc is not None:
        return dict(esc[level - 1]) if level - 1 < len(esc) else None
    # default chain: the previous assignee's manager, for up to 3 levels
    if level <= 3 and last_assignee_attrs and last_assignee_attrs.get("manager"):
        return {"person": last_assignee_attrs["manager"], "due_s": spec.get("due_s")}
    return None


def _person_attrs(c: Cursor, tenant: str, ekey: str | None) -> dict:
    if not ekey:
        return {}
    r = c.execute("SELECT attrs FROM entities WHERE tenant_id=? AND etype='Person' AND ekey=?", (tenant, ekey)).one()
    return loads(r["attrs"], {}) if r else {}


def _assign(svc: Any, c: Cursor, h: dict, *, level: int, why: str, actor: str) -> dict:
    """Assign at ``level`` (escalating further while no candidate exists). Fails the task when exhausted."""
    now = time.time()
    spec = loads(h["spec"], {})
    hist = loads(h["history"], [])
    refused = {e["person"] for e in hist if e.get("event") == "refused" and e.get("level") == level}
    last = _person_attrs(c, h["tenant_id"], h["assignee"])
    while True:
        want = _level_spec(spec, level, last)
        if want is None:
            hist.append({"event": "exhausted", "at": now, "level": level, "why": why})
            c.execute("UPDATE human_tasks SET status='FAILED', assignee=NULL, history=?, updated_at=?,"
                      " version=version+1 WHERE htask_id=?", (dumps(hist), now, h["htask_id"]))
            t = c.execute("SELECT * FROM tasks WHERE task_id=?", (h["task_id"],)).one()
            if t and t["status"] == "WAITING_HUMAN":
                svc.native_finish(c, t, "FAILED", error="escalation exhausted: no responsible person available",
                                  reason=f"human task unassignable after {why}")
            svc._audit(c, actor, "human.exhausted", h["tenant_id"], h["htask_id"], {"level": level, "why": why})
            return {"status": "FAILED", "level": level}
        cands = _candidates(c, h["tenant_id"], want, refused if level == h["level"] else set(), now)
        if cands:
            who = cands[0]
            due = now + float(want.get("due_s") or spec.get("due_s") or 86400)
            hist.append({"event": "assigned", "at": now, "level": level, "person": who["ekey"], "why": why,
                         "role": want.get("role")})
            c.execute("UPDATE human_tasks SET status='ASSIGNED', assignee=?, assignee_role=?, level=?, due_at=?,"
                      " history=?, updated_at=?, version=version+1 WHERE htask_id=?",
                      (who["ekey"], want.get("role"), level, due, dumps(hist), now, h["htask_id"]))
            svc._audit(c, actor, "human.assigned", h["tenant_id"], h["htask_id"],
                       {"person": who["ekey"], "level": level, "why": why})
            svc._event(c, h["tenant_id"], h["part"], "human.assigned", h["htask_id"],
                       {"person": who["ekey"], "principal": who["principal"], "task_id": h["task_id"],
                        "title": h["title"], "level": level, "due_at": due})
            return {"status": "ASSIGNED", "person": who["ekey"], "level": level}
        hist.append({"event": "no_candidate", "at": now, "level": level, "want": want})
        level += 1
        why = "no candidate at previous level"
        refused = set()


def executor(c: Cursor, svc: Any, t: dict) -> None:
    """Native executor for ``human.*`` (runs inside the fenced scheduler transaction)."""
    spec = loads(t["input"], {}) or {}
    now = time.time()
    hid = "ht_" + uuid.uuid4().hex[:16]
    c.execute("UPDATE tasks SET status='WAITING_HUMAN', reason='assigned to a person', updated_at=?,"
              " version=version+1 WHERE task_id=?", (now, t["task_id"]))
    c.execute("INSERT INTO human_tasks(htask_id, tenant_id, task_id, workflow_id, part, title, spec, status,"
              " history, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
              (hid, t["tenant_id"], t["task_id"], t["workflow_id"], t["part"], str(spec.get("title"))[:200],
               dumps(spec), "NEW", "[]", now, now))
    h = c.execute("SELECT * FROM human_tasks WHERE htask_id=?", (hid,)).one()
    _assign(svc, c, h, level=0, why="created", actor=svc.member_id)


def _load(svc: Any, c: Cursor, htask_id: str) -> dict:
    pre = c.execute("SELECT workflow_id FROM human_tasks WHERE htask_id=?", (htask_id,)).one()
    if pre is None:
        raise ApiError(404, "not_found", "human task not found")
    if svc.fu:
        c.execute("SELECT 1 FROM workflows WHERE workflow_id=?" + svc.fu, (pre["workflow_id"],))
    return c.execute("SELECT * FROM human_tasks WHERE htask_id=?" + svc.fu, (htask_id,)).one()


def _me(c: Cursor, p: Principal, tenant: str) -> str | None:
    for r in c.execute("SELECT ekey, attrs FROM entities WHERE tenant_id=? AND etype='Person'", (tenant,)).all():
        if loads(r["attrs"], {}).get("principal") == p.id:
            return r["ekey"]
    return None


def inbox(svc: Any, p: Principal, *, tenant_id: str | None = None, mine: bool = True,
          status: str | None = None) -> list[dict]:
    tenant = scope_tenant(p, tenant_id)
    require(p, "human.read", tenant)
    with svc.db.tx() as c:
        me = _me(c, p, tenant)
        rows = c.execute("SELECT * FROM human_tasks WHERE tenant_id=? ORDER BY created_at", (tenant,)).all()
    out = []
    for r in rows:
        if mine and r["assignee"] != me:
            continue
        if status and r["status"] != status:
            continue
        d = dict(r)
        d["spec"] = loads(d["spec"], {})
        d["history"] = loads(d["history"], [])
        d["output"] = loads(d["output"])
        out.append(d)
    return out


def act(svc: Any, p: Principal, htask_id: str, action: str, *, reason: str = "", output: Any = None) -> dict:
    if action not in ("accept", "refuse", "complete", "escalate"):
        raise ApiError(400, "invalid_action", "accept|refuse|complete|escalate")
    now = time.time()
    with svc.db.tx(lock=True) as c:
        h = _load(svc, c, htask_id)
        require(p, "human.read", h["tenant_id"])
        if h["status"] not in OPEN:
            raise ApiError(409, "invalid_state", f"human task is {h['status']}")
        me = _me(c, p, h["tenant_id"])
        supervisor = p.can("human.escalate") or p.can("human.assign")
        if action != "escalate" or not supervisor:
            require(p, "human.act", h["tenant_id"])
            if me is None or me != h["assignee"]:
                raise ApiError(403, "not_assignee", "only the assigned person can act on this task")
        hist = loads(h["history"], [])
        spec = loads(h["spec"], {})
        if action == "accept":
            hist.append({"event": "accepted", "at": now, "person": me, "level": h["level"]})
            c.execute("UPDATE human_tasks SET status='ACCEPTED', history=?, updated_at=?, version=version+1"
                      " WHERE htask_id=?", (dumps(hist), now, htask_id))
            res = {"status": "ACCEPTED"}
        elif action == "refuse":
            if len(reason.strip()) < 3:
                raise ApiError(400, "reason_required", "a refusal must state a reason")
            hist.append({"event": "refused", "at": now, "person": me, "level": h["level"],
                         "reason": redact(reason)[:500]})
            c.execute("UPDATE human_tasks SET history=? WHERE htask_id=?", (dumps(hist), htask_id))
            h = dict(h, history=dumps(hist))
            res = _assign(svc, c, h, level=h["level"], why=f"refused by {me}", actor=p.id)
        elif action == "escalate":
            hist.append({"event": "escalated", "at": now, "by": p.id, "level": h["level"],
                         "reason": redact(reason)[:500]})
            c.execute("UPDATE human_tasks SET history=? WHERE htask_id=?", (dumps(hist), htask_id))
            h = dict(h, history=dumps(hist))
            res = _assign(svc, c, h, level=h["level"] + 1, why=f"escalated by {p.id}", actor=p.id)
        else:
            output = redact(output if output is not None else {})
            missing = [f for f in (spec.get("form") or {}).get("required") or []
                       if not isinstance(output, dict) or output.get(f) in (None, "")]
            if missing:
                raise ApiError(400, "form_incomplete", f"missing required fields {missing}")
            hist.append({"event": "completed", "at": now, "person": me, "level": h["level"]})
            c.execute("UPDATE human_tasks SET status='DONE', output=?, history=?, updated_at=?, version=version+1"
                      " WHERE htask_id=?", (dumps(output), dumps(hist), now, htask_id))
            t = c.execute("SELECT * FROM tasks WHERE task_id=?" + svc.fu, (h["task_id"],)).one()
            rule = spec.get("fail_on") or {}
            failed = rule and isinstance(output, dict) and output.get(rule.get("field")) == rule.get("equals")
            if t and t["status"] == "WAITING_HUMAN":
                result = {"by": me, "principal": p.id, "output": output, "htask_id": htask_id}
                if failed:
                    svc.native_finish(c, t, "FAILED", output=result,
                                      error=f"rejected by {me}: {rule.get('field')}={rule.get('equals')}",
                                      reason=f"human decision {rule.get('field')}={rule.get('equals')}")
                else:
                    svc.native_finish(c, t, "SUCCEEDED", output=result, reason=f"completed by {me}")
            res = {"status": "DONE", "task_failed": bool(failed)}
        svc._audit(c, p.id, f"human.{action}", h["tenant_id"], htask_id,
                   {"person": me, "level": h["level"], "reason": redact(reason)[:200] if reason else None})
    return {"htask_id": htask_id, **res}


def part_hook(svc: Any, part: int) -> None:
    """Deadline escalation and cancellation sync for one owned partition (fenced)."""
    now = time.time()
    due = svc.db.query("SELECT htask_id FROM human_tasks WHERE part=? AND status IN ('ASSIGNED','ACCEPTED') AND"
                       " due_at<? LIMIT 50", (part, now))
    stale = svc.db.query("SELECT h.htask_id FROM human_tasks h JOIN tasks t ON t.task_id=h.task_id WHERE h.part=?"
                         " AND h.status IN ('NEW','ASSIGNED','ACCEPTED') AND t.status<>'WAITING_HUMAN' LIMIT 50",
                         (part,))
    if not due and not stale:
        return
    with svc.db.tx(lock=True) as c:
        svc.leases.fence(c, part, kind="human.sweep", ref=str(len(due) + len(stale)))
        for r in stale:
            h = _load(svc, c, r["htask_id"])
            hist = loads(h["history"], []) + [{"event": "canceled", "at": now, "why": "workflow task no longer waiting"}]
            c.execute("UPDATE human_tasks SET status='CANCELED', history=?, updated_at=?, version=version+1"
                      " WHERE htask_id=?", (dumps(hist), now, h["htask_id"]))
        for r in due:
            h = _load(svc, c, r["htask_id"])
            if h["status"] not in OPEN or (h["due_at"] or 0) >= now:
                continue
            hist = loads(h["history"], []) + [{"event": "timeout", "at": now, "person": h["assignee"],
                                               "level": h["level"]}]
            c.execute("UPDATE human_tasks SET history=? WHERE htask_id=?", (dumps(hist), h["htask_id"]))
            _assign(svc, c, dict(h, history=dumps(hist)), level=h["level"] + 1, why="deadline passed",
                    actor=svc.member_id)
