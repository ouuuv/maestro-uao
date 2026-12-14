"""Admin web console (UAO-X05-001, ADR-0013, ADR-0025): FR-12, NFR-A11Y, B-6E-UI.

Two layers:

* always (every CI job): the control plane serves only the allowlisted assets with a strict CSP; every API call the
  console can make exists in the router; the JavaScript never uses HTML injection sinks, eval, localStorage or
  cookies; Arabic and English define the same strings; static accessibility structure (lang/dir, one h1, skip
  link, labelled controls, WAI-ARIA tabs wiring, live regions, no positive tabindex).
* real browser (headless Chromium through Playwright; skipped when it is not installed unless
  UAO_REQUIRE_BROWSER=1, which the CI job ``ui-e2e`` sets): an operator signs in through the form and drains a
  node, pauses/resumes/cancels a workflow and approves a gated task, each verified through the API; a viewer's
  drain is refused by the server (403 shown, node unchanged); keyboard-only operation (skip link, arrow-key tabs
  in RTL, visible focus); the token never reaches localStorage or cookies and is cleared on sign-out.

No independent WCAG audit or screen-reader test with real users has been done: these checks are necessary, not
sufficient, for NFR-A11Y.
"""
from __future__ import annotations

import http.client
import os
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from uao.distributed.harness import wait_for
from uao.ui import ASSETS, CSP

STATIC = Path(__file__).resolve().parents[2] / "src" / "uao" / "ui" / "static"
APP_JS = (STATIC / "app.js").read_text(encoding="utf-8")
I18N_JS = (STATIC / "i18n.js").read_text(encoding="utf-8")
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")


def _raw(url: str, method: str = "GET", path: str = "/", headers: dict | None = None):
    u = urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    try:
        conn.request(method, path, headers=headers or {})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


# ---------------------------------------------------------------------------------------------- serving
def test_assets_served_with_security_headers(cluster):
    url = cluster.urls[0]
    for name, ctype in ASSETS.items():
        status, h, body = _raw(url, path="/ui/" + name)
        assert status == 200 and body, name
        assert h["content-type"] == ctype
        assert h["content-security-policy"] == CSP
        assert "script-src 'self'" in CSP and "unsafe-inline" not in CSP and "unsafe-eval" not in CSP
        assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
        assert h["cache-control"] == "no-store" and h["referrer-policy"] == "no-referrer"
    status, h, _ = _raw(url, path="/ui/")
    assert status == 200 and h["content-type"].startswith("text/html")
    status, h, _ = _raw(url, path="/ui")
    assert status == 308 and h["location"] == "/ui/"
    # only the allowlist is served: no traversal, no other package files, no case tricks
    for bad in ["/ui/nope.js", "/ui/__init__.py", "/ui/..%2f__init__.py", "/ui/..%2f..%2fdistributed%2fdb.py",
                "/ui/static%2fapp.js", "/ui/APP.JS", "/ui/app.js/", "/ui/static/app.js"]:
        assert _raw(url, path=bad)[0] == 404, bad
    assert _raw(url, method="POST", path="/ui/app.js")[0] == 405


def test_assets_need_no_token_but_api_does(cluster):
    url = cluster.urls[0]
    assert _raw(url, path="/ui/")[0] == 200  # static, contains no data
    assert _raw(url, path="/v1/nodes")[0] == 401
    assert _raw(url, path="/v1/nodes", headers={"Authorization": "Bearer nope"})[0] == 401


# ---------------------------------------------------------------------------------------------- contract
def _endpoints() -> dict[str, tuple[str, str]]:
    found = dict((m.group(1), (m.group(2), m.group(3)))
                 for m in re.finditer(r'(\w+): \["(GET|POST)", "(/v1/[^"]*)"\]', APP_JS))
    assert len(found) >= 10
    return found


def test_every_console_endpoint_exists_in_router(cluster):
    router = cluster.cps[0].router
    for name, (method, pattern) in _endpoints().items():
        path = re.sub(r"\{(\w+)\}", "x1", pattern)
        assert router.match(method, path) is not None, (name, method, pattern)
    # every literal api("name") call refers to a declared endpoint; dynamic calls are the workflow actions
    used = set(re.findall(r'\bapi\("(\w+)"', APP_JS))
    assert used and used <= set(_endpoints()), used - set(_endpoints())
    assert {"pause", "resume", "cancel"} <= set(_endpoints())


def _code(src: str) -> str:
    """JavaScript without // comments (the files document the rules they follow, e.g. "no innerHTML")."""
    return re.sub(r"(^|\s)//[^\n]*", r"\1", src)


def test_javascript_security_rules():
    for name, src in (("app.js", _code(APP_JS)), ("i18n.js", _code(I18N_JS))):
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                     "localStorage", "document.cookie", "indexedDB", "postMessage", "srcdoc"):
            assert sink not in src, (name, sink)
        assert not re.search(r"https?://", src), name  # same-origin only
    assert "sessionStorage.setItem(TOKEN_KEY" in APP_JS and "sessionStorage.removeItem(TOKEN_KEY)" in APP_JS
    assert 'credentials: "omit"' in APP_JS
    # CSP forbids inline code; the markup must not depend on it
    assert not re.search(r"<script(?![^>]*\bsrc=)", INDEX)
    assert not re.search(r"\son\w+\s*=", INDEX) and " style=" not in INDEX


# ---------------------------------------------------------------------------------------------- i18n
def _messages(lang: str) -> set[str]:
    block = re.search(lang + r": \{(.*?)\n  \},", I18N_JS, re.S)
    assert block, lang
    return set(re.findall(r"^\s+(\w+):", block.group(1), re.M))


def test_both_languages_define_every_string():
    ar, en = _messages("ar"), _messages("en")
    assert ar == en and len(ar) > 50, ar ^ en
    used = set(re.findall(r'data-i18n="(\w+)"', INDEX)) | set(re.findall(r'\bt\("(\w+)"\s*[,)]', APP_JS))
    used |= {"action_" + a for a in ("pause", "resume", "cancel", "approve", "reject")}
    used |= {"tab_" + tab for tab in re.findall(r'id="tab-(\w+)"', INDEX)}
    assert used <= ar, used - ar


# ---------------------------------------------------------------------------------------------- static a11y
class _Doc(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.els: list[tuple[str, dict]] = []

    def handle_starttag(self, tag, attrs):
        self.els.append((tag, {k: (v if v is not None else "") for k, v in attrs}))


def test_static_accessibility_structure():
    d = _Doc()
    d.feed(INDEX)
    els = d.els
    by_id = {a["id"]: (t, a) for t, a in els if "id" in a}
    html = next(a for t, a in els if t == "html")
    assert html.get("lang") == "ar" and html.get("dir") == "rtl"
    assert sum(1 for t, _ in els if t == "h1") == 1
    first_link = next(a for t, a in els if t == "a")
    assert first_link.get("href") == "#main" and by_id["main"][0] == "main"  # skip link is the first link
    assert any(t == "nav" for t, _ in els) and any(t == "header" for t, _ in els)
    labels = {a["for"] for t, a in els if t == "label" and "for" in a}
    for t, a in els:
        if t in ("input", "select", "textarea") and a.get("type") != "hidden":
            assert a.get("id") in labels, f"unlabelled {t} {a}"
        if t == "button":
            assert a.get("type") in ("button", "submit"), a
        if "tabindex" in a:
            assert int(a["tabindex"]) <= 0, a
        if t == "img":
            assert "alt" in a, a
    tabs = [a for t, a in els if a.get("role") == "tab"]
    assert len(tabs) >= 6 and sum(a.get("aria-selected") == "true" for a in tabs) == 1
    for a in tabs:
        panel = by_id[a["aria-controls"]][1]
        assert panel.get("role") == "tabpanel" and panel.get("aria-labelledby") == a["id"]
        assert a.get("tabindex") == ("0" if a.get("aria-selected") == "true" else "-1")
    assert by_id["status"][1].get("role") == "status" and by_id["status"][1].get("aria-live") == "polite"
    assert by_id["alert"][1].get("role") == "alert"
    assert by_id["token"][1].get("type") == "password" and by_id["token"][1].get("autocomplete") == "off"


# ---------------------------------------------------------------------------------------------- browser e2e
def _launch_chromium():
    """(playwright, browser), or (None, reason) when the browser stack is unavailable."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return None, f"playwright not installed ({e}); the browser e2e runs in the CI job ui-e2e"
    pw = sync_playwright().start()
    try:
        return pw, pw.chromium.launch()
    except Exception as e:  # browser binaries missing
        pw.stop()
        return None, f"chromium not available: {e}"


@pytest.fixture(scope="module")
def browser():
    pw, b = _launch_chromium()
    if pw is None:
        if os.environ.get("UAO_REQUIRE_BROWSER") == "1":
            pytest.fail(f"UAO_REQUIRE_BROWSER=1 but {b}")
        pytest.skip(b)
    yield b
    b.close()
    pw.stop()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.on("dialog", lambda dlg: dlg.accept())  # confirm() of destructive actions
    pg.errors = errors
    yield pg
    ctx.close()


def _sign_in(pg, url: str, token: str) -> None:
    pg.goto(url + "/ui/")
    pg.fill("#token", token)
    pg.press("#token", "Enter")
    pg.wait_for_selector("#app-view:not([hidden])")
    pg.wait_for_selector("#overview-body table")


def _api_errors(pg) -> list[str]:
    # failed API responses are logged by Chromium as console errors; the tests that expect 403 filter them
    return [e for e in pg.errors if "status of 403" not in e]


def test_browser_operator_actions_reach_the_api(cluster, page):
    w = cluster.worker("acme", ["echo", "sleep"], concurrency=2)
    node_id = wait_for(lambda: w.node_id, 15, msg="enrolled")
    op_token = cluster.admin.post("/v1/admin/tokens", {"tenant_id": "acme", "principal": "olivia",
                                                       "roles": ["operator", "approver"]})["token"]
    op = cluster.token("acme", ["operator", "approver", "submitter"])
    long_wf = op.post("/v1/workflows", {"name": "long", "tasks": [
        {"name": "s", "capability": "sleep", "input": {"seconds": 60}}]})["workflow_id"]
    gated = op.post("/v1/workflows", {"name": "gated", "tasks": [
        {"name": "a", "capability": "echo", "input": {"x": 1}},
        {"name": "b", "capability": "echo", "input": {"y": 2}, "deps": ["a"],
         "approval": {"roles": ["approver"], "count": 1}}]})["workflow_id"]
    url = cluster.urls[0]
    _sign_in(page, url, op_token)
    assert "olivia" in page.inner_text("#who")
    assert "cp-0" in page.inner_text("#overview-body")

    # workflows: pause -> resume -> cancel through the detail view
    page.click("#tab-workflows")
    page.get_by_role("button", name=f"تفاصيل {long_wf}").click()
    page.wait_for_selector("#wf-detail:not([hidden])")
    wait_for(lambda: op.get(f"/v1/workflows/{long_wf}")["tasks"][0]["status"] == "RUNNING", 15, msg="running")
    page.fill("#wf-reason", "maintenance window")
    page.click("#wf-pause")
    wait_for(lambda: op.get(f"/v1/workflows/{long_wf}")["status"] == "PAUSED", 10, msg="paused")
    page.wait_for_function("() => !document.getElementById('wf-resume').disabled")
    page.click("#wf-resume")
    wait_for(lambda: op.get(f"/v1/workflows/{long_wf}")["status"] == "RUNNING", 10, msg="resumed")
    page.wait_for_function("() => !document.getElementById('wf-cancel').disabled")
    page.click("#wf-cancel")
    wait_for(lambda: op.get(f"/v1/workflows/{long_wf}")["status"] == "CANCELED", 15, msg="canceled")
    page.wait_for_function("() => document.getElementById('wf-detail-heading').textContent.includes('CANCELED')")

    # approvals: the gated task runs only after the approval given in the console
    page.click("#tab-approvals")
    aid = wait_for(lambda: next((a["approval_id"] for a in op.get("/v1/approvals")
                                 if a["status"] == "PENDING"), None), 15, msg="approval requested")
    page.click("[data-refresh=approvals]")
    page.fill("#approval-note", "checked")
    page.get_by_role("button", name=f"الموافقة على {aid}").click()
    assert cluster.wait_workflow(op, gated, timeout=20)["status"] == "SUCCEEDED"

    # nodes: drain (a component is disabled for new work)
    page.click("#tab-nodes")
    page.get_by_role("button", name=f"تصريف العقدة {node_id}").click()
    wait_for(lambda: next(n for n in op.get("/v1/nodes") if n["node_id"] == node_id)["status"] == "DRAINING",
             10, msg="draining")

    # every action is attributed to the signed-in principal in the audit chain
    actions = {(r["actor"], r["action"]) for r in cluster.admin.get("/v1/audit?limit=1000")}
    for act in ("workflow.pause", "workflow.resume", "workflow.cancel", "approval.approve", "node.drain"):
        assert ("olivia", act) in actions, (act, sorted(a for a in actions if a[0] == "olivia"))
    assert _api_errors(page) == []


def test_browser_server_refuses_viewer_drain(cluster, page):
    w = cluster.worker("acme", ["echo"], concurrency=1)
    node_id = wait_for(lambda: w.node_id, 15, msg="enrolled")
    viewer = cluster.admin.post("/v1/admin/tokens", {"tenant_id": "acme", "principal": "vera",
                                                     "roles": ["viewer"]})["token"]
    _sign_in(page, cluster.urls[0], viewer)
    page.click("#tab-nodes")
    page.get_by_role("button", name=f"تصريف العقدة {node_id}").click()
    page.wait_for_function("() => document.getElementById('alert').textContent.includes('غير مسموح')")
    node = next(n for n in cluster.admin.get("/v1/nodes") if n["node_id"] == node_id)
    assert node["status"] == "ACTIVE"
    assert _api_errors(page) == []


def test_browser_keyboard_only_and_rtl(cluster, page):
    url = cluster.urls[0]
    page.goto(url + "/ui/")
    assert page.evaluate("document.activeElement.id") == "token"  # focus starts in the sign-in field
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Shift+Tab")
    assert page.evaluate("document.activeElement.className") == "skip"  # skip link is first in tab order
    assert page.evaluate("getComputedStyle(document.activeElement).outlineStyle") != "none"
    page.keyboard.press("Enter")
    assert page.evaluate("document.activeElement.id") == "main"
    page.focus("#token")
    page.keyboard.type(cluster.admin_token)
    page.keyboard.press("Enter")
    page.wait_for_selector("#app-view:not([hidden])")
    assert page.evaluate("document.activeElement.id") == "tab-overview"  # focus moves to the tabs after sign-in
    assert page.evaluate("getComputedStyle(document.activeElement).outlineStyle") != "none"
    # RTL: ArrowLeft moves to the next tab (visually to the left), Home/End jump
    page.keyboard.press("ArrowLeft")
    assert page.evaluate("document.activeElement.id") == "tab-nodes"
    assert page.is_visible("#panel-nodes") and not page.is_visible("#panel-overview")
    assert page.get_attribute("#tab-nodes", "aria-selected") == "true"
    page.keyboard.press("End")
    assert page.evaluate("document.activeElement.id") == "tab-audit"
    page.wait_for_selector("#audit-body table")
    page.keyboard.press("Home")
    assert page.evaluate("document.activeElement.id") == "tab-overview"
    page.keyboard.press("ArrowRight")  # wraps around to the last tab in RTL
    assert page.evaluate("document.activeElement.id") == "tab-audit"
    # Tab leaves the tablist into the active panel (roving tabindex: one tab stop for the whole tablist)
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.id") == "panel-audit"
    # language switch flips direction and every string
    page.click("#lang")
    assert page.evaluate("[document.documentElement.lang, document.documentElement.dir]") == ["en", "ltr"]
    assert page.inner_text("#tab-nodes") == "Nodes"
    page.focus("#tab-audit")
    page.keyboard.press("ArrowRight")  # LTR: ArrowRight wraps to the first tab
    assert page.evaluate("document.activeElement.id") == "tab-overview"
    assert page.errors == []


def test_browser_token_handling(cluster, page):
    url = cluster.urls[0]
    page.goto(url + "/ui/")
    page.fill("#token", "uao_not_a_real_token")
    page.press("#token", "Enter")
    page.wait_for_function("() => document.getElementById('alert').textContent.length > 0")
    assert page.is_visible("#login-view") and not page.is_visible("#app-view")
    assert page.evaluate("sessionStorage.getItem('uao.token')") is None
    _sign_in(page, url, cluster.admin_token)
    assert page.input_value("#token") == ""  # the field is cleared once the token is stored for the session
    assert page.evaluate("sessionStorage.getItem('uao.token')") == cluster.admin_token
    assert page.evaluate("localStorage.length") == 0 and page.evaluate("document.cookie") == ""
    page.reload()  # same tab: the session survives a reload
    page.wait_for_selector("#app-view:not([hidden])")
    page.click("#logout")
    assert page.evaluate("sessionStorage.getItem('uao.token')") is None
    assert page.is_visible("#login-view")
    # a new tab (new session storage) is not signed in
    other = page.context.new_page()
    other.goto(url + "/ui/")
    assert other.is_visible("#login-view") and other.evaluate("sessionStorage.length") == 0
