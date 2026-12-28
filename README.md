# Maestro UAO — منسّق شامل بلا استثناء

**Maestro UAO منسّق شامل**: نواة تنسيق ثابتة وغلاف مرن متكيف، يمثّل أي كيان قابل للتنسيق — بشرًا، منظمة أو مؤسسة، جهاز دولة إداريًا أو استخباراتيًا، أسطولًا، دولة، وكيل ذكاء اصطناعي، أداة، برنامجًا أو خدمة — كقدرة من الدرجة الأولى بعقد واحد: قدرة، مؤهل، مكان، موارد، سياسة صلاحية، وأثر تدقيقي. ما هو خاص بنطاق يعيش في غلاف أو حزمة قدرات؛ النواة لا تعرف النطاقات. حسم المالك هذه الهوية في 2026-12-24 («المنتج منسّق شامل بلا استثناء»)؛ التسجيل وحدود النسخ في سؤال المالك 2 في [`docs/OWNER_QUESTIONS.md`](docs/OWNER_QUESTIONS.md).

الشمولية ادعاء قابل للدحض لا شعار: لكل صنف نموذج عامل أو فجوة معلنة، والنموذج العامل يمر عبر النواة نفسها بلا كود نطاقي فيها، وحالة مركّبة تجمع أصنافًا مختلفة في سير واحد، وفجوات معلنة حيث لا يتحقق ذلك بعد — المصفوفة والفجوات في [`docs/UNIVERSALITY_MATRIX.md`](docs/UNIVERSALITY_MATRIX.md)، والحالة المركّبة (بشر + جهاز + وكيل) تعمل بأمر واحد: `PYTHONPATH=src python examples/universal_coordinator.py`.

السعة المقاسة اليوم **عنوانية على مضيف واحد**: **مليون قدرة عنوانية، عشرة آلاف وكيل نشط كحد أقصى في الذاكرة، ألف موصل حي، عشرون ألف استدعاء ناجح** في عملية Python واحدة (2 vCPU، ~8GB RAM) — ليست إنتاجية موزعة ولا جاهزية إنتاج. حدود هذا القياس كما هو: زمن اختيار القدرة قيس بنافذة مسح `scan_limit=2000` على 2,000 استعلام، ورسائل الوكلاء الـ200,000 لمست 200,000 وكيل من المليون العنواني (لا المليون كله)، والأرقام من تشغيل واحد تاريخي لم تُسجَّل شجرته؛ إعادة قياس 2026-12-28 وحدودها في [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md). أمر إعادة الإنتاج: `python benchmarks/scale.py --capabilities 1000000 --agents 1000000 --invocations 200000`. عقود واضحة، وسياسات حوكمة، وأخطاء مصنفة ومعزولة بدل الأعطال الصامتة. التصميم يطبّق حزمة UAO المعمارية v0.1.0 الموجودة في [`docs/architecture-package`](docs/architecture-package).

> **المستودع القانوني:** `ouuuv/maestro-uao` هو المرجع الوحيد لمشروع Maestro UAO، بقرار الهوية الموقّع في [`docs/IDENTITY_DECISION.md`](docs/IDENTITY_DECISION.md). أي نسخة أخرى ليست مرجعًا ولا يُبنى عليها.
>
> **مصدر الحالة الواحد:** عند سؤال «أين نحن؟» المرجع هو [`EXECUTION_STATUS.md`](EXECUTION_STATUS.md) وحده؛ بقية الوثائق تُحال إليه ولا تنافسه. الأرقام أعلاه سعة **عنونة** مقاسة في عملية واحدة على مضيف واحد، لا إنتاجية موزعة؛ الإنتاجية الموزعة المقاسة في CI مذكورة في مصدر الحالة.
>
> **ضمانة الآثار الجانبية:** النواة داخل العملية تمنع التكرار بمفتاح idempotency وsingle-flight. في المستوى الموزع التسليم at-least-once، والحماية بمفتاح idempotency لكل مهمة وسجل آثار (`effects`)، و**exactly-once غير مدّعى** — كما يعلن `src/uao/distributed/service.py` صراحة.
>
> **وعد صريح وحدود صريحة:** لا يوجد نظام يضمن "صفر أخطاء". ما يضمنه Maestro هو أن كل فشل **يُصنَّف** (12 فئة، تعدادها في `src/uao/core/types.py` هو العقد) و**يُحتوى** (مهلة، إعادة محاولة آمنة، قاطع دائرة، bulkhead، fallback) و**يُسجَّل** في سجل أحداث بسلسلة تجزئة داخلية (HMAC-SHA256 عند ضبط `UAO_EVENT_HMAC_KEY` بمفتاح خارج قاعدة البيانات؛ بلا مفتاح يكشف التعديل الساذج فقط)، وأن استهلاك الموارد **محدود بسقوف صريحة لا صفر**: الكائنات النشطة بسقف، وسجل القدرات خطي مع عددها (~0.9–1.1 KB/قدرة مقاسة)، وحالة كل وكيل لُمست تُحفظ بعد تعطيله — في `MemoryStore` الافتراضي تبقى في ذاكرة العملية خطية مع عدد الملموسين لا النشطين فقط، ومع `SQLiteStore` تنتقل إلى القرص (القياس في [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)).

## لماذا يتسع لهذه السعة العنوانية

| المشكلة | الحل في Maestro |
|---|---|
| مليون وكيل عنواني = مليون كائن في الذاكرة لو فُعِّل كله | **وكلاء افتراضيون** (Actor model): المثيل مجرد معرّف، يُفعَّل عند الطلب ويُعطَّل بـ LRU مع حفظ حالته. الكائنات النشطة بسقف `max_active`؛ أما الحالة المحفوظة فخطية مع الملموسين في `MemoryStore` الافتراضي (~135 بايت/وكيل لحالة `{"n": 1}` مقاسة 2026-12-28، وتكبر مع الحالة) وتنتقل للقرص مع `SQLiteStore` ([ADR-0003](docs/adr/0003-virtual-agents.md)) |
| مليون قدرة عنوانية = سجل ضخم وبحث بطيء | فهرس ساخن صغير بـ `__slots__` + بيانات مضغوطة بقاموس zlib مشترك + فهارس مقلوبة + مسح محدود ([ADR-0002](docs/adr/0002-registry-at-scale.md)) |
| ألف موصل حي | موصلات كسولة في `ConnectorPool` بحد LRU (الموصلات الحية محدودة بـ 1,000 في القياس) |
| انفجار التزامن | Bulkheads على ثلاث طبقات (قدرة ← مستأجر ← عام) مع back-pressure و`TokenBucket` |
| تكرار التنفيذ والآثار الجانبية | idempotency بمفتاح + single-flight؛ لا إعادة لعمليات غير idempotent عند المهلة |
| أداة معطوبة تُسقط النظام | قاطع دائرة + تقييم صحة (نجاح/زمن/تكلفة) يُبعدها تلقائيًا من الاختيار + fallback لبديل |

## المكونات

```
src/uao/
  core/
    orchestrator.py   المنسق: invoke / delegate / workflows / approvals / plan_goal
    registry.py       سجل القدرات، الإصدارات، دورة الحياة، الاختيار حسب الصحة
    actors.py         الوكلاء الافتراضيون (تفعيل عند الطلب، قفل لكل مثيل، حفظ الحالة)
    plan.py           خطة DAG: تبعيات، $ref و${}، for_each، when
    policy.py         سياسات طبقية PLATFORM>TENANT>WORKSPACE>TASK، موافقات، منع الموافقة الذاتية
    context.py        طبقات الثقة، مفاتيح محمية، تغليف المحتوى غير الموثوق، تعارضات الذاكرة
    resilience.py     Retry / CircuitBreaker / TokenBucket / Bulkhead
    idempotency.py    منع التكرار
    events.py         سجل أحداث CloudEvents مرتبط بسلسلة hash قابل للتحقق
    manifest.py       محلل وفاحص Capability Manifest حسب المخطط الرسمي
    store.py          MemoryStore / SQLiteStore (WAL)
    observability.py  مقاييس Prometheus
  adapters/           python, actor, process-json-stdio, http-json, openai-chat, a2a, mcp-stdio, human
  importer/           استيراد مجلدات ومستودعات git إلى الحجر مع فحوص أمنية
  api/server.py       HTTP JSON API بتوكنات Bearer
  distributed/        مستوى تحكمي موزع: حالة مرجعية، عمال، إيجارات وسياج، outbox/DLQ
  enterprise/ planning/ ot/   النموذج المؤسسي، مخطط طرق مجالية ثابتة لسبعة أنواع أهداف فقط (ليس HTN عامًا ولا نموذجًا لغويًا؛ الهدف المركّب لا يُفكك بل يُطلب توضيحه)، دقة المحجوزة 0.733 = 11/15 بفاصل Wilson ‏95% ‏[0.480, 0.891]، لا تقييم بنموذج لغوي حقيقي (BLK-07)، بوابة OT المحاكية
  ui/                 لوحة إدارة ويب على /ui/ يخدمها المستوى التحكمي (ADR-0013/0025)
  cli.py              uao validate | serve | run | import | bench
```

## Quick start (English)

```bash
pip install -e .            # Python >= 3.11, zero runtime dependencies
python examples/quickstart.py
```

لتشغيل عنقود موزع (مستوى تحكمي + عامل) وإدارته بالأمر `uao`، انظر [`docs/INSTALL.md`](docs/INSTALL.md) — خطواته مختبرة آلياً في CI.

```python
import asyncio
from uao import Orchestrator, VirtualAgent, quick_manifest

class Counter(VirtualAgent):
    async def op_add(self, inp, ctx):
        self.state["n"] = self.state.get("n", 0) + inp.get("by", 1)
        return self.state["n"]

async def main():
    orch = Orchestrator()
    orch.register(quick_manifest("upper"), lambda s: s.upper())
    orch.register(quick_manifest("counter", kind="agent", protocol="actor",
                                 operations=[{"name": "add"}]), Counter)
    print((await orch.invoke("upper", "run", "hi")).output)          # HI
    # any number of agent instances: just pick an actor_id
    await orch.invoke("counter", "add", {"by": 1}, actor_id="customer-42")
    run = await orch.run({"tasks": [
        {"id": "a", "capability": "upper", "input": {"$ref": "input.text"}},
    ]}, inputs={"text": "hello"})
    print(run.status.value)                                            # SUCCEEDED
    await orch.close()

asyncio.run(main())
```

### CLI

```bash
uao validate docs/architecture-package/templates/capability-manifest.example.yaml
PYTHONPATH=examples uao run examples/plan.json --fleet examples/fleet.json --inputs '{"text":"hello maestro"}'
# token:actor:tenant:scope+scope -- the token binds actor, tenant AND role scopes;
# a body tenant naming another tenant is 403, a missing scope is 403 (ADR-0032)
UAO_API_TOKENS="change-me:admin:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read" uao serve --fleet examples/fleet.json --db uao.db --port 8700
uao import ./some-tool --actor alice          # quarantine + scan, never auto-activates
uao bench --capabilities 1000000 --agents 1000000 --invocations 200000
```

### HTTP API

`GET /health` · `GET /stats` · `GET /metrics` · `GET|POST /capabilities` · `GET /capabilities/{key}` · `POST /capabilities/{key}/state` · `POST /invoke` · `POST|GET /workflows` · `GET /workflows/{id}` · `POST /workflows/{id}/cancel|resume` · `GET /approvals` · `POST /approvals/{id}` · `GET /events`

Every route except `/health` requires one token scope (`read`, `invoke`, `capability:write`, `capability:activate`, `approval:decide`, `stats:read`); there is no admin/wildcard scope. See ADR-0032 for the model, the breaking token-format change and its migration notes.

High-risk `POST /invoke` approval: the first call answers `needs_approval` with a server-issued `approval_id` in `provenance`; after a different actor grants it (`POST /approvals/{id}`, default grant TTL 3600s), echo the identical request with `"approval_id": "<that id>"` in the body to consume the grant exactly once. The grant is bound to the token's tenant and actor, capability@version, operation and the canonical request digest, so the handle alone is not a bearer token. A retry without the handle never consumes it (it answers `needs_approval` with the standing handle, no new pending); an unknown, cross-tenant, denied, used or expired handle, or an altered request, is a `failed` envelope with an `approval_*` code; presenting a handle for a call that needs no approval is refused explicitly. `task_id` in the body is not an approval scope and cannot consume a grant. The same handle works in Python: `await orch.invoke(..., approval_id=env.provenance["approval_id"])`.

## ربط أي شيء

| النوع | البروتوكول | مثال |
|---|---|---|
| دالة/خوارزمية محلية | `python` | `orch.register(manifest, fn)` |
| وكيل ذو حالة (مليون مثيل عنواني) | `actor` | صنف يرث `VirtualAgent` |
| أداة CLI/سكربت بأي لغة | `process-json-stdio` | JSON على stdin/stdout داخل عملية معزولة |
| خدمة REST | `http-json` | مع حماية SSRF |
| نموذج لغوي (OpenAI-compatible) | `openai-chat` | أي مزود متوافق، المفتاح عبر `env:NAME` |
| وكيل خارجي | `a2a` | JSON-RPC `message/send` |
| خادم MCP | `mcp-stdio` | يكتشف الأدوات ويولّد البيانات تلقائيًا |
| إنسان | `human` | صندوق مهام وموافقات |
| بروتوكول جديد | `register_protocol()` | Connector SDK في `uao.adapters.base` |

## دورة حياة القدرة

`DISCOVERED → QUARANTINED → INSPECTED → TESTED → APPROVED → ACTIVE` ثم `DEGRADED / SUSPENDED / DEPRECATED / RETIRED / REJECTED`. لا يُستدعى إلا `ACTIVE`. الاستيراد الخارجي لا يُفعَّل أبدًا تلقائيًا، ولقدرات العمليات (`process-json-stdio`) الموافقة يجب أن تكون من شخص غير المسجِّل، مع مرجع دليل فحص ومرجع اعتماد وأمر ضمن قائمة سماح.

## الاختبار

```bash
pip install -e .[dev]
pytest -q
```

## الحالة والحدود الحالية

- لا إصدار موسومًا بعد: ما على `main` تطوير غير مُصدر (رقم الحزمة في `pyproject.toml` هو `0.1.0` ولا يعني إصدارًا موسومًا؛ انظر [`CHANGELOG.md`](CHANGELOG.md))، نواة قابلة للتشغيل ومختبرة، **ليست معتمدة للإنتاج بعد**. خريطة التنفيذ مقابل خارطة الطريق في [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md).
- التشغيل الحالي: نواة داخل عملية واحدة + مستوى تحكمي/عمال موزع مختبر على **مضيف واحد** (وCI)؛ التوزيع الحقيقي متعدد المضيفين وHA/DR غير مثبتين بعد (BLK-01/02 في `docs/BLOCKERS.md`)، ولا ادعاء جاهزية إنتاج (BLK-06).
- العزل بـ rlimit وبيئة نظيفة ليس بديلًا عن الحاويات في الإنتاج ([ADR-0004](docs/adr/0004-isolation.md)).
- شمولية الأصناف ليست مكتملة الإثبات: لا نموذج عامل بعد لجهاز دولة/دولة، ولا ادعاء لهما؛ بقية الفجوات معلنة بعددها في [`docs/UNIVERSALITY_MATRIX.md`](docs/UNIVERSALITY_MATRIX.md). تنسيق البشر وأجهزة الدولة يفرض تفويضًا صريحًا وأثرًا تدقيقيًا لكل قرار، ولا يمنح بذاته أي سلطة على أي جهة.
- توجد لوحة إدارة ويب فعلية على `/ui/` يخدمها المستوى التحكمي (UAO-X05-001، ADR-0013/0025): نظرة عامة، عقد، سير عمل، موافقات، DLQ، تحقق من التدقيق، بعربي RTL وإنجليزي، ومختبرة E2E بمتصفح Chromium في CI (`ui-e2e`). حدودها الحالية: لا API بعد للكيانات المؤسسية/التكاليف/القدرات، ولا تدقيق WCAG مستقل أو قارئ شاشة، وعناصر P09 في خارطة الطريق ما زالت `NOT_STARTED` — فالواجهة موجودة جزئياً ولا تعني اكتمال P09.

## الترخيص

Apache-2.0
