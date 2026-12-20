# حالة التنفيذ مقابل خارطة الطريق

هذا الجدول يربط بنود `ROADMAP.csv` بالشيفرة والاختبارات. **لم يُعدَّل ملف ROADMAP.csv ولم يُعلَّم أي بند DONE**: معايير القبول تتطلب مراجعات واعتمادات بشرية. البنود ذات الدليل مقترحة للحالة `IN_REVIEW` فقط.

**قاعدة المفردات:** `IN_REVIEW`/`IN_PROGRESS`/`DONE` مفردات حالة **بنود خارطة الطريق** (هذا الجدول و`ROADMAP_ACTIVE.csv`)؛ و`VERIFIED`/`PARTIAL`/`PLANNED`/`UNTESTED_GATE` مفردات حالة **المتطلبات** (`REQUIREMENTS_TRACEABILITY.csv` و`status_log.csv`). لا تُستعمل إحداهما مكان الأخرى، ومصدر الحالة العام هو `EXECUTION_STATUS.md`.

| البند | العنوان | الدليل في الشيفرة | الاختبارات | الحالة المقترحة |
|---|---|---|---|---|
| UAO-P02-001 | رسم المعمارية المنطقية | docs/ARCHITECTURE.md | — | IN_REVIEW |
| UAO-P02-002 | تعريف النواة المنطقية الواحدة | src/uao/core/orchestrator.py | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P02-003 | تصميم نموذج القدرة الموحد | src/uao/core/manifest.py, registry.py | tests/test_core.py | IN_REVIEW |
| UAO-P02-004 | تصميم دورة حياة المهمة وسير العمل | src/uao/core/state_machine.py, plan.py | tests/test_core.py, test_orchestrator.py | IN_REVIEW |
| UAO-P02-005 | تصميم طبقات السياق والأولوية | src/uao/core/context.py | tests/test_core.py | IN_REVIEW |
| UAO-P02-006 | تصميم الذاكرة وسجل الأدلة | src/uao/core/context.py (MemoryResolver), events.py | tests/test_core.py | IN_REVIEW |
| UAO-P02-007 | تصميم الهوية والصلاحيات والثقة | src/uao/core/policy.py | tests/test_core.py, test_orchestrator.py | IN_REVIEW |
| UAO-P02-008 | تصميم التزامن ومنع التكرار | src/uao/core/idempotency.py, resilience.py, actors.py | tests/test_core.py, test_orchestrator.py | IN_REVIEW |
| UAO-P02-009 | تصميم الرصد والتتبع والتدقيق | src/uao/core/events.py, observability.py | tests/test_core.py, test_api.py | IN_REVIEW |
| UAO-P02-010 | اعتماد القرارات المعمارية | docs/adr/0001..0004 (PROPOSED) | — | IN_REVIEW |
| UAO-P03-001 | إنشاء المستودعات وهيكل الشيفرة | هيكل المستودع src/ tests/ docs/ | — | IN_REVIEW |
| UAO-P03-003 | إنشاء CI للبناء والفحص والاختبار | .github/workflows/ci.yml | CI | IN_REVIEW |
| UAO-P03-004 | إدارة الإعدادات والأسرار | src/uao/adapters/base.py (SecretResolver, redact) | tests/test_connectors.py | IN_REVIEW |
| UAO-P03-005 | إعداد قاعدة البيانات وترحيلاتها | src/uao/core/store.py (SQLite WAL) | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P03-006 | إعداد ناقل الرسائل والأحداث | src/uao/core/events.py (in-process فقط) | tests/test_core.py | IN_REVIEW |
| UAO-P03-008 | إنشاء بوابة API والهوية الأساسية | src/uao/api/server.py (Bearer tokens) | tests/test_api.py | IN_REVIEW |
| UAO-P04-001 | تنفيذ Connector SDK | src/uao/adapters/base.py | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-002 | تنفيذ غلاف تشغيل CLI/Process | src/uao/adapters/process.py | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-003 | تنفيذ موصل HTTP/OpenAPI | src/uao/adapters/http.py (HTTP JSON؛ استيراد OpenAPI غير منفذ) | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-004 | تنفيذ موصل MCP | src/uao/adapters/mcp.py | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-005 | تنفيذ موصل A2A | src/uao/adapters/http.py (A2AConnector) | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-006 | تنفيذ موصل النماذج | src/uao/adapters/http.py (OpenAIChatConnector) | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-009 | تنفيذ استيراد المجلدات والمشاريع | src/uao/importer/ | tests/test_connectors.py | IN_REVIEW |
| UAO-P04-010 | تنفيذ موصل خوارزمية ودالة محلية | src/uao/adapters/python.py | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P04-012 | بناء مختبر توافق الموصلات | src/uao/testing.py (contract_test) | tests/test_connectors.py | IN_REVIEW |
| UAO-P05-001 | تصميم سجل القدرات وإصداراتها | src/uao/core/registry.py | tests/test_core.py | IN_REVIEW |
| UAO-P05-002 | تنفيذ محلل Manifest والتحقق | src/uao/core/manifest.py | tests/test_core.py | IN_REVIEW |
| UAO-P05-003 | تنفيذ اكتشاف وتصنيف المكونات | src/uao/importer/ | tests/test_connectors.py | IN_REVIEW |
| UAO-P05-004 | تنفيذ فحص المصدر والترخيص والاعتماديات | src/uao/importer/ (فحوص أساسية heuristics) | tests/test_connectors.py | IN_REVIEW |
| UAO-P05-005 | تنفيذ دورة حياة القدرة | src/uao/core/state_machine.py, registry.py | tests/test_core.py | IN_REVIEW |
| UAO-P05-006 | تنفيذ البحث وترشيح القدرات | src/uao/core/registry.py (select) | tests/test_core.py, benchmarks/scale.py | IN_REVIEW |
| UAO-P05-007 | تنفيذ إدارة التحديث والتراجع | registry.pin + إصدارات غير قابلة للتعديل | tests/test_core.py | IN_REVIEW |
| UAO-P06-001 | بناء مفسر الهدف | orchestrator.plan_goal (يفوض لوكيل تخطيط) | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P06-002 | بناء مولد الخطة والتبعيات | src/uao/core/plan.py | tests/test_core.py | IN_REVIEW |
| UAO-P06-003 | بناء المجدول ومدير الموارد | bulkheads + TokenBucket + fan-out workers | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P06-004 | بناء محرك التفويض للقدرات | orchestrator.delegate + select | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P06-005 | بناء محرك سير عمل دائم | orchestrator workflow engine + checkpoints | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P06-006 | تنفيذ إدارة التوازي والأقفال | actors.py (قفل لكل مثيل), resilience.Bulkhead | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P06-007 | تنفيذ idempotency وdeduplication | src/uao/core/idempotency.py | tests/test_core.py, test_orchestrator.py | IN_REVIEW |
| UAO-P06-008 | تنفيذ retry وtimeout وcircuit breaker | src/uao/core/resilience.py | tests/test_core.py, test_orchestrator.py | IN_REVIEW |
| UAO-P06-009 | تنفيذ الإلغاء والتعليق والموافقة والاستئناف | cancel/resume/approve | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P06-010 | تنفيذ بوابات التحقق من المخرجات | output_schema validation | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P07-001 | تنفيذ طبقات السياق وترتيب الأولويات | src/uao/core/context.py | tests/test_core.py | IN_REVIEW |
| UAO-P07-002 | تنفيذ عزل سياق المهام والمستأجرين | tenant bulkheads + tenant grants + tenants في البيان | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P07-003 | تنفيذ مخزن الذاكرة والحالة الدائمة | src/uao/core/store.py | tests/test_orchestrator.py | IN_REVIEW |
| UAO-P07-004 | تنفيذ سجل القرارات والأدلة | src/uao/core/events.py (hash chain) | tests/test_core.py | IN_REVIEW |

بقية البنود (P00، P01، P08–P13 عدا ما سبق) تحتاج قرارات تنظيمية أو بنية إنتاجية أو مراجعات أمنية خارج نطاق هذه الشيفرة وتبقى `NOT_STARTED`.
