# حالة التنفيذ — Maestro UAO

آخر تحديث: المرحلة 2 (التشغيل الموزع الأساسي). الأرقام أدناه مقاسة فعلاً؛ راجع `TEST_EVIDENCE/`.

## المرحلة 1 — خط الأساس والحوكمة (مدمجة: PR #1)
- الحزمة الأصلية بالبايتات نفسها في `spec/baseline/` مع فحص SHA-256 آلي.
- تقرير خط الأساس `docs/baseline/BASELINE_REPORT_v0.1.0.md`، فحص ROADMAP (119 عنصراً، 3 دورات مصححة دون تعديل الأصل، النسخة النشطة 158 عنصراً بلا دورات).
- مصفوفة التتبع مع فحص آلي في CI، ملفات الحوكمة، CodeQL، Dependabot، Actions مثبتة على SHA، حماية main بفحوص مطلوبة.

## المرحلة 2 — التشغيل الموزع الأساسي (`src/uao/distributed/`)
| المكوّن | ما تحقق منه بالاختبار |
|---|---|
| Control Plane متعدد النسخ | أقسام بعقود + fencing epochs؛ تجميد المالك بـ SIGSTOP ← استيلاء خلال ~3.2 ث، رفض كتابات المالك القديم، بلا epochs مكررة (`test_split_brain.py`) |
| Workers | تسجيل برمز لمرة واحدة، heartbeat، pools/labels/trust/site، drain، ترقية متدرجة، `kill -9` وإعادة توجيه بلا آثار مكررة (`test_multiprocess.py`) |
| تقسيم الشبكة | store-and-forward قصير يُسلَّم؛ طويل ← انتهاء العقد وإعادة التوجيه ورفض التقرير المتأخر (`test_partition.py`) |
| الحالة الدائمة | PostgreSQL (وSQLite للتطوير)، migrations مُرقّمة، سجل تدقيق بسلسلة hash للإلحاق فقط |
| الأعطال | إيقاف PostgreSQL فعلياً ← fail-closed 503 ثم تعافٍ؛ تعطل مزود النموذج ← fallback (`test_faults.py`) |
| Outbox/Inbox/DLQ | webhooks موقعة at-least-once، إزالة تكرار، DLQ وإعادة تشغيل، حماية SSRF (`test_outbox.py`) |
| النسخ والاستعادة | نسخة منطقية متسقة + استعادة فعلية (حتى بين SQLite وPostgreSQL)، RPO/RTO مقاسة، تحقق من سلسلة التدقيق، CLI (`test_backup_restore.py`) |
| الأمن | عزل المستأجرين، منع تصعيد الصلاحيات، رموز العقد لا تصل لواجهات الإدارة، رفض الأسرار المضمنة، تنقيح المخرجات، mTLS، عزل bwrap بلا شبكة وبحدود موارد (`tests/security/`) |
| الحدود | ميزانية تكلفة يومية ذرية، حد تزامن لكل capability، backpressure (`test_limits.py`) |
| المعرفة | فصل عن حالة سير العمل، مصدر وثقة وprovenance، كشف التعارض (`test_knowledge.py`) |
| الرصد | W3C traceparent حتى spans الـ workers، OTLP/JSON، Prometheus (`test_tracing.py`) |

ثغرات حقيقية كشفتها الاختبارات وأُصلحت في هذه المرحلة: تخزين أسرار المهام، تصعيد وسوم العقد، عدم تطبيق حدود الذاكرة مع bwrap (ADR-0016)، و«تحديث مفقود» (lost update) حيث كان heartbeat متزامن يعيد حالة عقدة قيد التصريف إلى ACTIVE على PostgreSQL (كشفه CI).

النتيجة: 168 اختباراً ناجحاً محلياً (Python 3.12، SQLite + PostgreSQL 18)، و0 متخطى. مصفوفة التتبع: VERIFIED 41، PARTIAL 18، PLANNED 24، UNTESTED_GATE 6.

## ما لم يُنجز بعد
- المرحلة 3: المخطط الهجين وتقييمه، نموذج المؤسسة والمهام البشرية، بوابة OT والتوأم الرقمي، سيناريوهات المؤسسة والمصنع.
- المرحلة 4: واجهة الإدارة، أوامر CLI الموحدة، قياس الحمل p50/p95/p99، سلسلة التوريد (SBOM/pip-audit)، وثائق التثبيت.
- مزود أسرار على العقدة (المراجع `*_ref` تصل كما هي)، API لتخزين artifacts، اختبارات prompt injection.

## بوابات غير مختبرة (UNTESTED_GATE)
PostgreSQL عالي التوافر/failover، PITR، أجهزة/VMs متعددة، أجهزة OT حقيقية، التشفير عند السكون، SLO 99.9%، Production-Ready. لا يُدّعى أن النظام جاهز للإنتاج.

## سياسة الحالة
لا يُعلَّم أي عنصر DONE في `spec/roadmap/status_log.csv` دون `acceptance_approver` بشري.
