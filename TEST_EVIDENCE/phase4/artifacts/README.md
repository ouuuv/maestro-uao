# UAO-X04-001: API الـartifacts — أدلة الاختبار

- **ADR:** [ADR-0029](../../../ARCHITECTURE_DECISIONS/ADR-0029-artifact-store.md) — **المتطلبات:** B-6D-ARTIFACTS (جديد، PARTIAL)، B-6D-DATA (يبقى PARTIAL)
- **الأساس:** `main` عند `8d191e80b35002badacbca3d8756e1d5f7302672` + تغييرات هذا الـPR.
- **البيئة:** مضيف واحد (sandbox)، 2 vCPU، 7.8GB RAM، Linux 6.1، Python 3.14.8، PostgreSQL 16.2 محلي على 127.0.0.1:55432 (يُوقف بعد التشغيل)، مستخدم غير مميز `uao_ws2`. **مضيف واحد؛ المستوى التحكمي والعمال خيوط في نفس العملية (LocalCluster).**
- **إعادة الإنتاج:**
  - `python -m pytest -v -p no:cacheprovider tests/distributed/test_artifacts.py` (SQLite)
  - `UAO_TEST_PG_DSN=postgresql://... python -m pytest -v -p no:cacheprovider tests/distributed/test_artifacts.py` (SQLite + PostgreSQL)
  - `python TEST_EVIDENCE/phase4/artifacts/mutation_check.py` من جذر المستودع (يعيد الملف الأصلي في `finally`)

## النتائج

| الملف | النتيجة |
|---|---|
| `pytest-artifacts-py314-sqlite.txt` | 10 passed، 0 skipped |
| `pytest-artifacts-py314-sqlite-postgresql.txt` | 19 passed (9 × قاعدتين + اختبار وحدة المخزن) |

الحزم الكاملة محلياً مع التغيير: SQLite 234 passed / 8 skipped؛ PostgreSQL (`tests/distributed` + `tests/security`) 170 passed.

| المسار | الاختبار |
|---|---|
| رفع/قائمة/بيانات وصفية/تنزيل؛ مصدر؛ تدقيق `artifact.create`؛ أوضاع 0700/0600؛ إزالة تكرار | `test_upload_list_get_download_roundtrip_with_provenance_and_audit` |
| التنزيل كمرفق فقط: octet-stream، attachment، CSP sandbox، nosniff | `test_download_is_attachment_only_with_sandbox_csp` |
| رفض سلبي: viewer/approver لا يرفعان، approver لا يقرأ، عبر المستأجرين 404، tenant_id آخر 403، بلا مصادقة 401، رمز العقدة على واجهات المستخدم 403، workflow_id لمستأجر آخر 404 | `test_authorization_negative_paths` |
| أسماء خبيثة (`..`، `/`، `"`)، حقن ترويسة في نوع الوسائط، SHA مصرح مخالف 422 | `test_input_validation_and_declared_digest` |
| حد الحجم 413، حصة المستأجر 429، الحصة لكل مستأجر | `test_size_limit_and_tenant_quota` |
| بلا مخزن مضبوط: 503 (fail-closed) | `test_store_not_configured_fails_closed` |
| فساد الكتلة: 500 + تدقيق `artifact.integrity_failed`؛ كتلة مفقودة 409 (مسار الفشل/التعافي) | `test_integrity_failure_on_read_is_detected_and_audited` |
| رفع العقدة مسيّج: epoch خاطئ ±1، عقدة دخيلة، بعد الإكمال → 409؛ المستخدم على مسار العقدة 403؛ لا بيانات وصفية للمرفوض | `test_node_upload_is_fenced_by_current_lease` |
| طرفي: عامل حقيقي ينفذ `artifact.write` ويرفع عبر `put_artifact` | `test_worker_handler_uploads_artifact_end_to_end` |
| وحدة المخزن: ذري بلا ملفات مؤقتة متبقية، عزل مسارات المستأجرين، رفض مسار تجاوز | `test_store_unit_atomic_write_and_digest` |

## التحقق بالطفرات (محلياً، SQLite)

| الطفرة | النتيجة |
|---|---|
| إلغاء فحص المستأجر عند القراءة | قُتلت (`test_authorization_negative_paths`) |
| إلغاء التحقق من SHA عند القراءة | قُتلت (`test_integrity_failure_...`) |
| حذف CSP sandbox | قُتلت (`test_download_is_attachment_only_...`) |
| attachment → inline | قُتلت |
| إلغاء الحصة | قُتلت (`test_size_limit_and_tenant_quota`) |
| إلغاء سياج الإيجار (الفحصين) | قُتلت (`test_node_upload_is_fenced_...`) |
| إلغاء التحقق من الاسم | قُتلت (`test_input_validation_...`) |
| إلغاء فحص SHA المصرح | قُتلت |
| السماح للعقدة بمسار المستخدم (حذف فحص `kind`) | **نجت**: طفرة مكافئة — العقدة ما زالت تُرفض 403 لأن صلاحيات العقدة لا تتضمن `artifact.write`؛ الفحص طبقة دفاع مكررة |

## الحدود

- المخزن محلي لمضيف واحد؛ لا اختبار متعدد المضيفين (BLK-01) ولا مخزن كائنات.
- النسخ الاحتياطي/الاستعادة يغطي البيانات الوصفية فقط؛ الكتل غير مشمولة بعد.
- لا تشفير عند السكون (BLK-04)، لا فحص محتوى، لا احتفاظ/جامع مهملات للكتل اليتيمة.
- مستوى الضمان الحالي: منفذ + مختبر محلياً؛ CI على SHA الـPR يُضاف قبل VERIFIED.
