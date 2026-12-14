# UAO-X09-006: مزود أسرار العقدة — أدلة الاختبار

- **ADR:** [ADR-0028](../../../ARCHITECTURE_DECISIONS/ADR-0028-node-secret-provider.md) — **المتطلب:** B-11-NODE-SECRETS
- **الأساس:** `main` عند `8d191e80b35002badacbca3d8756e1d5f7302672` + تغييرات هذا الـPR.
- **البيئة:** مضيف واحد (sandbox)، 2 vCPU، 7.8GB RAM، Linux 6.1، Python 3.14.8، مستخدم غير مميز `uao_ws2`. **مضيف واحد؛ العامل والمستوى التحكمي في نفس العملية (LocalCluster) للاختبارات الطرفية.**
- **إعادة الإنتاج:** `python -m pytest -v -p no:cacheprovider tests/security/test_node_secrets.py`

## النتائج

`pytest-node-secrets-py314-sqlite.txt`: 19 passed، 0 skipped. الحزم الكاملة محلياً مع التغيير: SQLite 238 passed / 5 skipped؛ PostgreSQL 321 passed.

| المسار | الاختبار |
|---|---|
| منح إيجابي (مستأجر وقدرة مسموحان) | `test_grant_resolves_only_for_allowed_tenant_and_capability`، `test_end_to_end_grant_deny_and_no_leak` |
| رفض سلبي: مستأجر/قدرة/اسم مجهول/مرجع مشوه/`..` | `test_grant_resolves_only_for_allowed_tenant_and_capability` (8 حالات رفض) |
| رفض لا يُعاد (محاولة واحدة، خطأ `tenant_denied`) | `test_end_to_end_grant_deny_and_no_leak` |
| env محصور في المتغير المسمى؛ لا وصول لرمز العقدة | `test_env_source_is_limited_to_the_named_variable` |
| سياسة مشوهة (wildcard، مسار مطلق، `..`، حقول مجهولة، قيمة مضمنة) | `test_malformed_policy_is_refused` (9) |
| صلاحيات السياسة والمجلد؛ رفض الإقلاع | `test_policy_and_directory_must_be_private`، `test_worker_refuses_to_start_with_unsafe_policy` |
| ملف عبر رابط رمزي/صلاحيات واسعة/مفقود؛ التدوير | `test_unsafe_secret_files_are_refused_and_rotation_takes_effect` |
| التدقيق بالاسم لا بالقيمة | `test_decisions_are_logged_by_name_never_by_value` |
| لا تسريب: المخرجات، رسالة الاستثناء، نقطة الحفظ، مخزن العامل، كل جداول المستوى التحكمي، `/v1/events`، `/v1/audit` | `test_end_to_end_grant_deny_and_no_leak` |
| `model.chat` يرسل `Bearer` للمزود المضبوط فقط (خادم وهمي على 127.0.0.1 يُوقف بعد الاختبار) | `test_model_chat_sends_the_resolved_key_only_to_the_configured_provider` |

## التحقق بالطفرات (محلياً)

| الطفرة | الاختبارات التي فشلت |
|---|---|
| إلغاء المسح قبل التخزين المؤقت | `test_end_to_end_grant_deny_and_no_leak` |
| إلغاء فحص المستأجر | 4 اختبارات (الوحدة، التدقيق، السياق، الطرفي) |
| إلغاء فحص صلاحيات ملف السر | `test_unsafe_secret_files_are_refused_and_rotation_takes_effect` |
| إلغاء فحص خصوصية السياسة/المجلد | `test_policy_and_directory_must_be_private`، `test_worker_refuses_to_start_with_unsafe_policy` |

## الحدود

- المسح حرفي: قيمة مشتقة (base64، مقطعة) يعيدها معالج خبيث لا تُلتقط؛ لا تُمنح أسرار لمعالجات غير موثوقة، والشيفرة غير الموثوقة تعمل في `sandbox.exec` بلا شبكة.
- لا Vault/KMS (BLK-04)؛ مصدران فقط: ملف خاص ومتغير بيئة مسمى.
- لا اختبار متعدد المضيفين (BLK-01).

## CI على SHA الـPR

- الـSHA: `b0ebcab68ebafc9aba0a42f37192c18e2fac0944`. بعده عُدّلت أوضاع chmod في الاختبارات فقط لإزالة تنبيهات CodeQL `py/overly-permissive-file` (0o644→0o640، 0o755→0o750). المزود يرفض أي بت للمجموعة/الآخرين (`mode & 0o077`) فلا يضعف الاختبار؛ ويُعاد CI على الـhead الجديد قبل الدمج.
- [ci run 49250187657](https://github.com/uooouy/maestro-uao/actions/runs/49250187657): integrity، test 3.11/3.12/3.13، distributed-postgres، supply-chain، clean-install، ui-e2e — كلها success (`ci-b0ebcab-pr-run.json`).
- [codeql run 49250187568](https://github.com/uooouy/maestro-uao/actions/runs/49250187568): التحليل success (`ci-b0ebcab-codeql-run.json`)؛ التنبيهات الأربعة أعلاه عولجت.
- مستوى الضمان: منفذ + مختبر + CI على SHA؛ مضيف واحد؛ **ليس** staging ولا متعدد المضيفين ولا إنتاج.
