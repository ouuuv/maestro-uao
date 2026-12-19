# UAO-X09-006: مزود أسرار العقدة — أدلة الاختبار

- **ADR:** [ADR-0028](../../../ARCHITECTURE_DECISIONS/ADR-0028-node-secret-provider.md) — **المتطلب:** B-11-NODE-SECRETS — **الحالة: PARTIAL** حتى ينجح CI على رأس الـPR الجديد بعد إصلاحات المراجعة أدناه؛ لا يُدّعى VERIFIED بدليل على SHA قديم.
- **الأساس:** `main` عند `8d191e80b35002badacbca3d8756e1d5f7302672` + تغييرات هذا الـPR.
- **البيئة:** مضيف واحد (sandbox)، 2 vCPU، 7.8GB RAM، Linux 6.1، Python 3.14.8، مستخدم غير مميز `uao_ws2`. **مضيف واحد؛ العامل والمستوى التحكمي في نفس العملية (LocalCluster) للاختبارات الطرفية.**
- **إعادة الإنتاج:** `python -m pytest -v -p no:cacheprovider tests/security/test_node_secrets.py`

## النتائج

`pytest-node-secrets-py314-sqlite.txt`: 19 passed، 0 skipped. الحزم الكاملة محلياً مع التغيير: SQLite 238 passed / 5 skipped؛ PostgreSQL 321 passed.

بعد إصلاحات المراجعة (2026-12-19، Python 3.12.3، SQLite، مضيف واحد): `tests/security/test_node_secrets.py` ‏25 passed؛ المجموعة الكاملة `PYTHONPATH=$PWD/src pytest -q` ‏240 passed / 17 skipped (المتخطاة تتطلب PostgreSQL أساساً — `UAO_TEST_PG_DSN` غير مضبوط — فبوابة PostgreSQL غير مختبرة في هذا التشغيل المحلي).

بعد إصلاح مراجعة الوكيل (2026-12-19، نفس البيئة المحلية): `tests/security/test_node_secrets.py` ‏29 passed؛ المجموعة الكاملة 244 passed / 17 skipped؛ أدوات الحوكمة `roadmap check` و`traceability check` و`status_log check` كلها تعيد 0. الاختبارات الأربعة الجديدة فشلت قبل الإصلاح (طفرة)، وأُعيد إنتاج التسريب سلوكياً قبل الإصلاح: مع `http_proxy` مضبوط و`no_proxy` فارغ وصل الطلب إلى خادم وكيل محلي حاملاً `Authorization: Bearer` ولم يصل النقطة المضبوطة؛ بعد الإصلاح يصل النقطة مباشرة ولا يصل الوكيل. لم يُشغَّل CI على هذا الرأس بعد، فتبقى الحالة PARTIAL.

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
| إصلاح مراجعة: سر داخل `bytes`/`set`/`frozenset`/كائن اعتباطي لا يصل نصياً إلى `buffer.db`/نقطة الحفظ/`outbox`/أي جدول، والمسار الطبيعي للأنواع غير JSON ما زال يعمل | `test_scrub_covers_bytes_sets_and_arbitrary_objects`، `test_secret_in_bytes_set_or_object_never_reaches_buffer_checkpoint_or_outbox` |
| إصلاح مراجعة: ربط المفتاح بالمزود في المنح (`providers`)؛ مزود آخر أو مفتاح غير مربوط يُرفض `provider_denied` قبل أي طلب | `test_provider_binding_is_enforced_by_the_grant`، `test_model_chat_refuses_other_provider_plain_http_and_redirect` |
| إصلاح مراجعة: `https` للمفاتيح (`http` لـloopback فقط) ورفض كل redirect فلا تتسرب `Authorization` لأصل آخر | `test_key_endpoint_scheme_rules`، `test_model_chat_refuses_other_provider_plain_http_and_redirect` |
| إصلاح مراجعة: ملف سر غير UTF-8 يُرفض بسبب مستقر `unsafe_secret` دون كشف قيمة | `test_non_utf8_secret_file_is_refused_with_a_stable_reason` |
| إصلاح مراجعة (حاجب): وكيل بيئة `http_proxy`/`https_proxy` مع `no_proxy` فارغ لا يصله الطلب الحامل للمفتاح؛ يصل نقطة loopback المضبوطة مباشرة. الوكيل معطّل كلياً في مسار المفتاح لـ`https` أيضاً (قرار موثق في ADR-0028 §7) | `test_model_chat_key_never_goes_through_env_proxy` |
| إصلاح مراجعة (غير حاجب): تصادم مفاتيح بعد التطبيع في `scrub`/`redact` (`{"a":1, b"a":2}` و`1` مقابل `"1"`) يُميَّز بلاحقة `#2` ولا تُسقط قيمة | `test_scrub_and_redact_do_not_silently_drop_colliding_keys` |
| إصلاح مراجعة (غير حاجب): اتساق NaN/Infinity — `scrub` و`redact` يحوّلانها إلى `None`، و`db.dumps` صارم (`allow_nan=False`)، وثوابت `NaN`/`Infinity` في JSON الوارد تُرفض `400 invalid_json` | `test_nan_is_consistent_across_scrub_redact_and_db_dumps`، `test_non_finite_json_constants_are_rejected_at_the_http_boundary` |

## التحقق بالطفرات (محلياً)

| الطفرة | الاختبارات التي فشلت |
|---|---|
| إلغاء المسح قبل التخزين المؤقت | `test_end_to_end_grant_deny_and_no_leak` |
| إلغاء فحص المستأجر | 4 اختبارات (الوحدة، التدقيق، السياق، الطرفي) |
| إلغاء فحص صلاحيات ملف السر | `test_unsafe_secret_files_are_refused_and_rotation_takes_effect` |
| إلغاء فحص خصوصية السياسة/المجلد | `test_policy_and_directory_must_be_private`، `test_worker_refuses_to_start_with_unsafe_policy` |
| حالة ما قبل إصلاح الوكيل/التصادم/NaN (الاختبارات الجديدة على الشيفرة السابقة) | الاختبارات الأربعة الجديدة كلها فشلت؛ وإعادة إنتاج سلوكية أظهرت وصول `Bearer` إلى الوكيل المحلي |

## الحدود

- المسح حرفي: قيمة مشتقة (base64، مقطعة) يعيدها معالج خبيث لا تُلتقط؛ لا تُمنح أسرار لمعالجات غير موثوقة، والشيفرة غير الموثوقة تعمل في `sandbox.exec` بلا شبكة.
- لا Vault/KMS (BLK-04)؛ مصدران فقط: ملف خاص ومتغير بيئة مسمى.
- لا اختبار متعدد المضيفين (BLK-01).

## CI على SHA الـPR

- **تنبيه صدق الحالة:** تشغيلا CI أدناه على SHA قديم وليسا على رأس الـPR الحالي، وبعدهما تغيرت شيفرة المنتج نفسها بإصلاحات المراجعة (مسح الأنواع غير JSON، ربط المزود، https/redirect، UTF-8). لذلك B-11-NODE-SECRETS = PARTIAL وUAO-X09-006 = IN_PROGRESS حتى ينجح CI على الرأس الجديد؛ عندها فقط يُعاد تقييم VERIFIED. صُححت روابط المالك في هذا الملف وملفي JSON أدناه من `uooouy/maestro-uao` إلى `ouuuv/maestro-uao` (أرقام التشغيلات كما هي).
- الـSHA: `b0ebcab68ebafc9aba0a42f37192c18e2fac0944`. بعده عُدّلت أوضاع chmod في الاختبارات فقط لإزالة تنبيهات CodeQL `py/overly-permissive-file` (0o644→0o640، 0o755→0o750). المزود يرفض أي بت للمجموعة/الآخرين (`mode & 0o077`) فلا يضعف الاختبار؛ ويُعاد CI على الـhead الجديد قبل الدمج.
- [ci run 49250187657](https://github.com/ouuuv/maestro-uao/actions/runs/49250187657): integrity، test 3.11/3.12/3.13، distributed-postgres، supply-chain، clean-install، ui-e2e — كلها success (`ci-b0ebcab-pr-run.json`).
- [codeql run 49250187568](https://github.com/ouuuv/maestro-uao/actions/runs/49250187568): التحليل success (`ci-b0ebcab-codeql-run.json`)؛ التنبيهات الأربعة أعلاه عولجت.
- مستوى الضمان: منفذ + مختبر + CI على SHA؛ مضيف واحد؛ **ليس** staging ولا متعدد المضيفين ولا إنتاج.
