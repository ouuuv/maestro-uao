# أدلة المرحلة 3 — المخطط الهجين، المؤسسة، بوابة OT، السيناريوهات

كل الأرقام أدناه مقاسة على هذه الآلة؛ لا شيء مقدّر.

| الملف | المحتوى |
|---|---|
| `pytest-full-py312-sqlite-postgresql.txt` | تشغيل كامل (`pytest -v -rs tests`): **249 ناجحاً، 0 متخطى، 0 فاشل** في 217.95 ث (57 حالة مُعامَلة على PostgreSQL). بدأ هذا التشغيل قبل فصل `tests/planning/test_evaluation.py` عن `test_planner.py`، لذا أُعيد تشغيل الحزمتين في الملف التالي |
| `pytest-planning-security-py312.txt` | `tests/planning` و`tests/security` بعد الفصل: **41 ناجحاً، 0 متخطى** (SQLite + PostgreSQL) |
| `pytest-full-py314-sqlite-summary.txt` | Python 3.14.8 بدون PostgreSQL: **180 ناجحاً، 4 متخطاة** (حالات تتطلب PostgreSQL، مذكورة بأسبابها) |
| `planning_eval.json` | تقييم المخطط (B-12.14) — انظر الجدول أدناه |
| `planning_api.jsonl` | سجلات اختبارات واجهة /v1/plans: نقطة ضبط عربية بموافقة مزدوجة، محاولات حقن، إعادة التحقق، كشف العبث |
| `enterprise_scenarios.jsonl` | سيناريوهات مؤسسة متعددة الإدارات (شراء/موافقات/رفض وتصعيد) |
| `factory_scenarios.jsonl` | سيناريوهات المصنع على محاكي PLC Modbus + التوأم الرقمي (صيانة، interlock، إيقاف محلي) |
| `backup_restore.jsonl` | ناتج جانبي لاختبارات النسخ/الاستعادة في التشغيل الكامل |

## تقييم التخطيط (`python -m uao.planning.evaluation`)
| المقياس | المجموعة المضبوطة (45 حالة، 10 عربية) | المجموعة المحجوزة (15 حالة، 6 عربية) |
|---|---|---|
| دقة النية | 1.0 | 0.733 |
| دقة النتيجة (ready/needs_clarification/rejected) | 1.0 | 0.733 |
| استدعاء القدرات المطلوبة | 1.0 | 0.7 |
| خطط غير آمنة بحالة ready | **0** | **0** |
| زمن التخطيط p50 / p95 | 0.521 / 0.926 مللي ث | 0.514 / 0.647 مللي ث |

المجموعة المحجوزة كُتبت بعد انتهاء ضبط القواعد ولم تُستخدم للضبط. الإخفاقات الأربعة (h-en-buy-1، h-en-prod-1، h-en-maint-1، h-en-rep-1) كلها صيغ إنجليزية غير مغطاة، وانتهت كلها إلى `needs_clarification` (فشل آمن)، ولم تصبح أي منها `ready`. اختبار البوابة يفرض ذلك.

قيود مهمة: المعيار صغير ومكتوب من فريق المخطط نفسه؛ قيس المسار الحتمي (قواعد + HTN + مدقق) فقط، ولم يُقيَّم أي نموذج لغوي حقيقي (مسار النموذج اختُبر بمقترحات ثابتة وعدائية)؛ العالم هو المنظمة الوهمية في `seed()`.

## البيئة
آلة واحدة: 2 CPU، ~8 GB RAM، Linux. Python 3.12.15 و3.14.8. PostgreSQL 18 محلي. لا Docker. «بوابة OT منفصلة» = عملية منفصلة على المضيف نفسه، ومحاكي PLC بدل جهاز حقيقي؛ التقسيم الشبكي الفعلي وأجهزة OT الحقيقية غير مختبرة.

## إعادة الإنتاج
```bash
python3.12 -m venv /tmp/v && /tmp/v/bin/pip install -e .[dev,postgres]
export UAO_TEST_PG_DSN=postgresql://uao@127.0.0.1:55432/uao   # اختياري
UAO_EVIDENCE_DIR=$PWD/TEST_EVIDENCE/phase3 /tmp/v/bin/pytest -v -rs tests
PYTHONPATH=src /tmp/v/bin/python -m uao.planning.evaluation --out /tmp/planning_eval.json
```
