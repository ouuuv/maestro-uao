# دليل: سياسة DONE بمراجعة مستقلة (ADR-0030)

البيئة: Python 3.14.8، venv مع `pytest 9.2.0` و`PyYAML 6.0.4`، SQLite، مضيف واحد.

## الأوامر والنتائج

```
python tools/status_log.py check
status_log: 70 entries, 62 work ids BLOCKED=1 IN_PROGRESS=27 IN_REVIEW=34; 0 derivable updates pending
rc=0

python tools/roadmap.py check
baseline: 119 items, 14 phases, sha256 ok=True
active: 162 items (43 additions), cycles=0
rc=0

python -m pytest tests/test_status_log.py tests/test_governance.py -q
18 passed
```

## ما يثبته كل اختبار

- `test_done_rejects_missing_review`: `DONE` بلا `independent_review` يفشل.
- `test_done_rejects_malformed_review`: سجل بلا صيغة `key=value` يفشل.
- `test_done_rejects_non_independent_review`: مراجع يساوي المنفذ يفشل.
- `test_done_rejects_unknown_commit`: commit بصيغة صحيحة لكنه غير موجود في المستودع يفشل.
- `test_done_rejects_unacceptable_result`: `result` غير `APPROVED` يفشل.
- `test_done_rejects_invalid_review_date`: تاريخ بلا منطقة زمنية أو بصيغة خاطئة يفشل.
- `test_done_rejects_review_before_the_commit`: مراجعة بتاريخ يسبق الـcommit المراجَع تفشل.
- `test_done_rejects_missing_review_evidence_path`: `DONE` بمسار دليل مفقود يفشل.
- `test_done_rejects_legacy_human_approver_only`: `acceptance_approver` وحده لا يغني عن سجل المراجعة.
- `test_done_with_valid_independent_review_is_accepted`: سجل صالح بلا معتمد بشري يمر.
- `test_derivation_never_emits_done`: الاشتقاق من المصفوفة لا ينتج `DONE` أبداً.
- `test_roadmap_build_gate_uses_same_review_rules`: بوابة `roadmap.py build` تستخدم نفس المدقق.
- `test_status_log_is_not_empty_and_done_requires_independent_review`: السجل الحقيقي (70 إدخالاً) يظل متسقاً.

## حدود

- الفحص بنيوي: يرفض الحالات الواضحة (نقص المفاتيح، مراجع = منفذ، commit غير موجود، نتيجة غير مقبولة، تاريخ خاطئ) ولا يثبت أن المراجعة جوهرية. مرجع `https` لا يُجلب ولا يُتحقق من محتواه.
- لم تُشغَّل مجموعة الاختبارات الكاملة ولا وظائف CI هنا؛ الدليل يخص أدوات الحوكمة فقط.
- التغيير لا يغلق أي عنصر `IN_REVIEW`؛ الإغلاق يحتاج مراجعة فردية لكل عنصر.
