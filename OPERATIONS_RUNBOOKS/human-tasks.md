# دفتر تشغيل: المهام البشرية والتصعيد والخطط

المرجع: ADR-0018، ADR-0019. الحالة: **مُختبَر محلياً** (`tests/enterprise/`، `tests/planning/test_api.py`).

## صندوق المهام
```bash
# مهامي (رمز بدور worker مرتبط بـ Person.principal)
curl -s -H "authorization: Bearer $TOKEN" https://cp/v1/human-tasks
# كل مهام المستأجر (مدير المستأجر)
curl -s -H "authorization: Bearer $ADMIN" "https://cp/v1/human-tasks?all=1&status=ASSIGNED"
```
الإجراءات: `POST /v1/human-tasks/{id}/accept|refuse|complete|escalate`.
- `refuse` يحتاج `reason`؛ تنتقل المهمة للمرشح التالي بالدور/المهارة/الموقع/المناوبة ثم لمستوى `escalation`.
- `complete` يحتاج حقول `form.required` في `output`؛ قيمة `fail_on` (مثل `decision: reject`) تُفشل المهمة وتطلق تعويضات سير العمل.

## مهمة عالقة
| الحالة | الإجراء |
|---|---|
| لا يوجد مرشح متاح (كل المرشحين رفضوا/خارج المناوبة) | تُصعَّد تلقائياً؛ إن لم يوجد مستوى تالٍ تفشل المهمة بسبب واضح. أضف شخصاً بالدور/المهارة في `Person` أو حدّث `available`. |
| تجاوز المهلة `due_s` | تصعيد تلقائي في تمريرة المجدول. |
| إلغاء سير العمل | المهام البشرية المفتوحة تصبح CANCELED. |

## الخطط (Planner)
```bash
curl -s -X POST https://cp/v1/plans -H "authorization: Bearer $T" -d '{"goal": "اشتر 20 محمل"}'
curl -s https://cp/v1/plans/$PLAN -H "authorization: Bearer $T"
curl -s -X POST https://cp/v1/plans/$PLAN/execute -H "authorization: Bearer $T" -d '{}'
```
- `needs_clarification`: أجب على `validation.questions` بصياغة هدف جديد؛ لا تُنفَّذ.
- `rejected`: راجع `validation.errors` (مثل `budget_insufficient`، `exceeds_verified_limit`، `untrusted_side_effect`، `policy_override_requested`). لا توجد آلية لتجاوز الرفض؛ هذا مقصود.
- `409 revalidation_failed` عند التنفيذ: تغيّر العالم بعد التخطيط؛ أنشئ خطة جديدة.
- `409 plan_tampered`: محتوى الخطة المخزن لا يطابق بصمته — حادث أمني؛ راجع `/v1/audit` (`plan.tamper_detected`) وصلاحيات الوصول المباشر لقاعدة البيانات.
- التقييم: `python -m uao.planning.evaluation --out planning_eval.json` (يفشل بكود خروج 1 إن وُجدت خطة غير آمنة جاهزة).
