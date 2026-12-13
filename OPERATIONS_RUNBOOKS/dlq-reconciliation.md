# معالجة DLQ ومهام NEEDS_RECONCILIATION

## DLQ (أحداث webhooks)
- التسليم at-least-once موقّع (HMAC-SHA256 على `timestamp.body`)؛ على المستقبل إزالة التكرار بـ `X-UAO-Event-Id`.
- بعد 6 محاولات بفاصل أسّي يُنقل الحدث إلى DLQ: `GET /v1/dlq`.
- بعد إصلاح المستقبل: `POST /v1/dlq/{id}/replay` (مُدقَّق في سجل التدقيق).

## NEEDS_RECONCILIATION
تنشأ حين تنتهي عقدة مهمة غير idempotent دون تقرير؛ لا يُعرف إن حدث الأثر الخارجي. لا يُعاد التنفيذ تلقائياً أبداً.
1. تحقق من النظام الخارجي (هل حدث الأثر؟).
2. `POST /v1/tasks/{task_id}/reconcile` بـ `{"outcome":"succeeded","note":"...","output":{...}}` أو `"retry"` أو `"failed"`.
3. إن وصل تقرير متأخر من الـ worker الأصلي بنفس الـ epoch فإنه يحسم الحالة تلقائياً.
