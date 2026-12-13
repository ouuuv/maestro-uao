# انقطاع قاعدة الحالة

- السلوك: fail-closed. تُرجع الـ API رمز 503 `state_store_unavailable`، و`/readyz` يصبح 503، ولا يُمنح أي عقد مهمة. الـ workers تحتفظ بالنتائج في مخزنها المحلي وتعيد إرسالها.
- عند عودة القاعدة: يُستأنف التشغيل دون تدخل؛ النتائج المخزنة تُسلّم مرة واحدة منطقياً (تُزال التكرارات بمفتاح idempotency + epoch).
- مُمارَس في `test_faults.py::test_state_store_outage_fail_closed_then_recovers` (إيقاف PostgreSQL فعلياً ثم تشغيله).
- إن طال الانقطاع أكثر من مهلة العقود: تُعاد جدولة المهام idempotent، وتنتقل غيرها إلى `NEEDS_RECONCILIATION`.
