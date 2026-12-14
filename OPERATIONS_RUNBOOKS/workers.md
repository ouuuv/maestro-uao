# إضافة/تصريف/إزالة Worker والترقية المتدرجة

## إضافة
1. أنشئ رمز تسجيل لمرة واحدة يحدد tenant/pool/labels/trust (هذه فقط تُعتمد للتوجيه؛ ما يعلنه الـ worker عن نفسه يُخزن تحت `reported` ولا يُستخدم للتوجيه):
```bash
curl -s -H "Authorization: Bearer $ADMIN" -X POST https://cp:8700/v1/admin/enrollment-tokens \
  -d '{"tenant_id":"acme","pool":"edge","labels":{"site":"riyadh-1"},"trust":"standard","max_uses":1}'
```
2. شغّل الـ worker (يحفظ هويته في `state-dir/identity.json` ومخزن store-and-forward في `buffer.db`):
```bash
python -m uao.distributed.worker --cp https://cp-a:8700,https://cp-b:8701 --state-dir /var/lib/uao-worker \
  --enroll-token-file /run/uao/enroll.token --capabilities echo,sandbox.exec --ca ca.pem --cert w.pem --key w.key
```

## تصريف وإزالة
- `POST /v1/admin/nodes/{node_id}/drain` أو إشارة `SIGTERM` للعملية: يتوقف عن أخذ مهام جديدة، يُكمل الجارية، يُفرغ المخزن، ثم يلغي التسجيل.
- `kill -9` آمن من حيث الصحة: تنتهي عقود مهامه وتُعاد جدولتها؛ المهام غير idempotent تنتقل إلى `NEEDS_RECONCILIATION` بدلاً من إعادة التنفيذ.

## الترقية المتدرجة
1. شغّل workers بالإصدار الجديد.
2. صرّف القديمة واحداً تلو الآخر.
3. ارفع `--min-worker-version` على الـ CP لرفض الإصدارات القديمة (HTTP 426).
مُمارَس في `test_multiprocess.py::test_rolling_upgrade_with_drain`.
