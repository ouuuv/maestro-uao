# دفتر تشغيل: بوابة OT والإيقاف المحلي وتدوير المفاتيح

المرجع: ADR-0010، ADR-0017. الحالة: **مُختبَر محلياً على محاكي PLC فقط** (`tests/ot/test_ot_safety.py`). لا يوجد اختبار على أجهزة حقيقية؛ لا تستخدم هذا الدفتر على خط إنتاج قبل مراجعة موقع يعتمدها مسؤول السلامة.

> هذا النظام ليس نظام سلامة (SIS/Safety PLC). الإيقاف المحلي هنا إجراء تشغيلي إضافي ولا يغني عن e-stop المادي ودوائر السلامة في المعدة.

## 1. التشغيل
ملف إعداد البوابة (بلا أسرار — مراجع فقط):
```json
{
  "site": "riyadh-1", "gateway_id": "gw-riyadh-1", "writes_enabled": false,
  "state_dir": "/var/lib/uao-ot",
  "grant_key_refs": ["file:/etc/uao-ot/grant.key"],
  "local_api": {"host": "127.0.0.1", "port": 8710, "operator_key_ref": "file:/etc/uao-ot/operator.key"},
  "devices": {"line1": {"host": "10.20.0.5", "port": 502, "password_ref": "file:/etc/uao-ot/plc.pw"}},
  "control_plane": {"urls": ["https://cp.example.internal:8443"],
                    "enrollment_token_ref": "file:/etc/uao-ot/enroll.token", "ca": "/etc/uao-ot/ca.pem"}
}
```
```bash
python -m uao.ot.gateway --config /etc/uao-ot/gateway.json --ready-file /run/uao-ot.ready
```
- رمز التسجيل يُنشأ من مدير المستأجر بـ `trust=ot` و`labels={"site": "riyadh-1"}` و`pool=ot`.
- للتجربة بلا أجهزة: `python -m uao.ot.plc_sim --port 5020 --password-file plc.pw`.

## 2. تمكين الكتابة (من وضع القراءة فقط)
1. مراجعة allowlist لكل وسم (`write: {min, max, max_step}`) مع مهندس العمليات ومسؤول السلامة؛ الوسوم غير المدرجة تبقى غير قابلة للكتابة.
2. التأكد من أن Control Plane يعمل بـ `--ot-grant-key-file` (وإلا تُرفض كتابات OT بـ 409 `ot_writes_disabled`) وأن المفتاح نفسه في `grant_key_refs` على البوابة.
3. تعيين `"writes_enabled": true` **في ملف البوابة المحلي** وإعادة تشغيلها. لا يوجد API بعيد لتغيير هذا الإعداد.
4. اختبار قبول: كتابة صغيرة ضمن allowlist بموافقة `facility_owner` و`safety_officer` (شخصان مختلفان)، ومراجعة `ot_journal.jsonl`.

## 3. الإيقاف المحلي (يعمل حتى مع توقف Control Plane)
```bash
curl -s -X POST http://127.0.0.1:8710/local/stop -H "x-operator-key: $(cat /etc/uao-ot/operator.key)" \
     -d '{"reason": "abnormal noise", "operator": "shift-lead-1"}'
curl -s http://127.0.0.1:8710/local/status
```
- يضبط e-stop على كل الأجهزة ويكتب latch في `state_dir/local_stop.json`؛ كل الكتابات اللاحقة تُرفض بـ `local_stop_active`.
- الـ latch يبقى بعد إعادة التشغيل. Control Plane لا يملك مساراً لإعادة الضبط.
- إعادة الضبط محلياً فقط بعد فحص ميداني:
```bash
curl -s -X POST http://127.0.0.1:8710/local/reset -H "x-operator-key: $(cat /etc/uao-ot/operator.key)" \
     -d '{"operator": "shift-lead-1"}'
```

## 4. تدوير مفتاح المنح
1. أنشئ مفتاحاً جديداً (`openssl rand -hex 32 > grant.key.new`).
2. أضفه **أولاً** إلى `grant_key_refs` في البوابة (القائمة تقبل عدة مفاتيح) وأعد تشغيلها.
3. بدّل `--ot-grant-key-file` على كل نسخ Control Plane إلى المفتاح الجديد وأعد تشغيلها تدريجياً.
4. بعد انقضاء صلاحية المنح القديمة (120 ث) احذف المرجع القديم من البوابة.

## 5. الحوادث
| العَرَض | الإجراء |
|---|---|
| كتابة مرفوضة `interlock:*` أو `twin:*` | لا تتجاوزها. افحص المعدة؛ السبب في سجل البوابة ومخرجات المهمة. |
| `grant:*` (توقيع/انتهاء/إعادة تشغيل) | تحقق من تطابق المفاتيح والساعات؛ المنحة المستخدمة لا تُقبل مرة ثانية بالتصميم. |
| انقطاع Control Plane | البوابة تبقى قادرة على الإيقاف المحلي؛ لا كتابات جديدة لأنها تحتاج منحاً جديدة. |
| شك في تسرب سر جهاز | دوّر كلمة مرور الجهاز ومرجعها؛ السجلات منقحة (`SecretScrubber`) لكن راجع نسخ السجلات الخارجية. |
| التحقق من سلامة السجل | `OTGateway.verify_journal()` يتحقق من سلسلة hash في `ot_journal.jsonl`. |
