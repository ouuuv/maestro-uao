# تشغيل Control Plane متعدد النسخ

**المبدأ:** سلطة منطقية واحدة؛ كل نسخة تملك مجموعة أقسام (partitions) بعقد إيجار (lease) ذي epoch متزايد. كل كتابة على حالة القسم تتحقق من الـ epoch داخل نفس المعاملة (fencing)، لذا لا يمكن لنسخة متوقفة أو معزولة أن تكتب بعد فقدان العقد (ADR-0007).

## التشغيل
```bash
pip install -e .[postgres]
export UAO_DB=postgresql://uao@db.internal:5432/uao      # مثال؛ لا SQLite في الوضع الموزع
python -m uao.distributed.controlplane --db "$UAO_DB" --member cp-a --port 8700 \
  --partitions 16 --partition-ttl 5 --tls-cert server.pem --tls-key server.key --client-ca ca.pem \
  --bootstrap-token-file /run/uao/admin.token     # مرة واحدة فقط على أول نسخة
python -m uao.distributed.controlplane --db "$UAO_DB" --member cp-b --port 8701 ...
```
- `GET /healthz` حيوية العملية، `GET /readyz` جاهزية (503 إذا تعذر الوصول لقاعدة الحالة)، `GET /v1/cluster` يعرض الأعضاء والأقسام والـ epochs.
- عدد الأقسام ثابت بعد الإنشاء؛ اختر 16–64.

## فقدان نسخة
لا إجراء يدوي: بعد `partition-ttl` تستولي النسخ الباقية على أقسامها بـ epoch أعلى (مقاس: ~3.2 ث مع TTL=2 ث في `test_split_brain`). تحقق من `/v1/cluster` أن كل الأقسام مملوكة.

## ما لا تفعله
- لا تشغّل نسختين بنفس `--member` على أقسام مختلفة يدوياً.
- لا تعدّل جدول `cp_partitions` يدوياً؛ إن لزم، أوقف كل النسخ أولاً.

## مهلات الجلسات في PostgreSQL
كل اتصال يضبط `idle_in_transaction_session_timeout` (افتراضياً 10 ث، `UAO_PG_IDLE_TX_TIMEOUT_MS`) و`statement_timeout` (30 ث، `UAO_PG_STATEMENT_TIMEOUT_MS`). نسخة متجمدة داخل معاملة تُقطع جلستها فتتحرر أقفالها ويستمر الاستيلاء على أقسامها؛ أي كتابة لاحقة منها تُرفض بالـ fencing. مُختبَر في `test_db.py::test_frozen_transaction_holder_is_aborted_and_locks_released`.

**SQLite:** كاتب واحد؛ نسخة متجمدة تمسك قفل الكتابة توقف كل النسخ. لذلك SQLite للتطوير ونسخة واحدة فقط، ويطبع الـ CP تحذيراً عند استخدامه.
