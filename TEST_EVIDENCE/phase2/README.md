# أدلة المرحلة 2 — التشغيل الموزع الأساسي

| الملف | المحتوى |
|---|---|
| `pytest-full-py312-sqlite-postgresql.txt` | تشغيل كامل لكل الاختبارات (`pytest -v -rs tests`): **168 ناجحاً، 0 متخطى، 0 فاشل**، في 139.7 ث. الاختبارات الموزعة مُعامَلة على SQLite وPostgreSQL |
| `pytest-full-py314-sqlite-summary.txt` | Python 3.14 بدون PostgreSQL: 131 ناجحاً، 4 متخطاة (حالات تتطلب PostgreSQL، مذكورة بأسبابها) — يتحقق من TLS الصارم (VERIFY_X509_STRICT) |
| `backup_restore.jsonl` | قياسات النسخ/الاستعادة الفعلية: مدة النسخ، مدة الاستعادة، RTO حتى أول workflow جديد ناجح، نافذة RPO وعدد الـ workflows المفقودة بعد النسخة |

## البيئة
- آلة واحدة: 2 CPU، ~8 GB RAM، Linux. Python 3.12.15. PostgreSQL 18.7 محلي (`UAO_TEST_PG_DSN`).
- bubblewrap متاح (اختبارات العزل نُفذت ولم تُتخطَّ)، openssl لاختبارات mTLS.
- لا Docker، لا أجهزة/VMs متعددة: "متعدد العقد" = عمليات منفصلة على مضيف واحد.

## إعادة الإنتاج
```bash
python3.12 -m venv /tmp/v && /tmp/v/bin/pip install -e .[dev,postgres]
# اختياري: PostgreSQL محلي
export UAO_TEST_PG_DSN=postgresql://uao@127.0.0.1:55432/uao
UAO_EVIDENCE_DIR=$PWD/TEST_EVIDENCE/phase2 /tmp/v/bin/pytest -v -rs tests
```
بدون `UAO_TEST_PG_DSN` تُتخطى حالات PostgreSQL صراحة (تظهر في `-rs`).

## ملاحظات صدق
- أرقام RPO/RTO لحجم صغير (~340 صفاً) على آلة واحدة؛ لا تُعمَّم.
- اختبار split-brain يستخدم SIGSTOP على عملية CP المالكة (تجميد حقيقي)، لا تقسيم شبكة بين أجهزة.
- لا ادعاء exactly-once: التسليم at-least-once مع إزالة تكرار بمفاتيح idempotency وepochs.
