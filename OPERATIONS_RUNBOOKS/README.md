# دفاتر التشغيل (Operations Runbooks)

إجراءات التشغيل الموثقة (UAO-X03-003، B-11). كل دفتر يُشير إلى الاختبار الذي يمارس الإجراء آلياً؛ "مُختبَر" تعني أن الإجراء نُفّذ آلياً على هذه الآلة (عمليات على مضيف واحد)، وليس تمريناً على بنية إنتاجية.

| الدفتر | الحالة | الاختبار الذي يمارسه |
|---|---|---|
| [تشغيل Control Plane متعدد النسخ](control-plane.md) | مُختبَر محلياً (عمليات منفصلة) | `tests/distributed/test_split_brain.py` |
| [إضافة/تصريف/إزالة Worker والترقية المتدرجة](workers.md) | مُختبَر محلياً | `tests/distributed/test_multiprocess.py` |
| [النسخ الاحتياطي والاستعادة (RPO/RTO)](backup-restore.md) | مُختبَر محلياً (SQLite/PostgreSQL) | `tests/distributed/test_backup_restore.py` |
| [معالجة DLQ ومهام NEEDS_RECONCILIATION](dlq-reconciliation.md) | مُختبَر محلياً | `tests/distributed/test_outbox.py`، `tests/distributed/test_runtime.py` |
| [انقطاع قاعدة الحالة](state-store-outage.md) | مُختبَر محلياً (PostgreSQL) | `tests/distributed/test_faults.py` |
| حوادث OT والإيقاف المحلي | مخطط (المرحلة 3) | — |

غير مُختبَر (UNTESTED_GATE): failover لقاعدة PostgreSQL عالية التوافر، PITR عبر أرشفة WAL، التشغيل على أجهزة/VMs متعددة، التشفير عند السكون.
