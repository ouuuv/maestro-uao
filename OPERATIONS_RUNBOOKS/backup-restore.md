# النسخ الاحتياطي والاستعادة (RPO/RTO)

نسخة منطقية متسقة (REPEATABLE READ على PostgreSQL) لكل الجداول بصيغة JSONL.gz مع `manifest.json` (إصدار المخطط، عدد الصفوف، SHA-256 لكل جدول).

```bash
python -m uao.distributed.backup create  --dsn "$UAO_DB" --dir /backups/uao-$(date +%F-%H%M)
python -m uao.distributed.backup verify  --dir /backups/uao-2026-12-13-0300
# الاستعادة: إلى قاعدة فارغة فقط (يرفض غير ذلك)، ثم شغّل الـ CP عليها
python -m uao.distributed.backup restore --dsn postgresql://uao@new-db/uao --dir /backups/uao-2026-12-13-0300
```

بعد الاستعادة تلقائياً:
- تُبطل عقود الأقسام القديمة وتُرفع الـ epochs (+1000) فلا تكتب أي نسخة CP قديمة.
- المهام التي كانت `RUNNING`: تُعاد إلى `READY` إن كانت idempotent، وإلا `NEEDS_RECONCILIATION`.
- يُتحقق من سلسلة hash لسجل التدقيق؛ تفشل الاستعادة إن انكسرت.

## القياسات (محلية، آلة واحدة، ~340 صفاً)
راجع `TEST_EVIDENCE/phase2/backup_restore.jsonl`. RPO = الفاصل منذ آخر نسخة (كل ما كُتب بعدها يُفقد، وقد قيس فعلاً بفقدان 5 workflows لاحقة)، وRTO المقاس من بدء الاستعادة حتى نجاح أول workflow جديد أقل من ثانية على هذا الحجم. **لا يُعمَّم** على أحجام إنتاجية.

## غير مُختبَر
PITR عبر أرشفة WAL (`pg_basebackup` + `archive_command`) يعطي RPO أقل بكثير وهو الموصى به للإنتاج؛ لم يُختبر هنا.
