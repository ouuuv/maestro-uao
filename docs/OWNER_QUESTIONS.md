# أسئلة المالك — UAO

## كيف تُقرأ هذه الوثيقة
- هذه أسئلة للمالك. لا تُجب عنها.
- كل سؤال له مصدر في التدقيق.
- المنفّذ يقدّم مسودة قرار إن أمكن. المالك يعتمد أو يرفض.

## الأسئلة

### 1. ما تعريف «ملايين الوكلاء»: عنوانية، تخزين، أم تنسيق متزامن؟
- المصدر: [README](https://github.com/ouuuv/maestro-uao/blob/main/README.md#L3), [benchmarks](https://github.com/ouuuv/maestro-uao/blob/main/benchmarks/RESULTS.md#L13-L28)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 2. هل Maestro طبقة تنسيق أفقية أم منتج شامل أم حل قطاعي؟
- المصدر: [README](https://github.com/ouuuv/maestro-uao/blob/main/README.md), [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 3. من أول مستخدم، وما الوظيفة الواحدة التي يشتريها؟
- ملاحظة سحب (خارج نص السؤال أعلاه): حسم المالك في 2026-12-22 أن هوية المستخدم غير مهمة — شخصًا كان أو مؤسسة أو أي جهة — فجزء «أول مستخدم» من السؤال مسحوب، وبقي منه: ما الوظيفة الواحدة التي يؤديها لأي جهة؟
- المصدر: [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 4. ما مقياس القيمة الذي يجعل النجاح قابلًا للدحض؟
- المصدر: [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 5. ماذا يبقى من النظام إذا سقط PostgreSQL أو السيطرة؟
- المصدر: [BLOCKERS](https://github.com/ouuuv/maestro-uao/blob/main/docs/BLOCKERS.md#L26-L39), [controlplane](https://github.com/ouuuv/maestro-uao/blob/main/src/uao/distributed/controlplane.py#L3-L4)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 6. من المسؤول عندما يؤدي بديل احتياطي المعنى نفسه بشكل مختلف؟
- المصدر: [orchestrator](https://github.com/ouuuv/maestro-uao/blob/main/src/uao/core/orchestrator.py#L44-L201), [integration spec](https://github.com/ouuuv/maestro-uao/blob/main/docs/architecture-package/docs/04_UNIVERSAL_INTEGRATION_SPEC.md)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 7. هل التخطيط عام أم مجالي، وما فئات الأهداف داخل النطاق؟
- المصدر: [planner](https://github.com/ouuuv/maestro-uao/blob/main/src/uao/planning/planner.py#L1-L6), [EXECUTION](https://github.com/ouuuv/maestro-uao/blob/main/EXECUTION_STATUS.md#L37)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 8. لماذا Maestro بدل Preloop أو Agentgateway أو تكاملهما؟
- المصدر: [Preloop](https://preloop.ai/), [Agentgateway](https://agentgateway.dev/)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 9. ما الخطوط الحمراء، ومن يعرّفها، وكيف تُنفذ؟
- المصدر: [GOV SEC OPS](https://github.com/ouuuv/maestro-uao/blob/main/docs/architecture-package/docs/05_GOVERNANCE_SECURITY_OPERATIONS.md), [policy](https://github.com/ouuuv/maestro-uao/blob/main/src/uao/core/policy.py#L108-L120)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 10. من يعتمد DONE إذا غاب المالك، ومن يحمل المفتاح الثاني؟
- المصدر: [GOVERNANCE](https://github.com/ouuuv/maestro-uao/blob/main/GOVERNANCE.md#L7-L12), [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 11. كيف تنتقل الملكية الفكرية والبيانات والمسؤولية إلى جهة أخرى؟
- المصدر: [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 12. لماذا يحتوي «المنسق الشامل» نماذج مؤسسية وOT؟
- المصدر: [ADR-0015](https://github.com/ouuuv/maestro-uao/blob/main/ARCHITECTURE_DECISIONS/ADR-0015-enterprise-domain-model.md), [ADR-0010](https://github.com/ouuuv/maestro-uao/blob/main/ARCHITECTURE_DECISIONS/ADR-0010-ot-safety-boundary.md)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 13. ما قابلية تصدير البيانات والخروج من المنصة؟
- المصدر: لا توجد وثيقة ظاهرة؛ [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218) يؤجل الملكية
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 14. ما الذي يكذّب ادعاء «شامل»؟ ما التجربة التي لو فشلت لأسقطت الادعاء؟
- المصدر: [README](https://github.com/ouuuv/maestro-uao/blob/main/README.md), [benchmarks](https://github.com/ouuuv/maestro-uao/blob/main/benchmarks/RESULTS.md)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 15. هل الحوكمة سلطة مستقلة عن المنفذ أم سياسة داخل النواة؟
- المصدر: [policy](https://github.com/ouuuv/maestro-uao/blob/main/src/uao/core/policy.py#L108-L120), [orchestrator](https://github.com/ouuuv/maestro-uao/blob/main/src/uao/core/orchestrator.py)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 16. ما عقد التكافؤ الدلالي بين قدرتين يمكن أن يتبادلا؟
- المصدر: [integration spec](https://github.com/ouuuv/maestro-uao/blob/main/docs/architecture-package/docs/04_UNIVERSAL_INTEGRATION_SPEC.md)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 17. ما تعريف «تقلب معروف»، وما عتبة تحوله إلى عيب؟
- المصدر: [PR #31](https://github.com/ouuuv/maestro-uao/pull/31), [PR #33](https://github.com/ouuuv/maestro-uao/pull/33), [PR #35](https://github.com/ouuuv/maestro-uao/pull/35)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]

### 18. لماذا لا يوجد إصدار موسوم أو مدقق خارجي حتى الآن، وما الشرط الذي يفتحهما؟
- المصدر: [OWNER](https://github.com/ouuuv/maestro-uao/blob/main/docs/OWNER_STATEMENT.md#L214-L218), [GOVERNANCE](https://github.com/ouuuv/maestro-uao/blob/main/GOVERNANCE.md#L7-L12)
- مسودة المنفّذ: [فارغ — ينتظر]
- قرار المالك: [فارغ — ينتظر]
