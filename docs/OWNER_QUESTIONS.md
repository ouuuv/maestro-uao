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
- قرار المالك (2026-12-24، محسوم): أكّد Kas بنفسه: «أؤكد قرار الهوية بنصه: المنتج منسّق شامل بلا استثناء، وأريد تنفيذه». النص المرجعي المؤكَّد: «منسّق ذكي، مرن، شامل، دقيق، إداري: يستطيع ترتيب وتنسيق أي شيء حسب قدرة الشيء ومؤهلاته ومكانه الصحيح وموارده… بشرًا أو شركات أو منظمات أو مؤسسات بشرية أو أجهزة دولة — إدارية أو استخباراتية — أو أساطيل أو دولًا أو وكلاء ذكاء اصطناعي أو أدوات أو برامج أو أي شيء بلا استثناء. نواة ثابتة وغلاف مرن جدًا متكيف». بهذا ينسخ جزئيًا قرار 2026-12-22 في شق التموضع وحده: لم تعد «أي مستخدم» نطاقًا لا تموضع؛ التموضع محسوم «منسّق شامل». حدود النسخ في ملاحظة السؤال 3 أدناه. هذا التأكيد ليس توقيعًا لاستراتيجية O2 كاملة ولا لبقية قرارات O1–O6، ولا يعدّل بيان المالك الموقّع V7 الذي عدّ جملة التموضع مؤجلة لنص موقّع جديد؛ إيداع الهوية في نص موقّع خطوة لاحقة إن أرادها Kas. إثبات الشمولية وفجواتها في `docs/UNIVERSALITY_MATRIX.md`؛ السؤالان 12 و14 يبقيان سؤالَي إثبات لا هوية.

### 3. من أول مستخدم، وما الوظيفة الواحدة التي يشتريها؟
- ملاحظة سحب (خارج نص السؤال أعلاه): حسم المالك في 2026-12-22 أن هوية المستخدم غير مهمة — شخصًا كان أو مؤسسة أو أي جهة — فجزء «أول مستخدم» من السؤال مسحوب، وبقي منه: ما الوظيفة الواحدة التي يؤديها لأي جهة؟
- تحديث حدود النسخ (2026-12-24): تأكيد الهوية في السؤال 2 نسخ قرار 2026-12-22 في شق التموضع وحده. ما لم ينسخه: (أ) لا «أول مستخدم» يُختار أو يُبنى عليه — الشمولية لا تسمي مستخدمًا أول، فجزء «أول مستخدم» من هذا السؤال يبقى مسحوبًا؛ (ب) الميزات ما زالت تحتاج مقياسًا لا مستفيدًا افتراضيًا؛ (ج) حدود OT القائمة (ليس PLC/SIS/متحكم سلامة، بوابة منفصلة قراءة فقط افتراضيًا، موافقة مزدوجة للكتابة المشرفة) لا يلغيها شعار؛ (د) بوابات BLK وعدم ادعاء جاهزية إنتاج قائمة؛ (هـ) أسئلة المالك الأخرى (1، وبقية 3، و4، و8–14) بلا إجابة.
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
