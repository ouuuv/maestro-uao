# معمارية Maestro UAO

يطبق هذا المستند المعمارية المرجعية في `docs/architecture-package/docs/03_REFERENCE_ARCHITECTURE.md` ويحدد كيف تحققت في الشيفرة.

## النواة المنطقية الواحدة

```
          ┌──────────── API / CLI ────────────┐
          │                                    │
     ┌────▼──────────── Orchestrator ──────────▼─────┐
     │  Planner(plan_goal) → Plan DAG → Workflow engine│
     │  invoke/delegate → Policy → Contracts → Bulkheads│
     │  → Retry/Timeout/Breaker → Connector → Envelope  │
     └──┬────────┬──────────┬──────────┬────────┬──────┘
        │        │          │          │        │
   Registry  ActorRuntime  Context   EventLog  Store
  (indexes,  (virtual     (trust    (hash     (Memory /
   health)    agents)      layers)   chain)    SQLite WAL)
        │
   ConnectorPool (lazy, LRU) → python | actor | process | http | openai | a2a | mcp | human
```

## مسار الاستدعاء (invoke)

1. **الحل/الاختيار:** `capability` صريح (مع pin للإصدار) أو اختيار حسب `operation/kind/tags` من السجل بدرجة = الوزن × معدل النجاح ÷ (1+الزمن) ÷ (1+التكلفة)، مع استبعاد القدرات ذات الدائرة المفتوحة.
2. **السياسة:** القواعد الطبقية تُقيَّم (الأعلى طبقة يفوز، deny يغلب)، والقدرات غير المقيّمة مرفوضة، والخطورة العالية/الحرجة تتطلب موافقة صالحة مرتبطة بالمهمة والقدرة.
3. **العقود:** التحقق من المدخلات بمخطط العملية قبل التنفيذ، ومن المخرجات بعده (`OUTPUT_INVALID`).
4. **العزل والتحكم بالحمل:** bulkhead للقدرة ثم للمستأجر ثم عام؛ عند الامتلاء انتظار محدود ثم `RATE_LIMITED` بدل الانهيار.
5. **idempotency:** نفس المفتاح = نفس النتيجة، والطلبات المتزامنة تُدمج (single-flight).
6. **التنفيذ:** مهلة لكل عملية؛ إعادة المحاولة فقط للفئات القابلة لها وللعمليات idempotent عند المهلة؛ jitter أسي.
7. **الفشل:** تحديث صحة القدرة، fallback لمرشح بديل عند `delegate`، تنقيح الأسرار من الرسائل، وحفظ التشخيص الكامل داخليًا بمرجع `diagnostic_ref`.
8. **النتيجة:** `Envelope` موحد (status, output, error, usage, provenance, trace_id) + حدث في السجل + مقاييس.

## فئات الأخطاء

`AUTHENTICATION, AUTHORIZATION, INVALID_INPUT, UNSUPPORTED_OPERATION, RATE_LIMITED, TIMEOUT, TRANSIENT_UNAVAILABLE, PERMANENT_FAILURE, CANCELED, OUTPUT_INVALID, SECURITY_BLOCK, UNKNOWN` (12 فئة؛ العقد هو `ErrorCategory` في `src/uao/core/types.py`) — كل استثناء غير معروف يصبح `UNKNOWN` ولا يُعاد تلقائيًا.

## محرك سير العمل

- خطة DAG مع التحقق من الدورات والمراجع والحد الأقصى للمهام.
- `for_each` لتوزيع آلاف العناصر على عمال محدودين (`fan_out_concurrency`).
- `when` للتفرع الشرطي، و`$ref`/`${}` لتمرير المخرجات.
- نقاط حفظ (checkpoint) في المخزن بعد كل مهمة؛ `resume` يكمل من آخر نقطة دون إعادة المهام الناجحة.
- إلغاء، مهلة كلية، انتظار موافقة (`WAITING_APPROVAL`) ثم استئناف.
- الخطط المولدة من وكيل تخطيط (`plan_goal`) تُتحقق بنفس القواعد قبل التشغيل (`check_plan`).

## السياق والذاكرة

- طبقات ثقة: SYSTEM > POLICY > TENANT > USER > TOOL_OUTPUT > EXTERNAL. المحتوى من مصدر غير موثوق يُغلَّف ولا يستطيع تجاوز المفاتيح المحمية.
- لقطة سياق بملخص SHA-256 لكل مهمة لإعادة الإنتاج.
- `MemoryResolver` يسجل الحقائق مع المصدر والوقت ويكشف التعارضات بدل الكتابة الصامتة.

## الأدلة والتدقيق

`EventLog` بأحداث على شكل CloudEvents، كل حدث يحمل hash الحدث السابق؛ `verify()` يكشف أي تعديل. السجل محدود الحجم في الذاكرة ويمكن تمريره إلى مخزن دائم.
