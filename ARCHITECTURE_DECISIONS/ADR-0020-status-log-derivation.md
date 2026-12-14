# ADR-0020: تشغيل سجل الحالة واشتقاقه من مصفوفة التتبع

- **الحالة:** ACCEPTED (تنفيذي) — Work IDs: UAO-X00-006، UAO-X00-003، UAO-X00-004

## السياق
حتى commit `4af0b09` كان `spec/roadmap/status_log.csv` قالباً فارغاً، فبقيت كل عناصر `ROADMAP_ACTIVE.csv` الـ158 بحالة NOT_STARTED/PROPOSED رغم وجود 53 متطلباً VERIFIED بأدلة في `REQUIREMENTS_TRACEABILITY.csv`. هذا تناقض بين مصدرين للحقيقة.

## القرار
1. مصفوفة التتبع هي مصدر الأدلة؛ سجل الحالة سجل **إلحاقي فقط** (آخر إدخال لكل Work ID يسري) يُشتق منها آلياً عبر `tools/status_log.py append`، ولا تُعاد كتابة أي سطر قائم.
2. قاعدة الاشتقاق لكل Work ID مرتبط بمتطلبات عددها N (V/P/G = VERIFIED/PARTIAL/UNTESTED_GATE):
   - كل المتطلبات VERIFIED ← `IN_REVIEW` (بانتظار قبول بشري، **لا** DONE).
   - أي VERIFIED أو PARTIAL دون اكتمال ← `IN_PROGRESS`.
   - UNTESTED_GATE فقط ← `BLOCKED` مع `blocked_by` = ملاحظات البوابة (العائق الفعلي).
   - PLANNED فقط ← لا إدخال (يبقى NOT_STARTED/PROPOSED).
3. `percent_complete` = round(100·(V + 0.5·P)/N) بسقف 90 حتى القبول البشري. هو نسبة أدلة، لا تقدير جهد.
4. `DONE` يتطلب `acceptance_approver` بشرياً (GOVERNANCE.md). الاشتقاق الآلي لا يكتب DONE ولا يتجاوز إدخال DONE قائماً.
5. `tools/status_log.py check` في وظيفة `integrity` يفشل عند: معرف أو حالة غير معروفة، مسار دليل مفقود، DONE دون موافق، نسبة > 90 دون DONE، BLOCKED دون عائق، أو **وجود تحديثات مشتقة معلقة** (أي تغيير في المصفوفة دون تحديث السجل).

## العواقب
- العناصر التي لا ترتبط بأي متطلب في المصفوفة تبقى بحالتها الأصلية؛ ربطها مسؤولية تحديث المصفوفة لا السجل.
- IN_REVIEW لا يعني أن العنصر منجز؛ يعني أن كل متطلباته المرتبطة لها اختبار ودليل، وينتظر قرار مالك المشروع.
