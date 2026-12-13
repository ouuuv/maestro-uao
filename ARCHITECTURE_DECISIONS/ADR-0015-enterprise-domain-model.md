# ADR-0015: نموذج المجال المؤسسي والصناعي

- **الحالة:** ACCEPTED (تنفيذي) — Work IDs: UAO-X06-001..004

## القرار
- مخزن كيانات عام `entities(tenant, type, id, data, version, ...)` مع **مخطط JSON مُصدَّر لكل نوع** (Organization, BusinessUnit, Site, Department, Team, Role, Person, Process, Policy, KPI, SLA, Schedule, Shift, WorkOrder, Approval, Asset, Machine, Line, Cell, WorkCenter, Inventory, Material, Supplier, Resource, Constraint, Budget, Risk, Alarm, Incident, MaintenanceRequest, QualityCase, Delivery, PurchaseRequest, ProductionOrder). تحقق مرجعي للعلاقات (مثلاً Person.site يجب أن يكون Site موجوداً).
- تحديث متفائل بـ`version` (CAS) وكل تغيير يُسجل حدثاً وتدقيقاً.
- **أنظمة مرجعية داخلية** (ERP مالية/مخزون/مشتريات، HR مناوبات/مهارات، CMMS، QMS، MES) تعمل على هذا المخزن بعمليات idempotent؛ الأنظمة الخارجية الحقيقية تُربط عبر Connector SDK (REST/OpenAPI/…) — **لا يُدّعى وجود تكامل مع منتج ERP تجاري بعينه**.
- الشخص ليس قدرة صامتة: المهمة البشرية لها مسؤول محدد، حق قبول/رفض بسبب، تصعيد بسلسلة، مراعاة الدور والمهارة والموقع والمناوبة.
بديل مرفوض: جدول لكل نوع — أكثر صرامة لكنه يضاعف الترحيلات؛ يمكن ترقية أنواع ساخنة لجداول مخصصة لاحقاً بـADR.
