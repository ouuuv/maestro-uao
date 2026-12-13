# ADR-0012: الرصد والتتبع

- **الحالة:** ACCEPTED (تنفيذي) — Work ID: UAO-X09-003

## البدائل
- OpenTelemetry SDK الرسمي: الأكمل، لكن عدة حزم اعتمادية (api, sdk, exporters, protobuf).
- **(المختار)** تنفيذ متوافق بالحد الأدنى: W3C Trace Context (`traceparent`) ينتشر من الهدف إلى الخطة والمهام والعقد والموصلات؛ spans تُحفظ في جدول `spans` وتُصدَّر بصيغة OTLP/JSON عبر HTTP إلى أي Collector عند ضبط `UAO_OTLP_ENDPOINT`. مقاييس بصيغة Prometheus. سجلات JSON منظمة مع تنقيح.
- سجل التدقيق (`audit`) منفصل عن السجلات والأحداث (ADR في UAO-X09-002).

## العواقب
- يمكن استبدال المصدّر بـOTel SDK لاحقاً دون تغيير نقاط الإدخال. التحقق من التوافق مع Collector حقيقي — **غير مختبر**.
