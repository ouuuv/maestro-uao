# أدلة لوحة الإدارة (UAO-X05-001، ADR-0025)

| البند | القيمة |
|---|---|
| المتطلبات | FR-12 (VERIFIED، Chromium مضيف واحد)، NFR-A11Y (PARTIAL)، B-6E-UI (PARTIAL) |
| الاختبار | `tests/distributed/test_ui_api.py` (10 اختبارات: 6 بلا متصفح + 4 في Chromium حقيقي) |
| البيئة | مضيف واحد؛ مستوى تحكمي + عامل حقيقيان في العملية على SQLite؛ Playwright 1.66.0 + Chromium headless |
| مضيف واحد/عدة | **مضيف واحد** فقط (2 CPU، 7GB، بلا VMs/Docker محلياً؛ CI: ubuntu-latest) |

## الملفات
- `ci-run-49226843829/pytest.txt` و`junit.xml`: وظيفة CI `ui-e2e` على رأس PR #16 `6d3a8b7543f39437d7c86f7f4a2b39c596180307` (Python 3.12، `UAO_REQUIRE_BROWSER=1`): **10 passed، 0 skipped، 0 failed**. [التشغيل](https://github.com/ouuuv/maestro-uao/actions/runs/49226843829).
- `pytest-ui-local-py314-sqlite.txt`: محلياً (Python 3.14.8، Linux 6.1 x86_64) على أساس `a72f141` + شجرة العمل: 10 passed.
- `screenshots/`: لقطات Chromium (عربي RTL افتراضي، تفاصيل سير عمل، الموافقات، الإنجليزية) من بيانات اختبار محلية مؤقتة؛ لا رموز ظاهرة.

بعد `6d3a8b7` تغيّر فقط شكل الـfixture (`_launch_chromium`) لإزالة تنبيهي CodeQL؛ التشغيل محلياً: 10 passed مع المتصفح، 6 passed/4 skipped بدون متصفح، و4 errors عند `UAO_REQUIRE_BROWSER=1` بلا متصفح (أي لا تخطٍّ صامت في CI). وظيفة `ui-e2e` تعيد التشغيل على كل رأس وعلى main.

## ما تثبته الاختبارات
- **operator (olivia):** إيقاف مؤقت ثم استئناف ثم إلغاء سير عمل حقيقي بنقرات (مع سبب)، موافقة تفتح سير عمل معلقاً حتى SUCCEEDED، تصريف عقدة (DRAINING عبر API)؛ وكل إجراء موجود في سلسلة التدقيق بالفاعل `olivia` (`workflow.pause/resume/cancel`، `approval.approve`، `node.drain`).
- **viewer:** نقر «تصريف» يُرفض من الخادم (403) ويُعرض في `role=alert` والعقدة تبقى ACTIVE.
- **لوحة المفاتيح + RTL:** تسجيل دخول وتنقل بين التبويبات بالأسهم (الاتجاه معكوس في RTL) وHome/End دون فأرة؛ `dir=rtl lang=ar` ثم تبديل للإنجليزية `dir=ltr`.
- **الرمز:** في `sessionStorage` فقط، لا كوكيز ولا `localStorage`، ويُمسح بالخروج؛ رمز خاطئ يُرفض.
- **ثابت:** ترويسات CSP/XFO/nosniff/no-store، قائمة سماح الأصول (اجتياز المسار 404، POST 405)، كل نقطة نهاية في `app.js` موجودة في الموجّه، لا `innerHTML`/`eval`/عناوين مطلقة، تكافؤ مفاتيح العربية/الإنجليزية، بنية ARIA.

## إعادة الإنتاج
```bash
pip install -e .[dev]
pip install --require-hashes --no-deps -r tools/requirements-ui-e2e.txt
python -m playwright install --with-deps chromium
UAO_REQUIRE_BROWSER=1 pytest -v -rs tests/distributed/test_ui_api.py
```

## الحدود
- Chromium فقط؛ لا Firefox/WebKit. مضيف واحد؛ لا HA ولا TLS.
- **لا تدقيق WCAG 2.2 مستقل ولا اختبار بقارئ شاشة حقيقي** ولا قياس تباين آلي → NFR-A11Y يبقى PARTIAL.
- تعريف الكيانات المؤسسية والتكاليف والقدرات (ضمن معايير UAO-X05-001) غير موجود في الواجهة لأن API v1 لا يوفّرها بعد → UAO-X05-001 وB-6E-UI يبقيان دون الاكتمال.

> تصحيح روابط 2026-12-28 (A1378-M-041): روابط تشغيلات CI في هذا الملف صُححت من `uooouy/maestro-uao` إلى المستودع القانوني `ouuuv/maestro-uao`؛ أرقام التشغيلات والمحتوى التاريخي كما هي.
