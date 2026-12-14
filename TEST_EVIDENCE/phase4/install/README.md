# أدلة التثبيت النظيف (B-13-CLEAN-INSTALL، UAO-X05-002)

- **ما يُختبر:** كل كتل `bash install-test` في [`docs/INSTALL.md`](../../../docs/INSTALL.md) تُدمج بالترتيب في سكربت `bash -euo pipefail` وتُنفَّذ في مجلد مؤقت جديد بواسطة [`tools/install_check.py`](../../../tools/install_check.py): `python3 -m venv` جديد، `pip install .` غير قابل للتحرير، مستوى تحكمي، تسجيل عامل، رمز `submitter` للمستأجر، سير عمل بمهمتين حتى `SUCCEEDED`، `audit verify`، `dlq list`، نسخ احتياطي + تحقق، تصريف العقدة، إيقاف. تُحذف متغيرات `UAO_*` الموروثة و`HOME` يشير إلى المجلد المؤقت.
- **محلياً:** [`clean-install-local-py314.txt`](clean-install-local-py314.txt) — commit `8039068e57e42ea62d6af82807bc1b261ac97933`، Linux 6.1 x86_64، Python 3.14.8، 2 CPU، مضيف واحد: 7/7 خطوات PASS في 8.0s (0 فشل، 0 تخطٍ).
- **CI:** وظيفة `clean-install` في [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) على مشغّل GitHub جديد (Python 3.12) ترفع التقرير كـartifact `clean-install-evidence`.
- **فحص سريع دون شبكة:** `pytest -q tests/test_install_doc.py` (الكتل موجودة ومرتبة، bash صالح، كل أمر `uao` موثق موجود فعلاً، لا رموز على سطر الأوامر).

## إعادة الإنتاج

```bash
python tools/install_check.py --report clean-install.txt      # يحتاج وصولاً إلى PyPI لأداة البناء
python tools/install_check.py --print-script                  # السكربت المولَّد دون تنفيذ
```

## القيود

مضيف واحد، SQLite، نسخة مستوى تحكمي واحدة، بلا TLS. لا يثبت: التثبيت على عدة مضيفات، PostgreSQL عالي التوافر، الترقية بين الإصدارات، التشغيل كخدمة systemd.
