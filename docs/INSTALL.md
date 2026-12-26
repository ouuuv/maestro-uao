# التثبيت والتشغيل من الصفر

دليل تشغيل عنقود UAO صغير (مستوى تحكمي + عامل) على **مضيف واحد** من مستودع نظيف، ثم إدارة دورة حياة أساسية بالأمر الموحد `uao` (ADR-0023). الكتل المعلَّمة `bash install-test` تُنفَّذ حرفياً بالترتيب في بيئة جديدة بواسطة `tools/install_check.py` (وظيفة CI `clean-install`)، فإن انحرف هذا الدليل عن السلوك الفعلي يفشل الفحص.

> **النطاق:** هذا وضع تطوير/تقييم على SQLite ونسخة مستوى تحكمي واحدة. التشغيل الإنتاجي (PostgreSQL عالي التوافر، TLS/mTLS، عدة مضيفات) موصوف في [`OPERATIONS_RUNBOOKS/`](../OPERATIONS_RUNBOOKS/) وبواباته **غير مختبرة** (UNTESTED_GATE في [`REQUIREMENTS_TRACEABILITY.csv`](../REQUIREMENTS_TRACEABILITY.csv)).

## المتطلبات

- Linux أو macOS، Python ≥ 3.11 مع وحدة `venv`، و`git`.
- وصول إلى PyPI لتثبيت أداة البناء (`setuptools`)؛ لا اعتماديات تشغيل خارج المكتبة القياسية لوضع SQLite. لـPostgreSQL: `pip install ".[postgres]"` (psycopg).
- منفذ TCP محلي حر (افتراضياً 8700؛ غيّره بـ`UAO_PORT`).

## 1. الحصول على الشيفرة

```bash
git clone https://github.com/ouuuv/maestro-uao.git
cd maestro-uao
```

## 2. التثبيت في بيئة معزولة

كل الحالة (قاعدة البيانات، الرموز، السجلات) تحت `UAO_HOME` بصلاحية 0700. `UAO_SRC` هو مسار المستودع (افتراضياً المجلد الحالي).

```bash install-test
export UAO_HOME="${UAO_HOME:-$HOME/uao}"
mkdir -p "$UAO_HOME" && chmod 700 "$UAO_HOME"
python3 -m venv "$UAO_HOME/venv"
"$UAO_HOME/venv/bin/python" -m pip install --quiet "${UAO_SRC:-.}"
export PATH="$UAO_HOME/venv/bin:$PATH"
uao --help > /dev/null && echo "uao installed: $(command -v uao)"
```

## واجهة النواة المحلية (`uao serve`) ورموزها

عند تشغيل واجهة النواة بـ`uao serve` تُضبط الرموز بصيغة `UAO_API_TOKENS="token:actor:tenant:scope+scope,..."`: كل رمز يربط فاعلًا بمستأجر واحد ونطاقات أدوار صريحة (`read` و`invoke` و`capability:write` و`capability:activate` و`approval:decide` و`stats:read`)، وكل مسار عدا `/health` يتطلب نطاقًا واحدًا ونقصه 403 بحدث تدقيقي. جسم طلب يسمي مستأجرًا آخر يُرفض 403 في `/invoke` و`/workflows`، وأي مدخلة ناقصة أو زائدة الأجزاء — ومنها الصيغة الثلاثية القديمة ونطاق مجهول أو مكرر أو `*`/`admin` — توقف الإقلاع برسالة تذكر الصيغة الصحيحة. لا يوجد رمز عام أو مستأجر عبور (`*`) ولا نطاق إداري؛ منح النطاقات وتدويرها بيد مشغّل النشر بتحرير الإعداد وإعادة التشغيل (التدوير بإضافة مدخلة ثم حذف القديمة). بلا رموز على loopback يبقى الوصول المحلي المجهول بفاعل `local` ومستأجر واحد `default` وبكل النطاقات بقية معلنة لنموذج ق-2(ب)، وربط مضيف غير loopback بلا رموز يُرفض عند الإقلاع. ترحيل: أضف حقل النطاقات لكل مدخلة قائمة قبل الترقية، وصحّح تصنيف أي بيان تنفيذ دون `high` أو شبكة مبوّبة دون `medium` قبل إعادة تسجيله بالرمز (ADR-0032).

انتهاء الرموز وتدويرها بلا توقف (F-005): يجوز إلحاق `;exp=<unix-seconds>` بأي مدخلة (`token:actor:tenant;exp=1893456000`) فينتهي الرمز عند ذلك الوقت (صالح ما دام `now < exp`، والمنتهي يُرفض 401 كالمجهول تمامًا)؛ والمدخلة بلا لاحقة لا تنتهي. حرف `;` محجوز لهذه اللاحقة: رمز أو فاعل أو مستأجر يحويه يُرفض عند الإقلاع. للتدوير بلا إعادة تشغيل ضع المدخلات في ملف (مدخلة في كل سطر) عبر `UAO_API_TOKENS_FILE` أو `uao serve --tokens-file` (صلاحية 0600): يُعاد قراءته عند تغيّره على الخادم العامل نفسه، فيتداخل القديم والجديد للفاعل نفسه حتى ينتهي القديم أو يُحذف من الملف (الحذف هو الإبطال). ملف بديل تالف أو فارغ أو محذوف لا يُسقط الخادم إلى وصول مجهول ولا يُقفل آخر مجموعة صالحة: تبقى الأخيرة سارية ويُسجَّل الفشل (`token_reload_failed`)، ويُلتقط الملف الصالح التالي. يُفضَّل استبدال الملف بإعادة تسمية ذرّية. ضبط `UAO_API_TOKENS` و`UAO_API_TOKENS_FILE` معًا يُرفض عند الإقلاع لغموض المصدر.

## 3. تشغيل المستوى التحكمي

أول تشغيل على قاعدة جديدة ينشئ المخطط ويكتب رمز مدير المنصة إلى `--bootstrap-token-file` (صلاحية 0600). **استخدم `--bootstrap-token-file` مرة واحدة فقط** عند التهيئة الأولى. يكتب `--ready-file` العنوان الفعلي بعد بدء الخدمة.

```bash install-test
uao control-plane --db "$UAO_HOME/state.db" --member cp-1 --port "${UAO_PORT:-8700}" \
  --bootstrap-token-file "$UAO_HOME/admin.token" --ready-file "$UAO_HOME/cp.url" \
  > "$UAO_HOME/cp.log" 2>&1 &
for i in $(seq 120); do [ -s "$UAO_HOME/cp.url" ] && break; sleep 0.5; done
export UAO_CP="$(cat "$UAO_HOME/cp.url")" UAO_TOKEN_FILE="$UAO_HOME/admin.token"
uao health
uao whoami
```

الرمز يُقرأ من الملف (`UAO_TOKEN_FILE` أو `--token-file`) أو من المتغير `UAO_TOKEN`؛ **لا يُمرَّر على سطر الأوامر** (لا يوجد خيار `--token`) كي لا يظهر في `ps` أو سجل الصدفة.

## 4. تسجيل عامل

رمز التسجيل يُكتب إلى ملف 0600 ولا يُطبع، وصالح لاستخدام واحد افتراضياً (`--max-uses`) ولمدة ساعة (`--ttl`).

```bash install-test
uao enrollment create --tenant demo --out "$UAO_HOME/demo.enroll"
uao worker --cp "$UAO_CP" --state-dir "$UAO_HOME/worker" \
  --enroll-token-file "$UAO_HOME/demo.enroll" --capabilities echo,sleep \
  --ready-file "$UAO_HOME/worker.node" > "$UAO_HOME/worker.log" 2>&1 &
for i in $(seq 120); do [ -s "$UAO_HOME/worker.node" ] && break; sleep 0.5; done
uao nodes list
```

## 5. مستخدم للمستأجر وأول سير عمل

لا تستخدم رمز مدير المنصة للعمل اليومي: أنشئ رمزاً بدور `submitter` للمستأجر.

```bash install-test
uao tokens create --tenant demo --principal alice --roles submitter --out "$UAO_HOME/alice.token"
cat > "$UAO_HOME/hello.json" <<'JSON'
{"name": "hello", "tasks": [
  {"name": "greet", "capability": "echo", "input": {"msg": "hello"}},
  {"name": "pause", "capability": "sleep", "input": {"seconds": 0.1}, "deps": ["greet"]}
]}
JSON
UAO_TOKEN_FILE="$UAO_HOME/alice.token" uao workflows submit "$UAO_HOME/hello.json" --wait --wait-timeout 120
```

`--wait` يعيد رمز خروج 0 إذا انتهى سير العمل `SUCCEEDED`، و1 إذا انتهى `FAILED` أو `CANCELED`. رموز الخروج العامة: 0 نجاح، 1 نتيجة سلبية، 2 خطأ استخدام، 3 خطأ HTTP (مثل 403)، 4 تعذر الوصول.

## 6. فحوص تشغيلية

```bash install-test
uao cluster > /dev/null
uao audit verify
uao dlq list
python -c "import os, urllib.request as u; b = u.urlopen(os.environ['UAO_CP'] + '/ui/').read(); assert b'app.js' in b; print('admin console served at', os.environ['UAO_CP'] + '/ui/')"
```

`uao audit verify` يتحقق من سلسلة تجزئة سجل التدقيق ويعيد 1 إن كانت مكسورة. السطر الأخير يتأكد أن لوحة الإدارة (`/ui/`، ADR-0025) مضمَّنة في الحزمة المثبَّتة ومخدومة من المستوى التحكمي نفسه؛ افتحها في المتصفح والصق رمز المشغّل (لا يُخزَّن إلا في `sessionStorage` للتبويب).

## 7. نسخ احتياطي والتحقق منه

```bash install-test
uao backup create --dsn "$UAO_HOME/state.db" --dir "$UAO_HOME/backup-1"
uao backup verify --dsn "$UAO_HOME/state.db" --dir "$UAO_HOME/backup-1"
```

الاستعادة (`uao backup restore`) تتطلب إيقاف المستوى التحكمي والعمال أولاً؛ انظر [`OPERATIONS_RUNBOOKS/backup-restore.md`](../OPERATIONS_RUNBOOKS/backup-restore.md).

## 8. الصيانة والإيقاف

صرّف العقدة قبل إيقافها كي لا تُسند إليها مهام جديدة، ثم أوقف العمليات:

```bash install-test
uao nodes drain "$(cat "$UAO_HOME/worker.node")"
kill $(jobs -p)
wait || true
```

## التشغيل على PostgreSQL

```bash
"$UAO_HOME/venv/bin/python" -m pip install "${UAO_SRC:-.}[postgres]"
uao control-plane --db "postgresql://uao@db.internal:5432/uao" --member cp-a --port 8700 \
  --tls-cert server.pem --tls-key server.key --client-ca ca.pem ...
```

عدة نسخ للمستوى التحكمي تتطلب PostgreSQL (SQLite كاتب واحد). التفاصيل والمهلات في [`OPERATIONS_RUNBOOKS/control-plane.md`](../OPERATIONS_RUNBOOKS/control-plane.md)، والعمال والمسابح في [`OPERATIONS_RUNBOOKS/workers.md`](../OPERATIONS_RUNBOOKS/workers.md). الأوامر الإدارية تقبل `--ca` و`--cert`/`--key` لـmTLS.

## ما يُثبته فحص التثبيت وما لا يثبته

- **يثبت:** أن هذه الخطوات تعمل حرفياً من بيئة افتراضية جديدة (تثبيت غير قابل للتحرير `pip install .`، لا `-e`) على مضيف واحد: تشغيل، تسجيل عامل، سير عمل ناجح، تدقيق، نسخ احتياطي، تصريف.
- **لا يثبت:** التثبيت على عدة مضيفات، PostgreSQL عالي التوافر، TLS، الترقية بين الإصدارات، أو التشغيل كخدمة نظام (systemd).
