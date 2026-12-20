# قرار الهوية T0-01 — IDENTITY_DECISION

الحالة: ACTIVE — موقّع

هذا الملف يسجّل قرار الهوية T0-01 كما وقّعه المالك شخصيًا. النص
الموقّع مُدرج حرفيًا بين علامتي البداية والنهاية أدناه دون أي تعديل؛
حالة `DRAFT — NOT SIGNED` والحقول الفارغة داخله جزء من البايتات
الموقّعة كما هي، ونفاذ القرار يثبت بكتلة التوقيع والتوقيع المنفصل
المرافق، لا بتعديل النص بعد توقيعه.

<!-- BEGIN SIGNED TEXT T0-01 -->
# docs/IDENTITY_DECISION.md — T0-01 قرار الهوية

الحالة: DRAFT — NOT SIGNED

القرار: المستودع القانوني لمشروع UAO هو ouuuv/maestro-uao.
المستودع uvvvuy/uao نسخة غير معتمدة (unaffiliated copy): لا يُطوَّر،
ويُضاف في README إشعار صريح أن المرجع القانوني هو ouuuv/maestro-uao،
ويُحسم مآله (أرشفة أو حذف) بقرار من المالك.

الأساس: ouuuv/maestro-uao يملك ترخيص Apache-2.0 وحوكمة مكتوبة وسجل
مراجعة PR (106 التزامًا)، وuvvvuy/uao بلا ترخيص وبلا حوكمة (13 التزامًا)،
ولا بصمة git مشتركة بينهما.

الأثر الملزم:
1. كل تطوير جديد يحدث في ouuuv/maestro-uao فقط.
2. لا يُنقل كود من uvvvuy/uao إلى المعتمد: مصدره غير مرخّص وغير معتمد.
3. كل finding في AUDIT_REPORT.md يُصنَّف: مُصدَّق / مُنقَّح / غير قابل للنقل،
   قبل أي إغلاق.
4. سلسلة السلطة البشرية تُوثَّق: uooouy مالك المنصة والموقع المعتمد،
   وreeveero-tech وxuuux-voox أعضاء المنظمة بصلاحية إدارة المستودع،
   وأي تفويض توقيع منهما كتابي ومحدد النطاق.
   الحساب uvvvuy ليس حساب سلطة ولا مرجعًا بشريًا ولا يوقّع.

الموقّع: ______________________
الحساب: ______________________
بصمة المفتاح العامة: __________________
التاريخ: ______________________
بصمة هذا النص (SHA-256): تُحسب على بايتات هذا الملف كما هو وتُسجَّل خارجيًا؛ لا تُكتب داخله حتى لا تتغير البصمة.
التوقيع المنفصل: ملف .sig مرافق لهذا الملف (لا يُلصق هنا).
<!-- END SIGNED TEXT T0-01 -->

## كتلة التوقيع

- الموقّع: Kas
- الحساب: uooouy (GitHub)
- بصمة المفتاح العام: SHA256:SkzCQ3TWsa8/0dnICwDuz8o1XAr58iYuzRjFjAp66AA
- المفتاح العام: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG91MLuhCv3yCv7n0solF9LHS183gPTU29JMBSYCWehH kas@uao`
- نشر المفتاح: Signing Key على حساب GitHub ‏`uooouy` بعنوان
  `Kas UAO T0-01 Signing Key` منذ 2026-12-20T10:45:40Z
  (يُتحقق منه عبر `GET /users/uooouy/ssh_signing_keys`).
- تاريخ التوقيع: 2026-12-20
- بصمة النص الموقّع (SHA-256):
  `e1aadc1893eef5a7fafd28b151065190c0c6e75b0cad4256614515824d841d03`
- التوقيع المنفصل: `docs/IDENTITY_DECISION.md.sig` بجانب هذا الملف
  (نطاق التوقيع `uao-identity-decision`).

## طريقة التحقق الخارجي

التوقيع يغطي بايتات النص الموقّع وحده بين العلامتين، لا هذا الغلاف.
استخرج النص ثم تحقق:

```sh
sed -n '/<!-- BEGIN SIGNED TEXT T0-01 -->/{n;:a;/<!-- END SIGNED TEXT T0-01 -->/q;p;n;ba}' \
  docs/IDENTITY_DECISION.md > /tmp/t0-01-signed-text.md
sha256sum /tmp/t0-01-signed-text.md
# يجب أن يطابق: e1aadc1893eef5a7fafd28b151065190c0c6e75b0cad4256614515824d841d03
printf 'uooouy ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG91MLuhCv3yCv7n0solF9LHS183gPTU29JMBSYCWehH kas@uao\n' > /tmp/allowed_signers
ssh-keygen -Y verify -f /tmp/allowed_signers -I uooouy \
  -n uao-identity-decision -s docs/IDENTITY_DECISION.md.sig \
  < /tmp/t0-01-signed-text.md
# المتوقع: Good "uao-identity-decision" signature for uooouy
```

أي تعديل حرف واحد في النص الموقّع يغيّر بصمته ويُفشل التحقق؛ عندها
يلزم قرار جديد موقّع، لا تحرير هذا النص.
