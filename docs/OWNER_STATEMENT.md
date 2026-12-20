# بيان المالك الأدنى — OWNER_STATEMENT (T0-01a)

الحالة: ACTIVE — موقّع

هذا الملف يسجّل بيان المالك الأدنى كما وقّعه المالك شخصيًا مرة
واحدة، وهو بيان حالة T0-01a الذي يربط بصمة نص قرار الهوية
T0-01 بحالة ACTIVE النافذة. النص الموقّع مُدرج حرفيًا بين علامتي
البداية والنهاية أدناه دون أي تعديل؛ حالة `DRAFT — NOT SIGNED`
داخله جزء من البايتات الموقّعة كما هي، ونفاذ البيان يثبت بكتلة
التوقيع والتوقيع المنفصل المرافق، لا بتعديل النص بعد توقيعه.
ما عدّده البيان مؤجلًا يبقى مؤجلًا ولا ينعقد بهذا التوقيع.

<!-- BEGIN SIGNED TEXT OWNER-STATEMENT -->
# بيان مالك أدنى — توقيع واحد لإغلاق شرط G0

الحالة: DRAFT — NOT SIGNED
التاريخ: 2026-12-20
الموقّع: Kas — الحساب: uooouy
بصمة المفتاح العامة: SHA256:SkzCQ3TWsa8/0dnICwDuz8o1XAr58iYuzRjFjAp66AA
بصمة هذا البيان تُحسب خارجيًا من بايتاته كما هي؛ لا تُكتب داخله.
لا حقول فارغة في هذا البيان؛ توقيعه كما هو يعقد كل ما فيه.

## 1. حالة قرار الهوية (T0-01a)

- نص قرار الهوية T0-01 الموقّع بصمته SHA-256:
  `e1aadc1893eef5a7fafd28b151065190c0c6e75b0cad4256614515824d841d03`
- حالته ACTIVE، نافذ من دمجه في `ouuuv/maestro-uao` (PR #34،
  `main` عند `01b661da77e903ca28c53e0e33bc503e96e13558`، 2026-12-20).
- المستودع القانوني الوحيد هو `ouuuv/maestro-uao`؛ `uvvvuy/uao` نسخة
  غير معتمدة، لا تطوير فيها ولا نقل كود منها.
- أي تغيير لاحق في حالة القرار لا ينفذ إلا ببيان موقّع جديد يربط
  بصمة SHA-256 لهذا البيان بالحالة الجديدة وتاريخها.

## 2. ما لا يعقده هذا التوقيع

القرارات التالية مؤجلة صراحة، ولا ينعقد أيٌّ منها بهذا التوقيع،
ولا يُستنتج منها موقف للمالك: جملة التموضع والادعاء المركزي
ورقمه ومقياس القيمة وأول مستخدم؛ المعتمد البشري المسمى لقبول
DONE ومسار الاعتماد؛ الخلافة والمفتاح الثاني؛ ملكية منظمة
`ouuuv`؛ سياسة الملكية الفكرية والمساهمة وملكية البيانات؛
المدقق الخارجي؛ الإصدار الموسوم؛ تأكيد إعدادات secret scanning
وpush protection. كلٌّ منها ينعقد فقط ببيان موقّع لاحق يربط
بصمة SHA-256 لهذا البيان.

التوقيع: ملف منفصل (OWNER_STATEMENT_MINIMAL_UNSIGNED.md.sig)،
namespace: uao-owner-statement، لا يُلصق هنا.
<!-- END SIGNED TEXT OWNER-STATEMENT -->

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
  `15d920302e26d90292d64df6bd250059a81766cd2af2356dd13253c57bb95bfd`
- التوقيع المنفصل: `docs/OWNER_STATEMENT.md.sig` بجانب هذا الملف
  (نطاق التوقيع `uao-owner-statement`).

## طريقة التحقق الخارجي

التوقيع يغطي بايتات النص الموقّع وحده بين العلامتين، لا هذا الغلاف.
استخرج النص ثم تحقق:

```sh
sed -n '/<!-- BEGIN SIGNED TEXT OWNER-STATEMENT -->/{n;:a;/<!-- END SIGNED TEXT OWNER-STATEMENT -->/q;p;n;ba}' \
  docs/OWNER_STATEMENT.md > /tmp/owner-statement-signed-text.md
sha256sum /tmp/owner-statement-signed-text.md
# يجب أن يطابق: 15d920302e26d90292d64df6bd250059a81766cd2af2356dd13253c57bb95bfd
printf 'uooouy ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG91MLuhCv3yCv7n0solF9LHS183gPTU29JMBSYCWehH kas@uao\n' > /tmp/allowed_signers
ssh-keygen -Y verify -f /tmp/allowed_signers -I uooouy \
  -n uao-owner-statement -s docs/OWNER_STATEMENT.md.sig \
  < /tmp/owner-statement-signed-text.md
# المتوقع: Good "uao-owner-statement" signature for uooouy
```

أي تعديل حرف واحد في النص الموقّع يغيّر بصمته ويُفشل التحقق؛ عندها
يلزم بيان جديد موقّع يربط بصمة هذا البيان، لا تحرير هذا النص.
