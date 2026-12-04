# Vet Clinic 2008

## تشغيل الموقع على Windows

1. افتح **تشغيل الموقع.cmd** واترك النافذة مفتوحة. ممكن كمان تشغّل `node scripts/start-local.mjs` باستخدام Node.js 24 أو أحدث.
2. افتح [الموقع](http://localhost:8787/) أو [لوحة الإدارة](http://localhost:8787/#/admin).
3. في أول تشغيل، البرنامج بيولّد كلمة مرور محلية ويكتب مسارها في نافذة التشغيل. افتح الملف `.vet-local/admin-password.txt` واستخدم الكلمة لتسجيل الدخول.

المحاضرات والسكاشن والأسئلة والملفات بتتحفظ في `.vet-local/site.sqlite`. المجلد مستبعد من Git وبيحتوي على بيانات التشغيل وكلمة المرور المحلية. ملف `Vet Clinic - Preview.html` بيفتح معاينة للتصميم، وزر الإدارة فيه بيوصّلك للوحة المحلية بعد تشغيل الموقع.

## البناء والتحقق

```sh
node scripts/build.mjs
node scripts/validate-artifact.mjs
node scripts/export-preview.mjs
```

عدّل `worker/index.js` لتغيير الموقع. البناء بيجهّز `dist/server/index.js` وبيضمّن الأيقونات. أمر المعاينة بيحدّث ملف HTML من نفس المصدر.

## Cloudflare Workers

الرفع على GitHub يشمل ملفات المصدر و`wrangler.jsonc`. ملف `dist` بيتولّد في خطوة البناء.

1. اربط مستودع GitHub بـ Cloudflare Workers Builds أو استخدم Wrangler من جهاز مسجّل الدخول لحساب Cloudflare. اختار اسم Worker مميز في حسابك، وفعّل خدمة R2. لو عندك قاعدة D1 أو حاوية R2 موجودة، ضيف `database_id` و`bucket_name` للربط بالموارد المقصودة.
2. اضبط سر `ADMIN_PASSWORD` من إعدادات Worker. استخدم كلمة عشوائية قوية بطول 24 إلى 128 حرفًا. للموقع المنشور بالفعل، الأمر `npx wrangler secret put ADMIN_PASSWORD` يطلبها تفاعليًا. استخدام كلمة جديدة يُنهي صلاحية جلسات الإدارة السابقة.
3. في Workers Builds استخدم `node scripts/build.mjs` كأمر البناء و`npx wrangler deploy` كأمر النشر. من جهازك شغّل نفس الأمرين. إعدادات Wrangler تسمح بتجهيز موارد جديدة تلقائيًا عند أول نشر.
4. طبّق ملفات تهيئة الجداول باستخدام `npx wrangler d1 migrations apply DB --remote` بعد إنشاء القاعدة. لو النشر من لوحة Cloudflare، تقدر تنسخ معرّف القاعدة إلى الإعداد المحلي قبل تشغيل أمر التهيئة. بعدها افتح الموقع المنشور وجرب الدخول ورفع ملف ونشر محاضرة.

التشغيل المحلي وCloudflare لكل منهم بياناته. تجهيز قاعدة جديدة ينشئ الجداول فارغة. إعدادات النشر الأصلية الخاصة بـ OpenAI Sites موجودة في `.openai/hosting.json`.
