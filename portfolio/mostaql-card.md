# Portfolio card copy for Mostaql

Two versions: Arabic (paste this one, Mostaql is Arabic) and English.

Fill in the live URL and the demo report URL after deployment.

---

## Arabic

**العنوان**

أداة فحص أمني للمواقع (Posture) — تقرير مرتّب بالخطورة مع إصلاح لكل مشكلة

**الوصف القصير**

أداة ويب من تصميمي تفحص موقعك وتُخرج تقريرًا أمنيًا مرتّبًا حسب الخطورة: ترويسات الحماية،
شهادة TLS، أعلام الكوكيز، الملفات والمسارات المكشوفة، وكشف إصدارات السيرفر. كل ملاحظة معها
الدليل، وشرح مبسّط لمعناها، والخطوة العملية لإصلاحها، مع تقرير قابل للطباعة والتصدير PDF.

**الوصف الكامل**

Posture أداة فحص أمني للمواقع من بناء فريق واحد: تُدخل نطاقًا تملكه، تُثبت ملكيتك له بسجل
DNS TXT أو بملف تحقّق، ثم تحصل على تقرير من صفحة واحدة:

- ترويسات الحماية: CSP (تحليل بند بند)، HSTS، X-Frame-Options، X-Content-Type-Options،
  Referrer-Policy، Permissions-Policy.
- TLS والشهادة: صلاحية السلسلة، تاريخ الانتهاء، البروتوكول المتفاوض عليه، ودعم TLS 1.0/1.1.
- أعلام الكوكيز: Secure و HttpOnly و SameSite.
- مسارات وملفات مكشوفة: 24 فحصًا لـ .git و .env والنسخ الاحتياطية وقواعد البيانات
  المصدّرة وقوائم المجلدات ولوحات التحكم، وكل فحص مؤكَّد بمحتوى الاستجابة لا بكود الحالة فقط.
- كشف الإصدارات والمحتوى المختلط.

مبني على Python و FastAPI مع كود منظّم ومُوثَّق، ولا يفحص إلا نطاقًا أثبت صاحبه ملكيته
(سجل DNS TXT أو ملف تحقّق)، مع منع الوصول للعناوين الداخلية وحدود واضحة لمعدل الفحص.

**المهارات/الوسوم**

Python، FastAPI، أمن المعلومات، فحص الثغرات، تطوير ويب، HTML/CSS، تقارير أمنية

**الروابط**

- الأداة: (الرابط بعد النشر)
- تقرير تجريبي حقيقي على موقعي: (رابط /demo بعد النشر)

---

## English

**Title**

Posture — website security audit tool with a severity-ranked, fix-ready report

**Short description**

A web tool that audits a site you own and returns a severity-ranked security report: security
headers, TLS and certificate health, cookie flags, exposed paths and files, version disclosure
and mixed content. Every finding includes the evidence, a plain language explanation and a
concrete fix. Printable and exportable as PDF.

**Full description**

Posture audits a domain you own. You prove ownership with a DNS TXT record or a verification
file, then get one report covering:

- Security headers: CSP evaluated directive by directive, HSTS, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cross-origin isolation.
- TLS and certificate: chain validation, expiry runway, negotiated protocol, obsolete TLS
  versions still accepted.
- Cookie flags: Secure, HttpOnly, SameSite.
- Exposed paths: 24 probes for .git, .env, config backups, SQL dumps, archives, directory
  listings, admin panels and framework endpoints, each confirmed from response content rather
  than a status code.
- Version disclosure and mixed content.

Built with Python and FastAPI: a small scanner interface per check, a registry, a SQLite
repository layer and a reportlab PDF exporter. Scanning is gated on proof of ownership, blocks
private and link-local addresses so it cannot be aimed at internal networks, and is rate limited
per host.

**Tags**

Python, FastAPI, security, penetration testing, web development, security reporting

**Links**

- Live tool: (after deployment)
- Real sample report on my own site: (/demo after deployment)

---

## Notes for the listing

- Keep both links: the tool URL and the sample report URL. The sample is what convinces a client.
- The thumbnail is `portfolio/thumbnail.png` (1200×630), generated from the real report numbers.
- If a client asks for their own site: they verify the domain, run the audit, and get the PDF.
- Do not describe it as a penetration test. It is a passive audit of what the site serves
  publicly; the report says so in its method section.
