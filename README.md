# THP — Homework Planner

เว็บจัดการการบ้านส่วนตัวและงานกลุ่ม พร้อมส่งภาพหลักฐาน ตรวจสอบก่อนรับแต้ม และแลกแต้มเป็นธีมเว็บไซต์

## โครงสร้างระบบ

- GitHub: shph-watko/THP
- Cloudflare Worker: thp
- App URL: https://thp.hr-phonixcenter.workers.dev
- SQLite database: Cloudflare Durable Object (THPDatabase)
- Image storage: Cloudflare R2 bucket thp-uploads (private)
- Scheduled reminder: every 15 minutes

หมายเหตุ: บัญชี Cloudflare ที่เชื่อมต่อมี D1 database ครบโควตา 10 ฐาน จึงไม่สร้างหรือลบฐานเดิมเพื่อโปรเจกต์นี้ ระบบนี้ใช้ SQLite-backed Durable Object แยกต่างหากภายใต้ Worker THP แทน

## ความสามารถในรุ่นเริ่มต้น

- Google OAuth sign-in และ session cookie แบบ HMAC
- บังคับล็อกอินก่อนเรียกข้อมูลส่วนตัว
- สร้าง แก้ไข ลบ และค้นหาการบ้านส่วนตัว
- งานกลุ่ม, รหัสเชิญกลุ่ม, ปฏิทิน และกำหนดส่ง
- ส่งหลักฐานรูป JPG/PNG/WEBP/GIF สูงสุด 8 MB ไป R2
- หลักฐานเป็น private object และอ่านได้ผ่าน API ที่ตรวจสิทธิ์
- Peer review: ผู้ส่งอนุมัติงานตัวเองไม่ได้; งานจะได้รับแต้มเมื่อผู้ตรวจอนุมัติเท่านั้น
- งานกลุ่ม: ผู้ตรวจที่เป็นสมาชิกกลุ่มสามารถอนุมัติ และระบบแจกแต้มให้สมาชิกกลุ่มคนละหนึ่งครั้ง
- point ledger พร้อม unique constraint ป้องกันการรับแต้มซ้ำ
- ร้านค้าและระบบแลกธีม
- แจ้งเตือนในเว็บ และแจ้งเตือนทางอีเมลเมื่อกำหนดค่า Gmail SMTP แล้ว
- Cron ตรวจงานใกล้ครบกำหนดทุก 15 นาที

## ต้องตั้งค่าก่อนใช้งานจริง

Worker และ R2 ถูกเตรียมไว้แล้ว แต่ Google OAuth และ Gmail SMTP ต้องใส่ credentials ของผู้ใช้เองใน Cloudflare Dashboard:

Cloudflare Dashboard → Workers & Pages → thp → Settings → Variables and Secrets

สร้าง secrets ต่อไปนี้ (SESSION_SECRET ตั้งค่าให้แล้วโดยระบบ):

| Secret | วิธีนำค่าไปใส่ |
|---|---|
| SESSION_SECRET | สร้างและตั้งไว้ใน Cloudflare ให้แล้ว ไม่ต้องตั้งเพิ่ม |
| GOOGLE_CLIENT_ID | OAuth Client ID จาก Google Cloud Console |
| GOOGLE_CLIENT_SECRET | OAuth Client Secret จาก Google Cloud Console |
| SMTP_USER | Gmail address ที่ต้องการใช้เป็นผู้ส่ง |
| SMTP_APP_PASSWORD | Gmail App Password 16 ตัว |

ห้าม commit credentials ลง GitHub และห้ามวาง Gmail App Password ใน frontend

รายละเอียดขั้นตอนอยู่ใน docs/SETUP.md และ docs/GOOGLE-AND-GMAIL-SETUP.md โดยหน้า Settings มีปุ่มทดสอบส่งอีเมล และหน้า Groups มีปุ่มเชิญเพื่อนด้วยอีเมล

## Latest UI and notification updates
- Bottom app-style navigation on phones and compact screens.
- Large centered modal notifications.
- Automatic urgency points calculated from the due date: more than 7 days = 20, 3–7 days = 30, 1–3 days = 40, 12–24 hours = 60, 3–12 hours = 80, 0–3 hours = 100. The server recalculates this on create/update; past deadlines are rejected.
- Optional Web Push on each device/browser, with enable, disable and test buttons. Email remains the primary channel.
- VAPID ECDSA keys are generated automatically by the Worker and stored inside the THP Durable Object; no VAPID secret setup is needed.

## Deploy ซ้ำด้วย Wrangler

โปรเจกต์มี wrangler.jsonc สำหรับผูก Worker, Durable Object SQLite, R2 และ Cron:

    npx wrangler login
    npx wrangler deploy

ก่อน deploy จากเครื่องตัวเองต้องติดตั้ง Node.js และ Wrangler ตามคู่มือ Cloudflare

## Local development

คัดลอก .dev.vars.example เป็น .dev.vars และกรอก OAuth credentials สำหรับ local development โดยตั้ง redirect URI เป็น http://localhost:8787/api/auth/callback ใน Google Cloud Console ด้วย

อย่า commit ไฟล์ .dev.vars

## ข้อจำกัดที่ควรรู้

- ระบบ peer review เป็นการอนุมัติโดยมนุษย์ ไม่ใช่ AI ตรวจว่ารูปเป็นงานจริงหรือถูกต้องตามเกณฑ์อาจารย์
- งานส่วนตัวต้องระบุอีเมลผู้ตรวจที่ไม่ใช่เจ้าของงานก่อนส่งหลักฐาน
- งานกลุ่มใช้สมาชิกกลุ่มเป็นผู้ตรวจได้ สมาชิกที่มีสิทธิ์รับรางวัลจะได้รับแต้มเมื่อหลักฐานของงานกลุ่มผ่านการอนุมัติ
- Gmail SMTP ยังต้องทดสอบจากบัญชีจริงหลังตั้งค่า App Password และทดสอบ endpoint ในหน้า Settings
