# คู่มือติดตั้งและเปิดใช้งาน THP

## สถานะทรัพยากร

- Repository: https://github.com/shph-watko/THP
- Worker: thp
- URL: https://thp.hr-phonixcenter.workers.dev
- R2 bucket: thp-uploads (สร้างแล้ว)
- Durable Object class: THPDatabase (ประกาศใน Worker migration)
- Cron: ทุก 15 นาที

## 1. ตั้งค่า Google OAuth

1. ไปที่ https://console.cloud.google.com/
2. สร้างหรือเลือก Google Cloud project
3. เปิด Google Auth Platform / OAuth consent screen และกรอกชื่อแอป THP
4. ถ้าอยู่ในสถานะ Testing ให้เพิ่มอีเมลผู้ใช้ทุกคนที่ต้องการทดสอบใน Test users
5. สร้าง OAuth Client ID ประเภท Web application
6. ใส่ Authorized redirect URI ให้ตรงทุกตัวอักษร:
   https://thp.hr-phonixcenter.workers.dev/api/auth/callback
7. บันทึก Client ID และ Client Secret

ใน Cloudflare Dashboard → Workers & Pages → thp → Settings → Variables and Secrets เพิ่ม:
- GOOGLE_CLIENT_ID = ค่า Client ID
- GOOGLE_CLIENT_SECRET = ค่า Client Secret

ข้อควรระวัง: OAuth consent screen แบบ Testing อาจจำกัดผู้ใช้ไว้เฉพาะ test users จนกว่าจะ publish/ผ่านการตรวจตามเงื่อนไข Google

## 2. SESSION_SECRET

ฉันสร้างค่าสุ่มความยาว 48 bytes และตั้งเป็น Worker Secret ชื่อ SESSION_SECRET ใน Cloudflare ให้แล้ว จึงไม่ต้องตั้งค่านี้เพิ่ม หากต้อง rotate secret ในอนาคต ให้สร้างค่าสุ่มใหม่ เช่น:

    openssl rand -hex 32

แล้วอัปเดต Secret ชื่อ SESSION_SECRET ใน Cloudflare เท่านั้น การ rotate จะทำให้ session ที่ล็อกอินอยู่เดิมหมดอายุและต้องล็อกอินใหม่

## 3. ตั้งค่า Gmail App Password

1. ใช้บัญชี Gmail ที่ต้องการให้ THP ส่งอีเมลออก
2. เปิด 2-Step Verification ในบัญชี Google
3. เปิดหน้า Google Account → Security → App passwords
4. สร้าง App Password ชื่อ THP
5. นำ App Password 16 ตัวไปเพิ่มใน Cloudflare Secret ชื่อ SMTP_APP_PASSWORD
6. เพิ่ม SMTP_USER เป็น Text variable หรือ Secret ที่มี Gmail address ผู้ส่ง ตรวจสอบอีกครั้งหลัง Deploy เพราะการอัปโหลดโค้ดผ่าน API อาจลบตัวแปรข้อความที่ไม่ได้แนบไปกับ metadata
7. ในหน้า Settings ของ THP เปิดอีเมลแจ้งเตือน และทดสอบส่งอีเมล

แอปส่ง SMTP ผ่าน TLS ไปที่ smtp.gmail.com พอร์ต 465 ใช้ App Password ฝั่ง Worker เท่านั้น ห้ามใช้รหัสผ่าน Gmail ปกติ และห้ามใส่ App Password ใน GitHub

App Password อาจไม่แสดงในบัญชี Google Workspace หรือบัญชีที่มีนโยบายความปลอดภัยบางชนิด หากไม่มีเมนูนี้ ให้ตรวจนโยบายผู้ดูแลระบบ Google ก่อน

## 4. ทดสอบระบบ

1. เปิด https://thp.hr-phonixcenter.workers.dev
2. ล็อกอินด้วยบัญชีที่เพิ่มใน Google OAuth consent screen
3. สร้างงานส่วนตัว โดยใส่อีเมลผู้ตรวจเป็นอีเมลของเพื่อนอีกคนหนึ่ง
4. ให้เพื่อนล็อกอินด้วยอีเมลนั้นและกดยอมรับคำเชิญ
5. ผู้ส่งอัปโหลดรูปหลักฐาน
6. ผู้ตรวจเปิดศูนย์ตรวจงาน กดอนุมัติหรือส่งกลับแก้ไข
7. เมื่ออนุมัติแล้ว ตรวจสอบแต้มในหน้า แต้มและธีม
8. สร้างกลุ่มและทดสอบส่งงานกลุ่มโดยสมาชิก
9. แลกธีมและ reload หน้าเว็บ
10. ทดสอบอีเมลจาก Settings หลังตั้งค่า Gmail secrets
11. ทดสอบ Cron ด้วยงานที่ใกล้ถึงกำหนด โดยตรวจ Logs ของ Worker

## 5. Web Push (optional)

No external push provider account or manual VAPID setup is required. The Worker generates an ECDSA P-256 VAPID key pair the first time it is needed and persists it inside the THP Durable Object. Each user enables Push from Settings on each device/browser, grants browser notification permission, and can send a test notification. Email continues as the primary channel. On Android, use a supported browser such as Chrome and open the HTTPS Worker URL rather than an embedded in-app browser if the Push API is unavailable.

## 6. Urgency-based points

Points are computed from the time remaining until the selected due date, with a 20-point base and higher values for closer deadlines: over 7 days = 20; 3–7 days = 30; 1–3 days = 40; 12–24 hours = 60; 3–12 hours = 80; 0–3 hours = 100. The UI previews the reward; the Worker recalculates it server-side. Deadlines must be in the future.

## 7. Local development

1. ติดตั้ง Node.js รุ่น LTS
2. clone repository และเข้าโฟลเดอร์ THP
3. ใช้ .dev.vars.example เป็นแม่แบบ สร้าง .dev.vars จริง
4. สำหรับ local Google OAuth ให้เพิ่ม redirect URI:
   http://localhost:8787/api/auth/callback
5. สั่ง:

    npx wrangler dev

6. deploy production:

    npx wrangler deploy

การทดสอบ local จะใช้ Durable Object และ R2 binding ที่ Wrangler จำลองให้ตามสภาพแวดล้อม local ส่วนข้อมูล local แยกจาก production
