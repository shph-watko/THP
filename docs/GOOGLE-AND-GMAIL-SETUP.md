# Google OAuth และ Gmail SMTP

## Google OAuth

Authorized redirect URI:

    https://thp.hr-phonixcenter.workers.dev/api/auth/callback

Secrets ที่ต้องตั้ง:
- GOOGLE_CLIENT_ID
- GOOGLE_CLIENT_SECRET
- SESSION_SECRET

Google OAuth scope ที่ร้องขอ: openid, email, profile เท่านั้น ไม่มีการขออ่าน Gmail หรือ Google Drive

## Gmail SMTP

Worker secrets:
- SMTP_USER: อีเมล Gmail ที่ใช้ส่ง (เพิ่มเป็น Text variable หรือ Secret ก็ได้)
- SMTP_APP_PASSWORD: App Password 16 ตัว

การเชื่อมต่อ:
- Host: smtp.gmail.com
- Port: 465
- TLS: implicit TLS
- Authentication: SMTP AUTH LOGIN

แนะนำให้แยกบัญชี Gmail สำหรับส่งอีเมลระบบ หากไม่ต้องการใช้บัญชีส่วนตัว โดยเก็บ App Password เป็น Cloudflare Worker Secret เท่านั้น

## ตรวจสอบ

หลังตั้ง secrets แล้ว เปิดหน้า Settings ของ THP และกดทดสอบอีเมล หากส่งไม่ได้ให้เปิด Worker Logs ตรวจ error โดยไม่เผยแพร่ credentials หรือ App Password ให้ผู้อื่น
