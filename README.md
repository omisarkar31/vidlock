# VidLock v2 — Telegram স্টোরেজ + Turso ডাটাবেস (ফ্রি)

ভিডিও Telegram-এ থাকে (file_id), ডাটাবেস Turso-তে। Render ঘুমালে/রিস্টার্টে কিছু মোছে না।

## Environment Variables (Render)
BOT_TOKEN, ADMIN_USER, ADMIN_PASS, NODE_ENV=production,
TURSO_DATABASE_URL (libsql://...), TURSO_AUTH_TOKEN, ADMIN_TG_ID (তোমার Telegram সংখ্যা-ID)
ঐচ্ছিক: ADSGRAM_BLOCK_ID, ADSGRAM_SECRET

## ভিডিও দেওয়ার নিয়ম
1. বটের চ্যাটে ভিডিও পাঠাও (শুধু ADMIN_TG_ID থেকে নেওয়া হয়)
2. /admin.html → লগইন → ভিডিও বেছে টাইটেল/থাম্বনেইল/অ্যাড সংখ্যা দিয়ে প্রকাশ
