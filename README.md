# BuildAI: server with real payment verification

## What this does
- Login/signup (passwords hashed, JWT)
- Razorpay: card, UPI, netbanking. Price is set on the server only.
- Payment protection: signature check + Razorpay API double-check + webhook backup
- Plan activates the moment payment is verified (a few seconds)
- Plan limits (websites/apps) enforced on the server
- Claude API key stays on the server

## Setup (about 30 minutes)
1. **Razorpay**: create an account at razorpay.com, finish KYC, stay in TEST mode first.
   Dashboard > Account & Settings > API Keys > copy Key ID and Key Secret.
2. **Database**: create a free Postgres on Supabase or Neon. Copy the connection string.
3. **Claude API key**: console.anthropic.com > API Keys.
4. Copy `.env.example` to `.env` and fill every value. Never commit `.env`.
5. Run locally: `npm install` then `npm start`, open http://localhost:3000
6. **Deploy** on Render or Railway (Node web service). Add the same values as environment variables.
7. **Webhook** (important backup): Razorpay Dashboard > Webhooks > Add
   - URL: `https://YOUR-APP-URL/api/webhook`
   - Secret: same as RAZORPAY_WEBHOOK_SECRET
   - Event: `payment.captured`
8. **Test** with Razorpay test cards/UPI. When everything works, switch to Live keys.

## Notes
- Money is settled to your bank account in Razorpay (not to a UPI ID).
- Add a Terms/Refund policy page; Razorpay asks for it during KYC.
- Weekly plan lasts 7 days, monthly plans 30 days. After that the user falls back to Free.
- This code was syntax-checked but not run against live Razorpay/Postgres. Test in Razorpay test mode before going live.
