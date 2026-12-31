# JWT Decoder Studio

Decode JSON Web Tokens fully offline for ERA | CODE X. Paste a token and instantly read its header, payload and claims.

## Features
- Base64url decoding of header and payload with pretty-printed JSON
- Claims table explaining standard claims (iss, sub, aud, exp, nbf, iat, jti, alg, typ, kid…)
- Human-readable local + UTC times for iat / exp / nbf
- Live expiry status with countdown (Not expired / Expired / Not yet valid / No exp claim)
- Signature shown clearly as **NOT verified** — no secret is asked for or used
- One-tap sample token generated client-side (demo signature, not cryptographically signed)
- Copy buttons for header JSON, payload JSON and signature
- Clear error messages for malformed tokens; accepts an optional `Bearer ` prefix
- Black + Silver mobile-first responsive UI, works at 360px

## Security note
Decoding is not verification. Anyone can create a token that decodes — always verify the signature on your server with the real secret or public key before trusting any claim.

## How to run
Open `index.html` in any modern browser. No build step, no internet, no API keys. Tokens never leave your device.

## Files
- `index.html` — page structure
- `style.css` — Black + Silver responsive styling
- `script.js` — decoder logic (vanilla JavaScript)

---
DEVELOPER : PROFESSOR | PARI
TEAM : ERA | FAMILY
OWNER : 923369562099
★ Join WhatsApp Channel: https://whatsapp.com/channel/0029VbBGjOwHLHQS9vUIIl27
