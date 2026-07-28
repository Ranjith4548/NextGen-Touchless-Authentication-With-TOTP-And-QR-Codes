# Next Gen Touchless Authentication

This runnable one-file Flask project is modelled on the report you supplied. It has a dark neon interface and the full authentication flow:

1. Unique email and mobile-number registration.
2. Email confirmation before the account is activated.
3. A QR code for Google Authenticator / Microsoft Authenticator / Authy.
4. RFC 6238 six-digit TOTP login.
5. A Cyber Store-style dashboard with cart buttons, session timeout, and login history.
6. One-time backup recovery codes that regenerate the authenticator QR setup.

## Run in VS Code on Windows

1. Open this `next-gen-touchless-authentication` folder in VS Code.
2. Choose **Terminal → New Terminal**.
3. Paste these lines one by one:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   py -m pip install -r requirements.txt
   py app.py
   ```

   If `py` does not work, replace `py` with `python`.

4. Keep the terminal open. Open Chrome or Edge, click the address bar, type `http://127.0.0.1:5000`, and press Enter.

## Local demonstration flow

1. Click **Create account**, then enter an email and unique mobile number.
2. With no SMTP configuration, the confirmation page displays a safe local **demo email link**. Click it.
3. Scan the QR code in an authenticator app and save the eight recovery codes.
4. Open **Secure Login**, enter the email and the current six-digit authenticator code.
5. The Cyber Store dashboard opens. Add products, inspect authentication activity, or log out.
6. To test recovery, open **Recovery**, enter the email and one saved recovery code, then scan the replacement QR code.

## Sending real confirmation emails (optional)

The program runs without any email account. For real email delivery, set these environment variables before running the app:

```powershell
$env:SMTP_HOST = "smtp.example.com"
$env:SMTP_PORT = "587"
$env:SMTP_FROM = "your-address@example.com"
$env:SMTP_USERNAME = "your-address@example.com"
$env:SMTP_PASSWORD = "your-app-password"
$env:SMTP_USE_TLS = "1"
py app.py
```

Never write an SMTP password directly inside `app.py`, and use an app password rather than your normal mailbox password.

## Security notes

- TOTP secrets are encrypted locally using Fernet. The local key is saved in `instance/totp-encryption.key`; do not delete or share it.
- User data and logs are stored in `instance/touchless_authentication.db`; do not share it.
- A QR scan proves possession of the authenticator setup secret. It does **not** prove that the scanning phone owns the mobile number. Real mobile-number proof requires a verified SMS or mobile-app step.
- This is suitable for a college demonstration. Use HTTPS, a managed key store, server-side rate limiting, an external transactional email service, and a production WSGI server before real deployment.
