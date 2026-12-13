# TrustVault
TrustVault is a web app for sharing private PDFs. I built it so a document owner can choose who can preview or download a file, revoke access later, and check what happened in the audit trail.

**Live demo** [Open TrustVault](https://trustvault-fxek.onrender.com/)

## What the app does

- Sign up, log in, and upload private PDFs up to 5 MB.
- See your files under **Owned by me** and files from other users under **Shared with me**.
- Share a PDF with a registered TrustVault account. **View** allows a page preview. **Download** also allows access to the original PDF.
- Open **Manage access** to see the recipients and their current permissions. Share again to change a permission, or revoke access to block future requests from that recipient.
- Delete a document from active use while keeping its audit history.
- Open **Audit Trail** as the document owner to check the action, account, and time.
- Request a password reset link at your registered email address. The link expires after 15 minutes and can be used once. A successful reset ends existing sessions for that account.

## Tech stack

| Part | Tools |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask, SQLAlchemy, Flask-Migrate |
| Database | PostgreSQL |
| PDF previews | PyMuPDF |
| Reset email | Mailpit for local testing, Gmail API on Render |

## Run locally on Windows

Use Python, PostgreSQL, and PowerShell for these steps.

1. Create a PostgreSQL database named `trustvault`.
2. Open PowerShell in the project's `backend` folder. Create a virtual environment and install the dependencies.

   ```powershell
   python -m venv venv
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

3. Generate an audit key **once for a fresh database**. If you already have an audit history, use the original key for that database.

   ```powershell
   .\venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   ```

   Create `backend/.env` with the local admin connection and the key. Replace the placeholders with your own values.

   ```dotenv
   DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/trustvault
   AUDIT_HMAC_KEY=YOUR_64_CHARACTER_HEX_KEY
   ```

4. Apply the migrations using the admin connection.

   ```powershell
   .\venv\Scripts\python.exe -m flask --app app db upgrade
   ```

5. Create a PostgreSQL login role named `trustvault_app` and give it its own password. In pgAdmin, open **Query Tool** for the `trustvault` database using the admin account and run these grants.

   ```sql
   GRANT CONNECT ON DATABASE trustvault TO trustvault_app;
   GRANT USAGE ON SCHEMA public TO trustvault_app;

   GRANT SELECT, INSERT ON public.users TO trustvault_app;
   GRANT UPDATE (password_hash) ON public.users TO trustvault_app;
   GRANT SELECT, INSERT, DELETE ON public.login_sessions TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE ON public.documents TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON public.document_permissions TO trustvault_app;

   GRANT SELECT, INSERT ON public.audit_logs TO trustvault_app;
   GRANT SELECT, UPDATE ON public.audit_chain_state TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE ON public.password_reset_tokens TO trustvault_app;
   GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO trustvault_app;
   ```

6. Update `DATABASE_URL` in `backend/.env` to use the `trustvault_app` username and password. Keep the same `AUDIT_HMAC_KEY`. Start Flask from `backend`.

   ```powershell
   .\venv\Scripts\python.exe -m flask --app app run
   ```

7. Open [http://127.0.0.1:5000/](http://127.0.0.1:5000/) and create two test accounts.

## Try the sharing flow

1. Log in as Account A and upload a sample PDF. Use a separate browser session for Account B.
2. Before sharing, open the PDF's preview URL as B. It should return `404`.
3. As A, open **Owned by me → Manage access** and share the PDF with B using **View**. Check that B appears in the list with **View only**.
4. As B, check **Shared with me**. The preview should open and the original download URL should return `404`.
5. As A, share the same PDF with B using **Download**. Check that **Manage access** shows the updated permission and B can download the PDF.
6. Revoke B's access as A. B should disappear from **Manage access**, and B's old preview and download URLs should both return `404`.
7. As A, open **Audit Trail** and check the account and time for the upload, share, view, download, and revoke events.

## Try password reset locally

Start Mailpit in a separate terminal from the folder containing `mailpit.exe`.

```powershell
.\mailpit.exe --listen 127.0.0.1:8025 --smtp 127.0.0.1:1025
```

Add these settings to `backend/.env` and restart Flask.

```dotenv
RESET_EMAIL_PROVIDER=smtp
APP_PUBLIC_URL=http://127.0.0.1:5000
SMTP_HOST=127.0.0.1
SMTP_PORT=1025
SMTP_FROM=trustvault@example.test
SMTP_STARTTLS=false
```

From the login screen, click **Forgot password?** and enter a registered test email. Open the message in [Mailpit](http://127.0.0.1:8025/), follow the link, and set a new password. Check that the old password fails, the new password works, and the same link is rejected when used again.

## Email settings on Render

The live app uses the Gmail API for password reset emails. The authorized Gmail account sends the message to the user's registered email address. Set these variables in the Render web service.

| Variable | Value |
| --- | --- |
| `RESET_EMAIL_PROVIDER` | `gmail` |
| `GMAIL_SENDER` | Authorized sender Gmail address |
| `GMAIL_CLIENT_ID` | Google OAuth client ID |
| `GMAIL_CLIENT_SECRET` | Google OAuth client secret |
| `GMAIL_REFRESH_TOKEN` | Refresh token authorized with the Gmail send scope |
| `APP_PUBLIC_URL` | Public TrustVault URL |
| `SESSION_COOKIE_SECURE` | `true` for the HTTPS deployment |

Keep credentials in Render environment variables or your local `.env`. Keep the original `AUDIT_HMAC_KEY` for each database so existing audit entries can still be verified.

## Verify the audit chain

From `backend`, verify the current audit chain and save a checkpoint outside the project folder using a filename that does not already exist.

```powershell
$checkpoint = Join-Path $env:USERPROFILE "trustvault-audit-checkpoint.json"
.\venv\Scripts\python.exe -m flask --app app verify-audit --save-checkpoint $checkpoint
```

To check against the saved checkpoint later, set the same path and run the verifier again.

```powershell
$checkpoint = Join-Path $env:USERPROFILE "trustvault-audit-checkpoint.json"
.\venv\Scripts\python.exe -m flask --app app verify-audit --checkpoint $checkpoint
```

See [THREATS.md](THREATS.md) for the access-control and audit test results and [PROMPTS.md](PROMPTS.md) for how I used AI while developing the project.
