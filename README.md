# TrustVault
TrustVault is a web app for sharing private PDFs. I built it so a document owner can give another account View or Download access, remove that access later, and see what happened to the document in its audit trail.
## What the app does
- Create an account, log in, and upload a private PDF.
- See your own PDFs and PDFs shared with you.
- Share a PDF with an existing TrustVault account.
- Give View access for a page preview or Download access for the original PDF.
- Revoke access so the recipient's old links stop working.
- Delete a document from active use while keeping its audit history.
- View the document's audit trail as its owner.
## Tech stack
- Frontend: HTML, CSS, and JavaScript
- Backend: Python, Flask, SQLAlchemy, and Flask-Migrate
- Database: PostgreSQL
- PDF page previews: PyMuPDF
## Run locally
1. Create a PostgreSQL database named `trustvault`.
2. Open PowerShell in the `backend` folder and install the Python packages.
   ```powershell
   python -m venv venv
   .\venv\Scripts\python.exe -m pip install Flask Flask-SQLAlchemy Flask-Migrate "psycopg[binary]" python-dotenv PyMuPDF
   ```
3. Create a `.env` file inside `backend`. Use the database admin connection for the migration.
   ```dotenv
   DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/trustvault
   AUDIT_HMAC_KEY=YOUR_64_CHARACTER_HEX_KEY
   ```
   Generate the audit key once for this database and keep it for later verification.
   ```powershell
   .\venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   ```
4. Apply the existing migrations.
   ```powershell
   .\venv\Scripts\python.exe -m flask --app app db upgrade
   ```
5. Create a PostgreSQL login role called `trustvault_app`. As the database admin, run these grants in the `trustvault` database.
   ```sql
   GRANT CONNECT ON DATABASE trustvault TO trustvault_app;
   GRANT USAGE ON SCHEMA public TO trustvault_app;
   GRANT SELECT, INSERT ON public.users TO trustvault_app;
   GRANT SELECT, INSERT, DELETE ON public.login_sessions TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE ON public.documents TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON public.document_permissions TO trustvault_app;
   GRANT SELECT, INSERT ON public.audit_logs TO trustvault_app;
   GRANT SELECT, UPDATE ON public.audit_chain_state TO trustvault_app;
   GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO trustvault_app;
   ```
6. Change `DATABASE_URL` in `.env` to use the `trustvault_app` username and password. Start Flask.
   ```powershell
   .\venv\Scripts\python.exe -m flask --app app run
```
7. Open `http://127.0.0.1:5000/` and create two test accounts.
## Try the sharing flow
1. Log in as Account A and upload a sample PDF.
2. Open the PDF's preview URL as Account B before sharing. It should return `404`.
3. Share it with B using View permission. B should be able to preview it. The original PDF download should return `404`.
4. Change B's permission to Download and check that the PDF downloads.
5. Revoke B's access. Try the same preview and download URLs again. Both should return `404`.
6. Open Audit Trail as A and check the action, account, and time for each event.
## Verify the audit chain
From `backend`, verify the current chain and save a checkpoint outside the project folder.
```powershell
$checkpoint = Join-Path $env:USERPROFILE "trustvault-audit-checkpoint.json"
.\venv\Scripts\python.exe -m flask --app app verify-audit --save-checkpoint $checkpoint
```
To check against that saved checkpoint later, run:
```powershell
.\venv\Scripts\python.exe -m flask --app app verify-audit --checkpoint $checkpoint
```
See [THREATS.md](THREATS.md) for the access-control and audit test results. See [PROMPTS.md](PROMPTS.md) for how I used AI while developing the project.
## Live demo
Add the public URL here after deployment.