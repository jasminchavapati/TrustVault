# How I Used AI on TrustVault
I used AI to get code examples, understand errors, and plan tests. I worked through the features one at a time and checked the results in my local app using Chrome, Postman, pgAdmin, and PowerShell.
## 1. PDF upload and preview
I asked AI how to store and serve PDFs and how to let a recipient preview a file. An early snippet used `deferred=True` directly on `db.Column`. That suggestion was corrected to SQLAlchemy's `deferred(...)` mapping, so the PDF bytes are loaded when the route needs them.
I tested the preview with two accounts. The owner could open the file, and the other account got `404` before it was shared. After I gave the second account View permission, it could see the page preview while the original PDF download still returned `404`.
## 2. Sharing, revoke, and ownership
I asked AI for help connecting the sharing routes to the frontend and for steps to test the same document with two accounts. I used an ordinary recipient account in Postman to check that the server rejected share, revoke, and delete requests for a PDF owned by someone else.
For the revoke test, I kept the recipient signed in and reused the preview and download links that had worked earlier. Both returned `404` after the owner revoked access. Keeping the same session helped me check that the result came from the permission change.
## 3. Audit log protection and verification
I asked AI how to protect the audit log. The first audit version saved events and displayed them in the dashboard. I added a separate PostgreSQL role for Flask so it could read and insert audit records while existing entries stayed protected from updates and deletions by that role.
I then added an HMAC chain and a saved checkpoint to check whether audit history had changed. The normal audit history passed verification. In isolated database copies, changing the first entry produced an HMAC mismatch, and removing the entry at position 2 produced a broken-link error. I recorded those results in `THREATS.md`.
## 4. Frontend design
I asked AI to improve the layout after the main features worked. One version included a vault illustration. I wanted a colorful interface made with CSS, so I used the version with gradients and separate colors for upload, document lists, and actions. After replacing the frontend file, I ran the final G1–G5 checks on my local app.