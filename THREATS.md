# TrustVault — Threats and Test Results

I tested TrustVault locally with two accounts. Account A uploaded the sample PDF. Account B was the recipient. I used separate browser sessions so I could check what each account could do with the same file.

## G1 — Opening a private document

A user might get a document URL before the owner shares it. Flask checks who is signed in and whether that user owns the document or has permission to access it.

I uploaded a PDF as Account A and opened its preview. Then I opened the same URL as Account B before sharing it. The preview opened for A, and B got `404 Not Found`.

## G2 — Using an old link after access is revoked

A recipient might save the preview or download URL while they have access. Flask checks the current permission in PostgreSQL on each request.

I gave Account B download access and checked that the links worked. Then I revoked access from Account A and tried both links again while B was still signed in. Both returned `404`, and the PDF disappeared from B's **Shared with me** list after refresh.

Revoking access blocks future requests. A PDF already downloaded by the recipient stays on their device.

## G3 — Downloading with View permission

A user with View permission might try the download URL directly. TrustVault serves a page image for preview and checks for Download permission separately before returning the original PDF.

With View permission, Account B could open the preview, but the download request returned `404`. After I changed the permission to Download, the same URL returned the PDF.

## G4 — A recipient trying owner actions

A shared user might try to share, revoke access to, or delete someone else's document. Flask checks ownership before changing the document or its sharing settings.

I signed in as Account B in Postman and checked the account using `/me`. I sent share, revoke, and delete requests for Account A's PDF. All three returned `404`, and B's existing Download permission still worked afterward.

I also deleted a separate sample PDF as Account A. The delete succeeded, the old file links returned `404`, and the audit history remained available to the owner.

## G5 — Reading or changing the audit trail

A recipient might try to read the audit trail, or someone with database access might try to change or remove an entry. The audit route checks that the requester is the owner or an admin. The Flask database role can read and insert audit entries. It has no permission to update, delete, or truncate them.

Each audit entry is linked to the previous one with an HMAC. The verifier checks the links and compares the chain against a checkpoint saved separately.

- The owner could open the audit trail. Account B could preview the shared PDF, but the same document's audit URL returned `404`.
- On the main database, the verifier returned `PASS: verified 82 audit entries.`
- A clean test database copy passed verification. After I changed the first entry's action in that copy, the verifier reported `Audit HMAC mismatch at position 1.`
- In a separate clean copy, I removed the entry at position 2. The verifier reported `Broken audit link at position 2.`

The separate checkpoint covers the history up to its saved position. A rollback of newer entries together with the database's chain state may go undetected until a newer checkpoint is saved.

## Manage access — Seeing who a document is shared with

The recipient list contains email addresses and permissions. When the **Manage access** panel requests that list, Flask checks that the signed-in user owns the active document. A signed-in recipient who requests the same permissions URL should receive `404`.

I checked the owner flow by sharing a PDF, changing the permission, and revoking access. The recipient list updated after each change.

## Forgot password — Reusing a reset link

TrustVault stores a hash of each reset token. A token expires after 15 minutes. On a successful reset, Flask marks the token as used, invalidates the account's other outstanding reset links and sessions, and writes a `password_reset` audit entry.

I tested the reset flow locally with Mailpit. After setting a new password, the old password failed and the new password worked. When I tried to use the same link again, the app rejected it.
