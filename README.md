# SecureMail – Enhanced Email Authentication & Access Control (prototype)

CSCI 3080 project prototype. It looks and behaves like a small mail client (Outlook/Gmail style) and demonstrates the two mechanisms from the report:

1. **Independent MFA** – a TOTP code from an authenticator app, never sent to the email account.
2. **Dynamic permission verification** – a server-side Boolean checked on *every* open; the sender can revoke it.

Access is granted only if **MFA = true AND Permission = true**. Any error while checking => denied (fail closed).

> This is a simulation. It does not connect to Microsoft Purview, Gmail, or any real mail service.

## Run it (about 2 minutes)

```bash
pip install -r requirements.txt
python app.py           # http://127.0.0.1:5000  (loads demo data automatically the first time)
pytest -v               # 45 automated tests
```

Other commands: `python seed.py` resets the demo data. `python demo_code.py sujal@gmail.com` prints a current MFA code in the terminal.
Set `SECURE_MAIL_DEMO=0` to switch off the demo helpers (phone, guide, one-click logins, reset) and see the production-like behaviour.

## What you get

| Screen | What it shows |
|---|---|
| **Sign in** | Step 1 of 2. One-click demo accounts (demo mode). |
| **Sender: Sent** (3-pane) | Message list with live access status, reading pane with your copy of the message, **who can read it** (Revoke / Restore / grant another person), opened counts, and an **access activity** timeline. |
| **Sender: New message** | Gmail-style compose. Body is encrypted before it is stored. |
| **Recipient: Inbox** (3-pane) | Subjects visible, content locked. Opening a message shows a 4-step verification tracker (signed in → authenticator code → permission check → decrypt) and the code box. |
| **Demo phone** | A separate window that acts as the recipient's authenticator app: live 6-digit code with a 30-second countdown. |
| **Account menu** | Stay signed in as both sender and recipient and switch between them in one browser window. |
| **Security log** | Every decision with both checks recorded, filterable. This is the evidence for the testing table. |
| **MFA setup** | Real QR code you can scan with Google/Microsoft Authenticator. |
| **Demo guide** | Step-by-step scripts for the four truth-table cases, plus a live coverage table that ticks off each case as you perform it. |

Works on phone-sized screens (bottom navigation, list → message), and in dark mode.

## Demo script (maps to report Section VII)

Open **Demo guide** in the app; the same steps with live progress:

| # | Do this | Expect |
|---|---|---|
| 1 | Sign in as Sujal. Open *Q3 Financial Report*. Click **Demo phone** and type the code. | "Access granted", message shown. All 4 steps green. |
| 2 | Open it again and type `000000` (a hijacked email account has no phone). | "That code didn't work". Message stays encrypted. |
| 3 | Avatar menu → *Add another account* → Nobel. *Sent* → *Q3…* → **Revoke** Sujal. | Status turns Revoked. Timeline shows the revoke and Sujal's earlier open/denial. |
| 4 | Switch back to Sujal. Wait for the phone's **next** code and enter it. | "Access revoked": MFA passed, permission failed. |
| 5 | Enter a wrong code while revoked. | Denied, and the screen does **not** say whether access was revoked (no information for someone without the phone). |
| 6 | As Nobel open **Security log** or the **Demo guide** coverage table. | All four MFA × Permission combinations recorded. |
| 7 | (Optional) Nobel clicks **Restore**; Sujal opens again with a fresh code. | Access granted again. |

Each code works **once** (replay protection). If you reuse one, wait for the ring on the phone to reach zero.

## Architecture

```
Browser ──> Flask server ──> SQLite
              │   ├─ users(password hash, TOTP secret, lockout state)
              │   ├─ messages(ciphertext, wrapped key)
              │   ├─ permissions(message_id, recipient, allowed BOOL, granted_at, revoked_at)
              │   └─ audit(every decision)
              └─ master.key (wraps per-message keys; kept outside the database)
```

Open flow: sign in → enter TOTP → server checks MFA **and** reads the current permission → only then unwraps the
message key and decrypts. Decryption keys never reach the browser; plaintext is sent only after both checks pass.

## Security controls implemented

| Control | Where |
|---|---|
| AES (Fernet: AES-128-CBC + HMAC), fresh key per message, keys wrapped by a master key | `create_message`, `evaluate_access` |
| Independent TOTP MFA (RFC 6238), ±30 s drift window | `verify_totp` |
| TOTP replay protection | `last_totp_step` |
| Lockout after 5 bad codes (5 min); lockout after 5 bad passwords | `verify_totp`, `login` |
| Permission checked server-side on every open | `check_permission` |
| Fail closed: any exception => deny, no content | `evaluate_access` |
| Only the original sender can revoke / restore / grant | `set_permission`, `add_recipient` |
| A message not addressed to you returns 404 (it does not exist for you) | `open_message` |
| UI never reveals permission status unless MFA passed (also in the recipient's own log) | `inbox.html`, `audit.html` |
| Salted password hashing, 30-minute sessions, HttpOnly cookies | werkzeug, `create_app` |
| CSRF tokens, CSP, `X-Frame-Options`, `Cache-Control: no-store`, no inline scripts/styles | `create_app` |
| Audit log of every attempt | `audit` |

## Testing (report Section VIII / Appendix C)

`pytest -v` → 45 tests. The four truth-table rows are tests T1–T4:

| Test | MFA | Permission | Expected | Result |
|---|---|---|---|---|
| T1 | True | True | Granted | Pass |
| T2 | True | False | Denied | Pass |
| T3 | False | True | Denied | Pass |
| T4 | False | False | Denied | Pass |

Also tested: the three report scenarios (S1–S3), restore after revoke, granting extra recipients, non-listed user, replay, expired code,
malformed / SQL-injection-style codes, attempts-left counter, MFA and password lockout, fail-closed when the permission table is unavailable,
ciphertext not plaintext at rest, only-sender-can-revoke (including a different sender), audit completeness, login required, role checks,
404 for messages not addressed to you, wrong-MFA-doesn't-reveal-revocation, compose validation and encryption, account switching, CSRF,
security headers, demo phone matches the server's accepted code, demo mode off, demo reset, and coverage tracking.

`docs/screenshots/` has 21 screenshots from a scripted browser run of all four scenarios (desktop, phone-size and dark mode). Suggested use:

| Report item | Screenshot |
|---|---|
| Figure 2 – successful authentication and authorized access | `08_scenario1_access_granted.png` |
| Figure 3 – access denied after revocation | `12_scenario3_denied_after_revoke.png` |
| Sender interface / revocation | `03_sender_message_detail.png`, `11_sender_revoked.png`, `14_sender_access_activity.png` |
| MFA step | `07_recipient_locked_message.png`, `06_demo_phone.png`, `09_scenario2_wrong_code.png` |
| Testing evidence (Appendix C) | `15_security_log.png`, `16_demo_guide_coverage.png` |
| Usability / responsive | `18`–`20` (phone size), `21_dark_mode.png` |

## Known limitations (put these in Section X)

- Simulation only: no real Microsoft Purview / Gmail integration; "sign in with Gmail" is a local password login.
- TOTP enrollment is shown to any logged-in recipient. A real system needs identity-proofed enrollment and secure recovery.
- The demo phone is a convenience that shows a user's live code to anyone who opens it. It exists only in demo mode and should never be deployed.
- Single-process Flask + SQLite over plain HTTP on localhost. Production needs HTTPS (HSTS), a real DB, high availability, and a KMS/HSM for the master key.
- The master key lives in a local file (`master.key`); anyone with server access can read every message.
- Revocation stops *future* opens only. It cannot recover text already read, copied, or screenshotted.
- Subjects are visible before MFA (like most mail systems); only bodies are protected.
- Rate limiting is per account, not per IP. No attachments, forwarding or reply in this prototype.
- Requires the server to be reachable (by design: no offline access).
