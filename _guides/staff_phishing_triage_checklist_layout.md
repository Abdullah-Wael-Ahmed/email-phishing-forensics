# 1-Page Non-Technical Staff Phishing Triage Checklist (Layout Spec — Owner: Moustafa Ehab Abdelalim)

> **Grading Alert ([CET231_Project_Master_Book.pdf](file:///E:/UNI/Cyber/proj/CET231_Project_Master_Book.pdf), p. 24):**  
> - **What good looks like:** *"One-page checklist usable by non-technical staff."*  
> - **What to avoid:** *"A technical report that staff cannot apply."*  
>
> **Action for Moustafa:** Turn this blueprint into a crisp, visually scannable **single-page A4 PDF** (`controls/staff_phishing_triage_checklist.pdf`) using Word, Canva, or PowerPoint. Keep ZERO technical jargon (no "SPF", "RFC 7489", "Base64", or "magic bytes" on this handout!).

---

## Page Layout Structure (Fits on Exactly 1 Page!)

### Top Banner (Navy / Dark Slate Header)
- **Title:** **STOP. CHECK. REPORT.** — 60-Second Suspicious Email Check for Staff
- **Subtitle:** Quick daily guide from SU TECH Mock Security Operations (SOC) · Team C3-T02

---

### The 5-Step Quick Check (Numbered Visual Checkboxes)

1. **[ ] Check the Real Sender Address (Not Just the Name!)**
   - Click or expand the sender's name to see the full email address after `@`.
   - Watch for subtle spelling swaps (example: `sutech-m0ck` with a zero instead of `sutech-mock`, or unfamiliar endings like `.invalid` / `.test`).
   - *Why:* Attackers easily fake display names like "CFO" or "IT Helpdesk".

2. **[ ] Check Where a Reply Actually Goes**
   - Before replying to a sensitive request, check the **Reply-To** address.
   - If the email looks like it came from a manager or vendor but replies to a completely different external address, **STOP immediately**.

3. **[ ] Hover Before You Click — Better Yet, Type the Address Yourself**
   - Rest your mouse over any link (without clicking!) to preview the real website address.
   - Never click login links in urgent "account suspended" emails — open your browser and use your normal bookmark instead.

4. **[ ] Pause on Unexpected Attachments**
   - **Never open** attachments with double endings (like `Receipt.pdf.html` or `Label.pdf.js`), zipped files from unknown couriers, or Word/Excel files asking you to click **"Enable Content / Enable Macros"**.
   - Legitimate internal notices rarely demand enabling macros to read an invoice.

5. **[ ] Verify Urgent Money, Bank, or Credential Requests by Phone**
   - Any email demanding a **confidential urgent wire transfer**, **changed vendor bank/IBAN details**, or **2-hour account lockout** is a major red flag.
   - Always call the person back using a **known internal directory phone number** — never a phone number printed inside the suspicious email.

> **Important Note on Words Like "Password" (`TC-04` Guidance):**  
> Seeing the word **"password"** alone does **NOT** automatically mean an email is phishing! Routine IT expiry reminders mention passwords too. Check Steps 1–4 first — legitimate IT notices come from the exact official address, link only to the official portal, and **never** ask you to reply with your password.

---

### Bottom Traffic-Light Action Box (3 Columns Side-by-Side)

| GREEN — Looks Legitimate | AMBER — Something Feels Off | RED — Likely Phishing / Scam |
|---|---|---|
| Exact official sender, expected context, normal link/attachment. Proceed normally (still navigate to portals via bookmarks). | Unsure about sender, unexpected marketing redirect, or missing details. **Do NOT click or download.** Forward as an attachment to SOC for verification. | Fake lookalike address, mismatched Reply-To, urgent bank/IBAN change, `.docm`/`.zip`/`.pdf.html` attachment. **STOP — DO NOT CLICK, REPLY, OR OPEN.** Report immediately! |

### Footer Contact Strip
- **Report Suspicious Emails (Never Forward Unsafe Links Inline — Use "Report Phish" Button or Attach `.eml`):**  
  Email: `soc@sutech-mock.example` · Phone: Ext. `4400` · *"If you already clicked or opened a file, disconnect Wi-Fi and call SOC within 5 minutes — reporting early protects everyone."*
