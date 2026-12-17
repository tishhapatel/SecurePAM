# SecurePAM M.Tech Thesis — Review & Submission Checklist (Deliverable 8)

## 1. Mandatory Personal & Institutional Placeholders to Replace Before Submission
Search for `[INSERT` in `D:\SecurePAM_Thesis\10_Final_Thesis\SecurePAM_MTech_Thesis.docx` and fill in your verified university details before final printing/submission (never fabricate signatures or institutional approvals):

- [ ] **Cover Page & Title Block**:
  - `[INSERT DEPARTMENT NAME]`
  - `[INSERT SCHOOL NAME — e.g., School of Cyber Security and Digital Forensics]`
  - `[INSERT STUDENT FULL NAME — e.g., Tisha Patel]`
  - `[INSERT ENROLLMENT NUMBER]`
  - `[INSERT INTERNAL SUPERVISOR NAME]` and `[INSERT DESIGNATION]`
  - `[INSERT SUBMISSION MONTH, YEAR]`
- [ ] **Declaration of Authorship**: Confirm student full name, registration number, internal supervisor name, date, and wet/digital signature.
- [ ] **Certificate & Certificate of Original Work**: Confirm supervisor name, designation, department/school, and obtain official supervisor signature after review.
- [ ] **Section 1.9 (Research Contributions)**: Review and confirm/personalize the distinction between pre-existing open-source/repository modules and your own deployment, hardening, personalization, and experimental contributions.
- [ ] **Acknowledgement**: Replace supervisor/department placeholders and add External Supervisor / Internship Organization if applicable.
- [ ] **Candidate Bio-Data**: Fill in postal address, institutional email, B.Tech/B.E. details, and internship/experience details.
- [ ] **Optional NFSU Crest Logo**: Insert the official high-resolution NFSU University Emblem at the top of Page 1 in Word if required by your department's binding circular.

## 2. Open Experimental / Interactive Items (Transparently Disclosed in Thesis)
- [ ] **Live Phone TOTP & All-5-Inbox Email OTP Confirmation**: All 5 accounts (`tisha.admin`, `tisha.operator`, `tisha.approver`, `tisha.auditor`, `tisha.viewer`) are enrolled in Microsoft Authenticator and Gmail SMTP returned `HTTP 204` (with verified OTP dispatches to masked user mailboxes), while scripted TOTP and negative tests all passed. Perform one interactive login pass on your phone and all 5 inboxes before your live viva demo.
- [ ] **Cleanup of Temporary Enrollment HTML**: Once you confirm all 5 mobile Authenticator logins work cleanly on your phone, delete `<local-scratch-dir>/ms_authenticator_enroll.html` (kept locally only as fallback until confirmed).
- [ ] **Live Windows RDP Target (Optional Future/Post-Lab Addition)**: Currently documented transparently as *Unit-Tested; Live Target Blocked* because the laptop runs Windows 11 Home (no Hyper-V/`TermService`). If you later provision a Windows Server Evaluation VM in VMware Workstation, run `scripts/windows-target-setup.ps1` and update Table 7.5.

## 3. Quality, Privacy & Academic Integrity Verification Checklist
- [x] **Zero Personal Email Leakage**: All personal Gmail addresses sanitized to `*.example` aliases in thesis text, tables, diagrams, and screenshots.
- [x] **Zero Secret Leakage**: Zero passwords, Base32 TOTP seeds, Gmail App Passwords, OpenBao unseal keys, JWTs, or private keys appear in any thesis document, diagram, or appendix.
- [x] **Zero Fabricated Data or Citations**: All 40 bibliography entries verified (exact authors, years, venues, RFCs, DOIs); all experimental numbers loaded directly from `live_performance_and_resources.json` and unmodified test outputs.
- [x] **Honest Technical Accuracy**:
  - Risk engine described strictly as deterministic 10-factor rule scoring (not ML/AI).
  - MITRE ATT&CK SSH analyzer described strictly as post-session analysis (not inline real-time blocking).
  - Microsoft Authenticator described strictly as RFC 6238 TOTP (not Entra ID).
  - Standard Web Proxy described without claiming automatic form-level credential injection.
  - All 2 pre-existing backend test failures (`test_openbao_aws_provision.py:245`, `test_web_isolation.py:276`) and 3 hardcoded-DSN migration test errors (`test_migrations.py:22-26`) disclosed candidly.
- [x] **Source-Code Preservation (`d:\SecurePAM`)**: Verified via `git status --short` that zero files inside `d:\SecurePAM` were modified during thesis generation and nothing was pushed to GitHub.
- [x] **Formatting & Rendering**: NFSU serif typography (Times New Roman 12pt, 1.5 spacing, justified), Roman preliminary page numbers, Arabic body page numbers starting at Chapter 1, chapter running headers, native Word TOC/LOF/LOT updated via Word COM automation, 28 embedded high-resolution figures (18 diagrams + 6 charts + 4 live UI screenshots), and cleanly rendered PDF inspected.
