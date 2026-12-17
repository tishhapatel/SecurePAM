# SecurePAM — M.Tech Thesis Outline, Template Compliance & Execution Plan (Stage 2)

## 1. NFSU Official Thesis Template Compliance Audit
Inspected all 29 pages of the uploaded **National Forensic Sciences University (NFSU), Gandhinagar Campus** thesis template:
- **Institution**: National Forensic Sciences University, Knowledge | Wisdom | Fulfilment, An Institution of National Importance (Ministry of Home Affairs, Government of India), Gandhinagar Campus, Gujarat.
- **Visual Design**: NFSU official logo header on cover page + subtle centered NFSU crest/book watermark; serif academic typography (12 pt body, 1.5 line spacing, justified alignment, 1-inch margins, bold `Chapter N` + Title headers, running header `CHAPTER N. TITLE` with horizontal rule on continuation pages); bottom-centered Roman numerals (`i..vii`) for preliminary pages and Arabic numerals (`1..N`) for main text.
- **Front Matter Order**: Cover/Title Page → Declaration of Authorship (6 clauses) → Certificate (Supervisor) → Certificate of Original Work (Supervisor & Scholar, adapted from PhD to M.Tech) → Abstract (**300–500 words**) + Keywords → Table of Contents → List of Figures → List of Tables → Abbreviations → Notations.
- **Back Matter Order**: Acknowledgement (**150–300 words**) → Appendices → Bio-data → Bibliography (**Author–Year in-text citations**, alphabetical bibliography per template pages 12, 19, 20, and 29).
- **Captions & Numbering**: Table captions **above** tables (`Table X.Y: ...`), figure captions **below** figures (`Figure X.Y: ...`), numbered algorithms (`1: ...`), right-numbered equations `(X.Y)`.

## 2. Proposed Chapter Structure & Word / Page Allocation
To combine NFSU's exact visual/editorial template with the comprehensive M.Tech Cybersecurity engineering dissertation scope requested in Section 9, we propose **9 Chapters + Appendices** (~**24,000–28,000 words**, **~95–115 formatted pages**):

| Section / Chapter | Target Words | Est. Pages | Core Technical Scope |
| :--- | ---: | ---: | :--- |
| **Preliminary Pages** (Cover, Declaration, Certificates, Abstract 350–450w, TOC, LOF, LOT, Abbreviations, Notations) | 1,200 | 10 | Exact NFSU front matter (placeholders for signatures/approvals) |
| **Chapter 1: Introduction** | 2,400 | 8 | Background, PAM taxonomy (vs IAM/IGA/SIEM/VPN), SMB problem statement, motivation, aim, 6 measurable objectives, 6 research questions, scope, explicit contribution attribution, organization |
| **Chapter 2: Literature Review and Existing Systems** | 3,600 | 13 | PAM literature, NIST SP 800-207 Zero Trust, access control models (DAC/MAC/RBAC/ABAC/RAdAC/JIT), OIDC/PKCE/TOTP/Email OTP, credential vaulting, session brokering & browser isolation, deterministic vs ML risk scoring, MITRE ATT&CK & SIEM, verified comparison of CyberArk/BeyondTrust/Delinea/PAM360/Teleport/OpenBao/Guacamole, research gap |
| **Chapter 3: Research Methodology and Requirements Analysis** | 2,400 | 9 | Design Science Research (DSR) + iterative prototype/experimental evaluation, functional & non-functional requirements, actual vs recommended hardware/WSL2/Docker specs, full verified software stack inventory, actor/use-case analysis, feasibility, research ethics |
| **Chapter 4: Proposed System Design and Architecture** | 3,800 | 15 | 12-layer architecture, component communication, Keycloak OIDC + Dual-MFA (`SecurePAM Browser MFA`), PostgreSQL RBAC separation of duties, exact deterministic risk engine equations & worked examples, JIT lifecycle, OpenBao TLS vault, SSH/RDP/Web Proxy/Browser Isolation designs, 21-table DB ER architecture, Docker network/trust boundaries, STRIDE threat model |
| **Chapter 5: Technologies and System Implementation** | 4,200 | 16 | Implementation details for React/Vite, FastAPI/SQLAlchemy, PostgreSQL/Alembic, Redis, Keycloak + custom Java 17 SPIs (`SecurePamOtpEventListenerProvider`, `EmailOtpAuthenticator`), sanitized personalized identity setup, OpenBao Raft/TLS/policies, NGINX, Docker/WSL2, Risk & Policy Engine pseudocode, SSH/RDP/Web Proxy/Browser Isolation, post-session MITRE ATT&CK analyzer, Wazuh 4.9.2 rules `100100–100130`, Prometheus/Grafana, API inventory, genuine implementation challenges & fixes |
| **Chapter 6: System Workflow and Functional Modules** | 2,600 | 10 | End-to-end workflows (Auth, RFC 6238 TOTP, Email OTP, Asset Registration, Request, Risk, Approval, JIT, SSH, RDP, Web Proxy, Browser Isolation, Vault Checkout, Recording, SIEM, Revocation/Expiry) + complete 16-step verified live case study |
| **Chapter 7: Testing, Experimental Evaluation and Results** | 3,600 | 14 | Test methodology, unit/integration results (`876/898` backend, `101/101` policy-engine, `85/85` frontend, exact root causes of 2 drift failures & 3 DSN errors), live Auth/MFA/RBAC tests, Loghub 2,082-event risk calibration (625 holdout F1=`1.00`), Atomic Red Team 65-attack + 30-benign MITRE evaluation (F1=`0.9167` vs `0.169` baseline), JIT revocation, Vault audit, Recording, Wazuh (`432+` alerts, 12 rules), Prometheus/Grafana, live measured performance & resource metrics, restart persistence, charts & critical discussion |
| **Chapter 8: Comparative Analysis, Security and Cost Evaluation** | 2,400 | 9 | Verified comparison vs commercial/OSS PAM, SMB TCO/cost-effectiveness analysis in INR (distinguishing zero license fee from operational TCO, no invented commercial pricing), NIST SP 800-207 / CSF 2.0 / 800-53 / ISO 27001:2022 / CIS v8 / MITRE / OWASP alignment mapping, threat mitigation analysis, honest security & operational limitations |
| **Chapter 9: Conclusion and Future Scope** | 1,500 | 6 | Summary, objective-to-evidence mapping, genuine contributions, SMB & educational significance, transparent limitations, prioritized future roadmap (FIDO2/WebAuthn, real-time inline SSH policy, automated credential rotation, Kubernetes HA, live Windows RDP) |
| **Back Matter** (Acknowledgement 200w, Appendices A–F, Bio-data, Verified Bibliography 35+ Author–Year references) | 2,500 | 12 | Complete operational/API/schema/pseudocode/test appendices + verified scholarly & standards bibliography |

## 3. Research Questions (RQ1–RQ6)
- **RQ1 (Open-Source Feasibility)**: Can an integrated, modular PAM platform assembled exclusively from open-source components satisfy core enterprise PAM controls (identity federation, MFA, RBAC, vaulting, brokering, recording, and SIEM) within SMB hardware constraints?
- **RQ2 (Risk-Adaptive Authorization)**: How effectively does an explainable, deterministic weighted risk engine calibrated on empirical server authentication logs (Loghub) separate malicious access attempts from legitimate administrative workflows without black-box ML opacity?
- **RQ3 (JIT & Credential Protection)**: How reliably can short-lived Just-in-Time grants paired with scoped, non-root vault tokens eliminate standing credentials and enforce rapid upstream session revocation?
- **RQ4 (Session Accountability & Threat Detection)**: To what extent does a deterministic MITRE ATT&CK SSH command analyzer improve privileged threat detection recall over legacy keyword rules while maintaining zero false positives on routine Linux administration?
- **RQ5 (Multi-Protocol Governance)**: How cleanly can SSH, standard HTTP reverse-proxying, isolated Chromium rendering, and Guacamole RDP brokering be unified under one authorization and forensic recording pipeline, and what host-level constraints limit RDP verification?
- **RQ6 (SMB Suitability & Trade-offs)**: What operational complexity, hardware overhead, and security trade-offs arise when deploying a containerized Zero-Trust PAM stack on single-host SMB infrastructure?

## 4. Consolidated Publication-Quality Diagram Inventory (SVG + 300-DPI PNG + Editable `.dot` Sources)
Consolidated cleanly into **18 high-impact, non-redundant technical figures** (plus **6 quantitative matplotlib results charts** + **curated redacted real UI screenshots**):
1. `Fig 1.1` — Research Methodology & Iterative DSR Evaluation Flowchart
2. `Fig 4.1` — **Complete SecurePAM System Architecture** (Master Multi-Layer Diagram with protocols, trust boundaries, Docker networks, legend, and verified vs pending markers — Deliverable 3)
3. `Fig 4.2` — High-Level Conceptual Architecture & System Context (DFD Level 0)
4. `Fig 4.3` — Detailed Data Flow Diagram (DFD Level 1) & Actor Use-Case Overview
5. `Fig 4.4` — Docker Container Deployment & Network Segmentation Architecture (`securepam-net`, `ssh-lab-net`, `wazuh-agent-net`, loopback bindings, persistent volumes)
6. `Fig 4.5` — Keycloak OIDC PKCE + Dual-MFA (`Microsoft Authenticator` TOTP & `SecurePAM Email OTP`) Sequence Diagram
7. `Fig 4.6` — Internal PostgreSQL RBAC & Separation-of-Duties Authorization Workflow
8. `Fig 4.7` — Deterministic Risk Engine & Policy Engine Combined Decision Flowchart
9. `Fig 4.8` — Access Request, Approval & JIT Grant Lifecycle State/Activity Diagram
10. `Fig 4.9` — OpenBao TLS Credential Checkout & Least-Privilege Vault Sequence Diagram
11. `Fig 4.10` — Privileged SSH Gateway, Host-Key Verification, Recording & Live Revocation Sequence Diagram
12. `Fig 4.11` — Multi-Protocol Web Access Architecture (`STANDARD_PROXY` IP-Pinned Relay vs. Sandboxed `ISOLATED_BROWSER` Chromium + FFmpeg MP4)
13. `Fig 4.12` — Apache Guacamole RDP Gateway Architecture (with Windows target boundary clearly marked)
14. `Fig 4.13` — Post-Session MITRE ATT&CK Command Analysis & Wazuh SIEM Event Pipeline (`100100–100130`)
15. `Fig 4.14` — Prometheus & Grafana Observability Architecture
16. `Fig 4.15` — SecurePAM Relational Database Entity-Relationship Diagram (21 PostgreSQL Tables)
17. `Fig 4.16` — STRIDE Threat Model & Security Trust-Boundary Diagram
18. `Fig 6.1` — Complete 16-Step End-to-End SecurePAM Privileged Access Case Study Sequence

## 5. Quantitative Experimental Charts (Generated via Matplotlib from Real Measured Data)
1. `Chart 7.1` — Automated Test Suite Distribution (`1,062` passed across Backend, Policy Engine, Frontend + exact breakdown of skipped/failed/errored)
2. `Chart 7.2` — Atomic Red Team MITRE ATT&CK Detector Comparison (Baseline Rule `100106` vs Upgraded Analyzer: Precision, Recall, F1, Accuracy + Per-Technique Recall Heatmap across all 10 ATT&CK techniques)
3. `Chart 7.3` — Confusion Matrices (Atomic Red Team Command Analyzer + Loghub Holdout Risk Engine Default vs Calibrated)
4. `Chart 7.4` — Loghub Holdout Risk Score & Risk-Level Distribution (`LOW` / `HIGH` / `CRITICAL`)
5. `Chart 7.5` — Wazuh Custom Rule (`100100–100119`) Observed Alert Distribution & Persistence Before/After Cold Restart
6. `Chart 7.6` — Live Measured API Latency & Docker Container Memory/CPU Utilization Snapshot (measured non-destructively from the running 21-container stack!)

## 6. Verified Authoritative Research Sources Plan (35+ Genuine Sources — Author–Year Format)
- **Standards & RFCs**: NIST SP 800-207 (Rose et al., 2020), NIST SP 800-63B (Grassi et al., 2017 / rev. 2024), NIST SP 800-53 Rev. 5 (2020), NIST CSF 2.0 (2024), ISO/IEC 27001:2022, CIS Controls v8, RFC 6749 (Hardt, 2012 — OAuth 2.0), RFC 7636 (Sakimura et al., 2015 — PKCE), RFC 7519 (Jones et al., 2015 — JWT), RFC 6238 (M'Raihi et al., 2011 — TOTP), RFC 4226 (M'Raihi et al., 2005 — HOTP), RFC 4251–4254 (Ylonen & Lonvick, 2006 — SSH), OpenID Connect Core 1.0 (Sakimura et al., 2014), OWASP ASVS / Top 10 (2021).
- **Peer-Reviewed Academic Literature**: Sandhu et al. (1996, IEEE Computer — RBAC), Ferraiolo et al. (2001, ACM TISSEC — NIST RBAC), Hu et al. (2014, NIST SP 800-162 — ABAC), Kandala et al. (2011 — Risk-Adaptive Access Control / RAdAC), McGraw / Kandias / Cheng et al. (Fuzzy/Risk-Adaptive Access Control), Hevner et al. (2004, MIS Quarterly — Design Science Research), Zhu et al. (2023, IEEE ISSRE — Loghub), Strom et al. (2018, MITRE ATT&CK), Stafford (2020) / Syed et al. (2022, IEEE Access — Zero Trust Architecture survey), Verizon DBIR (2024), IBM Cost of a Data Breach Report (2024).
- **Official Technical & Vendor Documentation**: Keycloak 24.0 Docs, OpenBao Docs, Wazuh 4.9 Docs, Apache Guacamole Docs, FastAPI/SQLAlchemy/PostgreSQL/Redis/Prometheus/Grafana/Docker Docs, Red Canary Atomic Red Team Docs, CyberArk / BeyondTrust / Delinea / Teleport / ManageEngine PAM360 official product documentation (for verified comparative matrix).
