# Preliminary Pages — Official NFSU Format

## Cover & Title Page Metadata
- **University**: National Forensic Sciences University
- **Motto**: Knowledge | Wisdom | Fulfilment
- **Status**: An Institution of National Importance (Ministry of Home Affairs, Government of India)
- **Thesis Title**: SecurePAM: Design and Implementation of a Cost-Effective Zero-Trust and Risk-Adaptive Privileged Access Management Framework for Small and Medium-Sized Organizations
- **Department / School**: [INSERT DEPARTMENT NAME], [INSERT SCHOOL NAME — e.g., School of Cyber Security and Digital Forensics]
- **Degree**: MASTER OF TECHNOLOGY IN CYBER SECURITY
- **Candidate Name**: [INSERT STUDENT FULL NAME — e.g., Tisha Patel]
- **Registration / Enrollment No.**: [INSERT ENROLLMENT / REGISTRATION NUMBER]
- **Internal Supervisor**: [INSERT INTERNAL SUPERVISOR NAME], [INSERT DESIGNATION]
- **External Supervisor (if applicable)**: [INSERT EXTERNAL SUPERVISOR NAME & ORGANIZATION OR REMOVE IF NOT APPLICABLE]
- **Campus**: National Forensic Sciences University, Gandhinagar Campus, India
- **Submission Date**: [INSERT MONTH, YEAR — e.g., May 2026]

---

## Declaration of Authorship

I, **[INSERT STUDENT FULL NAME]**, declare that this M.Tech dissertation titled, **"SecurePAM: Design and Implementation of a Cost-Effective Zero-Trust and Risk-Adaptive Privileged Access Management Framework for Small and Medium-Sized Organizations"** and the work presented in it are my own original academic effort conducted under the supervision of **[INSERT INTERNAL SUPERVISOR NAME]**. I confirm that:

- This work was done wholly or mainly while in candidature for a postgraduate degree at National Forensic Sciences University.
- Where any part of this dissertation has previously been submitted for a degree or any other qualification at this University or any other institution, this has been clearly stated.
- Where I have consulted the published work of others, open-source software components, or publicly available datasets, this is always clearly attributed.
- Where I have quoted from the work of others, the source is always given. With the exception of such quotations, this dissertation is entirely my own synthesis and documentation of verified engineering work.
- I have acknowledged all main sources of help, open-source foundations, and benchmark corpora utilized in the research.
- Where the project builds upon existing open-source platforms and collaborative codebase modules, I have clearly distinguished between existing open-source components, pre-existing repository foundations, and my specific deployment, security hardening, customization, integration, and experimental evaluation contributions.

**Signed:** _______________________________  
**[INSERT STUDENT FULL NAME]**  
**Registration No.:** [INSERT ENROLLMENT NUMBER]  
**Date:** [INSERT DATE]

---

## Certificate

This is to certify that the M.Tech dissertation entitled **"SecurePAM: Design and Implementation of a Cost-Effective Zero-Trust and Risk-Adaptive Privileged Access Management Framework for Small and Medium-Sized Organizations"** submitted by **[INSERT STUDENT FULL NAME]** (Registration No.: **[INSERT ENROLLMENT NUMBER]**) to **[INSERT DEPARTMENT NAME]**, **[INSERT SCHOOL NAME]**, National Forensic Sciences University, Gandhinagar Campus, for the partial fulfillment of the requirements for the award of the degree of **Master of Technology in Cyber Security**, is a bona fide record of research and engineering work carried out under my supervision and guidance. The contents of this dissertation, in full or in parts, have not been submitted to any other institute or university for the award of any degree or diploma.

**Supervisor:**  
_______________________________  
**[INSERT INTERNAL SUPERVISOR NAME]**  
[INSERT DESIGNATION]  
[INSERT DEPARTMENT / SCHOOL NAME]  
National Forensic Sciences University, Gandhinagar Campus  
**Date:** [INSERT DATE]

---

## Certificate of Original Work

This is to certify that the dissertation work embodied in **"SecurePAM: Design and Implementation of a Cost-Effective Zero-Trust and Risk-Adaptive Privileged Access Management Framework for Small and Medium-Sized Organizations"** submitted by **[INSERT STUDENT FULL NAME]** (Registration No.: **[INSERT ENROLLMENT NUMBER]**) represents original synthesis, deployment verification, security configuration, and empirical experimentation carried out in compliance with the academic integrity and plagiarism guidelines of National Forensic Sciences University. All third-party open-source frameworks, standards, scholarly literature, and benchmark datasets used in this study have been duly cited and acknowledged.

**Candidate Signature:** _______________________ &nbsp;&nbsp;&nbsp;&nbsp; **Supervisor Signature:** _______________________  
**[INSERT STUDENT FULL NAME]** &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **[INSERT INTERNAL SUPERVISOR NAME]**  
**Date:** [INSERT DATE] &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **Date:** [INSERT DATE]

---

## Abstract

Privileged accounts—such as root shells, administrative web portals, database superusers, and remote desktop accounts—constitute the highest-value target surface in modern organizational networks. Empirical breach investigations consistently demonstrate that compromised credentials and excessive standing privileges remain primary enablers of lateral movement, prolonged attacker dwell time, and severe operational impact. Although commercial Privileged Access Management (PAM) platforms address these risks through credential vaulting, session brokering, and behavioral monitoring, their substantial licensing costs, proprietary appliances, and specialized operational demands often make them inaccessible to small and medium-sized organizations (SMBs). Consequently, many resource-constrained enterprises continue to rely on shared administrative passwords, static SSH keys, and unmonitored remote access channels.

This dissertation presents the design, full-stack deployment, security hardening, and empirical evaluation of **SecurePAM**, a modular, open-source, Zero-Trust and risk-adaptive Privileged Access Management framework engineered specifically for SMB feasibility. Grounded in Design Science Research methodology and aligned with NIST SP 800-207 Zero Trust tenets, SecurePAM integrates enterprise-grade open-source components—including Keycloak 24.0 for OpenID Connect (OIDC) PKCE authentication and dual multi-factor authentication (standards-based RFC 6238 TOTP via Microsoft Authenticator and a custom Java 17 Email OTP Service Provider Interface over Gmail STARTTLS), FastAPI for asynchronous control-plane governance, PostgreSQL 16 for internal Role-Based Access Control (RBAC) and immutable audit trails, OpenBao 2.7.1 with internal-CA TLS and least-privilege split tokens for credential vaulting, protocol gateways for SSH, standard web proxying, containerized Chromium browser isolation with FFmpeg MP4 recording, and Apache Guacamole for RDP, alongside Wazuh 4.9.2 SIEM, Prometheus 2.51, and Grafana 10.4 for centralized security monitoring and observability.

A core architectural contribution is the coupling of a standalone Policy Evaluation Engine with a deterministic, 10-factor Risk-Adaptive Scoring Engine that governs Just-in-Time (JIT) access grants, enforces dual-control separation of duties, and supports live sub-second upstream session revocation. Experimental validation on a commodity Windows 11 workstation (WSL2 allocated 6 GiB RAM and 4 vCPUs) confirms that all 23 containers operate stably within 2,805.24 MiB total memory, with mean authenticated API latencies between 5.17 ms and 59.25 ms. Across three automated test suites executed without modification, 1,062 of 1,084 collected tests passed (101/101 policy engine, 85/85 frontend, 876/898 backend). Reproducible benchmark evaluations demonstrate that calibrating the deterministic risk engine on 2,082 Loghub OpenSSH events improved CRITICAL-tier recall from 92.01% to 100.00% (F1 = 1.00, 0% FPR, 11.86 µs latency), while the post-session MITRE ATT&CK SSH command analyzer improved detection F1 on 95 Atomic Red Team commands from 0.169 (legacy rule) to 0.9167 with 0% false positives (183.75 µs latency). Controlled restart tests verified zero data loss across persistent volumes, while remaining limitations—including pending live Windows Pro/Server RDP target provisioning, post-session rather than inline command blocking, and unattended lab vault unsealing—are critically analyzed to guide future enterprise hardening.

**KEYWORDS:** Privileged Access Management, Zero Trust Architecture, Just-in-Time Access, Risk-Adaptive Access Control, Multi-Factor Authentication, Keycloak, OpenBao, Browser Isolation, Session Recording, MITRE ATT&CK, Wazuh SIEM, Cybersecurity.

---

## List of Abbreviations

| Abbreviation | Full Expansion |
| :--- | :--- |
| ABAC | Attribute-Based Access Control |
| API | Application Programming Interface |
| ART | Atomic Red Team |
| CA | Certificate Authority |
| CIS | Center for Internet Security |
| CSRF | Cross-Site Request Forgery |
| CSF | Cybersecurity Framework |
| DAC | Discretionary Access Control |
| DBIR | Data Breach Investigations Report |
| DFD | Data Flow Diagram |
| DNS | Domain Name System |
| DSR | Design Science Research |
| ERD | Entity-Relationship Diagram |
| FN / FP | False Negative / False Positive |
| FPR | False Positive Rate |
| HSM | Hardware Security Module |
| IAM | Identity and Access Management |
| IdP | Identity Provider |
| IGA | Identity Governance and Administration |
| ISO | International Organization for Standardization |
| JIT | Just-in-Time |
| JWKS | JSON Web Key Set |
| JWT | JSON Web Token |
| KMS | Key Management Service |
| KV | Key-Value (Secrets Engine) |
| MAC | Mandatory Access Control |
| MFA | Multi-Factor Authentication |
| MITM | Man-in-the-Middle |
| MITRE ATT&CK | Adversarial Tactics, Techniques, and Common Knowledge |
| NIST | National Institute of Standards and Technology |
| NLA | Network Level Authentication |
| OIDC | OpenID Connect |
| OSS | Open-Source Software |
| OTP | One-Time Password |
| OWASP | Open Worldwide Application Security Project |
| PAM | Privileged Access Management |
| PDP / PEP | Policy Decision Point / Policy Enforcement Point |
| PIM | Privileged Identity Management |
| PKCE | Proof Key for Code Exchange |
| PTY | Pseudo-Terminal |
| RAdAC | Risk-Adaptive Access Control |
| RBAC | Role-Based Access Control |
| RDP | Remote Desktop Protocol |
| RFB | Remote Framebuffer Protocol |
| SIEM | Security Information and Event Management |
| SMB | Small and Medium-Sized Business / Organization |
| SMTP | Simple Mail Transfer Protocol |
| SoD | Separation of Duties |
| SPA | Single-Page Application |
| SPI | Service Provider Interface |
| SSH | Secure Shell |
| SSRF | Server-Side Request Forgery |
| STARTTLS | Opportunistic Transport Layer Security Upgrade |
| TCO | Total Cost of Ownership |
| TLS | Transport Layer Security |
| TN / TP | True Negative / True Positive |
| TOTP | Time-Based One-Time Password |
| TTL | Time-to-Live |
| VNC | Virtual Network Computing |
| VPN | Virtual Private Network |
| WSL2 | Windows Subsystem for Linux Version 2 |
| ZTA | Zero Trust Architecture |

---

## List of Notations

| Symbol | Meaning / Definition |
| :--- | :--- |
| $S_{\text{risk}}(r)$ | Composite deterministic risk score computed for access request $r$ |
| $w_i$ | Calibrated additive weight assigned to risk factor $i \in \{1, \dots, 10\}$ |
| $I_i(r)$ | Binary indicator function ($\in \{0, 1\}$) denoting whether risk factor $i$ is triggered for request $r$ |
| $\tau_{\text{med}}, \tau_{\text{high}}, \tau_{\text{crit}}$ | Risk classification tier thresholds (calibrated values: $30$, $55$, and $80$) |
| $T_{\text{req}}, T_{\text{max}}, T_{\text{eff}}$ | Requested, policy-permitted maximum, and effective clamped JIT session duration (minutes) |
| $K$ | Shared Base32 secret key provisioned per user for RFC 6238 TOTP generation |
| $T$ | Discrete 30-second UNIX epoch time-step counter ($T = \lfloor (t - T_0) / X \rfloor$, $X = 30\,\text{s}$) |
| $d$ | Number of TOTP digits ($d = 6$, yielding modulus $10^6$) |
| $TP, FP, TN, FN$ | True Positive, False Positive, True Negative, and False Negative classification counts |
| $P, R, F_1, \text{FPR}$ | Precision, Recall (True Positive Rate), Harmonic Mean F1-Score, and False Positive Rate |
| $\text{SHA-256}(f)$ | 256-bit cryptographic digest computed over finalized session recording or transcript file $f$ |
