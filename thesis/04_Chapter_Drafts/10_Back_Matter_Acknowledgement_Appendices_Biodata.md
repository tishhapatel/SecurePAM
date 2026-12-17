# Back Matter — Acknowledgement, Appendices, Bio-Data, and Bibliography

## Acknowledgement

I express my sincere gratitude to **[INSERT INTERNAL SUPERVISOR NAME]**, [INSERT DESIGNATION], [INSERT DEPARTMENT / SCHOOL NAME], National Forensic Sciences University, Gandhinagar Campus, for continuous academic guidance, critical technical reviews, and encouragement throughout the design, deployment, verification, and documentation of this M.Tech dissertation. Their insistence on empirical rigor, transparent validation, and security-first engineering significantly strengthened the quality of this work.

I am grateful to the leadership, faculty members, and laboratory staff of **National Forensic Sciences University, Gandhinagar Campus**, for providing an inspiring academic environment and the structured dissertation standards that shaped this research. *(If applicable, insert acknowledgement of External Supervisor / Internship Organization here.)*

I also acknowledge the open-source cybersecurity and software engineering communities behind Keycloak, OpenBao, FastAPI, PostgreSQL, Redis, React, NGINX, AsyncSSH, Apache Guacamole, Chromium, FFmpeg, Wazuh, Prometheus, and Grafana, as well as the maintainers of the Loghub OpenSSH corpus and Red Canary Atomic Red Team repository, whose publicly accessible work made realistic, reproducible open-source PAM evaluation possible. I additionally acknowledge the open-source SecurePAM project foundation upon which this deployment, security hardening, customization, and empirical evaluation were carried out.

Finally, I am deeply thankful to my family and peers for their steadfast patience, encouragement, and moral support throughout my postgraduate studies.

**[INSERT STUDENT FULL NAME]**  
[INSERT ENROLLMENT NUMBER]

---

## Appendix A: Complete Docker Container & Service Inventory (23 Containers)

**Table A.1: Verified SecurePAM Container Architecture, Ports, and Measured Memory Footprint**

| # | Container Name | Base Image / Technology | Loopback / Internal Port | Measured RAM (MiB) | Verification Status |
| :-: | :--- | :--- | :--- | :---: | :--- |
| 1 | `securepam-nginx` | `nginx:1.27-alpine` | `127.0.0.1:80, :443` | 7.55 | Healthy (Ingress + TLS) |
| 2 | `securepam-frontend` | React 18 / Vite / NGINX | `127.0.0.1:3002 -> 3000` | 6.24 | Healthy (16/16 routes E2E) |
| 3 | `securepam-backend` | Python 3.11 / FastAPI `0.143` | `127.0.0.1:8001 -> 8000` | 128.30 | Healthy (16/16 live checks) |
| 4 | `securepam-postgres` | `postgres:16-alpine` | `127.0.0.1:5433 -> 5432` | 44.80 | Healthy (21 tables, head `e5f6a7b8c9d0`) |
| 5 | `securepam-redis` | `redis:7-alpine` (`requirepass`) | `127.0.0.1:6380 -> 6379` | 8.69 | Healthy (Tickets + Rate Limits) |
| 6 | `securepam-keycloak` | Keycloak `24.0` + Java 17 SPIs | `127.0.0.1:8080` | 427.30 | Healthy (`securepam` Dual-MFA) |
| 7 | `securepam-keycloak-postgres` | `postgres:16-alpine` | Internal `:5432` | 37.39 | Healthy |
| 8 | `securepam-openbao` | OpenBao `2.7.1` (Raft + TLS) | `127.0.0.1:8200` | 106.70 | Healthy (Unsealed, Audit Active) |
| 9 | `securepam-guacd` | `guacamole/guacd:1.5.5` | Internal `:4822` | 10.99 | Healthy (RDP Ready) |
| 10 | `securepam-guacamole` | `guacamole/guacamole:1.5.5` | `127.0.0.1:8081 -> 8080` | 316.00 | Healthy |
| 11 | `securepam-browser-isolation` | Chromium + Xvfb + x11vnc + FFmpeg | `127.0.0.1:6090` | 23.10 | Healthy (Read-Only, `cap_drop: ALL`) |
| 12 | `securepam-linux-prod` | Ubuntu + OpenSSH + Wazuh Agent | `172.29.0.11:22` (No host port) | 36.28 | Healthy (Agent Active) |
| 13 | `securepam-linux-dev` | Ubuntu + OpenSSH + Wazuh Agent | `172.29.0.12:22` (No host port) | 32.02 | Healthy (Agent Active) |
| 14 | `securepam-ssh-target` | Auxiliary SSH Target | `172.29.0.10:22` | 5.38 | Healthy |
| 15 | `securepam-lab-ssh-target` | Lab SSH Target | Internal `:22` | 6.02 | Healthy |
| 16 | `securepam-internal-admin-portal` | Python/HTTP Internal Portal | Internal `:8080` | 16.28 | Healthy (`STANDARD_PROXY`) |
| 17 | `securepam-sensitive-finance-portal` | Python/HTTP Finance Portal | Internal `:8080` | 12.70 | Healthy (`ISOLATED_BROWSER`) |
| 18 | `securepam-lab-web-target` | Auxiliary Lab Web Target | Internal `:8080` | 32.68 | Healthy |
| 19 | `securepam-wazuh-manager` | Wazuh Manager `4.9.2` | `127.0.0.1:55000`, `:1514` | 466.80 | Healthy (31 custom rules) |
| 20 | `securepam-wazuh-indexer` | Wazuh Indexer `4.9.2` (OpenSearch) | `127.0.0.1:19200 -> 9200` | 778.80 | Healthy (`540` alerts indexed) |
| 21 | `securepam-wazuh-dashboard` | Wazuh Dashboard `4.9.2` | `127.0.0.1:5601` | 181.80 | Healthy |
| 22 | `securepam-prometheus` | Prometheus `v2.51.0` | `127.0.0.1:19090 -> 9090` | 64.10 | Healthy (`2/2` targets UP) |
| 23 | `securepam-grafana` | Grafana `10.4.0` | `127.0.0.1:3003 -> 3000` | 55.32 | Healthy (`8` dashboards) |
| **Total** | **23 Active Containers** (+ 2 Init Jobs: `openbao-init`, `wazuh-certs`) | Full Stack | Loopback-Bound | **2,805.24 MiB** | **All Runtime Services Healthy** |

---

## Appendix B: Core Sanitized Production Environment Configuration

*(All passwords, tokens, keys, and personal credentials are strictly omitted in accordance with security requirements.)*

```ini
# Core Runtime Mode (Strict Zero-Trust Production Profile)
ENVIRONMENT=production
DEBUG=false
DEV_MODE=false

# Identity Federation & OIDC Validation
OIDC_ISSUER=http://localhost:8080/realms/securepam
OIDC_AUDIENCE=securepam-app
OIDC_JWKS_URL=http://keycloak:8080/realms/securepam/protocol/openid-connect/certs

# OpenBao TLS Least-Privilege Vaulting
SECRET_PROVIDER=openbao
OPENBAO_ADDR=https://openbao:8200
OPENBAO_CA_CERT=/etc/openbao/certs/ca.crt
OPENBAO_TOKEN_FILE=/run/openbao/app-token
OPENBAO_WRITER_TOKEN_FILE=/run/openbao/writer-token

# Loghub-Calibrated Deterministic Risk Engine Weights & Thresholds
RISK_WEIGHT_PRODUCTION_ASSET=25
RISK_WEIGHT_CRITICAL_ASSET=25
RISK_WEIGHT_HIGH_CRITICALITY=15
RISK_WEIGHT_SENSITIVE_APPLICATION=20
RISK_WEIGHT_HIGH_PRIVILEGE_ROLE=15
RISK_WEIGHT_OUTSIDE_BUSINESS_HOURS=15
RISK_WEIGHT_UNKNOWN_CONTEXT=25
RISK_WEIGHT_REPEATED_AUTH_FAILURE=35
RISK_WEIGHT_UNUSUAL_ACCESS_PATTERN=25
RISK_WEIGHT_LONG_DURATION=10
RISK_THRESHOLD_MEDIUM=30
RISK_THRESHOLD_HIGH=55
RISK_THRESHOLD_CRITICAL=80

# Session & Gateway Hardening
MAX_CONCURRENT_SESSIONS=2
RDP_GATEWAY_ENABLED=true
RDP_IGNORE_CERT=false
PROMETHEUS_HOST_PORT=19090
```

---

## Appendix C: Complete Custom Wazuh SIEM Rule Catalog (`100100–100130`)

**Table C.1: Custom SecurePAM Wazuh Detection Rules (`infrastructure/wazuh/rules/securepam_rules.xml`)**

| Rule ID | Severity Level | MITRE ATT&CK | Trigger Condition / Scope |
| :---: | :---: | :---: | :--- |
| `100100` | 3 | — | Baseline SecurePAM JSON SIEM event (`securepam.action`) |
| `100101` | 10 | `T1110` | Burst correlation: $\ge 3$ `AUTH_FAILURE` or `MFA_FAILURE` events in 300 s |
| `100102` | 7 | `T1078` | Unauthorized RBAC access denial (`ACCESS_DENIED`) |
| `100103` | 9 | — | Policy violation: self-approval attempt blocked (`SELF_APPROVAL_BLOCKED`) |
| `100104` | 7 | — | Expired JIT grant or reconciler timeout (`JIT_EXPIRED`) |
| `100105` | 10 | `T1555` | Unauthorized or failed OpenBao secret checkout |
| `100106` | 11 | `T1059` | Legacy regex suspicious privileged command baseline |
| `100107` | 8 | — | High or Critical risk access request evaluated |
| `100108` | 8 | — | Gateway authorization or launch failure |
| `100109` | 12 | `T1070` | CRITICAL session recording failure or SHA-256 integrity mismatch |
| `100110` | 10 | `T1090` | Repeated ($\ge 2$ in 300 s) unregistered destination, SSRF, or TLS violation |
| `100111` | 7 | `T1059.001` | Windows target Event ID `4688` (process creation) / `4104` (PowerShell) |
| `100112` | 7 | `T1059.004` | Linux target `auditd` `EXECVE`, `sudo`, or `sshd` PAM session activity |
| `100113–100115` | 4 / 6 / 7 | `T1110` | Login/logout lifecycle (`100113`), Auth failure (`100114`), MFA/OTP failure (`100115`) |
| `100116–100120` | 4 / 5 / 8 | — | Access request (`100116`), Approval (`100117`), JIT grant (`100118`), Session (`100119`), Policy Deny (`100120`) |
| `100121` | 13 | `T1003.008` | Credential file dumping (`/etc/shadow` or `/etc/passwd`) |
| `100122` | 13 | `T1548.001` | Setuid/Setgid or Linux capability privilege escalation |
| `100123` | 13 | `T1548.003` | Sudoers tampering or root shell escalation |
| `100124` | 11 | `T1098.004` | SSH `authorized_keys` persistence modification |
| `100125` | 11 | `T1070.003`, `T1070.004` | Shell history clearing or audit log deletion |
| `100126` | 11 | `T1059.004` | Reverse shell or staged Unix shell execution |
| `100127` | 11 | `T1053.003` | Cron scheduled-task persistence |
| `100128` | 11 | `T1136.001` | Unauthorized local account creation or modification |
| `100129` | 11 | `T1543.002` | Systemd service persistence modification |
| `100130` | 13 | `T1562.001` | Security daemon, `auditd`, or firewall impairment |

---

## Appendix D: Daily Operational Commands & Reproducible Verification Procedures

```powershell
# 1. Start the Complete SecurePAM Stack (Non-Destructive)
.\scripts\start-demo.ps1

# 2. Run Full 20-Container & 10-Subsystem Health Check
.\scripts\check-demo.ps1

# 3. Safely Stop All Services (Preserving Persistent Volumes)
.\scripts\stop-demo.ps1

# 4. Run Unmodified Automated Test Suites (Isolated Test Environments)
pytest policy-engine/tests
npm --prefix frontend run test
pytest backend/tests

# 5. Reproducible Experimental Benchmarks (MITRE ATT&CK & Loghub Risk)
python scripts/evaluate_mitre_detection.py
python scripts/evaluate_loghub_risk.py
```

---

## Candidate Bio-Data

| Field | Candidate Information |
| :--- | :--- |
| **Name** | [INSERT STUDENT FULL NAME — e.g., Tisha Patel] |
| **Enrollment / Registration No.** | [INSERT ENROLLMENT NUMBER] |
| **Address** | [INSERT POSTAL ADDRESS] |
| **Institutional Email** | [INSERT UNIVERSITY / SANITIZED EMAIL] |
| **Mobile Number** | [INSERT MOBILE NUMBER OR OMIT FOR PRIVACY] |
| **Academic Qualification** | Pursuing M.Tech in Cyber Security, National Forensic Sciences University, Gandhinagar Campus; [INSERT B.TECH / B.E. DEGREE, UNIVERSITY, YEAR] |
| **Experience / Internship** | [INSERT INTERNSHIP OR INDUSTRY EXPERIENCE, IF APPLICABLE] |
| **Areas of Research Interest** | Privileged Access Management, Zero Trust Architecture, Identity & Access Management, Cloud & Container Security, SIEM & Threat Detection |

---

## Bibliography

1. Apache Software Foundation (2024). *Apache Guacamole 1.5.5 Documentation: Clientless Remote Desktop Gateway*. Available at: https://guacamole.apache.org/doc/1.5.5/gug/
2. BeyondTrust (2024). *BeyondTrust Privileged Access Management Platform Documentation*. Available at: https://docs.beyondtrust.com/
3. Center for Internet Security (2021). *CIS Critical Security Controls Version 8*. Center for Internet Security (CIS). Available at: https://www.cisecurity.org/controls/v8
4. CyberArk (2024). *CyberArk Privileged Access Manager Documentation*. Available at: https://docs.cyberark.com/
5. Delinea (2024). *Delinea Secret Server and Privileged Access Management Documentation*. Available at: https://docs.delinea.com/
6. Docker Inc. (2024). *Docker Engine and Docker Compose Documentation*. Available at: https://docs.docker.com/
7. Ferraiolo, D. F., Sandhu, R., Gavrila, S., Kuhn, D. R., & Chandramouli, R. (2001). Proposed NIST Standard for Role-Based Access Control. *ACM Transactions on Information and System Security (TISSEC)*, 4(3), 224–274. https://doi.org/10.1145/501978.501980
8. Grafana Labs (2024). *Grafana 10.4 Documentation: Observability and Data Visualization Platform*. Available at: https://grafana.com/docs/grafana/latest/
9. Grassi, P. A., Fenton, J. L., Newton, E. M., Perlner, R. A., Regenscheid, A. R., Burr, W. E., Richer, J. P., Lefkovitz, N. B., Danker, J. M., Choong, Y.-Y., Greene, K. K., & Theofanos, M. F. (2017). *Digital Identity Guidelines: Authentication and Lifecycle Management* (NIST Special Publication 800-63B, updated March 2020). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-63b
10. Hardt, D. (Ed.) (2012). *The OAuth 2.0 Authorization Framework* (RFC 6749). Internet Engineering Task Force (IETF). https://doi.org/10.17487/RFC6749
11. Hevner, A. R., March, S. T., Park, J., & Ram, S. (2004). Design Science in Information Systems Research. *MIS Quarterly*, 28(1), 75–105. https://doi.org/10.2307/25148625
12. Hu, V. C., Ferraiolo, D., Kuhn, R., Schnitzer, A., Sandlin, K., Miller, R., & Scarfone, K. (2014). *Guide to Attribute Based Access Control (ABAC) Definition and Considerations* (NIST Special Publication 800-162). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-162
13. IBM Security (2024). *Cost of a Data Breach Report 2024*. IBM Corporation. Available at: https://www.ibm.com/reports/data-breach
14. International Organization for Standardization (2022). *ISO/IEC 27001:2022 — Information Security, Cybersecurity and Privacy Protection — Information Security Management Systems — Requirements*. Geneva: ISO/IEC.
15. Jones, M., Bradley, J., & Sakimura, N. (2015). *JSON Web Token (JWT)* (RFC 7519). Internet Engineering Task Force (IETF). https://doi.org/10.17487/RFC7519
16. Kandala, S., Sandhu, R., & Bhamidipati, V. (2011). An Attribute-Based Framework for Risk-Adaptive Access Control Models. In *Proceedings of the 6th International Conference on Availability, Reliability and Security (ARES 2011)* (pp. 236–241). Vienna, Austria: IEEE. https://doi.org/10.1109/ARES.2011.41
17. Keycloak Project (2024). *Keycloak 24.0 Server Administration and Server Developer Guide*. Cloud Native Computing Foundation (CNCF). Available at: https://www.keycloak.org/documentation
18. ManageEngine (2024). *PAM360 Privileged Access Management Documentation*. Available at: https://www.manageengine.com/privileged-access-management/
19. M'Raihi, D., Machani, S., Pei, M., & Rydell, J. (2011). *TOTP: Time-Based One-Time Password Algorithm* (RFC 6238). Internet Engineering Task Force (IETF). https://doi.org/10.17487/RFC6238
20. National Institute of Standards and Technology (2020). *Security and Privacy Controls for Information Systems and Organizations* (NIST Special Publication 800-53, Revision 5). U.S. Department of Commerce. https://doi.org/10.6028/NIST.SP.800-53r5
21. National Institute of Standards and Technology (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST Cybersecurity White Paper CSWP 29). U.S. Department of Commerce. https://doi.org/10.6028/NIST.CSWP.29
22. OpenBao Contributors (2025). *OpenBao Documentation: Open Source Identity-Based Secrets Management*. Linux Foundation. Available at: https://openbao.org/docs/
23. OWASP Foundation (2021). *OWASP Top 10:2021 — The Ten Most Critical Web Application Security Risks*. Open Worldwide Application Security Project. Available at: https://owasp.org/Top10/
24. PostgreSQL Global Development Group (2024). *PostgreSQL 16 Documentation*. Available at: https://www.postgresql.org/docs/16/
25. Prometheus Authors (2024). *Prometheus 2.51 Monitoring System and Time Series Database Documentation*. Cloud Native Computing Foundation (CNCF). Available at: https://prometheus.io/docs/introduction/overview/
26. Ramírez, S. (2024). *FastAPI: Modern, Fast Web Framework for Building APIs with Python*. Available at: https://fastapi.tiangolo.com/
27. Red Canary (2024). *Atomic Red Team: Small and Highly Portable Detection Tests Mapped to MITRE ATT&CK*. Available at: https://github.com/redcanaryco/atomic-red-team
28. Rose, S., Borchert, O., Mitchell, S., & Connelly, S. (2020). *Zero Trust Architecture* (NIST Special Publication 800-207). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-207
29. Sakimura, N., Bradley, J., & Agarwal, N. (2015). *Proof Key for Code Exchange by OAuth Public Clients* (RFC 7636). Internet Engineering Task Force (IETF). https://doi.org/10.17487/RFC7636
30. Sakimura, N., Bradley, J., Jones, M., de Medeiros, B., & Mortimore, C. (2014). *OpenID Connect Core 1.0 Incorporating Errata Set 1*. OpenID Foundation. Available at: https://openid.net/specs/openid-connect-core-1_0.html
31. Sandhu, R. S., Coyne, E. J., Feinstein, H. L., & Youman, C. E. (1996). Role-Based Access Control Models. *IEEE Computer*, 29(2), 38–47. https://doi.org/10.1109/2.485845
32. Shamir, A. (1979). How to Share a Secret. *Communications of the ACM*, 22(11), 612–613. https://doi.org/10.1145/359168.359176
33. Shostack, A. (2014). *Threat Modeling: Designing for Security*. Indianapolis, IN: John Wiley & Sons. ISBN 978-1-118-80999-0.
34. Strom, B. E., Applebaum, A., Miller, D. P., Nickels, K. C., Pennington, A. G., & Thomas, C. B. (2020). *MITRE ATT&CK: Design and Philosophy* (Updated edition; original report July 2018). The MITRE Corporation. Available at: https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf
35. Syed, N. F., Shah, S. W., Shaghaghi, A., Anwar, A., Baig, Z., & Doss, R. (2022). Zero Trust Architecture (ZTA): A Comprehensive Survey. *IEEE Access*, 10, 57143–57179. https://doi.org/10.1109/ACCESS.2022.3174679
36. Teleport (2024). *Teleport Infrastructure Identity and Privileged Access Documentation*. Available at: https://goteleport.com/docs/
37. Verizon (2024). *2024 Data Breach Investigations Report (DBIR)*. Verizon Business. Available at: https://www.verizon.com/business/resources/reports/dbir/
38. Wazuh Inc. (2024). *Wazuh 4.9 Documentation: Open Source Security Platform (XDR and SIEM)*. Available at: https://documentation.wazuh.com/4.9/
39. Ylönen, T., & Lonvick, C. (Eds.) (2006). *The Secure Shell (SSH) Protocol Architecture* (RFC 4251). Internet Engineering Task Force (IETF). https://doi.org/10.17487/RFC4251
40. Zhu, J., He, S., He, P., Liu, J., & Lyu, M. R. (2023). Loghub: A Large Collection of System Log Datasets for AI-Driven Log Analytics. In *2023 IEEE 34th International Symposium on Software Reliability Engineering (ISSRE)* (pp. 355–366). IEEE. https://doi.org/10.1109/ISSRE59848.2023.00071
