"""
Generate all 18 publication-quality SecurePAM architecture, sequence, workflow,
ER, network, and threat-model diagrams using Graphviz (SVG + 300-DPI PNG + editable .dot).
Every component, protocol, port, and trust boundary is grounded in verified SecurePAM code.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

SRC_DIR = Path(r"D:\SecurePAM_Thesis\06_Editable_Diagram_Sources")
OUT_DIR = Path(r"D:\SecurePAM_Thesis\05_Architecture_Diagrams")
SRC_DIR.mkdir(parents=True, exist_ok=True)
OUT_DIR.mkdir(parents=True, exist_ok=True)

COMMON_HEADER = '''
  graph [fontname="Segoe UI", fontsize=11, bgcolor="white", pad="0.35", nodesep="0.45", ranksep="0.65", splines=polyline, compound=true];
  node  [fontname="Segoe UI", fontsize=10, shape=box, style="rounded,filled", penwidth=1.4, margin="0.16,0.10"];
  edge  [fontname="Segoe UI", fontsize=8.5, penwidth=1.3, arrowsize=0.75];
'''

DIAGRAMS: dict[str, str] = {
    # Deliverable 3: Master Complete System Architecture (Figure 4.1)
    "SecurePAM_Complete_System_Architecture": f'''digraph SecurePAM_Complete {{
  {COMMON_HEADER}
  rankdir=TB;
  label="SecurePAM — Complete Multi-Layer Zero-Trust & Risk-Adaptive PAM System Architecture";
  labelloc=t; fontsize=14; fontcolor="#0F172A";

  subgraph cluster_users {{
    label="1. User & Endpoint Layer (External Trust Zone)"; style="rounded,filled"; fillcolor="#F8FAFC"; color="#2563EB"; penwidth=1.6;
    u_roles [label="5 Personalized RBAC Roles\\nAdmin | Operator | Approver | Auditor | Viewer", fillcolor="#EFF6FF", color="#2563EB"];
    u_browser [label="Web Browser (SPA)\\nxterm.js | noVNC | Guacamole-JS", fillcolor="#EFF6FF", color="#2563EB"];
    u_msauth [label="Microsoft Authenticator\\nRFC 6238 TOTP (6-digit, 30s)", fillcolor="#FFFBEB", color="#D97706"];
    u_email [label="Registered User Mailboxes\\n(Individual Email OTP Recipients)", fillcolor="#FFFBEB", color="#D97706", style="rounded,filled,dashed"];
  }}

  subgraph cluster_ingress {{
    label="2. Ingress & Presentation Layer (127.0.0.1 Loopback)"; style="rounded,filled"; fillcolor="#F8FAFC"; color="#4F46E5"; penwidth=1.6;
    nginx [label="NGINX 1.27 Reverse Proxy\\n:80 HTTP / :443 Internal-PKI TLS\\nX-Frame-Options: SAMEORIGIN", fillcolor="#EEF2FF", color="#4F46E5"];
    frontend [label="React 18 + TypeScript + Vite SPA\\n(nginx:1.27-alpine :3002 -> :3000)", fillcolor="#EEF2FF", color="#4F46E5"];
  }}

  subgraph cluster_identity {{
    label="3. Identity & Dual-MFA Layer (securepam-net)"; style="rounded,filled"; fillcolor="#FFFDF5"; color="#D97706"; penwidth=1.6;
    keycloak [label="Keycloak 24.0 (start --optimized)\\nRealm: securepam | PKCE S256 | RS256 JWKS\\nCustom Java 17 SPIs:\\n• securepam-otp-audit\\n• securepam-email-otp (5m TTL)", fillcolor="#FEF3C7", color="#D97706"];
    kcdb [label="Keycloak PostgreSQL 16\\n(keycloak_postgres_data)", shape=cylinder, fillcolor="#FEF3C7", color="#B45309"];
    gmail [label="Gmail SMTP Relay (External)\\nsmtp.gmail.com:587 STARTTLS\\nFrom: SecurePAM Security", fillcolor="#FFFBEB", color="#B45309", style="rounded,filled,dashed"];
  }}

  subgraph cluster_app {{
    label="4. Application Control Plane — FastAPI Backend (:8001 -> :8000)"; style="rounded,filled"; fillcolor="#F0FDFA"; color="#0D9488"; penwidth=1.6;
    api [label="FastAPI 0.143 Async API & WS Gateways\\nOIDCTokenValidator (RS256) | Internal PostgreSQL RBAC\\nRate Limiter | SSRF & DNS-Rebinding Guard", fillcolor="#CCFBF1", color="#0D9488"];
    engines [label="Decision Engines\\n• Deterministic Risk Engine (10 Factors, Calibrated)\\n• Decoupled Policy Engine (v2.0.0, 101 Tests)\\n• AccessDecisionService (Dual-Control Approval)", fillcolor="#CCFBF1", color="#0D9488"];
    jit_mgr [label="JIT Lifecycle & Command Analysis\\n• JITGrant Manager & 1s Live WS Revocation Monitor\\n• Post-Session MITRE ATT&CK Analyzer (10 Techniques)", fillcolor="#CCFBF1", color="#0D9488"];
  }}

  subgraph cluster_persist {{
    label="5. Credential Vault & Persistence Layer"; style="rounded,filled"; fillcolor="#FAF5FF"; color="#7C3AED"; penwidth=1.6;
    openbao [label="OpenBao 2.7.1 Secrets Vault\\nhttps://openbao:8200 (Internal-CA TLS)\\nRaft Storage | Shamir 2-of-3 | File Audit Log\\nScoped app-token (RO) & writer-token (WO)", fillcolor="#EDE9FE", color="#7C3AED"];
    postgres [label="PostgreSQL 16 (:5433 -> :5432)\\n21 Tables (Alembic Head e5f6a7b8c9d0)\\npostgres_data Volume", shape=cylinder, fillcolor="#EDE9FE", color="#7C3AED"];
    redis [label="Redis 7 (:6380 -> :6379, requirepass)\\nSingle-Use WS Tickets (GETDEL) & Rate Limits", shape=cylinder, fillcolor="#EDE9FE", color="#7C3AED"];
    rec_vol [label="Forensic Recording Volume\\n/data/recordings (Asciicast, MP4, SHA-256)", shape=folder, fillcolor="#EDE9FE", color="#7C3AED"];
  }}

  subgraph cluster_gateways {{
    label="6. Privileged Access Gateways & Isolated Targets"; style="rounded,filled"; fillcolor="#F0FDF4"; color="#059669"; penwidth=1.6;
    ssh_gw [label="AsyncSSH Gateway\\nStrict known_hosts Pinning", fillcolor="#D1FAE5", color="#059669"];
    web_proxy [label="Standard Web Proxy\\nIP-Pinned HTTP/WS + HttpOnly Cookie", fillcolor="#D1FAE5", color="#059669"];
    iso_gw [label="Browser Isolation Daemon (:6090)\\nRead-Only Rootfs | cap_drop:ALL\\nChromium + Xvfb + x11vnc + FFmpeg MP4", fillcolor="#D1FAE5", color="#059669"];
    guac [label="Apache Guacamole 1.5.5 + guacd (:4822)\\nRDP_IGNORE_CERT=false", fillcolor="#D1FAE5", color="#059669"];

    linux_targets [label="Ubuntu SSH Targets (ssh-lab-net)\\n• linux-prod (172.29.0.11:22) [Wazuh Agent]\\n• linux-dev (172.29.0.12:22) [Wazuh Agent]", fillcolor="#ECFDF5", color="#047857"];
    web_targets [label="Internal Web Portals (securepam-net)\\n• Internal Admin Portal (:8080)\\n• Sensitive Finance Portal (:8080)", fillcolor="#ECFDF5", color="#047857"];
    win_target [label="Windows RDP Target VM\\n(External Lab VM — Pending Win Pro/Server)", fillcolor="#FEF2F2", color="#B91C1C", style="rounded,filled,dashed"];
  }}

  subgraph cluster_siem {{
    label="7. Security Monitoring, SIEM & Observability Layer"; style="rounded,filled"; fillcolor="#FFF1F2"; color="#E11D48"; penwidth=1.6;
    siem_log [label="Structured SIEM JSON Sink\\n/data/logs/securepam-siem.json", shape=note, fillcolor="#FFE4E6", color="#E11D48"];
    wazuh_mgr [label="Wazuh Manager 4.9.2 (:1514/:55000)\\nCustom Decoder + Rules 100100-100130", fillcolor="#FFE4E6", color="#E11D48"];
    wazuh_idx [label="Wazuh Indexer 4.9.2 (:19200)\\nOpenSearch 2.13 (TLS + Rotated Auth)", shape=cylinder, fillcolor="#FFE4E6", color="#E11D48"];
    wazuh_dash [label="Wazuh Dashboard 4.9.2\\nhttps://127.0.0.1:5601", fillcolor="#FFE4E6", color="#E11D48"];
    prom [label="Prometheus v2.51.0 (:19090)\\nScrapes /metrics + 7 Alert Rules", fillcolor="#FFF7ED", color="#EA580C"];
    graf [label="Grafana 10.4.0 (:3003)\\n8 Provisioned PAM Dashboards", fillcolor="#FFF7ED", color="#EA580C"];
  }}

  subgraph cluster_legend {{
    label="Legend — Flow Types"; style="rounded"; color="#64748B"; fontsize=9;
    l1 [label="Auth / OIDC / MFA", fillcolor="#EFF6FF", color="#2563EB", fontsize=8.5];
    l2 [label="Control / Policy / Risk", fillcolor="#CCFBF1", color="#0D9488", fontsize=8.5];
    l3 [label="Vault / DB / Tickets", fillcolor="#EDE9FE", color="#7C3AED", fontsize=8.5];
    l4 [label="Privileged Session", fillcolor="#D1FAE5", color="#059669", fontsize=8.5];
    l5 [label="SIEM / Audit / Metrics", fillcolor="#FFE4E6", color="#E11D48", fontsize=8.5];
    l6 [label="Dashed = External / Pending Target", fillcolor="#FFFFFF", color="#64748B", style="rounded,dashed", fontsize=8.5];
  }}

  # Edges
  u_roles -> u_browser [color="#2563EB"];
  u_msauth -> u_browser [label="6-digit TOTP", color="#D97706"];
  u_email -> u_browser [label="6-digit Email OTP", color="#D97706", style=dashed];
  u_browser -> nginx [label="HTTPS/HTTP/WS", color="#2563EB"];
  u_browser -> keycloak [label="OIDC PKCE S256", color="#D97706"];
  nginx -> frontend [label="/", color="#4F46E5"];
  nginx -> api [label="/api/*, /health", color="#0D9488"];

  keycloak -> kcdb [label="JDBC", color="#B45309"];
  keycloak -> gmail [label="STARTTLS :587", color="#B45309", style=dashed];
  gmail -> u_email [label="OTP Email", color="#B45309", style=dashed];
  api -> keycloak [label="JWKS & Events Sync", color="#D97706"];

  api -> engines [color="#0D9488"];
  engines -> jit_mgr [color="#0D9488"];
  api -> postgres [label="asyncpg", color="#7C3AED"];
  api -> redis [label="Tickets/RateLimit", color="#7C3AED"];
  api -> openbao [label="TLS + app/writer-token", color="#7C3AED"];
  jit_mgr -> rec_vol [label="Asciicast + Transcript", color="#7C3AED"];

  jit_mgr -> ssh_gw [label="Cred + HostKey", color="#059669"];
  jit_mgr -> web_proxy [label="IP-Pinned Relay", color="#059669"];
  jit_mgr -> iso_gw [label="Bearer Token + VNC", color="#059669"];
  jit_mgr -> guac [label="Guac Protocol", color="#059669"];

  ssh_gw -> linux_targets [label="SSH :22", color="#059669"];
  web_proxy -> web_targets [label="HTTP :8080", color="#059669"];
  iso_gw -> web_targets [label="Egress-Filtered HTTP", color="#059669"];
  iso_gw -> rec_vol [label="FFmpeg MP4", color="#7C3AED"];
  guac -> win_target [label="RDP :3389 (NLA)", color="#B91C1C", style=dashed];

  api -> siem_log [label="JSON Audit Events", color="#E11D48"];
  siem_log -> wazuh_mgr [label="localfile JSON", color="#E11D48"];
  linux_targets -> wazuh_mgr [label="Wazuh Agent :1514", color="#E11D48"];
  wazuh_mgr -> wazuh_idx [label="Filebeat TLS", color="#E11D48"];
  wazuh_idx -> wazuh_dash [label="HTTPS :9200", color="#E11D48"];
  prom -> api [label="GET /metrics (15s)", color="#EA580C"];
  graf -> prom [label="PromQL Proxy", color="#EA580C"];
}}''',

    # Figure 1.1: Research Methodology (Design Science Research)
    "Fig_1_1_Research_Methodology": f'''digraph Research_Methodology {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 1.1: Design Science Research (DSR) & Iterative Experimental Evaluation Methodology";
  labelloc=t; fontsize=13;

  s1 [label="1. Problem Identification\\nSMB PAM Cost, Standing Creds,\\nLack of Session Visibility", fillcolor="#EFF6FF", color="#2563EB"];
  s2 [label="2. Literature & Gap Analysis\\nNIST SP 800-207, RBAC/RAdAC,\\nCommercial vs OSS PAM", fillcolor="#EEF2FF", color="#4F46E5"];
  s3 [label="3. Artifact Design\\nZero-Trust Architecture,\\nDeterministic Risk & Policy Engines", fillcolor="#F0FDFA", color="#0D9488"];
  s4 [label="4. Prototype Integration\\n21 Docker Services, Keycloak SPIs,\\nOpenBao TLS, Gateways, Wazuh", fillcolor="#ECFDF5", color="#059669"];
  s5 [label="5. Empirical Evaluation\\n1,062 Automated Tests, Loghub,\\nAtomic Red Team, Live E2E & Reboot", fillcolor="#FFFBEB", color="#D97706"];
  s6 [label="6. Critical Synthesis\\nSTRIDE Threat Model, SMB TCO,\\nLimitations & Future Scope", fillcolor="#FFF1F2", color="#E11D48"];

  s1 -> s2 -> s3 -> s4 -> s5 -> s6 [color="#334155"];
  s5 -> s3 [label="Empirical Calibration\\n(Loghub Weights & ATT&CK Rules)", style=dashed, color="#D97706"];
}}''',

    # Figure 4.2: High-Level Conceptual Architecture & System Context (DFD Level 0)
    "Fig_4_2_Context_DFD0": f'''digraph DFD0 {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.2: SecurePAM System Context Diagram (Data Flow Diagram — Level 0)";
  labelloc=t; fontsize=13;

  ext_users [label="Privileged & Audit Users\\n(Admin, Operator, Approver,\\nAuditor, Viewer)", fillcolor="#EFF6FF", color="#2563EB"];
  ext_idp [label="Keycloak 24.0 IdP\\n+ MS Authenticator / Gmail SMTP", fillcolor="#FFFBEB", color="#D97706"];
  core [label="0.0\\nSecurePAM Zero-Trust\\nRisk-Adaptive PAM\\nPlatform", shape=Mrecord, fillcolor="#CCFBF1", color="#0D9488", penwidth=2.0];
  ext_vault [label="OpenBao 2.7.1\\nCredential Vault (TLS)", fillcolor="#EDE9FE", color="#7C3AED"];
  ext_targets [label="Protected Infrastructure\\nLinux SSH | Internal Web\\n(Windows RDP Lab)", fillcolor="#D1FAE5", color="#059669"];
  ext_siem [label="Wazuh 4.9.2 SIEM\\n& Prometheus/Grafana", fillcolor="#FFE4E6", color="#E11D48"];

  ext_users -> core [label="Access Requests, Approvals,\\nLive Sessions, Audit Queries"];
  core -> ext_users [label="Proxied Terminal/Web UI,\\nRecordings, Risk Reports"];
  ext_users -> ext_idp [label="Password + TOTP / Email OTP"];
  ext_idp -> core [label="RS256 OIDC JWT & Auth Events"];
  core -> ext_vault [label="Scoped Read/Write Token"];
  ext_vault -> core [label="Target Credential (In-Memory Only)"];
  core -> ext_targets [label="Brokered SSH / HTTP / VNC / RDP"];
  ext_targets -> ext_siem [label="Endpoint Agent Logs"];
  core -> ext_siem [label="SIEM JSON Audit & /metrics"];
}}''',

    # Figure 4.3: DFD Level 1
    "Fig_4_3_DFD_Level1": f'''digraph DFD1 {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.3: SecurePAM Data Flow Diagram — Level 1 (Core Processes & Data Stores)";
  labelloc=t; fontsize=13;

  actor [label="Authenticated User\\n(Browser / SPA)", fillcolor="#EFF6FF", color="#2563EB"];
  p1 [label="1.0 Identity & RBAC\\nVerification\\n(OIDC RS256 + DB Roles)", fillcolor="#FEF3C7", color="#D97706"];
  p2 [label="2.0 Risk & Policy\\nEvaluation\\n(RiskEngine + PolicyEngine)", fillcolor="#CCFBF1", color="#0D9488"];
  p3 [label="3.0 Dual-Control\\nApproval & JIT\\nGrant Issuance", fillcolor="#CCFBF1", color="#0D9488"];
  p4 [label="4.0 Protocol Gateway\\n& Credential Checkout\\n(SSH / Web / Isolation / RDP)", fillcolor="#D1FAE5", color="#059669"];
  p5 [label="5.0 Recording, MITRE\\nAnalysis & SIEM\\nTelemetry Emission", fillcolor="#FFE4E6", color="#E11D48"];

  d1 [label="D1: PostgreSQL\\n(Users, Roles, Policies,\\nRequests, Grants, Audit)", shape=cylinder, fillcolor="#EDE9FE", color="#7C3AED"];
  d2 [label="D2: Redis\\n(One-Time Tickets,\\nRate Limits)", shape=cylinder, fillcolor="#EDE9FE", color="#7C3AED"];
  d3 [label="D3: OpenBao KV v2\\n(Encrypted Target\\nCredentials)", shape=cylinder, fillcolor="#EDE9FE", color="#7C3AED"];
  d4 [label="D4: Recording Volume\\n(Asciicast, MP4,\\nSHA-256 Digests)", shape=folder, fillcolor="#EDE9FE", color="#7C3AED"];
  d5 [label="D5: SIEM JSON &\\nWazuh Indexer", shape=cylinder, fillcolor="#FFE4E6", color="#E11D48"];

  actor -> p1 [label="Bearer JWT"];
  p1 -> d1 [label="Lookup external_id & Permissions"];
  p1 -> p2 [label="Authorized Request"];
  p2 -> d1 [label="Load Target, Policy, Prior Count"];
  p2 -> p3 [label="RiskScore + PolicyDecision"];
  p3 -> d1 [label="Persist Approval & JITGrant"];
  p3 -> p4 [label="Active Grant Check"];
  p4 -> d2 [label="Mint/Consume WS Ticket"];
  p4 -> d3 [label="Fetch Credential (app-token)"];
  p4 -> p5 [label="Session Stream & Transcript"];
  p5 -> d4 [label="Store Recording + SHA-256"];
  p5 -> d1 [label="AssetActivity & AuditLog"];
  p5 -> d5 [label="SIEM JSON -> Wazuh Rules"];
}}''',

    # Figure 4.4: Docker Deployment & Network Segmentation
    "Fig_4_4_Docker_Network_Deployment": f'''digraph Docker_Net {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.4: SecurePAM Docker Compose Deployment & Network Segmentation Architecture";
  labelloc=t; fontsize=13;

  subgraph cluster_host {{
    label="Windows 11 Host Loopback Bindings (127.0.0.1 Only — Zero 0.0.0.0 Public Exposure)"; style="rounded,dashed"; color="#475569";
    ports [label="NGINX :80/:443 | Frontend :3002 | Backend :8001 | Keycloak :8080 | OpenBao :8200\\nPostgres :5433 | Redis :6380 | Guacamole :8081 | Isolation API :6090\\nPrometheus :19090 | Grafana :3003 | Wazuh Dashboard :5601 | Indexer :19200 | Manager :55000", fillcolor="#F1F5F9", color="#475569"];
  }}

  subgraph cluster_net1 {{
    label="Network 1: securepam_securepam-net (Bridge — Control Plane & Web Services)"; style="rounded,filled"; fillcolor="#F0FDFA"; color="#0D9488";
    n1_core [label="nginx | frontend | backend | postgres | redis"];
    n1_id [label="keycloak | keycloak-postgres | openbao | openbao-init"];
    n1_web [label="browser-isolation | internal-admin-portal | sensitive-finance-portal | guacd | guacamole"];
    n1_obs [label="prometheus | grafana | wazuh-indexer | wazuh-manager | wazuh-dashboard"];
  }}

  subgraph cluster_net2 {{
    label="Network 2: securepam_ssh-lab-net (172.29.0.0/24 — Isolated SSH Targets, No Host Ports)"; style="rounded,filled"; fillcolor="#ECFDF5"; color="#059669";
    n2_be [label="securepam-backend (Dual-Homed Gateway)"];
    n2_t1 [label="securepam-linux-prod (172.29.0.11:22)"];
    n2_t2 [label="securepam-linux-dev (172.29.0.12:22)"];
    n2_t3 [label="securepam-ssh-target (172.29.0.10:22)"];
  }}

  subgraph cluster_net3 {{
    label="Network 3: securepam_wazuh-agent-net (Dedicated Endpoint Telemetry Plane)"; style="rounded,filled"; fillcolor="#FFF1F2"; color="#E11D48";
    n3_mgr [label="wazuh.manager (:1514 / :1515)"];
    n3_a1 [label="linux-prod Agent (Active)"];
    n3_a2 [label="linux-dev Agent (Active)"];
  }}

  ports -> n1_core [label="127.0.0.1 Port Mapping"];
  n1_core -> n2_be [label="Gateway Bridge", style=dashed];
  n2_be -> n2_t1 [label="SSH + known_hosts"];
  n2_be -> n2_t2 [label="SSH + known_hosts"];
  n2_be -> n2_t3 [label="SSH"];
  n3_a1 -> n3_mgr [label="OSSEC Encrypted Telemetry"];
  n3_a2 -> n3_mgr [label="OSSEC Encrypted Telemetry"];
}}''',

    # Figure 4.5: Keycloak OIDC PKCE + Dual-MFA Sequence
    "Fig_4_5_Keycloak_Dual_MFA_Flow": f'''digraph Dual_MFA {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.5: Keycloak OIDC Authorization Code + PKCE (S256) & Dual-MFA Authentication Workflow";
  labelloc=t; fontsize=13;

  step1 [label="1. SPA Generates PKCE code_verifier & S256 code_challenge\\nRedirects Browser -> Keycloak /realms/securepam/protocol/openid-connect/auth", fillcolor="#EFF6FF", color="#2563EB"];
  step2 [label="2. Keycloak Username/Password Form (REQUIRED)\\nBrute-Force Guard (failureFactor=5, 60s wait)", fillcolor="#FEF3C7", color="#D97706"];
  step3 [label="3. SecurePAM MFA Selection Sub-Flow (REQUIRED)\\nDefault Primary: OTP Form | Alternative: 'Try another way'", shape=diamond, fillcolor="#FFFBEB", color="#D97706"];
  m_totp [label="Method A (Primary): Microsoft Authenticator\\nRFC 6238 TOTP (SHA1, 6 digits, 30s)\\nReplay Rejected (codeReusable=false)", fillcolor="#D1FAE5", color="#059669"];
  m_email [label="Method B (Alternative): SecurePAM Email OTP SPI\\nSalted SHA-256 6-digit Code in AuthSessionNote\\nGmail SMTP STARTTLS :587 -> user.getEmail()\\n5 min TTL | 30s Cooldown | 5 Max Attempts", fillcolor="#EDE9FE", color="#7C3AED"];
  step4 [label="4. Authorization Code Returned to http://localhost/\\nSPA Exchanges Code + code_verifier -> RS256 Access Token (aud=securepam-app)", fillcolor="#CCFBF1", color="#0D9488"];
  step5 [label="5. FastAPI OIDCTokenValidator Verifies RS256 via Cached JWKS\\nResolves User Strictly by PostgreSQL User.external_id == JWT sub", fillcolor="#CCFBF1", color="#0D9488"];
  audit [label="Audit & SIEM: securepam-otp-audit Listener + keycloak_mfa_sync\\nImports LOGIN / LOGIN_ERROR / invalid_email_otp -> AuditLog & Wazuh", fillcolor="#FFE4E6", color="#E11D48"];

  step1 -> step2 -> step3;
  step3 -> m_totp [label="Primary Default"];
  step3 -> m_email [label="'Try another way'"];
  m_totp -> step4 [label="Valid TOTP"];
  m_email -> step4 [label="Valid Email OTP"];
  step4 -> step5;
  m_totp -> audit [label="Invalid OTP -> LOGIN_ERROR", style=dashed, color="#E11D48"];
  m_email -> audit [label="Invalid Code -> invalid_email_otp", style=dashed, color="#E11D48"];
  step5 -> audit [label="USER_LOGIN", style=dashed, color="#E11D48"];
}}''',

    # Figure 4.6: Internal RBAC & Separation of Duties
    "Fig_4_6_RBAC_Authorization": f'''digraph RBAC {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.6: Decoupled Identity & Internal PostgreSQL RBAC Authorization Flow";
  labelloc=t; fontsize=13;

  jwt [label="Verified RS256 JWT\\n(sub = Keycloak UUID)\\n[Token Roles Ignored]", fillcolor="#FEF3C7", color="#D97706"];
  lookup [label="get_current_user()\\nSELECT users WHERE\\nexternal_id = sub\\nAND is_active = true", fillcolor="#CCFBF1", color="#0D9488"];
  roles [label="Active RBAC Roles\\n• ADMIN (39 perms)\\n• AUDITOR (12 perms)\\n• APPROVER (9 perms)\\n• OPERATOR (7 perms)\\n• VIEWER (2 perms)", fillcolor="#EDE9FE", color="#7C3AED"];
  check [label="PermissionChecker\\n(resource:action)\\n+ Separation of Duties\\n(No Self-Approval / No Self-Edit)", shape=diamond, fillcolor="#FFFBEB", color="#D97706"];
  allow [label="Authorized Execution\\nProceed to Service Layer", fillcolor="#D1FAE5", color="#059669"];
  deny [label="HTTP 403 Forbidden\\nWrite ACCESS_DENIED\\nAuditLog + SIEM Event", fillcolor="#FFE4E6", color="#E11D48"];

  jwt -> lookup -> roles -> check;
  check -> allow [label="Permitted", color="#059669"];
  check -> deny [label="Denied", color="#E11D48"];
}}''',

    # Figure 4.7: Risk Engine + Policy Engine Combined Decision Flowchart
    "Fig_4_7_Risk_Policy_Decision": f'''digraph Risk_Policy {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.7: Deterministic Risk Engine & Policy Engine Combined Authorization Matrix";
  labelloc=t; fontsize=13;

  req [label="Access Request Submitted\\n(Requester, Target Asset/App, Protocol, Duration, Source IP, Timestamp)", fillcolor="#EFF6FF", color="#2563EB"];

  subgraph cluster_pol {{
    label="Decoupled Policy Engine (securepam_policy_engine v2.0.0)"; style="rounded,filled"; fillcolor="#F0FDFA"; color="#0D9488";
    pol_eval [label="PolicyEvaluator.evaluate_access()\\nChecks: enabled, deny_access, allowed_roles, asset_types,\\nenvironments, protocols, business_hours, allowed_days\\nClamps duration <= max_session_duration\\n(No Policy Assigned -> Fail-Safe Conservative Approval + MFA)"];
  }}

  subgraph cluster_risk {{
    label="Deterministic Risk Engine (backend/app/risk/engine.py)"; style="rounded,filled"; fillcolor="#FFFBEB"; color="#D97706";
    risk_eval [label="evaluate_risk() — Additive 10-Factor Rule Score (0..100+)\\nCalibrated Weights: PRODUCTION_ASSET(+25), CRITICAL_ASSET(+25),\\nHIGH_CRITICALITY(+15), SENSITIVE_APP(+20), HIGH_PRIV_ROLE(+15),\\nOUTSIDE_HOURS(+15), UNKNOWN_CONTEXT(+25), AUTH_FAILURE(+35),\\nUNUSUAL_PATTERN(+25), LONG_DURATION(+10)\\nThresholds: LOW(<30) | MEDIUM(30-54) | HIGH(55-79) | CRITICAL(>=80)"];
  }}

  matrix [label="AccessDecisionService._decide()\\nPolicy Authoritative for DENY;\\nRisk Can Only Escalate Scrutiny", shape=diamond, fillcolor="#EDE9FE", color="#7C3AED"];
  out_deny [label="DENIED\\n(Policy Denied OR\\nCRITICAL Risk w/o Policy)", fillcolor="#FFE4E6", color="#E11D48"];
  out_appr [label="APPROVAL_REQUIRED\\n(HIGH/CRITICAL Risk OR\\nPolicy Requires Approval)\\nCreate PENDING Approval (24h TTL)", fillcolor="#FEF3C7", color="#D97706"];
  out_auto [label="APPROVED -> ACTIVE\\n(LOW/MEDIUM Risk AND\\nPolicy Permits Auto-Approve)\\nIssue Immediate JIT Grant", fillcolor="#D1FAE5", color="#059669"];

  req -> pol_eval;
  req -> risk_eval;
  pol_eval -> matrix;
  risk_eval -> matrix;
  matrix -> out_deny [label="Denied", color="#E11D48"];
  matrix -> out_appr [label="Escalate", color="#D97706"];
  matrix -> out_auto [label="Low-Risk Auto", color="#059669"];
}}''',

    # Figure 4.8: Access Request, Approval & JIT Grant Lifecycle
    "Fig_4_8_JIT_Grant_Lifecycle": f'''digraph JIT_Lifecycle {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.8: Access Request, Approval & Just-in-Time (JIT) Grant State Machine";
  labelloc=t; fontsize=13;

  pending [label="PENDING\\n(Request Created)", fillcolor="#EFF6FF", color="#2563EB"];
  appr_req [label="APPROVAL_REQUIRED\\n(24h Approval TTL)", fillcolor="#FEF3C7", color="#D97706"];
  denied [label="DENIED\\n(Terminal)", fillcolor="#FFE4E6", color="#E11D48"];
  rejected [label="REJECTED\\n(Terminal)", fillcolor="#FFE4E6", color="#E11D48"];
  cancelled [label="CANCELLED\\n(Terminal)", fillcolor="#F1F5F9", color="#64748B"];
  active [label="ACTIVE\\n(JITGrant Issued:\\nstarts_at -> expires_at)", fillcolor="#D1FAE5", color="#059669", penwidth=2.0];
  expired [label="EXPIRED\\n(60s Scheduler / 1s WS Monitor\\nTerminates Upstream Session)", fillcolor="#F1F5F9", color="#475569"];
  revoked [label="REVOKED\\n(Admin/Approver Revoke\\nImmediate WS 1008 Disconnect)", fillcolor="#FFE4E6", color="#E11D48"];

  pending -> denied [label="Policy Deny"];
  pending -> appr_req [label="Approval Needed"];
  pending -> active [label="Auto-Approved"];
  appr_req -> active [label="Approver Approves\\n(Self-Approval Blocked 403)"];
  appr_req -> rejected [label="Approver Rejects"];
  appr_req -> cancelled [label="Requester Cancels"];
  appr_req -> expired [label="24h Lapsed"];
  active -> expired [label="TTL Reached"];
  active -> revoked [label="Manual Revocation"];
}}''',

    # Figure 4.9: OpenBao TLS Credential Checkout Sequence
    "Fig_4_9_OpenBao_Vault_Flow": f'''digraph OpenBao_Flow {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.9: OpenBao 2.7.1 Least-Privilege TLS Credential Retrieval & Audit Architecture";
  labelloc=t; fontsize=13;

  init [label="openbao-init (One-Shot)\\nShamir 2-of-3 Unseal\\nIssues Scoped Tokens:\\n• app-token (RO, no-default)\\n• writer-token (WO, no-default)", fillcolor="#FEF3C7", color="#D97706"];
  be [label="FastAPI Backend\\nValidates Active JITGrant\\nNever Sends Secret to Client", fillcolor="#CCFBF1", color="#0D9488"];
  bao [label="OpenBao 2.7.1 (Raft)\\nhttps://openbao:8200\\nInternal-CA TLS (ca.crt)\\nKV v2: secret/securepam/*", fillcolor="#EDE9FE", color="#7C3AED"];
  audit [label="/openbao/logs/audit.log\\nHMAC-Hashed Audit Trail\\n(Every Read/Write Logged)", shape=note, fillcolor="#FFE4E6", color="#E11D48"];
  gw [label="Protocol Gateway\\n(AsyncSSH / Guacamole)\\nIn-Memory Target Auth Only", fillcolor="#D1FAE5", color="#059669"];

  init -> bao [label="Unseal + Policies", color="#D97706"];
  init -> be [label="/run/openbao/*-token (RO)", style=dashed, color="#7C3AED"];
  be -> bao [label="GET secret/data/... (app-token)\\n[write/sys -> HTTP 403]", color="#7C3AED"];
  bao -> be [label="Target Username & Password"];
  bao -> audit [label="Log Access Event", color="#E11D48"];
  be -> gw [label="Authenticate Upstream Only"];
}}''',

    # Figure 4.10: SSH Gateway Sequence & Live Revocation
    "Fig_4_10_SSH_Gateway_Flow": f'''digraph SSH_Flow {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.10: Privileged SSH Gateway Launch, Host-Key Verification, Recording & Revocation Flow";
  labelloc=t; fontsize=13;

  s1 [label="1. POST /api/v1/sessions/ssh/launch (Bearer JWT + request_id + asset_id)\\nRevalidates User, Asset, Active JITGrant, Concurrency Cap (<=2), Recording Writable", fillcolor="#EFF6FF", color="#2563EB"];
  s2 [label="2. Mints Single-Use Redis Ticket (Bound to session_id, user_id, asset_id) -> HTTP 201", fillcolor="#EDE9FE", color="#7C3AED"];
  s3 [label="3. Client Opens WS /api/v1/sessions/ssh/{{id}}/ws\\nSends First Frame: {{type:'auth', ticket:...}} (Never in URL) -> Atomic Redis GETDEL", fillcolor="#CCFBF1", color="#0D9488"];
  s4 [label="4. Backend Checks Pinned /data/ssh/known_hosts (flock-synced, mtime-cached)\\nFetches Credential from OpenBao TLS -> AsyncSSH Connects to Target :22", fillcolor="#D1FAE5", color="#059669"];
  s5 [label="5. Bidirectional xterm.js PTY Stream + Asciicast Recording + TranscriptTracker\\nParallel 1s jit_auth_monitor Checks Grant Expiry & Revocation", fillcolor="#D1FAE5", color="#059669"];
  s6 [label="6. Termination (User Close, Grant Expiry, or Admin Revoke -> WS 1008)\\nCloses Upstream SSH Channel -> Finalizes Recording + SHA-256\\nRuns Post-Session MITRE ATT&CK Analyzer -> AssetActivity + Wazuh SIEM", fillcolor="#FFE4E6", color="#E11D48"];

  s1 -> s2 -> s3 -> s4 -> s5 -> s6;
}}''',

    # Figure 4.11: Multi-Protocol Web Access (Standard Proxy vs Isolated Browser)
    "Fig_4_11_Web_Access_Architecture": f'''digraph Web_Access {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.11: Dual-Mode Privileged Web Application Access (Standard Proxy vs. Isolated Browser)";
  labelloc=t; fontsize=13;

  user [label="Authorized Operator Browser (Active JITGrant)", fillcolor="#EFF6FF", color="#2563EB"];

  subgraph cluster_std {{
    label="Mode 1: STANDARD_PROXY (Medium-Risk Internal Portals)"; style="rounded,filled"; fillcolor="#F0FDFA"; color="#0D9488";
    wp1 [label="POST /sessions/web-proxy/launch\\n+ POST .../browser-session\\nMints Path-Scoped HttpOnly Cookie"];
    wp2 [label="StandardWebProxyGateway\\nSSRF & DNS-Rebinding IP Pinning\\nExternal Redirect Blocking\\nLive JIT Check on Every Request"];
    wp3 [label="Internal Administration Portal\\n(internal-admin-portal:8080)\\n[No Auto Credential Fill]"];
    wp1 -> wp2 -> wp3;
  }}

  subgraph cluster_iso {{
    label="Mode 2: ISOLATED_BROWSER (High-Risk Sensitive Production Portals)"; style="rounded,filled"; fillcolor="#ECFDF5"; color="#059669";
    ib1 [label="POST /sessions/web/launch\\n+ WS /sessions/web/{{id}}/ws\\nFirst-Frame Ticket + {{type:'go'}} + RFB 003.008"];
    ib2 [label="securepam-browser-isolation (:6090)\\nRead-Only Rootfs | cap_drop:ALL | mem_limit:3g\\nDestination Egress Filter (Blocks Non-Registered Hosts)\\nClipboard/Download Filter | Xvfb + Chromium + x11vnc"];
    ib3 [label="Sensitive Finance Portal\\n(sensitive-finance-portal:8080)"];
    ib4 [label="FFmpeg Screen Capture\\n-movflags +faststart MP4\\n+ SHA-256 -> /recordings/web"];
    ib1 -> ib2 -> ib3;
    ib2 -> ib4 [label="Real-Time Frame Capture", color="#7C3AED"];
  }}

  user -> wp1 [label="STANDARD_PROXY"];
  user -> ib1 [label="ISOLATED_BROWSER (noVNC)"];
}}''',

    # Figure 4.12: Apache Guacamole RDP Gateway Architecture
    "Fig_4_12_RDP_Guacamole_Architecture": f'''digraph RDP_Arch {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.12: Apache Guacamole RDP Gateway Architecture (Live Windows Target Pending VM)";
  labelloc=t; fontsize=13;

  fe [label="React Frontend\\nGuacamole-JS Client", fillcolor="#EFF6FF", color="#2563EB"];
  be [label="FastAPI Backend\\nrdp_sessions.py + rdp_gateway.py\\nRDP_GATEWAY_ENABLED=true\\nRDP_IGNORE_CERT=false", fillcolor="#CCFBF1", color="#0D9488"];
  bao [label="OpenBao TLS\\nWindows Credential", fillcolor="#EDE9FE", color="#7C3AED"];
  guacd [label="securepam-guacd:4822\\n(guacamole/guacd:1.5.5)\\nRunning & Healthy", fillcolor="#D1FAE5", color="#059669"];
  rec [label="RDP Recording Store\\n/data/recordings/rdp", shape=folder, fillcolor="#EDE9FE", color="#7C3AED"];
  win [label="Windows Pro / Server VM\\n(RDP :3389, NLA Enforced,\\nPinned TLS Cert, Event 4688/4104)\\n[NOT PROVISIONED ON WIN 11 HOME]", fillcolor="#FEF2F2", color="#B91C1C", style="rounded,filled,dashed"];

  fe -> be [label="WS /sessions/rdp/{{id}}/ws"];
  be -> bao [label="Checkout Cred"];
  be -> guacd [label="Guacamole Protocol :4822"];
  guacd -> rec [label="Guac Recording"];
  guacd -> win [label="RDP + NLA/CredSSP :3389", style=dashed, color="#B91C1C"];
}}''',

    # Figure 4.13: MITRE ATT&CK Command Analysis & Wazuh SIEM Pipeline
    "Fig_4_13_MITRE_Wazuh_Pipeline": f'''digraph SIEM_Pipeline {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.13: Post-Session MITRE ATT&CK Command Analysis & Wazuh 4.9.2 SIEM Event Pipeline";
  labelloc=t; fontsize=13;

  ssh_end [label="SSH Session Ends\\nTranscriptTracker Events\\n(Masked Inputs Excluded)", fillcolor="#D1FAE5", color="#059669"];
  analyzer [label="ssh_command_analyzer.py\\n11 Deterministic Rules\\n10 ATT&CK Techniques + T1562.001\\n(Avg Latency: 200.2 us)", fillcolor="#CCFBF1", color="#0D9488"];
  db_act [label="PostgreSQL\\nasset_activities & audit_logs", shape=cylinder, fillcolor="#EDE9FE", color="#7C3AED"];
  kc_sync [label="Keycloak Event Sync\\nLOGIN, LOGIN_ERROR,\\nMFA_FAILURE (60s Loop)", fillcolor="#FEF3C7", color="#D97706"];
  siem [label="/data/logs/securepam-siem.json\\nSecret-Redacted JSON Sink", shape=note, fillcolor="#FFE4E6", color="#E11D48"];
  agents [label="Linux Target Wazuh Agents\\nlinux-prod & linux-dev\\n(PAM / SSHD Logs)", fillcolor="#ECFDF5", color="#059669"];
  mgr [label="Wazuh Manager 4.9.2\\nJSON Decoder + Rules 100100-100130\\n(100121-100130 ATT&CK Child Rules)", fillcolor="#FFE4E6", color="#E11D48"];
  idx [label="Wazuh Indexer 4.9.2\\n(OpenSearch 2.13)", shape=cylinder, fillcolor="#FFE4E6", color="#E11D48"];
  dash [label="Wazuh Dashboard (:5601)\\nSecurePAM SIEM Overview", fillcolor="#FFE4E6", color="#E11D48"];

  ssh_end -> analyzer -> db_act;
  analyzer -> siem [label="SUSPICIOUS_SSH_COMMAND"];
  kc_sync -> siem [label="AUTH / MFA Events"];
  siem -> mgr [label="localfile JSON"];
  agents -> mgr [label="Agent :1514"];
  mgr -> idx [label="Filebeat TLS"];
  idx -> dash [label="HTTPS :9200"];
}}''',

    # Figure 4.14: Prometheus & Grafana Observability Architecture
    "Fig_4_14_Prometheus_Grafana": f'''digraph Observability {{
  {COMMON_HEADER}
  rankdir=LR;
  label="Figure 4.14: Prometheus v2.51.0 & Grafana 10.4.0 Observability Architecture";
  labelloc=t; fontsize=13;

  loop [label="Backend 60s Maintenance Loop\\nSnapshots PostgreSQL PAM State\\n& 16 Subsystem Health Probes", fillcolor="#CCFBF1", color="#0D9488"];
  metrics [label="FastAPI /metrics Endpoint\\n• http_requests_total / latency\\n• securepam_service_up (16)\\n• securepam_access_requests_count\\n• securepam_jit_grants_count\\n• securepam_recordings_count\\n• securepam_risk_score_avg", fillcolor="#F0FDFA", color="#0D9488"];
  prom [label="Prometheus v2.51.0\\n:19090 -> :9090 (15s Scrape)\\n7 Alert Rules (alerts.yml)\\nprometheus_data Volume", fillcolor="#FFF7ED", color="#EA580C"];
  graf [label="Grafana 10.4.0 (:3003)\\nDatasource UID: prometheus\\n8 Provisioned Dashboards\\ngrafana_data Volume", fillcolor="#FFF7ED", color="#EA580C"];

  loop -> metrics -> prom -> graf;
}}''',

    # Figure 4.15: Database Entity-Relationship Diagram (21 Tables)
    "Fig_4_15_Database_ERD": f'''digraph ERD {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.15: SecurePAM Relational Database Entity-Relationship Architecture (21 PostgreSQL Tables)";
  labelloc=t; fontsize=13;

  users [label="{{users | PK id (UUID)\\lUK external_id (Keycloak sub)\\lUK username, email\\lfull_name, is_active, mfa_enabled\\lfailed_login_count}}", shape=record, fillcolor="#EFF6FF", color="#2563EB"];
  roles [label="{{roles | PK id (UUID)\\lUK name (ADMIN/OPERATOR/...)\\lis_system, is_active}}", shape=record, fillcolor="#EFF6FF", color="#2563EB"];
  perms [label="{{permissions | PK id (UUID)\\lUK name (resource:action)\\lresource, action}}", shape=record, fillcolor="#EFF6FF", color="#2563EB"];
  ur [label="user_roles (M:N)", fillcolor="#F1F5F9", color="#475569"];
  rp [label="role_permissions (M:N)", fillcolor="#F1F5F9", color="#475569"];

  policies [label="{{policies | PK id (UUID)\\lname, risk_threshold\\lallowed_roles/envs/protocols\\lrequire_approval, jit_required\\lrequire_mfa, require_recording\\lmax_session_duration, deny_access}}", shape=record, fillcolor="#CCFBF1", color="#0D9488"];
  assets [label="{{assets | PK id (UUID)\\lname, hostname, ip_address, port\\lprotocol (SSH/RDP), environment\\lcriticality, FK policy_id}}", shape=record, fillcolor="#D1FAE5", color="#059669"];
  apps [label="{{applications | PK id (UUID)\\lname, target_url, access_mode\\l(STANDARD_PROXY / ISOLATED_BROWSER)\\lenvironment, criticality, FK policy_id}}", shape=record, fillcolor="#D1FAE5", color="#059669"];
  vrefs [label="{{vault_refs | PK id (UUID)\\lFK asset_id, FK application_id\\lprovider (openbao), vault_path\\lusername, secret_type}}", shape=record, fillcolor="#EDE9FE", color="#7C3AED"];

  reqs [label="{{access_requests | PK id (UUID)\\lrequest_number, FK user_id\\lFK asset_id / application_id\\lFK policy_id, status, risk_score\\lrisk_level, risk_factors (JSON)}}", shape=record, fillcolor="#FEF3C7", color="#D97706"];
  apprs [label="{{approvals | PK id (UUID)\\lFK request_id, FK approver_id\\lstatus, comment, decided_at}}", shape=record, fillcolor="#FEF3C7", color="#D97706"];
  jits [label="{{jit_grants | PK id (UUID)\\lFK request_id, FK user_id\\lstarts_at, expires_at, status\\lrevoked_by, revoked_at}}", shape=record, fillcolor="#FEF3C7", color="#D97706"];

  sess [label="{{sessions | PK id (UUID)\\lsession_number, FK user_id\\lFK jit_grant_id, protocol, status\\lstart_time, end_time, FK recording_id}}", shape=record, fillcolor="#D1FAE5", color="#059669"];
  sev [label="{{session_events | PK id\\lFK session_id, event_type, details}}", shape=record, fillcolor="#ECFDF5", color="#059669"];
  recs [label="{{recordings | PK id (UUID)\\lFK session_id, format (cast/mp4)\\lfile_path, sha256_hash, status}}", shape=record, fillcolor="#EDE9FE", color="#7C3AED"];

  audits [label="{{audit_logs | PK id (UUID)\\levent_id, FK actor_id, action\\ltarget_type, result, severity, details}}", shape=record, fillcolor="#FFE4E6", color="#E11D48"];
  revs [label="{{risk_events & risk_findings | FK request_id / user_id\\lrisk_score, rule_code, severity}}", shape=record, fillcolor="#FFE4E6", color="#E11D48"];
  acts [label="{{asset_activities | PK id (UUID)\\lFK asset_id, FK session_id\\lcommand, wazuh_rule_id, severity}}", shape=record, fillcolor="#FFE4E6", color="#E11D48"];
  cfg [label="{{app_settings & notifications | Runtime Risk/Session Policy\\l& User Notifications}}", shape=record, fillcolor="#F1F5F9", color="#475569"];

  users -> ur -> roles;
  roles -> rp -> perms;
  policies -> assets;
  policies -> apps;
  assets -> vrefs;
  apps -> vrefs;
  users -> reqs;
  assets -> reqs;
  apps -> reqs;
  policies -> reqs;
  reqs -> apprs;
  reqs -> jits;
  jits -> sess;
  sess -> sev;
  sess -> recs;
  sess -> acts;
  assets -> acts;
  users -> audits;
  reqs -> revs;
  users -> cfg [style=dashed];
}}''',

    # Figure 4.16: STRIDE Threat Model & Security Trust Boundaries
    "Fig_4_16_STRIDE_Trust_Boundaries": f'''digraph STRIDE {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 4.16: SecurePAM STRIDE Threat Model & Security Trust Boundaries";
  labelloc=t; fontsize=13;

  subgraph cluster_tb1 {{
    label="Trust Boundary 1: Untrusted Client / Browser"; style="dashed,rounded"; color="#DC2626";
    t1 [label="Threats: Spoofing (Stolen Password/Phishing),\\nToken Theft, CSRF, URL Ticket Leakage\\nMitigations: OIDC PKCE S256, TOTP/Email OTP,\\nFirst-Frame WS Ticket, HttpOnly Cookies", fillcolor="#FEF2F2", color="#DC2626"];
  }}
  subgraph cluster_tb2 {{
    label="Trust Boundary 2: Ingress & Control Plane (NGINX + FastAPI)"; style="dashed,rounded"; color="#D97706";
    t2 [label="Threats: Elevation of Privilege, Tampering,\\nSSRF/DNS Rebinding, DoS / Brute Force\\nMitigations: DB RBAC (Token Roles Ignored),\\nSelf-Approval Block (403), SSRF IP Pinning, Redis Rate Limits", fillcolor="#FFFBEB", color="#D97706"];
  }}
  subgraph cluster_tb3 {{
    label="Trust Boundary 3: Secrets Vault & Persistence (OpenBao + PG + Redis)"; style="dashed,rounded"; color="#7C3AED";
    t3 [label="Threats: Information Disclosure (Secret Exfiltration),\\nVault Tampering, Repudiation\\nMitigations: Internal-CA TLS, Split RO/WO Non-Root Tokens,\\nOpenBao File Audit Log, SHA-256 Recording Integrity", fillcolor="#FAF5FF", color="#7C3AED"];
  }}
  subgraph cluster_tb4 {{
    label="Trust Boundary 4: Privileged Gateways & Isolated Targets"; style="dashed,rounded"; color="#059669";
    t4 [label="Threats: SSH MITM, Lateral Movement,\\nBrowser Escape, Post-Expiry Session Persistence\\nMitigations: Strict known_hosts Pinning, No Host Ports on Targets,\\nRead-Only cap_drop:ALL Chromium + Egress Filter, 1s JIT Revocation", fillcolor="#ECFDF5", color="#059669"];
  }}

  t1 -> t2 -> t3 -> t4 [color="#334155"];
}}''',

    # Figure 6.1: Complete 16-Step End-to-End Case Study
    "Fig_6_1_End_to_End_Case_Study": f'''digraph E2E_CaseStudy {{
  {COMMON_HEADER}
  rankdir=TB;
  label="Figure 6.1: Verified 16-Step End-to-End Privileged Access Case Study (Ubuntu Production Server)";
  labelloc=t; fontsize=13;

  subgraph cluster_r1 {{
    label="Steps 1-4: Authentication & Request"; style="rounded,filled"; fillcolor="#EFF6FF"; color="#2563EB";
    c1 [label="1. Operator Logs In\\n(Keycloak PKCE + MFA)"];
    c2 [label="2. Requests Ubuntu Prod\\n(SSH, 10 min, Justification)"];
    c3 [label="3. Risk Engine Evaluates\\n(MEDIUM/HIGH Score)"];
    c4 [label="4. Policy Enforces\\nAPPROVAL_REQUIRED"];
    c1 -> c2 -> c3 -> c4;
  }}
  subgraph cluster_r2 {{
    label="Steps 5-8: Approval, JIT & Vault Checkout"; style="rounded,filled"; fillcolor="#FEF3C7"; color="#D97706";
    c5 [label="5. Operator Self-Approve\\nDenied (HTTP 403)"];
    c6 [label="6. Approver Reviews &\\nApproves Request"];
    c7 [label="7. JIT Grant Created\\n(status=ACTIVE)"];
    c8 [label="8. OpenBao TLS Supplies\\npamprod (Audit Logged)"];
    c5 -> c6 -> c7 -> c8;
  }}
  subgraph cluster_r3 {{
    label="Steps 9-12: Live Session, Recording & Detection"; style="rounded,filled"; fillcolor="#D1FAE5"; color="#059669";
    c9 [label="9. SSH Launched via WS\\n(known_hosts Verified)"];
    c10 [label="10. Executes Commands\\n(whoami, hostname, id)"];
    c11 [label="11. Asciicast & Transcript\\nCaptured Continuously"];
    c12 [label="12. Admin Revokes / TTL\\nEnds -> WS 1008 Close"];
    c9 -> c10 -> c11 -> c12;
  }}
  subgraph cluster_r4 {{
    label="Steps 13-16: Forensics, SIEM & Re-Authorization"; style="rounded,filled"; fillcolor="#FFE4E6"; color="#E11D48";
    c13 [label="13. Post-Session MITRE\\nATT&CK Analyzer Runs"];
    c14 [label="14. Events Flow to Wazuh\\n(Rules 100100-100130)"];
    c15 [label="15. Auditor Replays SSH\\nRecording & Transcript"];
    c16 [label="16. Post-Expiry Access\\nBlocked -> New Request Req'd"];
    c13 -> c14 -> c15 -> c16;
  }}

  c4 -> c5;
  c8 -> c9;
  c12 -> c13;
}}''',
}


def main() -> None:
    dot_exe = r"C:\Program Files\Graphviz-12.2.1-win64\bin\dot.exe"
    for name, src in DIAGRAMS.items():
        dot_path = SRC_DIR / f"{name}.dot"
        svg_path = OUT_DIR / f"{name}.svg"
        png_path = OUT_DIR / f"{name}.png"
        dot_path.write_text(src.strip() + "\n", encoding="utf-8")
        subprocess.run([dot_exe, "-Tsvg", str(dot_path), "-o", str(svg_path)], check=True)
        subprocess.run([dot_exe, "-Tpng", "-Gdpi=300", str(dot_path), "-o", str(png_path)], check=True)
        print(f"PASS Rendered {name} (.dot, .svg, 300-DPI .png)")
    print(f"DONE: Generated {len(DIAGRAMS)} publication-quality diagrams.")


if __name__ == "__main__":
    main()
