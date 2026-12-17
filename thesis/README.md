# SecurePAM — M.Tech Cybersecurity Thesis & Research Artifacts

**Title:** *SecurePAM: Design and Implementation of a Cost-Effective Zero-Trust and Risk-Adaptive Privileged Access Management Framework for Small and Medium-Sized Organizations*  
**Format:** Official National Forensic Sciences University (NFSU) Dissertation Structure (`120` pages · `25,497` words · `9` Chapters · `28` Figures · `40` Verified Author–Year References)

> **Privacy & Integrity Notice:** All files in this directory have been audited to contain **zero** personal email addresses, passwords, TOTP seeds, API tokens, or private keys. All experimental metrics and automated test results are grounded directly in unmodified execution against the live SecurePAM deployment.

---

## Complete System Architecture

![SecurePAM Complete Multi-Layer Zero-Trust & Risk-Adaptive PAM System Architecture](05_Architecture_Diagrams/SecurePAM_Complete_System_Architecture.png)

---

## Directory Index

| Folder / File | Contents |
| :--- | :--- |
| **[`10_Final_Thesis/SecurePAM_MTech_Thesis.pdf`](10_Final_Thesis/SecurePAM_MTech_Thesis.pdf)** | Final rendered 120-page NFSU-formatted PDF with dynamic Contents, List of Figures, List of Tables, and heading bookmarks |
| **[`10_Final_Thesis/SecurePAM_MTech_Thesis.docx`](10_Final_Thesis/SecurePAM_MTech_Thesis.docx)** | Editable Microsoft Word dissertation (`Times New Roman`, 1.5 spacing, Roman/Arabic pagination) + build scripts |
| **[`10_Final_Thesis/THESIS_REVIEW_CHECKLIST.md`](10_Final_Thesis/THESIS_REVIEW_CHECKLIST.md)** | Pre-submission checklist of academic placeholders (`[INSERT ...]`), privacy audit, and verification boundaries |
| **[`05_Architecture_Diagrams/`](05_Architecture_Diagrams/)** | 18 publication-quality architecture, DFD, sequence, workflow, ERD, network, and STRIDE diagrams (300-DPI PNG + vector SVG) |
| **[`06_Editable_Diagram_Sources/`](06_Editable_Diagram_Sources/)** | Editable Graphviz `.dot` source files + `generate_all_diagrams.py` |
| **[`07_Project_Screenshots/`](07_Project_Screenshots/)** | 4 curated, zero-PII live deployment screenshots (OIDC Login, Portal UI, Grafana 10.4, Prometheus Targets) |
| **[`08_Experimental_Data/`](08_Experimental_Data/)** | Measured runtime JSON telemetry (`live_performance_and_resources.json`), collection script, and `EXPERIMENTAL_EVALUATION_REPORT.md` |
| **[`09_Results_and_Charts/`](09_Results_and_Charts/)** | 6 quantitative Matplotlib evaluation charts (300-DPI PNG + SVG) + `generate_charts.py` |
| **[`04_Chapter_Drafts/`](04_Chapter_Drafts/)** | Complete Markdown source drafts for Preliminary Pages, Chapters 1–9, and Back Matter / Appendices |
| **[`03_Implementation_Evidence/`](03_Implementation_Evidence/IMPLEMENTATION_EVIDENCE_MATRIX.md)** | 17-subsystem Implementation Evidence Matrix mapping thesis claims to exact source files, endpoints, models, and tests |
| **[`02_Research_and_References/`](02_Research_and_References/)** | 40 verified Author–Year references (`verified_references_author_year.md`) and BibTeX database (`verified_bibliography.bib`) |
| **[`12_Viva_Preparation/`](12_Viva_Preparation/SECUREPAM_VIVA_PREPARATION_GUIDE.md)** | 15-minute defense structure, 5-minute live demonstration script, and examiner Q&A |
| **[`THESIS_OUTLINE_AND_PLAN.md`](THESIS_OUTLINE_AND_PLAN.md)** | Detailed dissertation blueprint, NFSU template audit, and chapter allocation |

---

## Summary of Verified Empirical Results

- **Automated Test Suites (Unmodified):** `1,062 / 1,084` passed (`101/101` Policy Engine, `85/85` Frontend `vitest`, `876/898` Backend `pytest` with `2` pre-existing assertion-drift failures, `17` opt-in skips, and `3` hardcoded-DSN migration test errors).
- **Loghub OpenSSH Risk Calibration (`2,082` events; `625` holdout):** Calibrated 10-factor deterministic risk engine improved `CRITICAL`-tier performance from `F1 = 0.9584` (`FN = 47`) to **`F1 = 1.0000`** (`588/588` TP, `0/37` FP, `0%` FPR, `11.86 µs` avg latency).
- **Atomic Red Team MITRE ATT&CK SSH Detection (`95` commands):** Upgraded 11-rule post-session analyzer improved `F1` from `0.1690` (legacy Wazuh Rule `100106`) to **`0.9167`** (`84.62%` recall, `0%` FPR, `183.75 µs` avg latency).
- **Commodity SMB Hardware Footprint:** All `23` Docker containers run stably within **`2,805.24 MiB` (`2.74 GiB`)** total RAM (`302.3 MiB` for core PAM control plane), sustaining `5.17–59.25 ms` mean authenticated REST API latency and `540` live Wazuh alerts across `13` triggered custom rules.
