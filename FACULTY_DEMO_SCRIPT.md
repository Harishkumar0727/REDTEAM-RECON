# RED TEAM RECON — 7-Minute Faculty Demo Script

| Timing | Screen / Terminal | Presenter Action & Talking Points |
| :--- | :--- | :--- |
| **0:00 – 0:45** | Browser: `/` (Overview) | Show the clean **0-asset initial state** ("Waiting for endpoint data ingestion", 0 fabricated CVEs). Click **Analyze Assessment** to show the AI assistant honestly stating 0 assets exist. |
| **0:45 – 1:45** | Terminal -> `/` -> `/assets/AST-0001` | Run `python simulate_agent.py` once. Watch Overview auto-update via live polling (`LAPTOP-001`, `192.0.2.10`, Coverage strip). Open `LAPTOP-001` -> tour Software, Vulnerabilities (`CVE-2024-32002`), and **Correlations & Remediation**, changing one lifecycle status to `Under review`. |
| **1:45 – 3:00** | Terminal -> `/history` | Run `simulate_agent.py` again (`LAPTOP-002`, Ubuntu 24.04). On **Recon History**, click **Capture Snapshot** (`Checkpoint #1 (2 assets)`). Run `simulate_agent.py` 3 more times (`LAPTOP-003`..`005`) and capture `Checkpoint #2 (5 assets)`. Show `+3` asset delta and run **Compare Snapshots** AI. |
| **3:00 – 4:30** | `/attack-surface`, `/vulnerabilities`, `/risk` | On **Attack Surface Map**, expand all segments to show 3 RFC 5737 subnets and 5 hosts. Open a Vulnerability drawer -> **Explain Finding** (cites `EVD-*`), then Risk drawer -> **Explain Risk Breakdown** (40/25/20/15 weights). |
| **4:30 – 5:45** | `/reports` | Configure `Comprehensive Internal Attack Surface Assessment`, generate `RPT-0001`, preview the frozen report, and click **Download PDF** to open the multi-page ReportLab A4 PDF. |
| **5:45 – 6:30** | Terminal -> Browser `/` -> `/reports` | Stop `uvicorn` briefly (`Backend Offline` badge appears without crashing), restart `uvicorn`, click `Retry Connection`, and show all 5 assets + `RPT-0001` persist. |
| **6:30 – 7:00** | Terminal | Run `python reset_demo.py` (`RESET SYNTHETIC DATA`) returning SQLite cleanly to 0 synthetic endpoints (`PRAGMA integrity_check = ok`). |
