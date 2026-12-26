# SOC Dashboard — Live Simulation

A fully automated, live simulated Security Operations Center (SOC) Command Center dashboard by Hasnain Shahriar.

## Features
- Live events/sec chart, severity donut, threat level indicator
- Streaming alert feed with severity filters and alert detail drawer (MITRE ATT&CK technique, recommended response, timeline)
- Auto-triaged incident queue with SLA tracking
- MITRE ATT&CK heatmap
- Auto-running SOAR playbooks
- SIEM log terminal and asset health panels
- 4 scenarios: Normal, Attack surge, Ransomware outbreak, DDoS flood
- Pause/resume and 1x/2x/4x speed controls

All data is simulated demo data generated locally in the browser. No backend, no build step.

## Run on your PC
1. Download/clone this repo.
2. Double-click `index.html` — it opens in your browser and runs immediately.

Or serve it locally:
```bash
python -m http.server 8000
# open http://localhost:8000
```

## Tech
Single self-contained HTML file (HTML/CSS/JavaScript).

## Desktop app (runs on your PC, no browser)
`python soc_dashboard.py` — or on Windows just double-click `RUN-SOC.bat`.
Needs Python 3 only (tkinter is built in). Advanced simulation engine:
correlated multi-stage attack campaigns progressing through the kill chain
(Recon -> Initial Access -> Execution -> Persistence -> Privilege Escalation
-> Lateral Movement -> Collection -> Exfiltration -> Impact), auto-triage
incident queue with SLA, SOAR playbooks, MITRE ATT&CK tracking, asset health,
SIEM/SOAR terminals, and 4 scenarios (Normal, Attack Surge, Ransomware, DDoS).
