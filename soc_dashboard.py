#!/usr/bin/env python3
"""
SOC Command Center — Advanced Live Simulation (Desktop App)
by Hasnain Shahriar

Runs natively on your PC. No browser, no internet, no installs.
Just Python 3 (tkinter is built in). Double-click or:  python soc_dashboard.py

Simulation engine:
- Correlated multi-stage attack campaigns (kill-chain progression:
  Recon -> Initial Access -> Execution -> Persistence -> PrivEsc ->
  Lateral Movement -> Collection -> Exfiltration -> Impact)
- Scenario modes: Normal / Attack Surge / Ransomware Outbreak / DDoS Flood
- Auto-triage incident queue with SLA timers
- SOAR playbooks that auto-run and contain threats
- MITRE ATT&CK heatmap, asset health, SIEM log terminal
All data is simulated locally.
"""

import random
import threading
import time
import tkinter as tk
from collections import deque
from datetime import datetime, timedelta
from tkinter import ttk

# ---------------------------------------------------------------- palette
BG      = "#060a12"
PANEL   = "#0d1524"
PANEL2  = "#101a2e"
LINE    = "#1c2a44"
TEXT    = "#dbe7f5"
MUTED   = "#7d92b2"
ACCENT  = "#22d3ee"
GREEN   = "#34d399"
AMBER   = "#fbbf24"
ORANGE  = "#fb923c"
RED     = "#f87171"
PURPLE  = "#c084fc"

SEV_COLORS = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": AMBER, "LOW": ACCENT, "INFO": MUTED}
SEV_WEIGHT = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

# ---------------------------------------------------------------- sim data
ASSETS = [
    ("WEB-SRV-01", "Web Server"), ("WEB-SRV-02", "Web Server"),
    ("API-GW-01", "API Gateway"), ("DB-SRV-01", "Database"),
    ("DB-SRV-02", "Database"), ("MAIL-SRV-01", "Mail Server"),
    ("VPN-GW-01", "VPN Gateway"), ("AD-DC-01", "Domain Controller"),
    ("FILE-SRV-01", "File Server"), ("WS-FIN-014", "Workstation"),
    ("WS-HR-007", "Workstation"), ("WS-DEV-023", "Workstation"),
    ("FW-EDGE-01", "Firewall"), ("PROXY-01", "Proxy"),
    ("BACKUP-01", "Backup Server"), ("SIEM-01", "SIEM"),
]
COUNTRIES = ["Russia", "China", "North Korea", "Iran", "Brazil", "Vietnam",
             "Netherlands", "USA", "Romania", "Indonesia", "Unknown/Tor"]
USERS = ["a.rahman", "s.karim", "m.hossain", "f.akter", "r.islam",
         "admin", "svc_backup", "j.chen", "t.nguyen", "k.patel"]

# kill-chain stages: (stage, [(alert title, MITRE id, technique, base severity)])
KILL_CHAIN = [
    ("Reconnaissance", [
        ("Port scan detected (SYN sweep)", "T1046", "Network Service Discovery", "LOW"),
        ("DNS enumeration burst", "T1590.002", "DNS", "LOW"),
        ("Vulnerability scan signature match", "T1595.002", "Vulnerability Scanning", "MEDIUM"),
    ]),
    ("Initial Access", [
        ("Phishing email with malicious attachment", "T1566.001", "Spearphishing Attachment", "HIGH"),
        ("Exploit attempt on public web app", "T1190", "Exploit Public-Facing Application", "HIGH"),
        ("Brute force against VPN gateway", "T1110.001", "Password Guessing", "MEDIUM"),
        ("SQL injection attempt blocked by WAF", "T1190", "Exploit Public-Facing Application", "MEDIUM"),
    ]),
    ("Execution", [
        ("Suspicious PowerShell encoded command", "T1059.001", "PowerShell", "HIGH"),
        ("Malicious macro execution in Office doc", "T1204.002", "Malicious File", "HIGH"),
        ("Living-off-the-land binary abuse (certutil)", "T1218", "System Binary Proxy Execution", "MEDIUM"),
    ]),
    ("Persistence", [
        ("New scheduled task created by unknown process", "T1053.005", "Scheduled Task", "MEDIUM"),
        ("Registry Run key modification", "T1547.001", "Registry Run Keys", "MEDIUM"),
        ("New local admin account created", "T1136.001", "Local Account", "HIGH"),
    ]),
    ("Privilege Escalation", [
        ("Token impersonation attempt", "T1134.001", "Token Impersonation/Theft", "HIGH"),
        ("UAC bypass technique detected", "T1548.002", "Bypass UAC", "HIGH"),
        ("Kernel exploit signature (CVE pattern)", "T1068", "Exploitation for Privilege Escalation", "CRITICAL"),
    ]),
    ("Lateral Movement", [
        ("Pass-the-hash authentication anomaly", "T1550.002", "Pass the Hash", "CRITICAL"),
        ("RDP login from unusual source host", "T1021.001", "Remote Desktop Protocol", "HIGH"),
        ("SMB admin share access spike", "T1021.002", "SMB/Windows Admin Shares", "HIGH"),
    ]),
    ("Collection", [
        ("Mass file access / staging in temp folder", "T1074.001", "Local Data Staging", "HIGH"),
        ("Credential dumping (LSASS access)", "T1003.001", "LSASS Memory", "CRITICAL"),
        ("Database bulk export query", "T1213", "Data from Information Repositories", "HIGH"),
    ]),
    ("Exfiltration", [
        ("Large outbound transfer to unknown IP", "T1048", "Exfiltration Over Alternative Protocol", "CRITICAL"),
        ("DNS tunneling pattern detected", "T1048.003", "Exfiltration Over Unencrypted Protocol", "HIGH"),
        ("Cloud storage upload anomaly", "T1567.002", "Exfiltration to Cloud Storage", "HIGH"),
    ]),
    ("Impact", [
        ("Ransomware encryption behavior detected", "T1486", "Data Encrypted for Impact", "CRITICAL"),
        ("Shadow copies deletion attempt", "T1490", "Inhibit System Recovery", "CRITICAL"),
        ("Service stop / defense impairment", "T1489", "Service Stop", "HIGH"),
    ]),
]

BACKGROUND_NOISE = [
    ("Failed login attempt", "T1110", "Brute Force", "LOW"),
    ("Impossible travel login flagged", "T1078", "Valid Accounts", "MEDIUM"),
    ("TLS certificate expiring in 7 days", "-", "Hygiene", "LOW"),
    ("USB mass storage device inserted", "T1091", "Replication Through Removable Media", "MEDIUM"),
    ("Outdated software version detected", "-", "Vulnerability", "LOW"),
    ("Firewall rule change by admin", "-", "Change", "INFO"),
    ("Endpoint agent heartbeat missed", "-", "Health", "LOW"),
    ("Unusual outbound DNS query volume", "T1071.004", "DNS", "MEDIUM"),
    ("Password spray pattern (low and slow)", "T1110.003", "Password Spraying", "MEDIUM"),
    ("MFA push fatigue pattern", "T1621", "Multi-Factor Authentication Request Generation", "HIGH"),
]

PLAYBOOKS = {
    "CRITICAL": ["Isolate host from network", "Disable compromised account",
                 "Snapshot memory & disk", "Block source IP at edge firewall",
                 "Notify IR team + CISO"],
    "HIGH": ["Force password reset + revoke sessions", "Block source IP",
             "Collect endpoint telemetry", "Hunt for related IOCs"],
    "MEDIUM": ["Enrich with threat intel", "Watchlist asset for 24h",
               "Create ticket for analyst review"],
    "LOW": ["Log & trend", "Auto-close if no repeat in 1h"],
    "INFO": ["Log only"],
}

SCENARIOS = {
    "Normal":        dict(campaign_rate=0.006, noise_rate=0.55, eps=(180, 420)),
    "Attack Surge":  dict(campaign_rate=0.015,  noise_rate=1.4,  eps=(600, 1400)),
    "Ransomware":    dict(campaign_rate=0.04,  noise_rate=1.0,  eps=(500, 1100)),
    "DDoS Flood":    dict(campaign_rate=0.01,  noise_rate=2.2,  eps=(4000, 9000)),
}


def rand_ip():
    return f"{random.randint(11,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


class Campaign:
    """One correlated multi-stage attack progressing through the kill chain."""
    _id = 0

    def __init__(self, force_ransomware=False):
        Campaign._id += 1
        self.id = f"CMP-{Campaign._id:04d}"
        self.actor = random.choice(["APT-style actor", "Ransomware affiliate",
                                    "Initial access broker", "Hacktivist",
                                    "Cybercriminal group", "Insider threat"])
        self.country = random.choice(COUNTRIES)
        self.src_ip = rand_ip()
        self.stage_idx = 0
        self.target = random.choice(ASSETS)
        self.user = random.choice(USERS)
        self.contained = False
        self.force_ransomware = force_ransomware
        self.next_event = time.time() + random.uniform(2, 6)

    def advance(self):
        """Return an alert dict for the next stage, or None if finished."""
        if self.stage_idx >= len(KILL_CHAIN):
            return None
        stage, options = KILL_CHAIN[self.stage_idx]
        if self.force_ransomware and stage == "Impact":
            title, mitre, tech, sev = KILL_CHAIN[-1][1][0]
        else:
            title, mitre, tech, sev = random.choice(options)
        self.stage_idx += 1
        # attackers pivot to new assets as they move laterally
        if stage in ("Lateral Movement", "Collection", "Impact"):
            self.target = random.choice(ASSETS)
        self.next_event = time.time() + random.uniform(4, 14)
        return dict(title=title, mitre=mitre, technique=tech, severity=sev,
                    stage=stage, campaign=self.id, actor=self.actor,
                    src_ip=self.src_ip, country=self.country,
                    asset=self.target[0], asset_type=self.target[1],
                    user=self.user)


class Simulation:
    def __init__(self):
        self.scenario = "Normal"
        self.speed = 1
        self.paused = False
        self.campaigns = []
        self.alerts = deque(maxlen=300)
        self.incidents = []
        self.eps_history = deque(maxlen=90)
        self.counts = {s: 0 for s in SEV_COLORS}
        self.mitre_hits = {}
        self.sources = {}
        self.targets = {}
        self.asset_health = {a[0]: random.randint(88, 100) for a in ASSETS}
        self.soar_log = deque(maxlen=60)
        self.siem_log = deque(maxlen=80)
        self.total_events = 0
        self.blocked = 0
        self._inc_id = 0
        self.lock = threading.Lock()
        self.new_alerts = []

    # ------------------------------------------------------------ engine
    def tick(self):
        if self.paused:
            return
        cfg = SCENARIOS[self.scenario]
        now = time.time()
        with self.lock:
            # events per second
            lo, hi = cfg["eps"]
            eps = int(random.uniform(lo, hi) * (1 + 0.25 * len(self.campaigns)))
            self.eps_history.append(eps)
            self.total_events += eps

            # spawn campaigns
            if random.random() < cfg["campaign_rate"] * self.speed:
                c = Campaign(force_ransomware=(self.scenario == "Ransomware"))
                self.campaigns.append(c)
                self._log(f"New campaign {c.id} ({c.actor}, {c.country}) targeting {c.target[0]}")

            # advance campaigns
            for c in list(self.campaigns):
                if now >= c.next_event and not c.contained:
                    alert = c.advance()
                    if alert:
                        self._raise(alert)
                    if c.stage_idx >= len(KILL_CHAIN):
                        self.campaigns.remove(c)
                        self._log(f"Campaign {c.id} reached final stage")

            # background noise
            n = cfg["noise_rate"] * self.speed
            for _ in range(int(n) + (1 if random.random() < n % 1 else 0)):
                title, mitre, tech, sev = random.choice(BACKGROUND_NOISE)
                asset = random.choice(ASSETS)
                self._raise(dict(title=title, mitre=mitre, technique=tech,
                                 severity=sev, stage="Background", campaign="-",
                                 actor="-", src_ip=rand_ip(),
                                 country=random.choice(COUNTRIES),
                                 asset=asset[0], asset_type=asset[1],
                                 user=random.choice(USERS)))

            # DDoS flavour
            if self.scenario == "DDoS Flood" and random.random() < 0.5:
                asset = random.choice([a for a in ASSETS if "WEB" in a[0] or "FW" in a[0]])
                self._raise(dict(title="Volumetric DDoS traffic spike (SYN flood)",
                                 mitre="T1498", technique="Network Denial of Service",
                                 severity="HIGH", stage="Impact", campaign="-",
                                 actor="Botnet", src_ip=rand_ip(), country="Multiple",
                                 asset=asset[0], asset_type=asset[1], user="-"))
                self.blocked += random.randint(500, 4000)

            # asset health drift + recovery
            for a in self.asset_health:
                self.asset_health[a] = max(35, min(100, self.asset_health[a] + random.randint(-1, 2)))

            # incident SLA / auto-close low ones
            for inc in self.incidents:
                if inc["status"] == "Investigating" and random.random() < 0.02 * self.speed:
                    inc["status"] = "Contained"
                    self._soar(inc, "Containment verified — incident contained")
                elif inc["status"] == "Contained" and random.random() < 0.03 * self.speed:
                    inc["status"] = "Resolved"
                    self._soar(inc, "Incident resolved & closed")

    def _raise(self, alert):
        alert["time"] = datetime.now()
        alert["id"] = f"ALT-{random.randint(100000, 999999)}"
        self.alerts.appendleft(alert)
        self.new_alerts.append(alert)
        self.counts[alert["severity"]] += 1
        if alert["mitre"] != "-":
            self.mitre_hits[alert["mitre"]] = self.mitre_hits.get(alert["mitre"], 0) + 1
        self.sources[alert["country"]] = self.sources.get(alert["country"], 0) + 1
        self.targets[alert["asset"]] = self.targets.get(alert["asset"], 0) + 1
        self.asset_health[alert["asset"]] = max(
            30, self.asset_health[alert["asset"]] - SEV_WEIGHT[alert["severity"]] * 2)
        self._log(f"{alert['severity']} {alert['title']} [{alert['mitre']}] "
                  f"{alert['src_ip']} -> {alert['asset']}")
        if SEV_WEIGHT[alert["severity"]] >= 4:   # HIGH+ auto-creates incident
            self._open_incident(alert)
        if random.random() < 0.6:
            self.blocked += random.randint(1, 40)

    def _open_incident(self, alert):
        # merge into existing open incident for same campaign
        for inc in self.incidents:
            if inc["campaign"] == alert["campaign"] and inc["status"] not in ("Resolved",) \
                    and alert["campaign"] != "-":
                inc["alerts"] += 1
                if SEV_WEIGHT[alert["severity"]] > SEV_WEIGHT[inc["severity"]]:
                    inc["severity"] = alert["severity"]
                inc["stage"] = alert["stage"]
                return
        self._inc_id += 1
        inc = dict(id=f"INC-{self._inc_id:04d}", title=alert["title"],
                   severity=alert["severity"], status="Investigating",
                   campaign=alert["campaign"], asset=alert["asset"],
                   stage=alert["stage"], alerts=1, opened=datetime.now(),
                   sla_min={"CRITICAL": 30, "HIGH": 120}.get(alert["severity"], 480))
        self.incidents.insert(0, inc)
        self.incidents = self.incidents[:40]
        for step in PLAYBOOKS[alert["severity"]][:3]:
            self._soar(inc, f"SOAR: {step}")

    def _log(self, msg):
        self.siem_log.appendleft(f"{datetime.now():%H:%M:%S}  {msg}")

    def _soar(self, inc, msg):
        self.soar_log.appendleft(f"{datetime.now():%H:%M:%S}  [{inc['id']}] {msg}")

    def threat_level(self):
        crit = sum(1 for i in self.incidents
                   if i["severity"] == "CRITICAL" and i["status"] == "Investigating")
        high = sum(1 for i in self.incidents
                   if i["severity"] == "HIGH" and i["status"] == "Investigating")
        score = crit * 3 + high + len(self.campaigns)
        if score >= 10: return "CRITICAL", RED
        if score >= 6:  return "SEVERE", ORANGE
        if score >= 3:  return "ELEVATED", AMBER
        return "GUARDED", GREEN


# ------------------------------------------------------------------- GUI
class SOCApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SOC Command Center — Live Simulation")
        self.geometry("1440x900")
        self.configure(bg=BG)
        self.sim = Simulation()
        self.sev_filter = "ALL"
        self._build_ui()
        self.after(200, self._loop)

    # ---------------------------------------------------------- layout
    def _panel(self, parent, title):
        frame = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        tk.Label(frame, text=title, bg=PANEL, fg=MUTED,
                 font=("Consolas", 9, "bold")).pack(anchor="w", padx=10, pady=(8, 4))
        return frame

    def _build_ui(self):
        # header
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(head, text="🛡  SOC COMMAND CENTER", bg=BG, fg=TEXT,
                 font=("Consolas", 18, "bold")).pack(side="left")
        tk.Label(head, text="  live simulation · simulated demo data · runs 100% on your PC",
                 bg=BG, fg=MUTED, font=("Consolas", 10)).pack(side="left", pady=(6, 0))
        self.clock = tk.Label(head, bg=BG, fg=ACCENT, font=("Consolas", 12, "bold"))
        self.clock.pack(side="right")

        # controls
        ctl = tk.Frame(self, bg=BG)
        ctl.pack(fill="x", padx=14, pady=4)
        tk.Label(ctl, text="SCENARIO:", bg=BG, fg=MUTED, font=("Consolas", 10, "bold")).pack(side="left")
        self.scenario_btns = {}
        for name in SCENARIOS:
            b = tk.Button(ctl, text=name, font=("Consolas", 10, "bold"),
                          bg=PANEL2, fg=TEXT, activebackground=LINE,
                          relief="flat", padx=12, pady=5,
                          command=lambda n=name: self._set_scenario(n))
            b.pack(side="left", padx=4)
            self.scenario_btns[name] = b
        self.pause_btn = tk.Button(ctl, text="⏸ Pause", font=("Consolas", 10, "bold"),
                                   bg=PANEL2, fg=AMBER, relief="flat", padx=12, pady=5,
                                   command=self._toggle_pause)
        self.pause_btn.pack(side="left", padx=10)
        for s in (1, 2, 4):
            tk.Button(ctl, text=f"{s}×", font=("Consolas", 10, "bold"),
                      bg=PANEL2, fg=TEXT, relief="flat", padx=10, pady=5,
                      command=lambda v=s: setattr(self.sim, "speed", v)).pack(side="left", padx=2)
        self._set_scenario("Normal")

        # KPI row
        kpi = tk.Frame(self, bg=BG)
        kpi.pack(fill="x", padx=14, pady=6)
        self.kpis = {}
        for key, label in [("threat", "THREAT LEVEL"), ("eps", "EVENTS / SEC"),
                           ("alerts", "TOTAL ALERTS"), ("incidents", "OPEN INCIDENTS"),
                           ("campaigns", "ACTIVE CAMPAIGNS"), ("blocked", "BLOCKED EVENTS")]:
            f = self._panel(kpi, label)
            f.pack(side="left", expand=True, fill="x", padx=4)
            v = tk.Label(f, text="—", bg=PANEL, fg=TEXT, font=("Consolas", 20, "bold"))
            v.pack(padx=10, pady=(0, 10))
            self.kpis[key] = v

        # main grid
        main = tk.Frame(self, bg=BG)
        main.pack(fill="both", expand=True, padx=14, pady=6)
        main.columnconfigure(0, weight=3)
        main.columnconfigure(1, weight=2)
        main.columnconfigure(2, weight=2)
        main.rowconfigure(0, weight=1)
        main.rowconfigure(1, weight=1)

        # alert feed
        feed = self._panel(main, "LIVE ALERT FEED  (click an alert for details)")
        feed.grid(row=0, column=0, rowspan=2, sticky="nsew", padx=4, pady=4)
        filt = tk.Frame(feed, bg=PANEL)
        filt.pack(fill="x", padx=8)
        for sev in ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            tk.Button(filt, text=sev, font=("Consolas", 8, "bold"), relief="flat",
                      bg=PANEL2, fg=SEV_COLORS.get(sev, TEXT), padx=8, pady=3,
                      command=lambda s=sev: self._set_filter(s)).pack(side="left", padx=2)
        self.feed = tk.Listbox(feed, bg=PANEL, fg=TEXT, font=("Consolas", 9),
                               relief="flat", highlightthickness=0,
                               selectbackground=LINE, activestyle="none")
        self.feed.pack(fill="both", expand=True, padx=8, pady=8)
        self.feed.bind("<<ListboxSelect>>", self._alert_clicked)
        self.feed_alerts = []

        # chart
        chart_p = self._panel(main, "EVENTS PER SECOND")
        chart_p.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)
        self.chart = tk.Canvas(chart_p, bg=PANEL, highlightthickness=0, height=170)
        self.chart.pack(fill="both", expand=True, padx=8, pady=8)

        # incidents
        inc_p = self._panel(main, "INCIDENT QUEUE  (auto-triaged, SLA tracked)")
        inc_p.grid(row=1, column=1, sticky="nsew", padx=4, pady=4)
        self.incidents_box = tk.Listbox(inc_p, bg=PANEL, fg=TEXT, font=("Consolas", 9),
                                        relief="flat", highlightthickness=0,
                                        selectbackground=LINE, activestyle="none")
        self.incidents_box.pack(fill="both", expand=True, padx=8, pady=8)

        # right column: sources/targets/mitre
        right = tk.Frame(main, bg=BG)
        right.grid(row=0, column=2, rowspan=2, sticky="nsew", padx=4, pady=4)
        src_p = self._panel(right, "TOP ATTACK SOURCES")
        src_p.pack(fill="x", pady=(0, 6))
        self.sources_lbl = tk.Label(src_p, bg=PANEL, fg=TEXT, font=("Consolas", 10),
                                    justify="left", anchor="w")
        self.sources_lbl.pack(fill="x", padx=10, pady=(0, 10))
        mitre_p = self._panel(right, "MITRE ATT&CK — TOP TECHNIQUES")
        mitre_p.pack(fill="x", pady=6)
        self.mitre_lbl = tk.Label(mitre_p, bg=PANEL, fg=PURPLE, font=("Consolas", 10),
                                  justify="left", anchor="w")
        self.mitre_lbl.pack(fill="x", padx=10, pady=(0, 10))
        health_p = self._panel(right, "ASSET HEALTH (lowest)")
        health_p.pack(fill="x", pady=6)
        self.health_lbl = tk.Label(health_p, bg=PANEL, fg=TEXT, font=("Consolas", 10),
                                   justify="left", anchor="w")
        self.health_lbl.pack(fill="x", padx=10, pady=(0, 10))

        # bottom: SIEM + SOAR terminals
        bottom = tk.Frame(self, bg=BG)
        bottom.pack(fill="x", padx=14, pady=(0, 12))
        for title, attr in [("SIEM LOG TERMINAL", "siem_box"), ("SOAR AUTOMATION LOG", "soar_box")]:
            p = self._panel(bottom, title)
            p.pack(side="left", expand=True, fill="x", padx=4)
            box = tk.Listbox(p, bg="#04070d", fg=GREEN, font=("Consolas", 8),
                             relief="flat", highlightthickness=0, height=6,
                             selectbackground=LINE, activestyle="none")
            box.pack(fill="x", padx=8, pady=8)
            setattr(self, attr, box)

    # ---------------------------------------------------------- actions
    def _set_scenario(self, name):
        self.sim.scenario = name
        for n, b in self.scenario_btns.items():
            b.configure(bg=ACCENT if n == name else PANEL2,
                        fg="#04222b" if n == name else TEXT)

    def _toggle_pause(self):
        self.sim.paused = not self.sim.paused
        self.pause_btn.configure(text="▶ Resume" if self.sim.paused else "⏸ Pause")

    def _set_filter(self, sev):
        self.sev_filter = sev
        self._refresh_feed(rebuild=True)

    def _alert_clicked(self, _event):
        sel = self.feed.curselection()
        if not sel or sel[0] >= len(self.feed_alerts):
            return
        a = self.feed_alerts[sel[0]]
        win = tk.Toplevel(self)
        win.title(f"{a['id']} — Alert Detail")
        win.configure(bg=PANEL)
        win.geometry("560x480")
        lines = [
            (a["title"], SEV_COLORS[a["severity"]], 13),
            (f"Severity: {a['severity']}    Time: {a['time']:%H:%M:%S}", TEXT, 10),
            (f"Kill-chain stage: {a['stage']}", TEXT, 10),
            (f"MITRE ATT&CK: {a['mitre']} — {a['technique']}", PURPLE, 10),
            (f"Campaign: {a['campaign']}   Actor: {a['actor']}", TEXT, 10),
            (f"Source: {a['src_ip']} ({a['country']})", TEXT, 10),
            (f"Target asset: {a['asset']} ({a['asset_type']})", TEXT, 10),
            (f"User involved: {a['user']}", TEXT, 10),
            ("", TEXT, 10),
            ("RECOMMENDED RESPONSE (SOAR playbook):", ACCENT, 11),
        ]
        for i, step in enumerate(PLAYBOOKS[a["severity"]], 1):
            lines.append((f"  {i}. {step}", GREEN, 10))
        for text, color, size in lines:
            tk.Label(win, text=text, bg=PANEL, fg=color, anchor="w",
                     font=("Consolas", size, "bold" if size > 10 else "normal"),
                     wraplength=520, justify="left").pack(fill="x", padx=16, pady=2)
        tk.Button(win, text="Close", command=win.destroy, bg=PANEL2, fg=TEXT,
                  relief="flat", padx=16, pady=6, font=("Consolas", 10, "bold")
                  ).pack(pady=14)

    # ---------------------------------------------------------- refresh
    def _loop(self):
        self.sim.tick()
        self._refresh()
        self.after(1000, self._loop)

    def _refresh(self):
        sim = self.sim
        self.clock.configure(text=datetime.now().strftime("%a %d %b %Y  %H:%M:%S"))
        level, color = sim.threat_level()
        self.kpis["threat"].configure(text=level, fg=color)
        self.kpis["eps"].configure(
            text=f"{sim.eps_history[-1]:,}" if sim.eps_history else "—", fg=ACCENT)
        self.kpis["alerts"].configure(text=f"{sum(sim.counts.values()):,}")
        open_inc = sum(1 for i in sim.incidents if i["status"] != "Resolved")
        self.kpis["incidents"].configure(text=str(open_inc),
                                         fg=RED if open_inc >= 5 else TEXT)
        self.kpis["campaigns"].configure(text=str(len(sim.campaigns)), fg=ORANGE)
        self.kpis["blocked"].configure(text=f"{sim.blocked:,}", fg=GREEN)

        self._refresh_feed()
        self._draw_chart()

        # incidents
        self.incidents_box.delete(0, "end")
        for inc in sim.incidents[:14]:
            age = int((datetime.now() - inc["opened"]).total_seconds() // 60)
            sla_left = inc["sla_min"] - age
            sla = f"SLA {sla_left}m" if sla_left >= 0 else f"SLA BREACH {-sla_left}m"
            self.incidents_box.insert(
                "end", f"{inc['id']} [{inc['severity'][:4]}] {inc['status']:<13} "
                       f"{inc['asset']:<12} {inc['stage'][:18]:<18} x{inc['alerts']}  {sla}")
            self.incidents_box.itemconfig(
                "end", fg=SEV_COLORS[inc["severity"]] if inc["status"] != "Resolved" else MUTED)

        def top(d, n=6):
            return sorted(d.items(), key=lambda kv: -kv[1])[:n]
        self.sources_lbl.configure(text="\n".join(
            f"{k:<16} {'█' * min(18, v)} {v}" for k, v in top(sim.sources)) or "—")
        self.mitre_lbl.configure(text="\n".join(
            f"{k:<12} {'█' * min(18, v)} {v}" for k, v in top(sim.mitre_hits)) or "—")
        worst = sorted(sim.asset_health.items(), key=lambda kv: kv[1])[:6]
        self.health_lbl.configure(text="\n".join(
            f"{k:<14} {v:>3}%  {'█' * (v // 6)}" for k, v in worst))

        for box, log in [(self.siem_box, sim.siem_log), (self.soar_box, sim.soar_log)]:
            box.delete(0, "end")
            for line in list(log)[:6]:
                box.insert("end", line)

    def _refresh_feed(self, rebuild=False):
        sim = self.sim
        if rebuild:
            self.feed.delete(0, "end")
            self.feed_alerts = []
            for a in sim.alerts:
                self._feed_insert(a)
            sim.new_alerts.clear()
            return
        for a in sim.new_alerts:
            self._feed_insert(a, top=True)
        sim.new_alerts.clear()
        while self.feed.size() > 120:
            self.feed.delete("end")
            self.feed_alerts.pop()

    def _feed_insert(self, a, top=False):
        if self.sev_filter != "ALL" and a["severity"] != self.sev_filter:
            return
        text = (f"{a['time']:%H:%M:%S} [{a['severity'][:4]:<4}] {a['title'][:52]:<52} "
                f"{a['asset']:<12} {a['mitre']}")
        idx = 0 if top else "end"
        self.feed.insert(idx, text)
        self.feed.itemconfig(idx, fg=SEV_COLORS[a["severity"]])
        if top:
            self.feed_alerts.insert(0, a)
        else:
            self.feed_alerts.append(a)

    def _draw_chart(self):
        c = self.chart
        c.delete("all")
        data = list(self.sim.eps_history)
        if len(data) < 2:
            return
        w, h = c.winfo_width(), c.winfo_height()
        if w < 50:
            return
        peak = max(data) * 1.15
        step = w / 89
        pts = []
        for i, v in enumerate(data):
            x = i * step
            y = h - (v / peak) * (h - 18) - 4
            pts += [x, y]
        # area + line
        c.create_polygon(pts + [pts[-2], h, 0, h], fill="#0b2b38", outline="")
        c.create_line(pts, fill=ACCENT, width=2, smooth=True)
        c.create_text(w - 6, 12, anchor="e", fill=MUTED, font=("Consolas", 9),
                      text=f"peak {max(data):,} eps")


if __name__ == "__main__":
    random.seed()
    app = SOCApp()
    app.mainloop()
