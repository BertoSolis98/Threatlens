# Attack Scenarios in the Sample Data

`scripts/generate_sample_logs.py` produces ~650 events across three log sources with **seven planted attack scenarios** buried in benign noise (work-hours logins, routine sudo, normal firewall traffic, ordinary process creation). This page is the answer key — run the engine, then verify every alert traces back to a scenario here.

The data is seeded (`random.seed(1337)`), so output is reproducible.

Expected result: **13 alerts — 3 critical, 6 high, 4 medium.**

---

## The attack narrative (one simulated day, July 3)

Read chronologically, the planted events tell a coherent intrusion story — the kind of timeline a SOC analyst reconstructs during incident response:

**01:33 — Reconnaissance.** `192.0.2.55` port-scans `10.0.4.10` across 20 ports, then sweeps port 3389 (RDP) across 14 internal hosts.
→ *TL-005: Vertical Port Scan + Horizontal Port Sweep (2 medium)*

**02:11 — Initial access.** `203.0.113.7` brute-forces SSH on `web-01` (14 failures in ~6 minutes against root/admin/deploy), then **successfully logs in as `deploy`** at 02:18.
→ *TL-001: Brute Force (high) + Successful Login After Brute Force (critical)*

**03:02 — Persistence.** Using the compromised foothold, account `svc_helpdesk2` is created on `DC-01` and added to **Domain Admins** nine minutes later.
→ *TL-003: Backdoor Admin Account Created (critical)*

**03:24 — Execution.** On `WS-14`, `deploy` runs an encoded, hidden-window PowerShell command, followed by a cleartext IEX download cradle pulling `s.ps1` from the attacker IP.
→ *TL-004: Suspicious PowerShell ×2 (high + critical)*

**04:40 — Credential access continues.** `198.51.100.23` password-sprays 8 usernames on `bastion`.
→ *TL-001: Password Spraying (high)*

**07:20 — Correlated anomaly.** The compromised `deploy` account, last seen from Amsterdam (the brute-force source), logs in from corp LAN — an impossible hop.
→ *TL-002: Impossible Travel (high)*

**09:05 / 09:46 — Account takeover indicator.** `a.reyes` logs in from the San Antonio office, then 41 minutes later from Kyiv (and later back) — implied speed far beyond flight speed.
→ *TL-002: Impossible Travel ×2 (high)*

**22:17 — Hands-on-keyboard.** `deploy` spawns an interactive root shell via sudo, then reads `/etc/shadow`.
→ *TL-003: Suspicious Sudo Command ×2 (medium)*

---

## Benign lookalikes (must NOT alert)

The noise includes deliberate near-misses that a naive detector would flag:

- Scattered failed logins from users' own IPs (typos) — below the brute-force threshold.
- A scheduled-task PowerShell run with `-NoProfile -File backup.ps1` — one indicator, below TL-004's score threshold.
- Remote workers logging in all day from Austin/Dallas — plausible travel, under TL-002's speed limit.
- ~25 scattered firewall blocks from internet background radiation — never enough distinct ports/hosts per window to look like a scan.

These are enforced as regression tests in `tests/test_threatlens.py`.
