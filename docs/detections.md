# Detection Rules

Each rule documents: logic, MITRE ATT&CK mapping, tunables, and false-positive guidance — the same structure as a SOC detection runbook.

---

## TL-001 — Brute Force Authentication Attempts

**ATT&CK:** T1110 (Credential Access), T1110.003 (Password Spraying)

**Logic.** Sliding window over `auth_failure` events grouped by source IP. When failures within `window_minutes` reach `threshold`, fire HIGH. If that IP later produces an `auth_success`, escalate to CRITICAL ("Successful Login After Brute Force") — the single most urgent triage signal, since it implies credential compromise rather than attempted compromise. If failures span ≥ `spray_user_threshold` distinct usernames, the alert is labelled Password Spraying (T1110.003), the variant that per-account lockout policies miss.

**Tunables** (`rules/TL-001_brute_force.yml`): `threshold: 5`, `window_minutes: 10`, `spray_user_threshold: 5`.

**False positives.** Misconfigured service accounts and monitoring probes retry endlessly from one IP. Tune by allowlisting known scanner/jump-host IPs upstream, or raise `threshold` for internal ranges. A success-after-failure alert from an *internal* IP is often a user who finally remembered their password — the source geography is the key triage discriminator.

---

## TL-002 — Impossible Travel

**ATT&CK:** T1078 (Valid Accounts / Initial Access)

**Logic.** Tracks consecutive successful logins per user. Resolves each source IP to coordinates, computes great-circle (haversine) distance, and divides by elapsed time. Implied speed above `max_speed_kmh` (default 900, faster than a commercial flight) fires HIGH. Hops under `min_distance_km` (default 100) are ignored to absorb NAT and mobile-carrier IP churn.

**Tunables:** `max_speed_kmh: 900`, `min_distance_km: 100`.

**False positives.** VPNs are the classic source: a user connecting through a corporate VPN egress in another city "teleports." Mitigations: tag known VPN egress ranges in the GeoIP table, or suppress pairs involving corporate egress IPs. Building this project's sample data demonstrated the failure mode directly — randomized benign login locations produced 50+ FP alerts until user locations were modeled realistically.

---

## TL-003 — Privilege Escalation Indicators

**ATT&CK:** T1136.001 (Create Account), T1078.002 (Domain Accounts), T1548.003 (Sudo Abuse)

**Logic.** Three correlated patterns: (1) account created (4720) then added to a privileged group (4732) within `backdoor_window_minutes` → CRITICAL backdoor-admin alert with both events as evidence; (2) any addition to a privileged group (Domain Admins, Administrators, sudo, wheel…) → MEDIUM, verify against change ticket; (3) suspicious sudo commands — interactive root shells, `/etc/shadow` access, sudoers modification, netcat as root → MEDIUM.

**Tunables:** `backdoor_window_minutes: 30`. The privileged-group list and sudo pattern list are in `privilege_escalation.py` and are the natural next thing to move into YAML.

**False positives.** Legitimate onboarding creates an account and grants groups quickly — correlate with HR/ticketing. Routine admin `sudo bash` happens; the pattern is a signal to review, not proof of compromise, hence MEDIUM.

---

## TL-004 — Suspicious PowerShell Execution

**ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell)

**Logic.** Weighted indicator scoring over 4688 process-creation command lines, restricted to PowerShell processes. Indicators include encoded commands (-Enc, weight 3), hidden window (2), in-memory download cradles (DownloadString/IEX, 3 each), reflective assembly loading (3), Invoke-Mimikatz (5). Total ≥ `alert_score` (4) fires HIGH; ≥ `critical_score` (8) fires CRITICAL.

**Why scoring, not keywords.** Legitimate admin scripts routinely use one indicator (`-NoProfile` in scheduled tasks). Offensive tradecraft stacks several. The sample data includes a benign `-NoProfile -File backup.ps1` scheduled task that must stay silent — enforced by a regression test.

**Tunables:** `alert_score: 4`, `critical_score: 8`.

**False positives.** EDR/management tooling and some installers use encoded commands legitimately. Baseline your environment's admin tooling and either raise `alert_score` or add parent-process exceptions (e.g., known deployment agents).

---

## TL-005 — Port Scan Activity

**ATT&CK:** T1046 (Network Service Discovery)

**Logic.** Over firewall `block` events, per source IP within `window_minutes`: ≥ `port_threshold` distinct destination ports → Vertical Port Scan; ≥ `host_threshold` distinct hosts on one port → Horizontal Port Sweep (attacker hunting a specific exposed service, e.g. RDP across the subnet).

**Tunables:** `port_threshold: 15`, `host_threshold: 10`, `window_minutes: 5`.

**False positives.** Vulnerability scanners (Nessus, Qualys) and asset-discovery tools look exactly like this — allowlist their source IPs. Internet background radiation trips low thresholds on WAN interfaces; MEDIUM severity reflects that scans are reconnaissance, not compromise.
