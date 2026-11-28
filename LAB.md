# Running BlastRadar on a real lab

Everything in this repository was measured on synthetic alerts. This is how to
get the first real numbers: a real Active Directory, a real attack you ran, the
alerts your SIEM actually raised, and the same rankers and metrics.

You need three files: a SharpHound collection, an alert export, a truth file.

## 0. Check the plumbing first (5 minutes, no lab)

```bash
PYTHONPATH=. python3 make_sample_lab.py ad_sampledata.zip lab_sample/
PYTHONPATH=. python3 run_lab.py --graph ad_sampledata.zip \
    --alerts lab_sample/alerts.jsonl --truth lab_sample/truth.csv
```

`ad_sampledata.zip` is SpecterOps' public BloodHound CE sample (URL in README).
The sample's alerts are synthetic: it proves the pipeline runs, nothing more.

## The 16 GB laptop path (Windows host, no SIEM VM)

A full SIEM beside an AD lab does not fit in 16 GB. This path runs the smallest
GOAD lab, makes its directory realistically messy, and generates alerts offline
on the host with Hayabusa (Sigma rules over exported Windows event logs).

| Piece | Where | RAM |
|---|---|---|
| Windows host, PowerShell, Python | laptop | ~5-6 GB |
| GOAD MINILAB domain controller | VirtualBox | 4 GB |
| GOAD MINILAB workstation | VirtualBox | 4 GB |
| Hayabusa, BlastRadar | laptop, after the VMs are shut down | small |

1. **Lab.** Install VirtualBox and follow the GOAD documentation for **MINILAB**
   with the VirtualBox provider (https://orange-cyberdefense.github.io/GOAD/). If
   the VMs default to more than 4 GB each, lower them before provisioning. Keep the
   lab on a host-only network. Snapshot both VMs once provisioning finishes.
2. **Make the directory realistic.** Two machines give BlastRadar almost nothing
   to rank. On the DC, run **BadBlood** (github.com/davidprowe/BadBlood), which
   creates thousands of users, groups and messy ACLs. Lab VMs only: it is
   destructive by design. Snapshot again.
3. **Logging.** Install **Sysmon** with a community config on both VMs, and turn
   on PowerShell script-block logging.
4. **Graph.** As a domain user, run **SharpHound** (`SharpHound.exe -c All`) and copy
   the zip to the laptop. Do this **before** the attack. Defender on the lab VMs
   will flag SharpHound and BadBlood; allow them on the lab VMs only.
5. **Noise.** A few hours of ordinary activity: logons as several BadBlood users,
   RDP, an admin installing a service, a group change by a real admin.
6. **Attack, with a log.** Run one chain (phish or spray a user, Kerberoast, abuse
   an ACL, reach Domain Admins). Write each step into `attack_log.csv` **as you go**:

   ```csv
   start,end,entity,relevance
   2026-12-05T14:02:00,2026-12-05T14:10:00,LAB\jdoe,1
   2026-12-05T14:31:00,2026-12-05T14:35:00,DC01,2
   ```

   Use the lab VMs' clock and timezone for the times.
7. **Export logs** on each VM (elevated PowerShell), then copy `C:\evtx` to the laptop:

   ```powershell
   mkdir C:\evtx
   wevtutil epl Security C:\evtx\Security.evtx
   wevtutil epl System C:\evtx\System.evtx
   wevtutil epl Microsoft-Windows-Sysmon/Operational C:\evtx\Sysmon.evtx
   wevtutil epl Microsoft-Windows-PowerShell/Operational C:\evtx\PowerShell.evtx
   ```

   Put each VM's files in its own subfolder on the laptop, e.g. `evtx\DC01\`.
8. **Detect with Hayabusa** (github.com/Yamato-Security/hayabusa) on the laptop:

   ```powershell
   .\hayabusa.exe update-rules
   # Hayabusa v4 or later:
   .\hayabusa.exe dfir-timeline -d evtx -t jsonl -o timeline.jsonl -w
   # older versions:
   .\hayabusa.exe json-timeline -d evtx -L -o timeline.jsonl -w
   ```

9. **Convert, label, score** (from the repository folder; needs Python 3 and
   `pip install networkx`):

   ```powershell
   $env:PYTHONPATH = "."
   python hayabusa_to_lab.py timeline.jsonl lab
   python make_truth.py --graph sharphound.zip --alerts lab\alerts.jsonl --attack-log attack_log.csv --out lab\truth.csv
   python run_lab.py --graph sharphound.zip --alerts lab\alerts.jsonl --truth lab\truth.csv --out lab\result.json
   ```

   Check `make_truth.py`'s printout against your attack log before running
   `run_lab.py`, then leave `truth.csv` alone. `lab/` and `*.zip` are gitignored:
   they hold your lab's account names.

Hayabusa alerts carry no threat-intel score, so "severity + intel" equals
"severity only" here. Say so when you report it.

## 1. Build an AD lab

Any multi-host Active Directory works. GOAD (Game of Active Directory, by
Orange Cyberdefense) is built for exactly this and ships deliberately vulnerable
paths, including ADCS; GOAD-Light is the smaller variant. Check its README for
current hardware requirements and providers. Add at least one log pipeline:
Windows Security and Sysmon events into Microsoft Sentinel, Splunk, Elastic or
Wazuh, with detection rules enabled.

## 2. Collect the graph

On a domain-joined host: `SharpHound.exe -c All` (or `bloodhound-python -c All`
from Linux). Keep the zip. Collect **before** the attack, so the graph is what a
defender would have had.

## 3. Run background activity, then the attack

Noise matters as much as the attack: without it every ranker looks perfect.
Run ordinary admin work for a few hours (logons, RDP, service installs, group
changes by real admins), then one documented attack chain, for example:

1. phish or password-spray a low-privilege user;
2. Kerberoast or AS-REP roast a service account;
3. abuse an ACL or ADCS (Certipy `req` against an ESC1 template);
4. add yourself to a privileged group or DCSync.

**Write down each step's time, source host and account as you go.** That log
is your ground truth.

## 4. Export alerts in the lab format

One JSON object per line:

```json
{"id": "a1", "entity": "CORP\\alice", "title": "...", "severity": "High",
 "ioc": 0.0, "time": "2026-12-01T02:31:00Z", "incident": "inc-42"}
```

`entity` may be any name form; `severity` a word or 0–1; `ioc` and `incident`
are optional. Starting queries (field names vary by product version; check
yours):

**Microsoft Sentinel (KQL)**
```kql
SecurityAlert
| where TimeGenerated between (datetime(2026-12-01) .. datetime(2026-12-02))
| project id = SystemAlertId, entity = CompromisedEntity, title = AlertName,
          severity = AlertSeverity, time = TimeGenerated
```
Add `incident` by joining `SecurityIncident` on its `AlertIds`.

**Splunk ES (SPL)**
```spl
index=notable earliest=-1d
| eval entity=coalesce(user, dest), severity=urgency
| table event_id rule_name entity severity _time
| rename event_id as id, rule_name as title, _time as time
```

**Elastic Security**: export `.alerts-security.alerts-*` with
`kibana.alert.uuid` → id, `user.name` or `host.name` → entity,
`kibana.alert.rule.name` → title, `kibana.alert.severity` → severity.

Convert the export to JSON Lines with whatever tool you like.

## 5. Write the truth file

`truth.csv`, header `alert_id,relevance`. Using your attack log, list every
alert raised by an attack step (relevance 1), and mark the single most
important step 2. Every other alert is noise. Decide this **before** running
`run_lab.py`, and do not edit it after seeing the ranking.

## 6. Run

```bash
PYTHONPATH=. python3 run_lab.py --graph sharphound.zip --alerts alerts.jsonl \
    --truth truth.csv --default-domain CORP.LOCAL --netbios CORP.LOCAL=CORP
```

Read the coverage lines first. Unresolved true positives mean BlastRadar could
not score the attack on the graph, which is a result about entity resolution,
not about ranking. Report it as such.

## What to report

* coverage of entity resolution, and which forms failed;
* nDCG@10, MRR and ATTFP for every ranker, **including the ones that beat
  BlastRadar**;
* the batch CV and whether the gate fired;
* one run is one data point. Repeat with a different attack chain and a
  different noise day before claiming anything.
