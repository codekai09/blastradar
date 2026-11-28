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
