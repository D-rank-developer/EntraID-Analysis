# Entra ID Threat Investigation in Splunk — Summary

**Analyst:** Dumanyie Chamberlain

> 📄 **Full report:** [`Entra_ID_Investigation_Report.pdf`](./Entra_ID_Investigation_Report.pdf) — labelled screenshots, SPL queries, callouts and methodology for every step.

A three-task investigation against Microsoft Entra ID (Azure AD) telemetry in Splunk Enterprise. Each task targets a different identity-attack pattern, builds on the SPL from the previous one, and ends with a concrete indicator of compromise or a policy gap.

---

## At a glance

| Task | Focus | Outcome |
|------|-------|---------|
| **Task 2** | Brute force vs. password spray on `azure:aad:signin` | Password spray from **94.20.222.248** (7 users, 14 attempts) + low-and-slow brute force against **Amanda Costa** from **38.165.231.218** |
| **Task 3** | Risky sign-in via `azure:aad:identity_protection:riskdetection` | **allan.senna** compromised through anonymised IP (Tor, MITRE **T1090.003 + T1078**). Conditional Access policies failed to apply. |
| **Task 4** | MFA failures via `status.errorCode` filtering | MFA failure for **igor.bicalho** (`500121`) from Brazil (149.102.234.27). MFA blocked the attempt — desired outcome. |

---

## Compromised / suspicious accounts

| User | Indicator | Detection vector |
|------|-----------|------------------|
| `amanda.costa@finegalo.thm` | `38.165.231.218` (low-and-slow brute force) | Task 2 — repeated sign-ins followed by successful auth with `riskLevelDuringSignIn=high` |
| `allan.senna@finegalo.thm` | `2a0b:f4c2::27` (Tor / anonymised) | Task 3 — Identity Protection `riskEventType=anonymizedIPAddress` |
| `igor.bicalho@finegalo.thm` | `149.102.234.27` (Brazil) | Task 4 — MFA failure, `errorCode=500121` |

---

## Key SPL patterns

```spl
# Spray vs brute force triage (Task 2)
index="task-2" sourcetype="azure:aad:signin" ipAddress
| stats dc(userPrincipalName) as users_touched count as attempts by ipAddress

# Attempt-cadence by IP (Task 2)
index="task-2" sourcetype="azure:aad:signin"
| bin _time span=1m
| stats count by _time, ipAddress
| sort _time

# Identity Protection risk detections (Task 3)
index="task-3" sourcetype="azure:aad:identity_protection:riskdetection"

# MFA-related failure hunt (Task 4)
sourcetype="azure:aad:signin"
  (status.errorCode=50074 OR status.errorCode=50076 OR status.errorCode=50079
   OR status.errorCode=50158 OR status.errorCode=500121)
```

---

## Headline findings

- **Detection works, enforcement does not.** Two of the three confirmed compromises (Amanda Costa, Allan Senna) had `riskLevelDuringSignIn=high` recorded but still completed with `conditionalAccessStatus=success`. Identity Protection is producing the signal — Conditional Access is not acting on it.
- **Policy gap evidence.** On Allan Senna's compromise, two policies — `Require-MFA-Risky-Users-Sign-In` and `Block Suspicious Countries` — both report `result: notApplied`. The policies exist but their conditions did not match the sign-in.
- **The MFA case is the model.** Igor Bicalho's attempted compromise was correctly blocked. Replicating that posture across risky sign-ins closes the loop.

---

## Investigation flow (mirrors the PDF)

**Task 2 — Brute force & password spray**
1. Scope the index (32 events, clustered timeline)
2. Aggregate by IP with `dc(userPrincipalName)` + `count` → spray vs. brute force split out
3. Pivot on `94.20.222.248` → 14-event spray run
4. Time-bucket attempts → confirm rapid burst (spray) vs. throttled drip (brute force)
5. Drill into a successful event → **Amanda Costa** compromise

**Task 3 — Risky sign-in & Conditional Access gap**
1. Precursor failed sign-in for Allan Senna from `94.20.222.251` (adjacent IP to the Task 2 sprayer)
2. Identity Protection raises a high-risk anonymised-IP event from `2a0b:f4c2::27`
3. Same actor successfully signs into "My Apps" / "My Profile"
4. `appliedConditionalAccessPolicies` shows the two mitigating policies as `notApplied` — **policy gap**

**Task 4 — MFA failures & geographic anomaly**
1. Composite filter on five MFA-related `status.errorCode` values → 20 events
2. Drill into a failure event → `igor.bicalho`, OfficeHome
3. Country aggregation → all from **Brazil**
4. User-scoped projection → clean IoC tuple `500121 / 149.102.234.27 / BR`

---

## Recommended next actions

- **Amanda Costa** — revoke sessions, force password reset, enable phishing-resistant MFA.
- **Allan Senna** — same containment, plus audit the Conditional Access assignments (scope, sign-in risk condition, "On" vs. "Report-only" state).
- **Igor Bicalho** — notify the user (possible phishing precursor), check for credential leak exposure, block the source IP/ASN.
- **Platform** — add a Conditional Access rule that **blocks** high-risk sign-ins outright rather than relying on policies that may evaluate to `notApplied`.

---

*See the [PDF report](./Entra_ID_Investigation_Report.pdf) for the full walkthrough with every Splunk screenshot, captioned figure, and per-task callouts.*
