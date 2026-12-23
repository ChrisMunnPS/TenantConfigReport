# 🧭 TenantConfigReport

**A single PowerShell script that gives you a first-look, executive-ready picture of any Microsoft 365 / Entra ID tenant — dashboard-first, drill-down detail below.**

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)](https://github.com/PowerShell/PowerShell)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)](#-requirements)
[![Microsoft Graph](https://img.shields.io/badge/Microsoft%20Graph-SDK-0078D4?logo=microsoft&logoColor=white)](https://learn.microsoft.com/graph/powershell/get-started)
[![License](https://img.shields.io/github/license/ChrisMunnPS/TenantConfigReport)](LICENSE)
[![Last Commit](https://img.shields.io/github/last-commit/ChrisMunnPS/TenantConfigReport)](https://github.com/ChrisMunnPS/TenantConfigReport/commits/main)
[![Issues](https://img.shields.io/github/issues/ChrisMunnPS/TenantConfigReport)](https://github.com/ChrisMunnPS/TenantConfigReport/issues)
[![Stars](https://img.shields.io/github/stars/ChrisMunnPS/TenantConfigReport?style=social)](https://github.com/ChrisMunnPS/TenantConfigReport/stargazers)

---

## 📋 Executive Summary

`Get-TenantConfigReport.ps1` connects to a Microsoft 365 tenant as a **Global Admin / Global Reader** and produces one report covering identity, security, mail, and file-sharing configuration in a single run. It's built for the moment you're looking at a tenant for the first time — a new client, a new job, an audit — and need the full picture without stitching together a dozen admin-center screens.

It pulls from **four sources** — **Microsoft Graph (Entra ID)**, **Microsoft Secure Score**, **Exchange Online**, and **SharePoint Online** — plus public DNS for domain email authentication (SPF/DKIM/DMARC), and outputs **three formats** from one data collection pass: an interactive **HTML dashboard**, a **Markdown** file (with full per-user detail, easy to diff or paste into a wiki), and a **PDF** (client-ready, one click to share).

| | |
|---|---|
| ⏱️ **Time to run** | A few minutes on most tenants; SharePoint site enumeration scales with site count |
| 🔑 **Access needed** | Global Reader (read-only, recommended) or Global Admin |
| 📦 **Dependencies** | Auto-installed on first run — no manual setup |
| 🧩 **Resilience** | Each section is independent; a missing module or failed connection skips that section, not the whole run |
| 📤 **Output** | `TenantReport.html` · `TenantReport.md` · `TenantReport.pdf` in a timestamped folder |

---

## 📑 Table of Contents

- [✨ Features](#-features)
- [🖼️ Sample Output](#️-sample-output)
- [📦 Requirements](#-requirements)
- [🚀 Installation](#-installation)
- [▶️ Usage](#️-usage)
- [⚙️ Parameters](#️-parameters)
- [🔍 What Gets Collected](#-what-gets-collected)
- [🔐 Permissions & Scopes](#-permissions--scopes)
- [🗂️ Output Structure](#️-output-structure)
- [❓ Troubleshooting](#-troubleshooting)
- [🗺️ Roadmap](#️-roadmap)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)

---

## ✨ Features

- 📊 **Dashboard-first HTML report** — summary cards at the top, sticky nav, color-coded health pills, full detail tables below
- 🧱 **One run, every source** — Entra ID, Microsoft Secure Score, Exchange Online, SharePoint Online / OneDrive, and public DNS for domain authentication
- 🛡️ **Security-aware** — Conditional Access, MFA/auth method registration, admin role sprawl, risky app permissions all called out
- 🎯 **Secure Score across every category** — overall + per-category scores (Identity, Device, Apps, Data and any other category returned), with opportunities ranked by points available
- 🕵️ **Identity Protection** — risky users (at risk / confirmed compromised) and risky sign-ins with risk level, state, IP and location
- 🔑 **Authentication methods & password protection** — per-method policy state and target scope, MFA/passwordless/SSPR registration coverage, banned-password/lockout settings and smart lockout posture (the custom banned password list is never echoed, only its count)
- 📧 **Exchange security baseline** — unified audit log, anti-phish, anti-spam, malware, Safe Links, Safe Attachments, DKIM signing configuration, sharing policies and outbound spam policies
- 💬 **Microsoft Teams** — external access/federation, guest access, meeting policies (including anonymous join) and app permission policies, plus team counts by visibility
- 🌐 **Cross-tenant & external collaboration** — guest invite permissions, guest directory role, cross-tenant access defaults, per-partner settings and inbound trust
- 💻 **Devices & Intune** — Entra device inventory (compliant/managed, join types, platforms, stale devices) and Intune compliance breakdown with non-compliant device detail
- 📋 **Audit & governance** — unified audit log config, Entra diagnostic settings, access reviews, access packages and Microsoft 365 group expiration/guest settings
- 🧾 **Licensing intelligence** — Entra ID P1/P2, Defender for Office 365 P1/P2 and Intune capability detection from enabled service plans, group-based licensing errors, and trial/subscription lifecycle dates
- 🔓 **User settings audit** — the Entra admin center's Users → User settings blade (app registration, group creation, guest invites, and more), permissive defaults flagged
- 🔐 **App credential expiry** — client secrets and certificates that are expired, expiring within 90 days (0–30 / 31–60 / 61–90 buckets), or have no expiry set
- 📬 **Mailbox forwarding & inbox rules** — mailboxes forwarding externally, plus BEC-style inbox rules that redirect externally, delete mail, or move it to hidden folders
- 🎭 **Privileged access (PIM)** — permanent vs time-bound vs activated vs eligible directory role assignments, with permanent Global Admins flagged
- 🌐 **Domain email authentication** — SPF, DKIM and DMARC status for each customer-owned verified domain, with gaps called out in the narrative summary
- 📁 **SharePoint / OneDrive depth** — anonymous ("Anyone") sharing state, link expiration, external user expiration, domain restrictions, unmanaged sync and unmanaged-device access settings, plus ownerless sites when owner data is returned
- 🩹 **Fails gracefully** — missing module or blocked connection skips that section and logs a warning instead of aborting
- 🏢 **MSP-friendly** — `-TenantId` switches target tenant without reinstalling anything
- 📤 **Multiple output formats** from a single data pull — HTML, Markdown, PDF (via headless Edge, no extra dependency), plus optional CSV and JSON exports (`-ExportCsv`, `-ExportJson`)
- 🩺 **Findings & Remediation** — every narrative check becomes a flat status table (Critical / Warning / OK) with concrete remediation guidance, summarised on the dashboard and in the HTML/Markdown reports
- 🔎 **Search & sort the HTML report** — filter every table from one search box and click any column heading to sort (numeric-aware), all offline with no external dependencies
- 🎚️ **Configurable thresholds** — tune stale account/device days, license near-limit %, app credential warning/critical days, subscription lifecycle warning days and MFA/Secure Score bands from the command line
- 🧬 **Richer per-object drift** — alongside metric changes, run-over-run comparison lists specific objects added or removed (Global Admins, Conditional Access policies, permanent role assignments, risky users, app credentials, external forwarding, non-compliant devices, DMARC gaps, anonymous-sharing and ownerless sites)
- 🧾 **Full audit trail** — every collection failure is recorded and shown in the report itself, not just the console
- 🧪 **Sample mode** — `-Sample` renders a complete report from built-in fictitious data with no tenant connection, credentials or modules needed — ideal for previews and demos

---

## 🖼️ Sample Output

Below is what the report looks like for the built-in **fictitious** tenant, `contoso.com` — sample data only. Generate this locally with no sign-in via `.\Get-TenantConfigReport.ps1 -Sample -SkipPdf`; the built-in sample also plants a few warning/bad findings so every card, pill and table style is previewed. (The excerpts below are illustrative and may show slightly fewer rows than the generated sample.)

### Dashboard cards (top of `TenantReport.html`)

| 🏢 Tenant | 👥 Users | ⚠️ Stale Accounts (90d+) | 👨‍👩‍👧 Groups |
|---|---|---|---|
| **Contoso Ltd**<br>contoso.com | **150**<br>140 enabled · 5 guests | **12**<br>no recent sign-in | **40**<br>4 ownerless |

| 📜 License SKUs | 🛡️ Global Admins | 🚦 Conditional Access | 🔑 MFA Capable |
|---|---|---|---|
| **2**<br>avg 90% consumed | **3**<br>✅ healthy range | **3**<br>2 enabled · 1 report-only | **80%**<br>⚠️ 1 admin without MFA |

| 📧 Mailboxes | 📁 SharePoint Storage | 🎯 Secure Score | 🔓 User Settings |
|---|---|---|---|
| **140**<br>4 mail flow rules | **245.6 GB**<br>60 sites | **70.2%**<br>Identity: 74.0% | **3**<br>⚠️ permissive default(s) enabled |

| 🌐 Domain Auth | 🎭 Permanent Role Assignments | 🔐 App Credentials ≤90d | 📬 External Mail Forwarding |
|---|---|---|---|
| **2**<br>⚠️ 1 with SPF/DKIM/DMARC gaps | **2**<br>🔴 1 permanent Global Admin(s) | **5**<br>🔴 1 expired · 1 ≤30d | **1**<br>🔴 2 suspicious inbox rule(s) |

### Detail section excerpt — Licenses

| SKU | Consumed | Enabled | Available | % Used |
|---|---|---|---|---|
| ENTERPRISESECURITY | 47 | 50 | 3 | 🔴 **94.0%** |
| ENTERPRISEPACK | 130 | 150 | 20 | 🟠 **86.7%** |

### Detail section excerpt — Admin Roles

| Role | Members | Who |
|---|---|---|
| Global Administrator | 3 | Jane Doe, John Smith, Admin User |
| Exchange Administrator | 2 | John Smith, Helpdesk Lead |

### Detail section excerpt — Conditional Access

| Policy | State | Users | Apps | Grant Controls |
|---|---|---|---|---|
| Require MFA for all users | 🟢 enabled | All users | All apps | mfa |
| Block legacy authentication | 🟢 enabled | All users | All apps | block |
| Pilot: require compliant device | 🟡 enabledForReportingButNotEnforced | Scoped | Scoped | compliantDevice |

### Detail section excerpt — MFA & Authentication Methods

| Metric | Value |
|---|---|
| Users Reported | 150 |
| MFA Capable | 120 (80.0%) |
| Security Defaults Enabled | False |
| Admins without MFA | 1 — `admin2@contoso.com` |

### Detail section excerpt — Identity Secure Score

| Metric | Value |
|---|---|
| Overall Secure Score | 210.5 / 300 (70.2%) |
| Identity Category Score | 74.0% |
| Identity Controls Tracked | 20 |

**Top unimplemented Identity controls:**

| Control | Description | Current | Max | Points Available |
|---|---|---|---|---|
| MFARegistrationV2 | Ensure all users can complete MFA registration | 2.0 | 10 | 🔴 **8.0** |

### Detail section excerpt — Licensing Intelligence

| Capability | Detected | Seats | SKUs |
|---|---|---|---|
| Microsoft Entra ID P1 | 🟢 True | 50 | ENTERPRISESECURITY, SPE_E3 |
| Microsoft Entra ID P2 | 🟢 True | 25 | SPE_E5 |
| Defender for Office 365 P1 | 🟢 True | 50 | ENTERPRISESECURITY |
| Defender for Office 365 P2 | 🔴 False | 0 | — |
| Microsoft Intune | 🟢 True | 130 | INTUNE_A, SPE_E3 |

### Detail section excerpt — Authentication Methods, Passwordless & Password Protection

| Metric | Value |
|---|---|
| MFA registered | 112 (74.7%) |
| Passwordless capable | 42 (28.0%) |
| SSPR registered | 96 (64.0%) |
| Smart lockout threshold | 10 |
| Custom banned password list entries | 12 |

### Detail section excerpt — Identity Protection

| User | Risk level | State | Detail |
|---|---|---|---|
| Priya Nair | high | confirmedCompromised | AI confirmed sign-in compromise |
| Tom Becker | high | atRisk | Unfamiliar sign-in properties |

### Detail section excerpt — Devices & Intune Compliance

| Device | User | Platform | Compliance | Last sync |
|---|---|---|---|---|
| LAPTOP-042 | tom@contoso.com | Windows | noncompliant | 2026-09-15 07:00 UTC |
| IPAD-017 | priya@contoso.com | iOS | noncompliant | 2026-09-12 09:00 UTC |

### Detail section excerpt — Audit Logging & Governance

| Metric | Value |
|---|---|
| Unified audit log enabled | True |
| Entra diagnostic settings | 1 |
| Access review definitions | 2 (1 in progress) |
| Access packages | 1 |
| Group expiration enabled | True |

### Detail section excerpt — User Settings

*Mirrors Entra admin center → Users → User settings. Amber flags a permissive default Microsoft recommends reviewing.*

| Setting | Value |
|---|---|
| Users can register applications | 🟠 True |
| Users can create security groups | 🟠 True |
| Users can create Microsoft 365 groups | 🟠 True |
| Users can create tenants | 🟢 False |
| Users can read other users' full profiles | 🟠 True |
| Admins can use Self-Service Password Reset | 🟢 True |
| Guest invite setting | everyone |
| Email-verified users can join org | 🟢 False |
| Legacy MSOL PowerShell blocked | 🟠 False |

### Detail section excerpt — Domain Email Authentication

| Domain | SPF | DMARC | DKIM selector1 | DKIM selector2 |
|---|---|---|---|---|
| contoso.com | 🟢 HardFail | 🟢 Reject | 🟢 Configured | 🟢 Configured |
| contoso-uk.com | 🟡 SoftFail | 🟡 None | 🟢 Configured | 🔴 Missing |

### Detail section excerpt — Privileged Access (PIM)

| Role | Principal | Type | End |
|---|---|---|---|
| Global Administrator | Jane Doe | 🔴 Permanent | Never (permanent) |
| Exchange Administrator | John Smith | 🔴 Permanent | Never (permanent) |
| User Administrator | Helpdesk Lead | 🟡 Time-bound | 2027-02-20T00:00:00Z |
| Exchange Administrator | John Smith | 🟡 Activated | 2026-12-22T17:00:00Z |
| Global Administrator | Admin User | 🟢 Eligible | No expiry set |

### Detail section excerpt — Application Credential Expiry

| App | Credential Type | Credential Name | Expires | Days Remaining | Status |
|---|---|---|---|---|---|
| HR Sync | Client secret | sync-secret | 2026-08-30 | 15 | 🟡 ≤30 days |
| Payroll Connector | Certificate | payroll-cert | 2026-06-01 | 120 day(s) ago | 🔴 Expired |

### Detail section excerpt — Mailbox Forwarding & Inbox Rules

| Mailbox | Forward To | Keep Copy | Mechanism |
|---|---|---|---|
| ceo@contoso.com | drop@external.example | True | ForwardingSmtpAddress |

| Mailbox | Rule | Enabled | Why |
|---|---|---|---|
| ceo@contoso.com | Exfil invoices | True | Forwards/redirects to external address; Deletes messages; Moves to hidden folder (RSS Feeds) |

### Collection Warnings (shown when a section can't be reached)

> ⚠️ `[ExchangeOnline] Connection failed: Access denied — account lacks an Exchange admin role`

The rest of the report renders normally; only that one section shows as skipped.

---

## 📦 Requirements

- **PowerShell 5.1+** (Windows PowerShell or PowerShell 7)
- **Windows** (PDF export shells out to `msedge.exe` in headless mode; domain SPF/DKIM/DMARC checks use `Resolve-DnsName`)
- **Microsoft Edge** installed, for PDF export (HTML/Markdown work without it)
- Outbound DNS access for the domain authentication checks
- An account with **Global Reader** or **Global Admin** in the target tenant
- Internet access to install PowerShell modules on first run:
  - `Microsoft.Graph.Authentication`, `Microsoft.Graph.Users`, `Microsoft.Graph.Groups`, `Microsoft.Graph.Identity.DirectoryManagement`, `Microsoft.Graph.Identity.SignIns`, `Microsoft.Graph.Applications`, `Microsoft.Graph.Reports`, `Microsoft.Graph.Security` (additional Graph calls use `Invoke-MgGraphRequest`, so no extra Graph sub-modules are required)
  - `ExchangeOnlineManagement` (unless `-SkipExchange`) — also supplies the Exchange security baseline cmdlets
  - `PnP.PowerShell` (unless `-SkipSharePoint`)
- **Optional**, for extra depth when available in the session:
  - `MicrosoftTeams` PowerShell module — Teams external access/federation, guest access, meeting policies and app permission policies (team counts still come from Microsoft Graph without it)
  - `Az.Accounts` / `Az.Monitor` and Azure RBAC read access — Entra diagnostic settings (`Get-AzDiagnosticSetting`); without it an explanatory note is shown

---

## 🚀 Installation

```powershell
git clone https://github.com/ChrisMunnPS/TenantConfigReport.git
cd TenantConfigReport
```

No further setup needed — required modules are checked and installed to `CurrentUser` scope automatically the first time you run the script.

---

## ▶️ Usage

```powershell
# Full report, current directory, interactive sign-in
.\Get-TenantConfigReport.ps1

# Target a specific tenant (MSP scenario) and choose an output folder
.\Get-TenantConfigReport.ps1 -TenantId 'contoso.onmicrosoft.com' -OutputPath 'C:\Reports'

# Entra ID / Graph only — fastest option, no Exchange or SharePoint modules required
.\Get-TenantConfigReport.ps1 -SkipExchange -SkipSharePoint

# Skip PDF generation (HTML + Markdown only)
.\Get-TenantConfigReport.ps1 -SkipPdf

# Preview the full report using built-in fictitious sample data — no sign-in, no tenant connection
.\Get-TenantConfigReport.ps1 -Sample -SkipPdf

# Also export findings/remediation as CSV and the full data as JSON
.\Get-TenantConfigReport.ps1 -ExportCsv -ExportJson

# Tune thresholds (stricter MFA target, shorter stale-account window, 60-day credential warning)
.\Get-TenantConfigReport.ps1 -MfaGoodPercent 95 -StaleAccountDays 60 -AppCredentialWarnDays 60 -AppCredentialCriticalDays 14

# Sample report exercising the new exports and thresholds end to end
.\Get-TenantConfigReport.ps1 -Sample -SkipPdf -ExportCsv -ExportJson -MfaGoodPercent 95
```

You'll be prompted to sign in once per connected service (up to three times: Graph, Exchange Online, SharePoint Online).

---

## ⚙️ Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-OutputPath` | string | current directory | Folder the timestamped report folder is created in |
| `-TenantId` | string | *(caller's default tenant)* | Tenant ID or verified domain — for MSPs targeting a specific customer tenant |
| `-SkipExchange` | switch | off | Skip the Exchange Online connection and section |
| `-SkipSharePoint` | switch | off | Skip the SharePoint Online connection and section |
| `-SkipPdf` | switch | off | Skip PDF generation (HTML and Markdown are unaffected) |
| `-MaxInboxRuleScan` | int | `500` | Maximum number of mailboxes to scan for inbox rules (one `Get-InboxRule` call per mailbox); truncation is recorded as a warning |
| `-Redact` | switch | off | Redacts possible sensitive information. Useful when sharing reports outside of IT. Covers users, groups, admin roles, PIM principals, app names, mailbox addresses, forwarding targets, domains, risky users/sign-ins, SharePoint site owners, devices, group-licensing users, partner tenant IDs and diagnostic resource IDs |
| `-Sample` | switch | off | Generate the report from built-in fictitious data instead of connecting to a tenant. No credentials/modules needed, drift snapshots are skipped, and the output is clearly marked as a sample report |
| `-ExportCsv` | switch | off | Also write `TenantReport.csv` — the findings list with Status, Section, Check, Detail and Remediation columns |
| `-ExportJson` | switch | off | Also write `TenantReport.json` — the complete report data (including `Findings` and effective `Meta.Thresholds`) |
| `-StaleAccountDays` | int | `90` | Enabled accounts with no sign-in in this many days or more are counted as stale |
| `-StaleDeviceDays` | int | `90` | Devices with no sign-in in this many days or more (or never) are counted as stale |
| `-LicenseNearLimitPercent` | int | `90` | License SKUs at or above this percentage consumed are flagged near limit |
| `-AppCredentialWarnDays` | int | `90` | Credentials expiring within this many days are listed as action required |
| `-AppCredentialCriticalDays` | int | `30` | Credentials expiring within this many days are flagged urgent; must be less than `-AppCredentialWarnDays` |
| `-SubscriptionExpiryWarnDays` | int | `90` | Subscriptions with a lifecycle action due within this many days are flagged |
| `-MfaGoodPercent` | int | `90` | MFA capable / registered coverage at or above which coverage is healthy |
| `-MfaWarnPercent` | int | `60` | Coverage below this is flagged critical; must be less than `-MfaGoodPercent` |
| `-SecureScoreGoodPercent` | int | `70` | Overall Secure Score at or above which the score is healthy |
| `-SecureScoreWarnPercent` | int | `40` | Overall Secure Score below this is flagged critical; must be less than `-SecureScoreGoodPercent` |

---

## 🔍 What Gets Collected

| Section | Highlights |
|---|---|
| 🏢 Tenant & Domains | Display name, tenant ID, default domain, verified domains, hybrid sync status |
| 🌐 Domain Email Authentication | SPF (`-all` / `~all` / missing / multiple), DMARC policy (`reject` / `quarantine` / `p=none` / missing) and DKIM selectors for each customer-owned verified domain (uses public DNS) |
| 👥 Users | Total/enabled/disabled, guest vs member, cloud-only vs hybrid, licensed vs not, stale accounts (`-StaleAccountDays`, default 90d+), full per-user table |
| 👨‍👩‍👧 Groups | Counts by type (M365 / Security / Mail-Enabled Security / Distribution / Dynamic), ownerless groups flagged |
| 📜 Licenses | SKU consumption vs available, near-exhaustion flagged (`-LicenseNearLimitPercent`, default ≥90%) |
| 🧾 Licensing Intelligence | Entra ID P1/P2, Defender for Office 365 P1/P2 and Intune detection from enabled service plans, group-based licensing assignment errors, trial/subscription lifecycle dates and items due within `-SubscriptionExpiryWarnDays` (default 90 days) |
| 🛡️ Admin Roles | Every privileged role and its members; Global Admin count flagged outside the recommended 2–4 range |
| 🎭 Privileged Access (PIM) | Permanent, time-bound, activated and eligible role assignments; permanent Global Admins flagged. Eligible assignments need Entra ID P2 — active/permanent data is still reported without it |
| 🚦 Conditional Access | Every policy, state, target users/apps, grant controls |
| 🔑 MFA & Authentication | Registration coverage %, Security Defaults status, admins without MFA named individually |
| 🔐 Authentication Methods & Password Protection | Per-method policy state and include/exclude targets, MFA/passwordless/SSPR registration coverage, method usage, smart lockout and banned-password settings (custom list count only). Tenant-level SSPR scope is not exposed by supported Graph and is noted in the report |
| 🕵️ Risky Users & Sign-ins | Identity Protection risky users by risk level/state, risky sign-ins with IP/location/status (risky sign-ins need Entra ID P2 and are skipped independently if unavailable) |
| 🧩 Applications | App registrations ranked by requested permission count — highest-risk apps surface first |
| 🔐 App Credentials | Client secrets and certificates that are expired, expire within the warning window (`-AppCredentialWarnDays`, default 90 days, split into critical/mid/warn buckets from `-AppCredentialCriticalDays`), or have no expiry set — sorted most urgent first |
| 📧 Exchange Online | Mailbox counts by type, mail flow (transport) rules, inbound/outbound connectors |
| 🛡️ Exchange Security Baseline | Unified audit log config, anti-phish, anti-spam, malware, Safe Links, Safe Attachments, DKIM signing config per domain, sharing policies and outbound spam policies. Each cmdlet is collected independently when Exchange Online is connected |
| 📬 Mailbox Forwarding & Inbox Rules | Mailboxes with forwarding (external vs internal), plus inbox rules that forward/redirect externally, delete messages, or move them to hidden folders. Inbox rule scan is capped by `-MaxInboxRuleScan` |
| 📁 SharePoint & OneDrive | Site count, total storage, tenant/OneDrive sharing capability, default link permission, legacy auth status, anonymous sharing state, link/external-user expiration, domain restrictions, unmanaged sync and unmanaged-device access settings, site override table with owner, and ownerless sites when owner data is present |
| 💬 Microsoft Teams | Team counts by visibility (Graph), plus external access/federation, guest access, meeting policies (anonymous join, recording, transcription, lobby) and app permission policies when MicrosoftTeams PowerShell is available |
| 🌐 Cross-Tenant & External Collaboration | Guest invite setting, guest directory role and its permission level, email-verified join, MSOL PowerShell block, cross-tenant access defaults (B2B collaboration/direct connect, inbound trust) and per-partner settings |
| 💻 Devices & Intune | Entra device inventory (compliant/managed, registered/joined/hybrid, unmanaged, stale, platform and ownership breakdown) and Intune managed-device compliance with non-compliant device detail |
| 📋 Audit Logging & Governance | Unified audit log config (Exchange), Entra diagnostic settings (Azure Monitor, when Az cmdlets are available), access reviews, access packages and Microsoft 365 group expiration/creation/guest settings |
| 🎯 Secure Score — All Categories | Overall + per-category score, control-level breakdown, and top opportunities across every category ranked by points available |
| 🔓 User Settings | App registration, security/M365 group creation, tenant creation, profile visibility, admin SSPR, guest invites, email-verified join, legacy MSOL PowerShell — each flagged against Microsoft's recommended default |

---

## 🔐 Permissions & Scopes

**Microsoft Graph scopes requested:**
`Organization.Read.All` · `User.Read.All` · `Group.Read.All` · `RoleManagement.Read.Directory` · `Policy.Read.All` · `Reports.Read.All` · `Application.Read.All` · `AuditLog.Read.All` · `Directory.Read.All` · `SecurityEvents.Read.All` · `IdentityRiskyUser.Read.All` · `Device.Read.All` · `DeviceManagementManagedDevices.Read.All` · `AccessReview.Read.All` · `EntitlementManagement.Read.All`

All scopes are **read-only**. Exchange Online and SharePoint Online connections use the same signed-in admin account and only call read cmdlets. Domain authentication checks use `Resolve-DnsName` against public DNS, so the machine running the report needs outbound DNS access (Windows only; other platforms record a warning and skip that section).

---

## 🗂️ Output Structure

```
TenantReport_contoso_20260915-143000/
├── TenantReport.html   ← dashboard + findings/remediation + full detail, searchable/sortable tables
├── TenantReport.md     ← same content + full per-user table, good for wikis/diffs
├── TenantReport.pdf    ← client-ready export (skipped if Edge isn't found)
├── TenantReport.csv    ← optional (-ExportCsv): findings and remediation guidance
└── TenantReport.json   ← optional (-ExportJson): complete report data incl. Findings and Thresholds
```

The HTML report includes a **Findings & Remediation** section (linked from the nav) with status pills, detail and suggested remediation for every check that drives the executive summary. The search toolbar filters all tables case-insensitively across the page, and any table whose first row is all `<th>` headings (all detail tables, the findings table, and the drift tables) is click-to-sort with a visual sort indicator. Both work offline with inline JavaScript only.

Threshold values are recorded in `Meta.Thresholds` and echoed in the report's Findings detail text (and in the JSON export) so runs are self-describing.

Drift snapshots in `.trc-history\<tenantId>.json` now also record per-object arrays (admin members, Conditional Access policies, permanent privileged assignments, risky users, app credentials needing action, external forwarding, non-compliant devices, DMARC gaps, anonymous-sharing sites, ownerless sites). When both the previous and current snapshot carry an array, the Change Since Last Run section adds a **Per-object changes** table listing Added/Removed objects; older snapshots without these arrays remain compatible and simply report metric changes.

---

## ❓ Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| A section shows "unavailable — see warnings" | Missing module, failed connection, or insufficient permissions | Check the **Collection Warnings** box at the bottom of the report for the exact error |
| No PDF produced | `msedge.exe` not found on this machine | Install Microsoft Edge, or use `-SkipPdf` and open the HTML/Markdown instead |
| SharePoint section is slow | Large number of site collections | Expected — `Get-PnPTenantSite` scales with site count; let it finish |
| Mailbox forwarding section is slow | `Get-InboxRule` is called once per mailbox | Lower `-MaxInboxRuleScan` for a quick pass, or raise it to cover every mailbox when the report says the scan was truncated |
| PIM eligible count is 0 with a warning | Tenant has no Entra ID P2 (or the signed-in account lacks `RoleManagement.Read.Directory`) | Permanent and active assignments are still reported; assign P2 to get eligible-vs-permanent comparison |
| Domain Auth section shows a warning / unavailable | `Resolve-DnsName` unavailable (non-Windows) or DNS lookups failed | Run on Windows with outbound DNS access |
| Prompted to sign in multiple times | Normal | Graph, Exchange Online, and SharePoint Online each authenticate separately |
| Secure Score category shows "N/A" | Max-score data unavailable for one or more controls from `Get-MgSecuritySecureScoreControlProfile` | Overall Secure Score and the raw control list still display; this only affects the calculated category percentage |
| Teams section says MicrosoftTeams PowerShell cmdlets were not available | `MicrosoftTeams` module not installed/imported, or the connection lacks Teams admin rights | Install/import `MicrosoftTeams`; team counts from Graph still render and the rest of the report is unaffected |
| Devices / Intune compliance data unavailable | `DeviceManagementManagedDevices.Read.All` not consented or no Intune licence/RBAC | Entra device inventory (Device.Read.All) is still reported; grant the scope/permission for Intune compliance |
| Entra diagnostic settings show an explanatory note | `Get-AzDiagnosticSetting` is unavailable (Az.Accounts/Az.Monitor not loaded, or no Azure RBAC access to `/providers/microsoft.aadiam`) | Connect with `Connect-AzAccount` and read access to the tenant's diagnostic settings; other audit/governance data still renders |
| Access reviews or access packages unavailable | `AccessReview.Read.All` / `EntitlementManagement.Read.All` not consented, or tenant lacks Entra ID P2 / Entra ID Governance | Other audit/governance data still renders; grant consent/licence to include them |
| Risky sign-ins unavailable while risky users work | Tenant lacks Entra ID P2 (sign-in logs require P2) or the account lacks access | Risky users still render; the sign-in call records a warning independently |
| Exchange security baseline items show unavailable | Account lacks Exchange admin role or the cmdlet failed (e.g. anti-phish/Safe Links need Defender for Office 365) | Each Exchange control is collected independently; failing ones are recorded in Collection Warnings and the rest still render |
| Licensing intelligence shows no capabilities | `Get-MgSubscribedSku` failed or tenant has no enabled seats with provisioned service plans | Group licensing errors and subscription lifecycle data are still collected; check warnings and Graph permissions |


---

## 🧹 Companion script: `Invoke-TenantCleanup.ps1`

The report tells you what a tenant looks like; this script acts on the two findings that cost the most money and the most risk:

- **Disabled users still consuming licenses** — wasted spend, every month
- **Enabled accounts with no sign-in for N days** — attack surface
- **Guest accounts with no sign-in for N days** — attack surface

It is a **dry run by default**. Nothing is modified unless `-Execute` is supplied, and even then only the categories you opt into.

```powershell
# Dry run — builds a full plan, changes nothing, authenticates read-only
.\Invoke-TenantCleanup.ps1

# Reclaim licenses from disabled accounts
.\Invoke-TenantCleanup.ps1 -RemoveLicenseFromDisabled -Execute

# Conservative stale-account run against an MSP customer tenant
.\Invoke-TenantCleanup.ps1 -TenantId 'contoso.onmicrosoft.com' -DisableStaleAccounts `
    -StaleDays 120 -MaxActions 10 -Execute

# Reverse a previous run
.\Invoke-TenantCleanup.ps1 -Undo '.\TenantCleanup_contoso_20261222-101500\CleanupManifest.json' -Execute
```

**Output:** `CleanupPlan.csv` · `CleanupPlan.md` · `CleanupManifest.json` (undo) · `CleanupLog.txt`

Safety rails, all on by default:

| Rail | Behaviour |
|---|---|
| Privileged accounts | Any holder of a directory role is never modified. If roles cannot be enumerated, execution is refused rather than guessed |
| Signed-in account | Never modified |
| New accounts | Anything created within `-MinAgeDays` (default 30) is skipped |
| Hybrid-synced | Skipped for disable actions — AAD Connect would just re-enable them — and flagged instead |
| Break-glass names | `*breakglass*`, `*emergency*`, `*break-fix*` are flagged for manual review |
| Blast radius | `-MaxActions` (default 50) aborts the run if exceeded; override with `-Force` |
| Confirmation | One interactive `APPLY` prompt before any change; `-Force` skips it |
| Read-only dry run | Dry runs authenticate with read-only scopes, so they cannot mutate by construction |
| Undo | Every applied action is written to `CleanupManifest.json`; `-Undo` replays it in reverse |

`SignInActivity` needs Entra ID P1/P2 or an E3/E5 SKU. Where it is unavailable, the sign-in-based categories are skipped with a warning rather than treating every account as stale. Licenses assigned through group membership cannot be removed by `assignLicense`; those users are reported so the group membership can be changed instead.

---

## 🤝 Contributing

Issues and pull requests are welcome — please open an issue first for anything beyond a small fix so the approach can be agreed on before you put the work in.

---

## 📄 License

Released under the [MIT License](LICENSE).
