# Tenant Configuration Report - Contoso Ltd (Sample)

Generated 2026-12-23 04:20:40 by admin@contoso.com  
Tenant ID: 11111111-2222-3333-4444-555555555555

> **Sample report:** built-in fictitious data. No live tenant was queried.

> **Executive Summary:** 150 users (140 enabled, 5 guests). This tenant has 22 item(s) worth a closer look: 12 enabled account(s) with no sign-in in 90+ days; 1 admin account(s) without MFA registered; 1 license SKU(s) at or near capacity (ENTERPRISESECURITY); permissive user settings still enabled: app registration, security group creation; 2 app credential(s) expired or expiring within 30 days; 1 mailbox(es) forwarding mail to external domains; 2 suspicious inbox rule(s) (external forwarding, deletion or hidden-folder moves); 1 permanent Global Admin assignment(s) - not eligible via PIM; 1 domain(s) without DMARC enforcement (missing or p=none); 1 domain(s) with missing or permissive SPF; 2 confirmed-compromised user(s) flagged by Identity Protection; only 74.7% of users are registered for MFA (authentication methods registration report); 1 domain(s) with DKIM signing disabled; 1 SharePoint site(s) allow anonymous sharing; 2 SharePoint site(s) have no primary owner; Teams external access is open to all federated domains (no allow-list); 1 Teams meeting policy(ies) allow anonymous users to join; guest invitations are open to everyone (including guests); 2 non-compliant Intune managed device(s); 9 Entra device(s) are not marked as managed; 2 group-based licensing assignment error(s); 2 subscription(s) due for lifecycle action within 90 days.

## Dashboard Summary

- **Tenant:** Contoso Ltd (Sample) (contoso.com)
- **Users:** 150 total, 140 enabled, 5 guests, 12 stale (90d+)
- **Groups:** 40 total, 4 ownerless
- **License SKUs:** 2
- **Global Admins:** 3
- **Conditional Access Policies:** 3 (2 enabled)
- **MFA Capable:** 80% (1 admins without MFA)
- **Mailboxes:** 140
- **SharePoint Storage:** 245.6 GB across 60 sites
- **Secure Score:** 70.2% overall, Identity: 74%, Device: 55.5%
- **Domain Auth:** 2 domain(s) checked, 1 with SPF/DKIM/DMARC gaps
- **Privileged Access:** 4 active assignment(s), 2 permanent, 2 eligible
- **App Credentials:** 5 actionable (1 expired, 1 expiring within 30 days)
- **Mail Forwarding:** 1 external forward(s), 2 suspicious inbox rule(s)
- **License Intelligence:** 4/5 capabilities detected, 2 group license error(s), 2 subscription(s) expiring within 90 days
- **Risky Users:** 3 open (1 at risk, 2 confirmed compromised)
- **Auth Methods Registration:** MFA registered 74.7%, passwordless capable 42
- **Exchange Security:** unified audit log enabled, Safe Links policies 1, Safe Attachments policies 1
- **Teams:** 28 team(s) (9 public), anonymous join allowed in 1 meeting policy(ies)
- **External Collaboration:** default inbound allowed, 1 configured partner(s)
- **Devices:** 64 Entra device(s), 9 unmanaged, 2 non-compliant Intune device(s)
- **Audit & Governance:** audit log config available, 2 access review(s), 1 access package(s)

## Findings & Remediation

7 critical, 18 warning, 13 ok. Remediation guidance is included for every check.

| Status | Section | Check | Detail | Remediation |
|---|---|---|---|---|
| Critical | App Credentials | Expiring or expired app credentials | 2 credential(s) are expired or expire within 30 days | Rotate expiring secrets and certificates before they expire and remove unused credentials. Prefer managed identities or workload identity federation over client secrets. |
| Critical | Devices | Intune compliance | 2 Intune-managed device(s) are non-compliant | Remediate non-compliant devices and enforce compliance via Conditional Access so non-compliant devices cannot access corporate data. |
| Critical | Mail Forwarding | External mailbox forwarding | 1 mailbox(es) forward mail to external domains | Review each external forwarding rule and remove it unless explicitly required. Restrict automatic external forwarding with the outbound spam policy and add compensating controls for approved exceptions. |
| Critical | Mail Forwarding | Suspicious inbox rules | 2 inbox rule(s) forward externally, delete mail or move it to hidden folders | Inspect and remove suspicious inbox rules, reset affected mailbox credentials and sessions, and review mailbox audit logs for related activity. |
| Critical | MFA | Admins without MFA | 1 admin account(s) have no MFA registered | Require phishing-resistant MFA for all privileged accounts via Conditional Access and the Authentication methods policy, then register methods for the affected admins and remove legacy exceptions. |
| Critical | Privileged Access | Permanent Global Administrators | 1 permanent Global Admin assignment(s) are not eligible via PIM | Convert permanent Global Administrator assignments to PIM-eligible or time-bound assignments, keep break-glass accounts documented, and require approval/justification for activation. |
| Critical | Risky Users | Compromised users | 2 user(s) are confirmed compromised in Identity Protection | Force password reset and revoke active sessions for compromised users, review their sign-in activity and recent mailbox/rule changes, then confirm remediation in Identity Protection. |
| Warning | Auth Methods | MFA registration coverage | 74.7% of users are registered for MFA (target at least 90%) | Identify unregistered users in the registration report and require them to register MFA, or exclude documented service accounts with compensating controls. |
| Warning | Devices | Entra device management | 9 Entra device(s) are not marked as managed | Review unmanaged device registrations, require Intune enrollment for corporate devices via Conditional Access, and remove stale registrations. |
| Warning | Devices | Stale devices | 7 device(s) have not signed in for 90+ days or have never signed in | Review stale device records and delete devices that are no longer in use to reduce the attack surface and keep compliance reporting accurate. |
| Warning | Domain Auth | DKIM signing | 1 domain(s) have missing or partial DKIM signing | Enable DKIM for each custom domain in Defender/Exchange admin center and publish both CNAME selectors in public DNS. |
| Warning | Domain Auth | DMARC enforcement | 1 domain(s) are missing DMARC or use p=none | Publish a DMARC record (or move from p=none) to p=quarantine/p=reject after reviewing reports; monitor DMARC aggregate reports before enforcing. |
| Warning | Domain Auth | SPF record quality | 1 domain(s) have a missing or permissive SPF record | Publish a single SPF record that includes all sending services and ends with -all; remove duplicate or permissive ~all/?all records. |
| Warning | Exchange Security | DKIM signing configuration | 1 domain(s) have DKIM signing disabled | Enable DKIM signing for each custom domain and verify the selector CNAME records resolve publicly. |
| Warning | External Collaboration | Guest invite permissions | Guest invitations are open to everyone (including guests) | Restrict guest invitations to admins and selected guest inviter roles in Entra external collaboration settings. |
| Warning | Groups | Ownerless groups | 4 group(s) have no owner | Assign at least two owners to every Microsoft 365 group so membership and lifecycle can be managed and reviewed. |
| Warning | License Intelligence | Group-based licensing errors | 2 group-based licensing assignment error(s) | Resolve the reported user/SKU errors by ensuring enough licenses are available and group membership does not exceed licensed capacity. |
| Warning | License Intelligence | Subscriptions nearing lifecycle action | 2 subscription(s) have a lifecycle action due within 90 days | Review expiring trials and subscription lifecycle dates in the Microsoft 365 admin center and renew or replace licenses before they lapse. |
| Warning | MFA | MFA capable users | 80% of reported users are MFA capable (target at least 90%) | Close the remaining MFA coverage gap with Conditional Access exclusion reviews and a targeted MFA registration campaign. |
| Warning | SharePoint | Anonymous sharing | 1 SharePoint site(s) allow anonymous sharing | Restrict tenant and OneDrive sharing to "New and existing guests" or lower, and audit individual sites with anonymous links; set expiration on anyone links. |
| Warning | SharePoint | Site ownership | 2 SharePoint site(s) have no primary owner | Assign at least two site collection administrators/owners to each ownerless site and review inactive sites for archival or deletion. |
| Warning | Teams | Anonymous meeting join | 1 Teams meeting policy(ies) allow anonymous users to join | Disable anonymous join in meeting policies unless required, or restrict it to a documented policy for external events. |
| Warning | Teams | External access (federation) | Teams external access allows all federated domains (no allow-list) | Restrict external access to an allow-list of trusted partner domains in Teams external access settings, or disable federation if not required. |
| Warning | User Settings | Permissive user defaults | Permissive settings enabled: app registration, security group creation | In the Entra admin center under Users -> User settings, restrict app registration, security group creation and tenant creation to administrators or approved groups. |
| Warning | Users | Stale enabled accounts | 12 enabled account(s) with no sign-in in 90+ days | Review and disable or delete stale enabled accounts. Confirm service and break-glass accounts are documented and excluded from stale-account reporting. |
| OK | Admin Roles | Global Administrator count | 3 Global Admins (within the recommended 2-4 range) | No action required; review membership periodically. |
| OK | Audit & Governance | Entra diagnostic settings | 1 Entra diagnostic setting(s) export sign-in/audit logs. | No action required. |
| OK | Audit & Governance | Group expiration | Microsoft 365 group expiration is enabled (180 days). | No action required. |
| OK | Auth Methods | Custom banned password check | Entra custom banned password check is enabled. | No action required. |
| OK | Conditional Access | Conditional Access baseline | 2 enabled, 1 report-only, 0 disabled policy(ies) | No action required; review report-only policies periodically. |
| OK | Exchange Security | Anti-phish policies | 2 enabled anti-phish polic(ies). | No action required; review policy thresholds periodically. |
| OK | Exchange Security | Safe Attachments policies | 1 enabled Safe Attachments polic(ies). | No action required; review coverage periodically. |
| OK | Exchange Security | Safe Links policies | 1 enabled Safe Links polic(ies). | No action required; review coverage periodically. |
| OK | Exchange Security | Unified audit log | Exchange Online unified audit log ingestion is enabled. | No action required. |
| OK | External Collaboration | Guest user role | Guest user role: Limited guest access (default). | No action required. |
| OK | Secure Score | Overall Secure Score | 70.2% overall (target at least 70%) | No action required; continue reviewing new recommendations. |
| OK | SharePoint | External user expiration | External user expiration is required (after 90 days). | No action required. |
| OK | SharePoint | Unmanaged sync clients | Unmanaged sync clients are restricted. | No action required. |

## Tenant & Domains

| Property | Value |
|---|---|
| Display Name | Contoso Ltd (Sample) |
| Tenant ID | 11111111-2222-3333-4444-555555555555 |
| Default Domain | contoso.com |
| Hybrid Sync | True |

| Domain | Default | Type |
|---|---|---|
| contoso.com | True | Managed |
| contoso-uk.com | False | Managed |
| contoso.onmicrosoft.com | False | Managed |

## Domain Email Authentication (SPF / DKIM / DMARC)

| Metric | Value |
|---|---|
| Domains Checked | 2 |
| SPF strict (-all) | 1 |
| SPF permissive / weak | 1 |
| SPF missing | 0 |
| DMARC enforced | 1 |
| DMARC p=none | 1 |
| DMARC missing | 0 |
| DKIM missing | 0 |

| Domain | SPF | SPF Record | DMARC | DMARC Record | DKIM selector1 | DKIM selector2 |
|---|---|---|---|---|---|---|
| contoso.com | HardFail | v=spf1 include:spf.protection.outlook.com -all | Reject | v=DMARC1; p=reject; rua=mailto:dmarc@contoso.com | True | True |
| contoso-uk.com | SoftFail | v=spf1 include:spf.protection.outlook.com ~all | None | v=DMARC1; p=none; rua=mailto:dmarc@contoso.com | True | False |

## Users

| Metric | Value |
|---|---|
| Total | 150 |
| Enabled / Disabled | 140 / 10 |
| Members / Guests | 145 / 5 |
| Cloud-only / Hybrid | 100 / 50 |
| Licensed / Unlicensed | 130 / 20 |
| Stale 90d+ | 12 |

### Full User Detail

| Name | UPN | Enabled | Type | Synced | Licensed | Last Sign-in |
|---|---|---|---|---|---|---|
| Jane Doe | jane@contoso.com | True | Member | False | True | 12/21/2026 04:20:40 |
| John Smith | john@contoso.com | True | Member | True | True | 11/08/2026 04:20:40 |
| Admin User | admin@contoso.com | True | Member | False | True | 12/23/2026 03:20:40 |
| Guest Partner | partner_external.com#EXT#@contoso.onmicrosoft.com | True | Guest | False | False | 08/25/2026 04:20:40 |

## Groups

| Metric | Value |
|---|---|
| Total | 40 |
| Microsoft 365 | 15 |
| Security | 15 |
| Mail-Enabled Security | 3 |
| Distribution | 5 |
| Dynamic | 2 |
| Ownerless | 4 |

### Group Detail

| Name | Type | Dynamic | Owners |
|---|---|---|---|
| All Staff | Microsoft 365 | False | 1 |
| Finance Team | Security | True | 1 |
| Legacy Project | Security | False | 0 |

## Licenses

| SKU | Consumed | Enabled | Available | % Used |
|---|---|---|---|---|
| ENTERPRISESECURITY | 47 | 50 | 3 | 94% |
| ENTERPRISEPACK | 130 | 150 | 20 | 86.7% |

## Licensing Intelligence

| Capability | Detected | Seats | SKUs |
|---|---|---|---|
| Microsoft Entra ID P1 | True | 50 | ENTERPRISESECURITY, SPE_E3 |
| Microsoft Entra ID P2 | True | 25 | SPE_E5 |
| Defender for Office 365 P1 | True | 50 | ENTERPRISESECURITY |
| Defender for Office 365 P2 | False | 0 |  |
| Microsoft Intune | True | 130 | INTUNE_A, SPE_E3 |

### Group-Based Licensing Errors (2 total, showing up to 100)

| User | UPN | SKU | Assigned By Group | State | Error |
|---|---|---|---|---|---|
| John Smith | john@contoso.com | ENTERPRISESECURITY | Sales Team | Failed | MutuallyExclusiveSkuConflict |
| Guest Partner | partner_external.com#EXT#@contoso.onmicrosoft.com | SPE_E3 | All Staff | Failed | LicenseCountExceeded |

### Commerce Subscriptions

Subscriptions: 3 Â· trials: 1 Â· due for lifecycle action within 90 days: 2

| SKU | Status | Licenses | Trial | Next Lifecycle | Days Remaining |
|---|---|---|---|---|---|
| SPE_E5 | Enabled | 25 | False | 2027-02-06 | 45 |
| ENTERPRISESECURITY | Enabled | 50 | False | 2027-10-19 | 300 |
| INTUNE_A | Enabled | 30 | True | 2027-01-06 | 14 |

## Admin Roles

| Role | Members | Who |
|---|---|---|
| Global Administrator | 3 | Jane Doe, John Smith, Admin User |
| Exchange Administrator | 2 | John Smith, Helpdesk Lead |
| User Administrator | 1 | Helpdesk Lead |

## Privileged Access (PIM)

| Metric | Value |
|---|---|
| Active privileged assignments | 4 |
| Permanent | 2 |
| Time-bound | 1 |
| Activated (from eligible) | 1 |
| Eligible (not currently active) | 2 |
| Permanent Global Admins | 1 |

| Role | Principal | Type | Start | End | Scope |
|---|---|---|---|---|---|
| Global Administrator | Jane Doe | Permanent | 2024-12-23T00:00:00Z | Never (permanent) | Directory |
| Exchange Administrator | John Smith | Permanent | 2025-12-23T00:00:00Z | Never (permanent) | Directory |
| User Administrator | Helpdesk Lead | Time-bound | 2026-11-23T00:00:00Z | 2027-02-21T00:00:00Z | Directory |
| Exchange Administrator | John Smith | Activated | 2026-12-23T09:00:00Z | 2026-12-23T17:00:00Z | Directory |
| Global Administrator | Admin User | Eligible |  | No expiry set | Directory |
| Security Administrator | Cara Analyst | Eligible |  | No expiry set | Directory |

## Conditional Access

| Policy | State | Users | Apps | Grant Controls |
|---|---|---|---|---|
| Require MFA for all users | enabled | All users | All apps | mfa |
| Block legacy authentication | enabled | All users | All apps | block |
| Pilot: require compliant device | enabledForReportingButNotEnforced | Scoped | Scoped | compliantDevice |

## MFA & Authentication Methods

| Metric | Value |
|---|---|
| Users Reported | 150 |
| MFA Capable | 120 (80%) |
| MFA Registered | 115 |
| Security Defaults Enabled | False |
| Admins without MFA | 1 |

Admins lacking MFA: admin2@contoso.com

## Authentication Methods, Passwordless & Password Protection

| Metric | Value |
|---|---|
| Authentication methods policy available | True |
| Enabled method configurations | 3 |
| MFA registered (registration report) | 112 / 150 (74.7%) |
| Passwordless capable | 42 (28%) |
| SSPR | 96 registered / 130 enabled / 112 capable |
| Admins without MFA registered | 1 |

Tenant-level SSPR scope (all/selected/none) is not exposed by a supported Microsoft Graph API; per-user SSPR registration and capability from the authentication methods registration report are shown instead.

| Method | Policy State | Included Targets | Excluded Targets | Scope Summary |
|---|---|---|---|---|
| Microsoft Authenticator | enabled | 1 | 0 | All users |
| FIDO2 security key | enabled | 1 | 0 | All users |
| Temporary Access Pass | enabled | 1 | 1 | All users |
| SMS | disabled | 0 | 0 | None |
| Voice call | disabled | 0 | 0 | None |

| Registered Method | Users |
|---|---|
| Microsoft Authenticator | 98 |
| SMS | 54 |
| Software OATH token | 21 |
| FIDO2 security key | 8 |

| Password Protection Setting | Value |
|---|---|
| Custom banned password check enabled | True |
| Smart lockout threshold | 10 |
| Smart lockout duration (seconds) | 60 |
| Custom banned passwords configured | 12 |
| On-premises password protection enabled / mode | True / Enforce |

## Identity Protection - Risky Users & Sign-ins

| Metric | Value |
|---|---|
| Open risky users | 3 |
| At risk | 1 |
| Confirmed compromised | 2 |
| High risk (open) | 2 |
| Remediated / dismissed / confirmed safe | 3 |

| User | UPN | Risk Level | Risk State | Detail | Last Updated |
|---|---|---|---|---|---|
| Priya Nair | priya@contoso.com | high | confirmedCompromised | AI confirmed sign-in compromise | 2026-12-22T22:20:40Z |
| Tom Becker | tom@contoso.com | high | atRisk | Unfamiliar sign-in properties | 2026-12-22T10:20:40Z |
| Guest Partner | partner@external.example | medium | confirmedCompromised | Malicious IP address | 2026-12-21T04:20:40Z |

### Risky Sign-ins (2 total)

| Time | User | App | IP | Location | Risk Level | Status |
|---|---|---|---|---|---|---|
| 2026-12-22T22:20:40Z | priya@contoso.com | Office 365 Exchange Online | 203.0.113.24 | Lagos, NG | high | Success |
| 2026-12-22T04:20:40Z | tom@contoso.com | Microsoft Teams | 198.51.100.9 | Kyiv, UA | medium | Error 50057 |

## Applications / Service Principals

Total app registrations: 25. Top 50 shown.

| App | APIs Requested | Permission Count | Created |
|---|---|---|---|
| HR App | 2 | 6 | 12/23/2024 04:20:40 |
| Payroll Connector | 3 | 5 | 04/23/2026 04:20:40 |
| Reporting API | 1 | 2 | 08/23/2026 04:20:40 |

## Application Credential Expiry

| Metric | Value |
|---|---|
| App registrations | 25 |
| Credentials (secrets + certificates) | 30 |
| Expired | 1 |
| Expiring within 30 days | 1 |
| Expiring in 31-60 days | 1 |
| Expiring in 61-90 days | 1 |
| No expiry set | 1 |
| Healthy (>90 days) | 25 |

| App | Credential Type | Credential Name | Expires | Days Remaining | Status |
|---|---|---|---|---|---|
| Payroll Connector | Certificate | payroll-cert | 2026-08-25 | 120 day(s) ago | Expired |
| HR Sync | Client secret | sync-secret | 2027-01-07 | 15 | <=30 days |
| Invoice Bot | Client secret | invoice-bot-secret | 2027-02-11 | 50 | 31-60 days |
| Reporting API | Certificate | reporting-cert | 2027-03-13 | 80 | 61-90 days |
| Legacy Sync | Client secret | legacy-secret-no-expiry | No expiry date | n/a | No expiry set |

## Exchange Online

| Mailbox Type | Count |
|---|---|
| UserMailbox | 130 |
| SharedMailbox | 8 |
| RoomMailbox | 2 |

| Metric | Value |
|---|---|
| Total Mailboxes | 140 |
| Mail Flow Rules | 4 |
| Inbound Connectors | 1 |
| Outbound Connectors | 1 |

## Exchange Online Security Baseline

| Metric | Value |
|---|---|
| Unified audit log ingestion | True |
| Audit log age limit (days) | 90 |
| Anti-phish policies (enabled / total) | 2 / 2 |
| Safe Links policies (enabled / total) | 1 / 1 |
| Safe Attachments policies (enabled / total) | 1 / 1 |
| DKIM signing domains (enabled / disabled) | 1 / 1 |

### Anti-Phish Policies

| Policy | Enabled | Threshold | Mailbox Intel Action | Targeted User Action | Targeted Domain Action |
|---|---|---|---|---|---|
| Office365 AntiPhish Default | True | 2 | Quarantine | Quarantine | Quarantine |
| Strict AntiPhish | True | 3 | Quarantine | Quarantine | Quarantine |

### Anti-Spam Policies

| Policy | Default | Spam Action | High Confidence Spam | Phish Action | Bulk Action |
|---|---|---|---|---|---|
| Default | True | MoveToJmf | Quarantine | Quarantine | MoveToJmf |
| Strict AntiSpam | False | Quarantine | Quarantine | Quarantine | Quarantine |

### Malware Filter Policies

| Policy | Default | File Filter | File Type Action | Action |
|---|---|---|---|---|
| Default | True | True | Reject | DeleteMessage |

### Safe Links Policies

| Policy | Enabled | Email | Teams | Office | Click-through Allowed | Track Clicks | Internal Senders |
|---|---|---|---|---|---|---|---|
| Default | True | True | True | True | False | True | False |

### Safe Attachments Policies

| Policy | Enabled | Action | Quarantine Tag |
|---|---|---|---|
| Default | True | Block | AdminOnlyAccessPolicy |

### DKIM Signing Configuration

| Domain | Enabled | Status |
|---|---|---|
| contoso.com | True | Valid |
| contoso-uk.com | False | CnameMissing |

### Sharing Policies

| Policy | Enabled | Default | Domains |
|---|---|---|---|
| Default Sharing Policy | True | True | Anonymous: CalendarSharingFreeBusySimple |

### Outbound Spam Policies

| Policy | Default | Auto-forwarding Mode | BCC Suspicious Outbound | Notify Outbound Spam |
|---|---|---|---|---|
| Default | True | Automatic | True | True |

## Mailbox Forwarding & Inbox Rules

| Metric | Value |
|---|---|
| Mailboxes | 140 |
| Forwarding to external domains | 1 |
| Internal forwarding | 2 |
| Mailboxes scanned for inbox rules | 140 |
| Suspicious inbox rules | 2 |

### Mailboxes Forwarding to External Domains

| Mailbox | Forward To | Keep Copy | Mechanism |
|---|---|---|---|
| ceo@contoso.com | archive@external.example | True | ForwardingSmtpAddress |

### Suspicious Inbox Rules

| Mailbox | Rule | Enabled | Forward / Redirect To | Deletes | Moves To | Why |
|---|---|---|---|---|---|---|
| ceo@contoso.com | Exfil invoices | True | drop@external.example | True | RSS Feeds | Forwards/redirects to external address; Deletes messages; Moves to hidden folder (RSS Feeds) |
| finance@contoso.com | Hide payroll alerts | True |  | True | Deleted Items | Deletes messages; Moves to hidden folder (Deleted Items) |

## SharePoint & OneDrive

| Metric | Value |
|---|---|
| Site Collections | 60 |
| Storage Used | 245.6 GB |
| Sharing Capability | ExternalUserSharingOnly |
| OneDrive Sharing Capability | ExternalUserSharingOnly |
| Default Link Permission | View |
| Legacy Auth Blocked | True |
| Anonymous (Anyone) sharing enabled | False (1 anonymous-capable site(s)) |
| Anyone link max expiration (days) | 30 |
| Organization link max expiration (days) | 60 |
| External user expiration required / days | True / 90 |
| Default sharing link type | Internal |
| Sharing domain restriction mode | None |
| Allowed / blocked sharing domains |  /  |
| Unmanaged sync client restricted | True |
| Block Mac sync | False |
| Sync allowed domains / excluded extensions |  /  |
| Unmanaged device access policy | AllowFullAccess (block: False, limited: True, block download: False) |

### Sites Without a Primary Owner (2 total, showing up to 25 largest)

| Site | URL | Sharing Capability | Storage (GB) |
|---|---|---|---|
| Legacy Project | https://contoso.sharepoint.com/sites/legacy-project | ExternalUserSharingOnly | 8.7 |
| Marketing Archive | https://contoso.sharepoint.com/sites/marketing-archive | ExternalUserAndGuestSharing | 3.2 |

### Sites Overriding Tenant-Default Sharing (1 total, showing up to 25)

| Site | URL | Owner | Sharing Capability | Storage (GB) |
|---|---|---|---|---|
| HR Site | https://contoso.sharepoint.com/sites/hr | jane@contoso.com | ExternalUserAndGuestSharing | 12.4 |

## Microsoft Teams

| Metric | Value |
|---|---|
| Total Teams | 28 |
| Public / Private | 9 / 19 |
| MicrosoftTeams PowerShell available | True |
| Meeting policies allowing anonymous join | 1 |

### External Access / Federation

| Setting | Value |
|---|---|
| Allow federated users | True |
| Allow Teams consumer (personal accounts) | True |
| Allowed domains |  |
| Blocked domains | blocked.example |

### Guest Access

| Setting | Value |
|---|---|
| Guest messaging - allow guest user | True |
| Guest meeting - allow IP video | True |
| Guest meeting - allow Meet Now | True |
| Guest meeting - screen sharing mode | EntireScreen |
| Guest calling - allow private calling | False |

### Meeting Policies

| Policy | Anonymous Join | Anonymous Start | Cloud Recording | Transcription | Auto Admitted Users | Meet Now | Screen Sharing |
|---|---|---|---|---|---|---|---|
| Global | True | False | True | True | EveryoneInCompany | True | EntireScreen |
| Restricted Meetings | False | False | False | False | EveryoneInCompany | True | SingleApplication |

### App Permission Policies

| Policy | Microsoft Apps Type | Microsoft Apps | Third-party Apps Type | Third-party Apps | Custom Apps Type | Custom Apps |
|---|---|---|---|---|---|---|
| Global | AllowedAppList | 0d38933a-0bbd-41ca-9ebd-7f9d1e5e1e2a | AllowedAppList | 0d38933a-0bbd-41ca-9ebd-7f9d1e5e1e2a | AllowedAppList |  |

## Cross-Tenant & External Collaboration

| Setting | Value |
|---|---|
| Guest invite setting | everyone |
| Guest user role | Limited guest access (default) |
| Email-verified users can join organisation | False |
| Legacy MSOL PowerShell blocked | False |
| Allowed cloud endpoints | microsoftonline.com |

### Default Cross-Tenant Access Policy

| Setting | Value |
|---|---|
| B2B collaboration inbound access | allowed (0 target(s)) |
| B2B collaboration outbound access | allowed (0 target(s)) |
| B2B direct connect inbound / outbound | blocked / allowed |
| Inbound trust - MFA accepted | True |
| Inbound trust - compliant device accepted | True |
| Inbound trust - hybrid joined device accepted | False |

### Configured Cross-Tenant Partners (1)

| Partner Tenant | Inbound | Outbound | MFA Accepted | Compliant Device | Hybrid Joined |
|---|---|---|---|---|---|
| 22222222-3333-4444-5555-666666666666 | allowed | allowed | True | True | False |

## Devices & Intune Compliance

| Metric | Value |
|---|---|
| Total devices (Entra) | 64 |
| Enabled | 60 |
| Entra compliant / managed | 48 / 55 |
| Unmanaged | 9 |
| Registered / Joined / Hybrid joined | 22 / 28 / 11 |
| No sign-in in 90+ days or never | 7 |

| Platform | Devices |
|---|---|
| Windows | 40 |
| iOS | 12 |
| macOS | 7 |
| Android | 5 |

### Intune Managed Devices

| Managed | Compliant | Non-compliant | Other / unknown | Compliance Rate |
|---|---|---|---|---|
| 55 | 51 | 2 | 2 | 92.7% |

| Ownership | Devices |
|---|---|
| corporate | 42 |
| personal | 13 |

### Non-Compliant Intune Devices (showing up to 50 of 2)

| Device | User | Platform | Compliance | Last Sync | Managed By |
|---|---|---|---|---|---|
| LAPTOP-042 | tom@contoso.com | Windows | noncompliant | 2026-12-22T23:20:40Z | mdm |
| IPAD-017 | priya@contoso.com | iOS | noncompliant | 2026-12-20T04:20:40Z | mdm |

## Audit Logging & Governance

| Metric | Value |
|---|---|
| Unified audit log ingestion | True |
| Audit log age limit (days) | 90 |

### Entra Diagnostic Settings

| Name | Log Analytics Workspace | Event Hub | Storage Account | Enabled Logs |
|---|---|---|---|---|
| sentinel-export | /subscriptions/0000/resourceGroups/rg-soc/providers/Microsoft.OperationalInsights/workspaces/law-soc |  |  | SignInLogs, AuditLogs |

### Access Reviews (2 definition(s), 1 in progress)

| Review | Status | Scope | Reviewers | Duration (days) |
|---|---|---|---|---|
| Quarterly Global Admin review | InProgress | /roleDefinitions/62e90394-69f5-4237-9190-012177145e10/members | 2 | 14 |
| Guest access review | Completed | /groups/00000000-0000-0000-0000-000000000001/members | 1 | 7 |

### Access Packages (1)

| Package | Catalog | Hidden | Created |
|---|---|---|---|
| Sales Team Access | General | False | 2026-04-23T04:20:40Z |

### Group Governance Settings

| Setting | Value |
|---|---|
| Group expiration enabled | True |
| Group lifetime (days) | 180 |
| Group creation restricted to selected group | True |
| Guests can access groups | True |
| Guests can be group owners | False |

## Secure Score - All Categories

| Metric | Value |
|---|---|
| Overall Score | 210.5 / 300 (70.2%) |
| Snapshot Date | 12/23/2026 04:20:40 |

| Category | Score | Controls Tracked |
|---|---|---|
| Identity | 74% | 20 |
| Device | 55.5% | 10 |
| Apps | 62% | 6 |
| Data | 81% | 8 |

### Top Unimplemented Controls (all categories)

| Category | Control | Description | Current | Max | Points Available |
|---|---|---|---|---|---|
| Identity | MFARegistrationV2 | Ensure all users can complete MFA registration | 2 | 10 | 8 |
| Device | DeviceComplianceV2 | Ensure device compliance | 1 | 8 | 7 |
| Apps | AppConsentPolicy | Restrict user consent to verified publishers | 1.5 | 6 | 4.5 |
| Data | DLPEnabled | Enable data loss prevention policies | 2 | 5 | 3 |

## User Settings

Mirrors Entra admin center -> Users -> User settings.

| Setting | Value |
|---|---|
| Users can register applications | True |
| Users can create security groups | True |
| Users can create Microsoft 365 groups | True |
| Users can create tenants | False |
| Users can read other users' full profiles | True |
| Admins can use SSPR | True |
| Guest invite setting | everyone |
| Email-verified users can join org | False |
| Legacy MSOL PowerShell blocked | False |

## Change Since Last Run

Sample report - drift comparison is disabled in sample mode and no snapshot was written.

