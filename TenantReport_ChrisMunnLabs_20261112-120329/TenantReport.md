# Tenant Configuration Report - Chris Munn Labs

Generated 2026-11-12 12:03:29 by ChrisMunn@ChrisMunnLabs.onmicrosoft.com  
Tenant ID: 94cebccb-42b7-40bf-b6ed-8e85fec9f5e7

## Dashboard Summary`n
- **Tenant:** Chris Munn Labs (ChrisMunnLabs.onmicrosoft.com)
- **Groups:** 4 total, 2 ownerless
- **License SKUs:** 1
- **Global Admins:** 3
- **MFA Capable:** 50% (1 admins without MFA)
- **Mailboxes:** 

## Tenant & Domains

| Property | Value |
|---|---|
| Display Name | Chris Munn Labs |
| Tenant ID | 94cebccb-42b7-40bf-b6ed-8e85fec9f5e7 |
| Default Domain | ChrisMunnLabs.onmicrosoft.com |
| Hybrid Sync | False |

| Domain | Default | Type |
|---|---|---|
| ChrisMunnLabs.onmicrosoft.com | True | Managed |

## Groups

| Metric | Value |
|---|---|
| Total | 4 |
| Microsoft 365 | 1 |
| Security | 3 |
| Mail-Enabled Security | 0 |
| Distribution | 0 |
| Dynamic | 2 |
| Ownerless | 2 |

### Group Detail

| Name | Type | Dynamic | Owners |
|---|---|---|---|
| Project23 | Microsoft 365 | False | 1 |
| All company users dynamic group. | Security | True | 0 |
| Break Glass Accounts | Security | False | 1 |
| Guest Users | Security | True | 0 |

## Licenses

| SKU | Consumed | Enabled | Available | % Used |
|---|---|---|---|---|
| AAD_PREMIUM_P2 | 1 | 1 | 0 | 100% |

## Admin Roles

| Role | Members | Who |
|---|---|---|
| Attribute Assignment Reader | 1 | Chris Munn - Gmail |
| Global Administrator | 3 | Chris Munn, Break Glass 1, Break Glass 2 |

## MFA & Authentication Methods

| Metric | Value |
|---|---|
| Users Reported | 4 |
| MFA Capable | 2 (50%) |
| MFA Registered | 2 |
| Security Defaults Enabled | False |
| Admins without MFA | 1 |

Admins lacking MFA: bg2@ChrisMunnLabs.onmicrosoft.com

## Applications / Service Principals

Total app registrations: 5. Top 50 app registrations by requested permission count shown. Review high-permission-count apps first.

| App | APIs Requested | Permission Count | Created |
|---|---|---|---|
| Demo App | 1 | 1 | 10/07/2026 12:18:09 |
| FinanceApp | 1 | 1 | 10/07/2026 16:10:36 |
| **Demo app** | 1 | 1 | 10/07/2026 10:59:25 |
| Zoom | 0 | 0 | 10/05/2026 18:54:22 |
| Box | 0 | 0 | 10/05/2026 18:52:36 |

## Exchange Online

| Mailbox Type | Count |
|---|---|
| DiscoveryMailbox | 1 |

| Metric | Value |
|---|---|
| Total Mailboxes |  |
| Mail Flow Rules | 0 |
| Inbound Connectors | 0 |
| Outbound Connectors | 0 |

## User Settings

Mirrors Entra admin center -> Users -> User settings.

| Setting | Value |
|---|---|
| Users can register applications | False |
| Users can create security groups | False |
| Users can create Microsoft 365 groups |  |
| Users can create tenants | False |
| Users can read other users' full profiles | True |
| Admins can use SSPR | True |
| Guest invite setting | adminsAndGuestInviters |
| Email-verified users can join org | False |
| Legacy MSOL PowerShell blocked | False |

## Collection Warnings

- [SharePoint] Connection failed: The version of Windows PowerShell on this computer is '5.1.26100.9818'. The module 'C:\Users\cmunn\Documents\WindowsPowerShell\Modules\PnP.PowerShell\3.5.0\PnP.PowerShell.psd1' requires a minimum Windows PowerShell version of '7.4.0' to run. Verify that you have the minimum required version of Windows PowerShell installed, and then try again.
- [Users] [Authentication_RequestFromUnsupportedUserRole] : User is not in the allowed roles
- [ConditionalAccess] [AccessDenied] : Your account does not have access to this report or data. Please contact your global administrator to request access. One of the following roles is required: Security Reader, Company Administrator, Security Administrator, Conditional Access Administrator, Global Reader, Devices Admin, Entra Network Access Administrator, AI Security Administrator, AI Security Operator, AI Security Reader, Red Team Administrator, Red Team Operator, Red Team Reader, Red Team Recon Agent.
- [SecureScore] [UnknownError] : Auth token does not contain valid permissions or user does not have valid roles.

