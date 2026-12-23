#Requires -Version 5.1

<#
.SYNOPSIS
    Produces a full Microsoft 365 / Entra ID tenant configuration report — HTML dashboard, Markdown, and PDF.

.DESCRIPTION
    Launcher for the TenantConfigReport.psm1 module. Connects to Microsoft Graph (Entra ID), Exchange
    Online, and SharePoint Online as a Global Admin / Global Reader and pulls together a first-look
    picture of a tenant: identity, users, groups, licenses and licensing intelligence, admin roles,
    privileged access (PIM), Conditional Access, MFA/authentication method registration, passwordless
    and password protection posture, Identity Protection risky users/sign-ins, app registrations and
    credential expiry, Exchange mail flow, mailbox forwarding and Exchange security baseline,
    domain email authentication (SPF/DKIM/DMARC), SharePoint/OneDrive sharing settings, Microsoft
    Teams, cross-tenant/external collaboration, devices and Intune compliance, audit logging and
    governance, and Secure Score across all categories.

    Each data-collection block is independent and wrapped in try/catch, so if a module isn't installed or
    a connection fails (e.g. you only have Graph access, not Exchange), that section is skipped and noted
    in the report rather than aborting the whole run.

    Output is written to a timestamped folder:
        TenantReport.html   - dashboard + detail sections, styled, with anchor navigation and
                              client-side table search / click-to-sort
        TenantReport.md     - the same content in Markdown
        TenantReport.pdf    - the HTML rendered to PDF via headless Microsoft Edge
        TenantReport.csv    - optional (-ExportCsv) findings and remediation guidance as CSV
        TenantReport.json   - optional (-ExportJson) the complete report data as JSON

    Every check that drives the executive summary is also listed in a Findings & Remediation table
    with suggested remediation guidance. Thresholds for stale accounts/devices, license capacity,
    app credential expiry, subscription lifecycle and MFA/Secure Score bands can be tuned with the
    -StaleAccountDays, -StaleDeviceDays, -LicenseNearLimitPercent, -AppCredentialWarnDays,
    -AppCredentialCriticalDays, -SubscriptionExpiryWarnDays, -MfaGoodPercent, -MfaWarnPercent,
    -SecureScoreGoodPercent and -SecureScoreWarnPercent parameters (or stored in a report's
    Meta.Thresholds block).

.PARAMETER OutputPath
    Folder to create the timestamped report folder in. Defaults to the current directory.

.PARAMETER TenantId
    Optional. Tenant ID or verified domain to target — useful for MSPs switching between customer tenants.
    If omitted, Connect-MgGraph uses whatever tenant the signing-in account resolves to.

.PARAMETER SkipExchange
    Skip the Exchange Online connection/section entirely. Also skips the mailbox forwarding and inbox
    rule audit, which needs Exchange Online.

.PARAMETER SkipSharePoint
    Skip the SharePoint Online connection/section entirely.

.PARAMETER SkipPdf
    Skip PDF generation (no headless Edge invocation). HTML and Markdown are still produced.

.PARAMETER MaxInboxRuleScan
    Maximum number of mailboxes to scan for inbox rules. One Get-InboxRule call is made per mailbox,
    so large tenants are capped to keep the report fast. Default 500. When the cap is hit, a warning
    is recorded in the report.

.PARAMETER Redact
    Redacts possible sensitive information. Useful when sharing reports outside IT. Covers names,
    addresses, domains and app/mailbox identifiers.

.PARAMETER Sample
    Generates the report from built-in fictitious sample data instead of connecting to a tenant.
    No credentials or Graph/Exchange/SharePoint connections are needed, no drift snapshot is
    written, and the output is clearly marked as a SAMPLE REPORT. Useful for previewing the
    dashboard and every section before running against a real tenant.

.PARAMETER ExportCsv
    Also writes TenantReport.csv into the output folder - the findings list with Status, Section,
    Check, Detail and Remediation columns.

.PARAMETER ExportJson
    Also writes TenantReport.json into the output folder - the complete report data structure
    (including Findings and the effective Thresholds) for automation or downstream processing.

.PARAMETER StaleAccountDays
    Enabled user accounts with no sign-in in at least this many days are counted as stale.
    Default 90.

.PARAMETER StaleDeviceDays
    Devices with no sign-in in at least this many days (or never) are counted as stale.
    Default 90.

.PARAMETER LicenseNearLimitPercent
    License SKUs at or above this percentage of consumed seats are flagged as near limit.
    Default 90.

.PARAMETER AppCredentialWarnDays
    Client secrets and certificates expiring within this many days are listed as action required.
    Must be greater than -AppCredentialCriticalDays. Default 90.

.PARAMETER AppCredentialCriticalDays
    Credentials expiring within this many days are flagged as urgent (critical). Must be less than
    -AppCredentialWarnDays. Default 30.

.PARAMETER SubscriptionExpiryWarnDays
    Subscriptions with a lifecycle action due within this many days are flagged. Default 90.

.PARAMETER MfaGoodPercent
    Percentage of users MFA capable / registered at or above which coverage is considered healthy.
    Must be greater than -MfaWarnPercent. Default 90.

.PARAMETER MfaWarnPercent
    Percentage of users MFA capable / registered below which coverage is flagged critical. Must be
    less than -MfaGoodPercent. Default 60.

.PARAMETER SecureScoreGoodPercent
    Overall Secure Score percentage at or above which the score is considered healthy. Must be
    greater than -SecureScoreWarnPercent. Default 70.

.PARAMETER SecureScoreWarnPercent
    Overall Secure Score percentage below which the score is flagged critical. Must be less than
    -SecureScoreGoodPercent. Default 40.

.EXAMPLE
    .\Get-TenantConfigReport.ps1

    Connects interactively to the caller's default tenant and produces a full report in the current folder.

.EXAMPLE
    .\Get-TenantConfigReport.ps1 -TenantId 'contoso.onmicrosoft.com' -OutputPath 'C:\Reports'

    Targets a specific MSP customer tenant and writes the report under C:\Reports.

.EXAMPLE
    .\Get-TenantConfigReport.ps1 -SkipExchange -SkipSharePoint

    Entra ID / Graph data only — fastest option, no EXO or SPO modules required.

.EXAMPLE
    .\Get-TenantConfigReport.ps1 -MaxInboxRuleScan 2000 -Redact

    Scans up to 2000 mailboxes for inbox rules and redacts sensitive values in the output.

.EXAMPLE
    .\Get-TenantConfigReport.ps1 -Sample -SkipPdf

    Generates a full sample report from built-in fictitious data without connecting to any tenant.

.EXAMPLE
    .\Get-TenantConfigReport.ps1 -Sample -SkipPdf -ExportCsv -ExportJson -MfaGoodPercent 95 -StaleAccountDays 60

    Generates a sample report with CSV/JSON exports and tighter MFA and stale-account thresholds.

.NOTES
    Requires (installed automatically if missing, with confirmation):
        Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups,
        Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Identity.SignIns,
        Microsoft.Graph.Applications, Microsoft.Graph.Reports, Microsoft.Graph.Security
        ExchangeOnlineManagement   (unless -SkipExchange)
        PnP.PowerShell             (unless -SkipSharePoint)

        Optional for full coverage: MicrosoftTeams (Teams federation/meeting policies) and
        Az.Accounts + Az.Monitor with Azure RBAC (Entra diagnostic settings). If absent, the
        affected checks are skipped with an explanatory note or warning.

    Sign in with an account holding Global Reader (read-only, recommended) or Global Admin.
    Graph scopes requested: Organization.Read.All, User.Read.All, Group.Read.All,
    RoleManagement.Read.Directory, Policy.Read.All, Reports.Read.All, Application.Read.All,
    AuditLog.Read.All, Directory.Read.All, SecurityEvents.Read.All,
    IdentityRiskyUser.Read.All, Device.Read.All, DeviceManagementManagedDevices.Read.All,
    AccessReview.Read.All, EntitlementManagement.Read.All

    Domain authentication checks use Resolve-DnsName against public DNS, so the machine running the
    report needs outbound DNS access.

    PDF export shells out to msedge.exe in headless mode. If Edge isn't found, PDF generation is
    skipped with a warning — HTML/Markdown are unaffected.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputPath = (Get-Location).Path,

    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [switch]$SkipExchange,

    [Parameter()]
    [switch]$SkipSharePoint,

    [Parameter()]
    [switch]$SkipPdf,

    [Parameter()]
    [ValidateRange(1, 100000)]
    [int]$MaxInboxRuleScan = 500,

    [Parameter()]
    [switch]$Redact,

    [Parameter()]
    [switch]$Sample,

    [Parameter()]
    [switch]$ExportCsv,

    [Parameter()]
    [switch]$ExportJson,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$StaleAccountDays = 90,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$StaleDeviceDays = 90,

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$LicenseNearLimitPercent = 90,

    [Parameter()]
    [ValidateRange(2, 3650)]
    [int]$AppCredentialWarnDays = 90,

    [Parameter()]
    [ValidateRange(1, 3649)]
    [int]$AppCredentialCriticalDays = 30,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$SubscriptionExpiryWarnDays = 90,

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$MfaGoodPercent = 90,

    [Parameter()]
    [ValidateRange(0, 99)]
    [int]$MfaWarnPercent = 60,

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$SecureScoreGoodPercent = 70,

    [Parameter()]
    [ValidateRange(0, 99)]
    [int]$SecureScoreWarnPercent = 40
)

$ErrorActionPreference = 'Stop'

$modulePath = Join-Path -Path $PSScriptRoot -ChildPath 'TenantConfigReport.psm1'
if (-not (Test-Path -Path $modulePath)) {
    throw "TenantConfigReport.psm1 not found next to this script ($modulePath). Clone the whole repository rather than copying the .ps1 on its own."
}

Import-Module -Name $modulePath -Force -ErrorAction Stop

$invokeParams = @{
    OutputPath                 = $OutputPath
    MaxInboxRuleScan           = $MaxInboxRuleScan
    Redact                     = $Redact
    ExportCsv                  = $ExportCsv
    ExportJson                 = $ExportJson
    StaleAccountDays           = $StaleAccountDays
    StaleDeviceDays            = $StaleDeviceDays
    LicenseNearLimitPercent    = $LicenseNearLimitPercent
    AppCredentialWarnDays      = $AppCredentialWarnDays
    AppCredentialCriticalDays  = $AppCredentialCriticalDays
    SubscriptionExpiryWarnDays = $SubscriptionExpiryWarnDays
    MfaGoodPercent             = $MfaGoodPercent
    MfaWarnPercent             = $MfaWarnPercent
    SecureScoreGoodPercent     = $SecureScoreGoodPercent
    SecureScoreWarnPercent     = $SecureScoreWarnPercent
}
if ($TenantId) { $invokeParams['TenantId'] = $TenantId }
if ($SkipExchange) { $invokeParams['SkipExchange'] = $true }
if ($SkipSharePoint) { $invokeParams['SkipSharePoint'] = $true }
if ($SkipPdf) { $invokeParams['SkipPdf'] = $true }
if ($Sample) { $invokeParams['Sample'] = $true }

Invoke-TenantConfigReport @invokeParams | Out-Null
