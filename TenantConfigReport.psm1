#region Setup

function Initialize-TenantReportState {
    <#
    .SYNOPSIS
        Resets module-scoped report state. Call once at the start of each Invoke-TenantConfigReport run
        (and in test setup) so repeated runs/tests in the same session don't inherit stale state.
    #>
    $script:StartTime = Get-Date
    $script:Report = [ordered]@{
        Meta                = $null
        TenantInfo          = $null
        DomainAuth          = $null
        Users               = $null
        Groups              = $null
        Licenses            = $null
        LicenseIntelligence = $null
        AdminRoles          = $null
        PrivilegedAccess    = $null
        ConditionalAccess   = $null
        Mfa                 = $null
        AuthMethods         = $null
        RiskyUsers          = $null
        Applications        = $null
        AppCredentials      = $null
        ExchangeOnline      = $null
        ExchangeSecurity    = $null
        MailboxForwarding   = $null
        SharePoint          = $null
        Teams               = $null
        ExternalCollaboration = $null
        Devices             = $null
        AuditGovernance     = $null
        SecureScore         = $null
        UserSettings        = $null
        Drift               = $null
    }
    $script:Warnings = [System.Collections.Generic.List[string]]::new()
}

function Write-Section {
    param([string]$Message)
    Write-Host "`n=== $Message ===" -ForegroundColor Cyan
}

function Write-Step {
    param([string]$Message)
    Write-Host "  - $Message" -ForegroundColor Gray
}

function Add-ReportWarning {
    param([string]$Section, [string]$Message)
    if ($null -eq $script:Warnings) { $script:Warnings = [System.Collections.Generic.List[string]]::new() }
    $script:Warnings.Add("[$Section] $Message")
    Write-Warning "[$Section] $Message"
}

function Get-ObjectProperty {
    <#
    .SYNOPSIS
        Safely reads a property from an object, returning a default when the property is absent or null.
        Used for Graph/Exchange/PnP objects whose shape varies by module/tenant so missing properties
        never cause strict-mode null dereferences.
    #>
    param(
        $InputObject,
        [Parameter(Mandatory)][string]$Name,
        $Default = $null
    )
    if ($null -eq $InputObject) { return $Default }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($prop -and $null -ne $prop.Value) { return $prop.Value }
    return $Default
}

function Get-FirstObjectProperty {
    <#
    .SYNOPSIS
        Returns the first non-null property among several candidate names. Graph/Exchange/PnP
        objects use different names for the same concept depending on module version (for example
        Enabled vs IsEnabled, or OneDriveSharingCapability vs ODBSharingCapability).
    #>
    param(
        $InputObject,
        [Parameter(Mandatory)][string[]]$Names,
        $Default = $null
    )
    foreach ($name in $Names) {
        $value = Get-ObjectProperty -InputObject $InputObject -Name $name -Default $null
        if ($null -ne $value) { return $value }
    }
    return $Default
}

function ConvertTo-ReportBoolean {
    <#
    .SYNOPSIS
        Converts common Graph/Exchange/directory-setting boolean representations to a real bool,
        returning $null when the value is absent so callers can distinguish unknown from false.
    #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return $Value }
    $text = ([string]$Value).Trim().ToLowerInvariant()
    if ($text -in @('true', '1', 'yes', 'enabled', 'on')) { return $true }
    if ($text -in @('false', '0', 'no', 'disabled', 'off')) { return $false }
    return $null
}

function Invoke-SafeCollection {
    <#
    .SYNOPSIS
        Runs one collection step and converts any failure into a report warning, returning
        Ok/Data so the caller can continue collecting the rest of a section and can tell
        "unavailable" apart from "empty".
    #>
    param(
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][scriptblock]$Script
    )
    try {
        $result = & $Script
        return [PSCustomObject]@{ Ok = $true; Data = $result }
    }
    catch {
        Add-ReportWarning -Section $Section -Message "$($Label): $($_.Exception.Message)"
        return [PSCustomObject]@{ Ok = $false; Data = $null }
    }
}

function Get-DirectorySettingValueMap {
    <#
    .SYNOPSIS
        Flattens a directory setting's Values collection into a case-insensitive name/value map.
    #>
    param($Setting)
    $map = @{}
    foreach ($entry in @(Get-ObjectProperty -InputObject $Setting -Name 'Values' -Default @())) {
        if ($entry -and $entry.Name) { $map[[string]$entry.Name] = $entry.Value }
    }
    return $map
}

function Get-AuthMethodDisplayName {
    <#
    .SYNOPSIS
        Maps Graph authentication method identifiers (policy ids and registration method names)
        to readable labels.
    #>
    param([string]$Method)
    if (-not $Method) { return 'Unknown' }
    $map = @{
        'sms'                             = 'SMS'
        'voice'                           = 'Voice call'
        'microsoftauthenticator'          = 'Microsoft Authenticator'
        'microsoftauthenticatorpush'      = 'Microsoft Authenticator (push)'
        'microsoftauthenticatorpasswordless' = 'Microsoft Authenticator (passwordless)'
        'microsoftauthenticatorotp'       = 'Microsoft Authenticator (OTP)'
        'fido2'                           = 'FIDO2 security key'
        'x509certificate'                 = 'Certificate-based authentication'
        'certificatebasedauth'            = 'Certificate-based authentication'
        'temporaryaccesspass'             = 'Temporary Access Pass'
        'email'                           = 'Email OTP'
        'softwareoath'                    = 'Software OATH token'
        'windowshelloforbusiness'         = 'Windows Hello for Business'
        'passkey'                         = 'Passkey'
        'password'                        = 'Password'
    }
    $key = $Method.ToLowerInvariant()
    if ($map.ContainsKey($key)) { return $map[$key] }
    return $Method
}

function Get-RedactionHash {
    <#
    .SYNOPSIS
        Produces a short, deterministic, non-reversible placeholder for a sensitive string (email,
        GUID, domain name, etc.) using SHA-256 - never a raw substring of the original value, since a
        substring of a "redacted" value is still a leak of real data.
    .PARAMETER Value
        The real value to redact (e.g. an email address or object ID).
    .PARAMETER Length
        How many hex characters of the hash to return. Default 8.
    #>
    param(
        [Parameter(Mandatory)][string]$Value,
        [int]$Length = 8
    )
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Value))
        return (($hashBytes | ForEach-Object { $_.ToString('X2') }) -join '').Substring(0, $Length).ToLower()
    }
    finally {
        $sha256.Dispose()
    }
}

function Test-ModuleAvailable {
    param(
        [Parameter(Mandatory)][string]$Name
    )
    if (-not (Get-Module -ListAvailable -Name $Name)) {
        Write-Step "Module '$Name' not found - installing for current user..."
        try {
            Install-Module -Name $Name -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
            return $true
        }
        catch {
            Add-ReportWarning -Section 'Setup' -Message "Could not install module '$Name': $($_.Exception.Message)"
            return $false
        }
    }
    return $true
}

#endregion Setup

#region Connections

function Connect-TenantGraph {
    [CmdletBinding()]
    param([string]$TenantId)

    Write-Section 'Connecting to Microsoft Graph'

    $requiredModules = @(
        'Microsoft.Graph.Authentication',
        'Microsoft.Graph.Users',
        'Microsoft.Graph.Groups',
        'Microsoft.Graph.Identity.DirectoryManagement',
        'Microsoft.Graph.Identity.SignIns',
        'Microsoft.Graph.Applications',
        'Microsoft.Graph.Reports',
        'Microsoft.Graph.Security'
    )
    foreach ($m in $requiredModules) {
        if (-not (Test-ModuleAvailable -Name $m)) {
            throw "Required module '$m' is unavailable. Cannot continue without Microsoft Graph access."
        }
    }

    $scopes = @(
        'Organization.Read.All',
        'User.Read.All',
        'Group.Read.All',
        'RoleManagement.Read.Directory',
        'Policy.Read.All',
        'Reports.Read.All',
        'Application.Read.All',
        'AuditLog.Read.All',
        'Directory.Read.All',
        'SecurityEvents.Read.All',
        'IdentityRiskyUser.Read.All',
        'Device.Read.All',
        'DeviceManagementManagedDevices.Read.All',
        'AccessReview.Read.All',
        'EntitlementManagement.Read.All'
    )

    $connectParams = @{
        Scopes      = $scopes
        NoWelcome   = $true
        ErrorAction = 'Stop'
    }
    if ($TenantId) { $connectParams['TenantId'] = $TenantId }

    Connect-MgGraph @connectParams
    $ctx = Get-MgContext
    Write-Step "Connected as $($ctx.Account) to tenant $($ctx.TenantId)"
    return $ctx
}

function Connect-TenantExchange {
    [CmdletBinding()]
    param([string]$TenantId)

    Write-Section 'Connecting to Exchange Online'

    if (-not (Test-ModuleAvailable -Name 'ExchangeOnlineManagement')) {
        Add-ReportWarning -Section 'ExchangeOnline' -Message 'ExchangeOnlineManagement module unavailable - section skipped.'
        return $false
    }

    try {
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
        $connectParams = @{ ShowBanner = $false; ErrorAction = 'Stop' }
        if ($TenantId) { $connectParams['Organization'] = $TenantId }
        Connect-ExchangeOnline @connectParams
        Write-Step 'Connected to Exchange Online.'
        return $true
    }
    catch {
        Add-ReportWarning -Section 'ExchangeOnline' -Message "Connection failed: $($_.Exception.Message)"
        return $false
    }
}

function Connect-TenantSharePoint {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AdminUrl)

    Write-Section 'Connecting to SharePoint Online'

    if (-not (Test-ModuleAvailable -Name 'PnP.PowerShell')) {
        Add-ReportWarning -Section 'SharePoint' -Message 'PnP.PowerShell module unavailable - section skipped.'
        return $false
    }

    try {
        Import-Module PnP.PowerShell -ErrorAction Stop
        Connect-PnPOnline -Url $AdminUrl -Interactive -ErrorAction Stop
        Write-Step "Connected to SharePoint Online admin site ($AdminUrl)."
        return $true
    }
    catch {
        Add-ReportWarning -Section 'SharePoint' -Message "Connection failed: $($_.Exception.Message)"
        return $false
    }
}

#endregion Connections

#region Data Collection

function Get-TenantInfoData {
    param([switch]$Redact)

    Write-Section 'Collecting tenant / domain information'
    try {
        $org = Get-MgOrganization -ErrorAction Stop | Select-Object -First 1
        $domains = $org.VerifiedDomains

        # Stable per-run placeholder suffix derived from a SHA-256 hash of the tenant's real ID (never a
        # raw substring of it), so redacted names/domains stay consistent across the report without ever
        # printing any actual fragment of the real tenant ID or name anywhere they'd be readable.
        $suffix = if ($org.Id) { Get-RedactionHash -Value $org.Id -Length 8 } else { 'unknown' }

        $techEmails = if ($Redact) {
            ($org.TechnicalNotificationMails | ForEach-Object { "admin-$(Get-RedactionHash -Value $_ -Length 6)@redacted.example" }) -join ', '
        } else {
            ($org.TechnicalNotificationMails -join ', ')
        }

        [PSCustomObject]@{
            DisplayName       = if ($Redact) { "Tenant-$($suffix.ToUpper())" } else { $org.DisplayName }
            TenantId          = if ($Redact) { "redacted-$suffix" } else { $org.Id }
            DefaultDomain     = if ($Redact) { "redacted-$suffix.example" } else { ($domains | Where-Object { $_.IsDefault } | Select-Object -ExpandProperty Name -First 1) }
            VerifiedDomains   = $domains | ForEach-Object {
                [PSCustomObject]@{
                    Name      = if ($Redact) { "redacted-$suffix-$(Get-RedactionHash -Value $_.Name -Length 4).example" } else { $_.Name }
                    IsDefault = $_.IsDefault
                    IsInitial = $_.IsInitial
                    Type      = $_.Type
                }
            }
            City              = $org.City
            Country           = $org.CountryLetterCode
            TechNotifyEmails  = $techEmails
            CreatedDateTime   = $org.CreatedDateTime
            OnPremisesSyncOn  = [bool]$org.OnPremisesSyncEnabled
        }
    }
    catch {
        Add-ReportWarning -Section 'TenantInfo' -Message $_.Exception.Message
        $null
    }
}

function Get-SpfStatus {
    <#
    .SYNOPSIS
        Classifies the SPF record(s) found on a domain into a single status string.
    .DESCRIPTION
        Missing  - no v=spf1 record
        Multiple - more than one v=spf1 record (invalid per RFC 7208)
        HardFail - single record ending in -all (strict, recommended)
        SoftFail - single record using ~all
        Neutral  - single record using ?all
        NoAll    - single record with no all mechanism at all
    #>
    param([string[]]$Records)

    $spf = @($Records | Where-Object { $_ -and $_ -match '^v=spf1(\s|$)' })
    if ($spf.Count -eq 0) { return 'Missing' }
    if ($spf.Count -gt 1) { return 'Multiple' }

    $record = $spf[0].Trim()
    if ($record -match '(\s|^)-all(\s|$)') { return 'HardFail' }
    if ($record -match '(\s|^)~all(\s|$)') { return 'SoftFail' }
    if ($record -match '(\s|^)\?all(\s|$)') { return 'Neutral' }
    return 'NoAll'
}

function Get-DmarcPolicy {
    <#
    .SYNOPSIS
        Extracts the requested DMARC policy (p=) from a domain's TXT records.
        Returns Missing, None, Quarantine or Reject.
    #>
    param([string[]]$Records)

    $dmarc = @($Records | Where-Object { $_ -and $_ -match '^v=DMARC1\s*;' })
    if ($dmarc.Count -eq 0) { return 'Missing' }

    if ($dmarc[0] -match ';\s*p\s*=\s*(none|quarantine|reject)\b') {
        switch ($Matches[1].ToLower()) {
            'reject' { return 'Reject' }
            'quarantine' { return 'Quarantine' }
            default { return 'None' }
        }
    }
    # p= is mandatory in DMARC; when absent the effective policy is none.
    return 'None'
}

function Resolve-DnsTextRecord {
    <#
    .SYNOPSIS
        Returns the TXT record strings for a name, or an empty array when there are none / lookup fails.
    #>
    param([Parameter(Mandatory)][string]$Name)

    try {
        $answer = @(Resolve-DnsName -Name $Name -Type TXT -ErrorAction Stop)
        return @($answer | Where-Object { $_.Strings } | ForEach-Object { ($_.Strings -join '') })
    }
    catch {
        return @()
    }
}

function Test-DkimCname {
    <#
    .SYNOPSIS
        True when a DKIM selector CNAME exists for the domain.
    #>
    param([Parameter(Mandatory)][string]$Selector, [Parameter(Mandatory)][string]$Domain)

    try {
        $answer = @(Resolve-DnsName -Name "$Selector._domainkey.$Domain" -Type CNAME -ErrorAction Stop)
        return [bool]@($answer | Where-Object { $_.NameHost })
    }
    catch {
        return $false
    }
}

function Get-DomainAuthData {
    param(
        [string[]]$Domains,
        [switch]$Redact
    )

    Write-Section 'Checking domain email authentication (SPF / DKIM / DMARC)'
    try {
        if (-not $Domains -or $Domains.Count -eq 0) {
            $org = Get-MgOrganization -ErrorAction Stop | Select-Object -First 1
            $Domains = @($org.VerifiedDomains | ForEach-Object { $_.Name })
        }

        if (-not (Get-Command -Name 'Resolve-DnsName' -ErrorAction SilentlyContinue)) {
            Add-ReportWarning -Section 'DomainAuth' -Message 'Resolve-DnsName is not available on this platform - DNS checks skipped.'
            return $null
        }

        # Microsoft-managed initial domains don't take customer DNS records.
        $checkDomains = @($Domains | Where-Object { $_ -and $_ -notlike '*.onmicrosoft.com' })

        $detail = foreach ($domain in $checkDomains) {
            $displayName = if ($Redact) { "domain-$(Get-RedactionHash -Value $domain -Length 6).example" } else { $domain }

            $txt = @(Resolve-DnsTextRecord -Name $domain)
            $spfRecord = @($txt | Where-Object { $_ -match '^v=spf1(\s|$)' }) | Select-Object -First 1
            $spfStatus = Get-SpfStatus -Records $txt

            $dmarcTxt = @(Resolve-DnsTextRecord -Name "_dmarc.$domain")
            $dmarcRecord = @($dmarcTxt | Where-Object { $_ -match '^v=DMARC1\s*;' }) | Select-Object -First 1
            $dmarcPolicy = Get-DmarcPolicy -Records $dmarcTxt

            $dkim1 = Test-DkimCname -Selector 'selector1' -Domain $domain
            $dkim2 = Test-DkimCname -Selector 'selector2' -Domain $domain

            [PSCustomObject]@{
                Domain        = $displayName
                SpfRecord     = if ($spfRecord) { $spfRecord } else { '(none)' }
                SpfStatus     = $spfStatus
                DmarcRecord   = if ($dmarcRecord) { $dmarcRecord } else { '(none)' }
                DmarcPolicy   = $dmarcPolicy
                DkimSelector1 = $dkim1
                DkimSelector2 = $dkim2
                Healthy       = ($spfStatus -eq 'HardFail' -and $dmarcPolicy -in @('Quarantine', 'Reject') -and ($dkim1 -or $dkim2))
            }
        }
        $detail = @($detail)

        if ($detail.Count -eq 0) {
            Write-Step 'No customer-owned verified domains to check.'
            return [PSCustomObject]@{
                DomainsChecked    = 0
                SpfMissing        = 0
                SpfPermissive     = 0
                SpfStrict         = 0
                DmarcMissing      = 0
                DmarcNone         = 0
                DmarcEnforced     = 0
                DkimMissing       = 0
                DkimPartial       = 0
                DomainsWithIssues = 0
                Detail            = @()
            }
        }

        $spfMissing = @($detail | Where-Object { $_.SpfStatus -eq 'Missing' }).Count
        $spfPermissive = @($detail | Where-Object { $_.SpfStatus -in @('SoftFail', 'Neutral', 'NoAll', 'Multiple') }).Count
        $spfStrict = @($detail | Where-Object { $_.SpfStatus -eq 'HardFail' }).Count
        $dmarcMissing = @($detail | Where-Object { $_.DmarcPolicy -eq 'Missing' }).Count
        $dmarcNone = @($detail | Where-Object { $_.DmarcPolicy -eq 'None' }).Count
        $dmarcEnforced = @($detail | Where-Object { $_.DmarcPolicy -in @('Quarantine', 'Reject') }).Count
        $dkimMissing = @($detail | Where-Object { -not $_.DkimSelector1 -and -not $_.DkimSelector2 }).Count
        $dkimPartial = @($detail | Where-Object { ($_.DkimSelector1 -xor $_.DkimSelector2) }).Count
        $withIssues = @($detail | Where-Object { -not $_.Healthy }).Count

        Write-Step "$($detail.Count) domain(s) checked - $withIssues with at least one SPF/DKIM/DMARC gap."

        [PSCustomObject]@{
            DomainsChecked    = $detail.Count
            SpfMissing        = $spfMissing
            SpfPermissive     = $spfPermissive
            SpfStrict         = $spfStrict
            DmarcMissing      = $dmarcMissing
            DmarcNone         = $dmarcNone
            DmarcEnforced     = $dmarcEnforced
            DkimMissing       = $dkimMissing
            DkimPartial       = $dkimPartial
            DomainsWithIssues = $withIssues
            Detail            = $detail | Sort-Object Domain
        }
    }
    catch {
        Add-ReportWarning -Section 'DomainAuth' -Message $_.Exception.Message
        $null
    }
}

function Get-UsersData {
    param(
        [switch]$Redact,
        [ValidateRange(1, 3650)][int]$StaleAccountDays = 90
    )

    Write-Section 'Collecting user data (this can take a while on large tenants)'
    try {
        Write-Step 'Fetching users...'
        $allUsers = Get-MgUser -All -Property Id, DisplayName, UserPrincipalName, AccountEnabled, UserType, `
            OnPremisesSyncEnabled, AssignedLicenses, CreatedDateTime -ErrorAction Stop

        $enabled  = $allUsers | Where-Object { $_.AccountEnabled }
        $disabled = $allUsers | Where-Object { -not $_.AccountEnabled }
        $guests   = $allUsers | Where-Object { $_.UserType -eq 'Guest' }
        $members  = $allUsers | Where-Object { $_.UserType -eq 'Member' }
        $synced   = $allUsers | Where-Object { $_.OnPremisesSyncEnabled }
        $cloud    = $allUsers | Where-Object { -not $_.OnPremisesSyncEnabled }
        $licensed = $allUsers | Where-Object { $_.AssignedLicenses -and $_.AssignedLicenses.Count -gt 0 }
        $unlicensed = $allUsers | Where-Object { -not $_.AssignedLicenses -or $_.AssignedLicenses.Count -eq 0 }

        # Sign-in activity requires Entra ID P1/P2 and is fetched separately - a licensing gap here
        # (common on smaller tenants) should only cost the stale-account figure, not the whole section.
        $signInByUserId = @{}
        $staleAvailable = $true
        try {
            Write-Step 'Fetching sign-in activity (requires Entra ID P1/P2)...'
            $signInData = Get-MgUser -All -Property Id, SignInActivity -ErrorAction Stop
            foreach ($s in $signInData) { $signInByUserId[$s.Id] = $s.SignInActivity.LastSignInDateTime }
        }
        catch {
            $staleAvailable = $false
            Add-ReportWarning -Section 'Users' -Message "Sign-in activity unavailable (requires Entra ID P1/P2 licensing) - stale-account detection skipped: $($_.Exception.Message)"
        }

        $staleCutoff = (Get-Date).AddDays(-$StaleAccountDays)
        $staleCount = $null
        if ($staleAvailable) {
            $staleCount = @($enabled | Where-Object {
                $last = $signInByUserId[$_.Id]
                (-not $last) -or ([datetime]$last -lt $staleCutoff)
            }).Count
        }

        [PSCustomObject]@{
            Total            = $allUsers.Count
            Enabled          = $enabled.Count
            Disabled         = $disabled.Count
            Guests           = $guests.Count
            Members          = $members.Count
            CloudOnly        = $cloud.Count
            HybridSynced     = $synced.Count
            Licensed         = $licensed.Count
            Unlicensed       = $unlicensed.Count
            StaleOver90Days  = $staleCount
            StaleThresholdDays = $StaleAccountDays
            Detail           = $allUsers | ForEach-Object {
                [PSCustomObject]@{
                    DisplayName       = if ($Redact) { "User-$(Get-RedactionHash -Value $_.Id)" } else { $_.DisplayName }
                    UserPrincipalName = if ($Redact) { "user-$(Get-RedactionHash -Value $_.Id)@redacted.example" } else { $_.UserPrincipalName }
                    Enabled           = $_.AccountEnabled
                    Type              = $_.UserType
                    Synced            = [bool]$_.OnPremisesSyncEnabled
                    Licensed          = [bool]($_.AssignedLicenses -and $_.AssignedLicenses.Count -gt 0)
                    LastSignIn        = if ($staleAvailable) { $signInByUserId[$_.Id] } else { $null }
                    Created           = $_.CreatedDateTime
                }
            }
        }
    }
    catch {
        Add-ReportWarning -Section 'Users' -Message $_.Exception.Message
        $null
    }
}

function Get-GroupsData {
    Write-Section 'Collecting group data'
    try {
        Write-Step 'Fetching groups...'
        $allGroups = Get-MgGroup -All -Property Id, DisplayName, GroupTypes, SecurityEnabled, `
            MailEnabled, MembershipRule, Owners -ExpandProperty Owners -ErrorAction Stop

        $m365       = $allGroups | Where-Object { $_.GroupTypes -contains 'Unified' }
        $dynamic    = $allGroups | Where-Object { $_.GroupTypes -contains 'DynamicMembership' }
        $security   = $allGroups | Where-Object { $_.SecurityEnabled -and -not $_.MailEnabled -and $_.GroupTypes -notcontains 'Unified' }
        $mailSec    = $allGroups | Where-Object { $_.SecurityEnabled -and $_.MailEnabled -and $_.GroupTypes -notcontains 'Unified' }
        $distro     = $allGroups | Where-Object { -not $_.SecurityEnabled -and $_.MailEnabled -and $_.GroupTypes -notcontains 'Unified' }
        $ownerless  = $allGroups | Where-Object { -not $_.Owners -or $_.Owners.Count -eq 0 }

        [PSCustomObject]@{
            Total               = $allGroups.Count
            Microsoft365Groups  = $m365.Count
            DynamicGroups       = $dynamic.Count
            SecurityGroups      = $security.Count
            MailEnabledSecurity = $mailSec.Count
            DistributionGroups  = $distro.Count
            OwnerlessGroups     = $ownerless.Count
            Detail              = $allGroups | ForEach-Object {
                $type = if ($_.GroupTypes -contains 'Unified') { 'Microsoft 365' }
                        elseif ($_.SecurityEnabled -and $_.MailEnabled) { 'Mail-Enabled Security' }
                        elseif ($_.SecurityEnabled) { 'Security' }
                        elseif ($_.MailEnabled) { 'Distribution' }
                        else { 'Other' }
                [PSCustomObject]@{
                    DisplayName = $_.DisplayName
                    Type        = $type
                    Dynamic     = $_.GroupTypes -contains 'DynamicMembership'
                    OwnerCount  = @($_.Owners).Count
                }
            }
        }
    }
    catch {
        Add-ReportWarning -Section 'Groups' -Message $_.Exception.Message
        $null
    }
}

function Get-LicensesData {
    param([ValidateRange(1, 100)][int]$NearLimitPercent = 90)

    Write-Section 'Collecting license / subscription data'
    try {
        $skus = Get-MgSubscribedSku -All -ErrorAction Stop
        [PSCustomObject]@{
            Detail = $skus | ForEach-Object {
                $enabled = $_.PrepaidUnits.Enabled
                $consumed = $_.ConsumedUnits
                $pctUsed = if ($enabled -gt 0) { [math]::Round(($consumed / $enabled) * 100, 1) } else { 0 }
                [PSCustomObject]@{
                    SkuPartNumber = $_.SkuPartNumber
                    Enabled       = $enabled
                    Consumed      = $consumed
                    Available     = [math]::Max(0, $enabled - $consumed)
                    PercentUsed   = $pctUsed
                    NearLimit     = ($pctUsed -ge $NearLimitPercent)
                }
            }
        }
    }
    catch {
        Add-ReportWarning -Section 'Licenses' -Message $_.Exception.Message
        $null
    }
}

function Get-AdminRolesData {
    param([switch]$Redact)

    Write-Section 'Collecting privileged role assignments'
    try {
        $roles = Get-MgDirectoryRole -All -ErrorAction Stop

        # Single bulk lookup instead of one Get-MgUser call per role member (was N+1).
        Write-Step 'Building user display-name lookup for role member resolution...'
        $userNameById = @{}
        try {
            Get-MgUser -All -Property Id, DisplayName -ErrorAction Stop | ForEach-Object { $userNameById[$_.Id] = $_.DisplayName }
        }
        catch {
            Add-ReportWarning -Section 'AdminRoles' -Message "Could not build user lookup for role member names - members will show as object IDs: $($_.Exception.Message)"
        }

        $detail = foreach ($role in $roles) {
            $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All -ErrorAction SilentlyContinue
            if ($members -and $members.Count -gt 0) {
                [PSCustomObject]@{
                    RoleName    = $role.DisplayName
                    MemberCount = $members.Count
                    Members     = ($members | ForEach-Object {
                        if ($Redact) { "Member-$(Get-RedactionHash -Value $_.Id)" }
                        elseif ($userNameById.ContainsKey($_.Id)) { $userNameById[$_.Id] }
                        else { "$($_.Id) (non-user principal or lookup unavailable)" }
                    }) -join ', '
                }
            }
        }
        $gaCount = ($detail | Where-Object { $_.RoleName -eq 'Global Administrator' } | Select-Object -ExpandProperty MemberCount)

        [PSCustomObject]@{
            GlobalAdminCount = if ($gaCount) { $gaCount } else { 0 }
            RolesInUse       = @($detail).Count
            Detail           = $detail | Sort-Object RoleName
        }
    }
    catch {
        Add-ReportWarning -Section 'AdminRoles' -Message $_.Exception.Message
        $null
    }
}

function Get-GraphPagedCollection {
    <#
    .SYNOPSIS
        Follows @odata.nextLink and returns every item from a Microsoft Graph collection.
    .DESCRIPTION
        Invoke-MgGraphRequest has no -All switch, so paged collections (PIM schedule instances,
        role definitions) need to be walked manually.
    #>
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxItems = 0
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    $guard = 0
    while ($next -and $guard -lt 10000) {
        $guard++
        $page = Invoke-MgGraphRequest -Uri $next -Method GET -ErrorAction Stop
        if ($null -eq $page) { break }
        foreach ($item in @($page.value)) {
            if ($null -ne $item) { $items.Add($item) }
            if ($MaxItems -gt 0 -and $items.Count -ge $MaxItems) { break }
        }
        if ($MaxItems -gt 0 -and $items.Count -ge $MaxItems) { break }
        $next = $page.'@odata.nextLink'
    }
    return $items
}

function Get-PrincipalDisplayName {
    <#
    .SYNOPSIS
        Resolves a PIM principal ID to a display name, hashing it under -Redact.
    #>
    param(
        [string]$PrincipalId,
        [string]$MemberType,
        [hashtable]$UserLookup,
        [switch]$Redact
    )

    if ($Redact) { return "$MemberType-$(Get-RedactionHash -Value ([string]$PrincipalId) -Length 6)" }
    if ($UserLookup -and $PrincipalId -and $UserLookup.ContainsKey([string]$PrincipalId)) { return $UserLookup[[string]$PrincipalId] }
    return "$MemberType $PrincipalId"
}

function Get-PrivilegedAccessData {
    <#
    .SYNOPSIS
        Reads PIM role assignment schedules to separate permanent, time-bound, activated and eligible
        privileged assignments.
    .DESCRIPTION
        Uses the roleManagement/directory schedule-instance endpoints rather than the
        Microsoft.Graph.Identity.Governance module, so no extra module dependency is needed.
        roleAssignmentScheduleInstances covers active assignments (permanent direct assignments and
        activated eligible ones); roleEligibilityScheduleInstances covers eligible assignments.
        Without Entra ID P2 the eligibility endpoint may fail; that is warned and the active data is
        still reported.
    #>
    param([switch]$Redact)

    Write-Section 'Collecting privileged access (PIM: permanent vs eligible)'
    try {
        # Active assignment schedule instances: direct/permanent assignments plus activated eligible ones.
        $activeRaw = @(Get-GraphPagedCollection -Uri 'v1.0/roleManagement/directory/roleAssignmentScheduleInstances')

        $eligibleRaw = @()
        $eligibleAvailable = $true
        try {
            $eligibleRaw = @(Get-GraphPagedCollection -Uri 'v1.0/roleManagement/directory/roleEligibilityScheduleInstances')
        }
        catch {
            $eligibleAvailable = $false
            Add-ReportWarning -Section 'PrivilegedAccess' -Message "Could not read eligible (PIM) assignments - eligible counts will show zero: $($_.Exception.Message)"
        }

        # Role definitions carry display names even for roles never activated in the tenant.
        $roleNameById = @{}
        try {
            foreach ($rd in @(Get-GraphPagedCollection -Uri 'v1.0/roleManagement/directory/roleDefinitions')) {
                if ($rd.id) { $roleNameById[[string]$rd.id] = [string]$rd.displayName }
            }
        }
        catch {
            Add-ReportWarning -Section 'PrivilegedAccess' -Message "Could not read role definitions - role names will fall back to IDs: $($_.Exception.Message)"
        }
        try {
            foreach ($r in @(Get-MgDirectoryRole -All -ErrorAction Stop)) {
                if ($r.Id -and -not $roleNameById.ContainsKey([string]$r.Id)) { $roleNameById[[string]$r.Id] = [string]$r.DisplayName }
            }
        }
        catch {
            # Best-effort fallback only; roleDefinitions above is the primary source.
            Write-Verbose "Directory role fallback lookup failed: $($_.Exception.Message)"
        }

        $userLookup = @{}
        try {
            Get-MgUser -All -Property Id, DisplayName, UserPrincipalName -ErrorAction Stop |
                ForEach-Object { $userLookup[[string]$_.Id] = if ($_.DisplayName) { $_.DisplayName } else { $_.UserPrincipalName } }
        }
        catch {
            Add-ReportWarning -Section 'PrivilegedAccess' -Message "Could not build user lookup for principal names: $($_.Exception.Message)"
        }

        $rows = [System.Collections.Generic.List[object]]::new()
        $activatedKeys = [System.Collections.Generic.HashSet[string]]::new()

        foreach ($a in $activeRaw) {
            $roleDefId = [string]$a.roleDefinitionId
            $roleName = if ($roleDefId -and $roleNameById.ContainsKey($roleDefId)) { $roleNameById[$roleDefId] } else { $roleDefId }
            $assignmentType = [string]$a.assignmentType

            $end = $null
            $expirationType = ''
            if ($a.scheduleInfo -and $a.scheduleInfo.expiration) {
                $expirationType = [string]$a.scheduleInfo.expiration.type
                if ($a.scheduleInfo.expiration.endDateTime) { $end = $a.scheduleInfo.expiration.endDateTime }
            }
            if ($a.endDateTime) { $end = $a.endDateTime }

            if ($assignmentType -eq 'Activated') { $kind = 'Activated' }
            elseif (-not $end -or $expirationType -eq 'noExpiration') { $kind = 'Permanent' }
            else { $kind = 'TimeBound' }

            if ($assignmentType -eq 'Activated' -and $a.principalId) {
                [void]$activatedKeys.Add("$($a.principalId)|$roleDefId".ToLowerInvariant())
            }

            $rows.Add([PSCustomObject]@{
                RoleName         = $roleName
                RoleDefinitionId = $roleDefId
                PrincipalName    = Get-PrincipalDisplayName -PrincipalId $a.principalId -MemberType ([string]$a.memberType) -UserLookup $userLookup -Redact:$Redact
                PrincipalType    = [string]$a.memberType
                AssignmentType   = $kind
                StartDateTime    = if ($a.startDateTime) { [string]$a.startDateTime } else { '' }
                EndDateTime      = if ($end) { [string]$end } else { 'Never (permanent)' }
                Scope            = if ($a.directoryScopeId -and $a.directoryScopeId -ne '/') { [string]$a.directoryScopeId } else { 'Directory' }
            })
        }

        foreach ($e in $eligibleRaw) {
            $roleDefId = [string]$e.roleDefinitionId
            # An eligible assignment that is currently activated already appears above as Activated.
            if ($e.principalId -and $activatedKeys.Contains("$($e.principalId)|$roleDefId".ToLowerInvariant())) { continue }

            $roleName = if ($roleDefId -and $roleNameById.ContainsKey($roleDefId)) { $roleNameById[$roleDefId] } else { $roleDefId }
            $end = $null
            if ($e.scheduleInfo -and $e.scheduleInfo.expiration) {
                if ($e.scheduleInfo.expiration.endDateTime) { $end = $e.scheduleInfo.expiration.endDateTime }
            }
            if ($e.endDateTime) { $end = $e.endDateTime }

            $rows.Add([PSCustomObject]@{
                RoleName         = $roleName
                RoleDefinitionId = $roleDefId
                PrincipalName    = Get-PrincipalDisplayName -PrincipalId $e.principalId -MemberType ([string]$e.memberType) -UserLookup $userLookup -Redact:$Redact
                PrincipalType    = [string]$e.memberType
                AssignmentType   = 'Eligible'
                StartDateTime    = if ($e.startDateTime) { [string]$e.startDateTime } else { '' }
                EndDateTime      = if ($end) { [string]$end } else { 'No expiry set' }
                Scope            = if ($e.directoryScopeId -and $e.directoryScopeId -ne '/') { [string]$e.directoryScopeId } else { 'Directory' }
            })
        }

        $permanent = @($rows | Where-Object { $_.AssignmentType -eq 'Permanent' })
        $permanentGa = @($permanent | Where-Object { $_.RoleName -eq 'Global Administrator' })

        $typeOrder = @{ Permanent = 0; TimeBound = 1; Activated = 2; Eligible = 3 }
        $detail = @($rows | Sort-Object -Property @{ Expression = { $typeOrder[$_.AssignmentType] } }, RoleName, PrincipalName)

        Write-Step "Active assignments: $(@($rows | Where-Object { $_.AssignmentType -ne 'Eligible' }).Count) ($($permanent.Count) permanent); eligible: $(@($rows | Where-Object { $_.AssignmentType -eq 'Eligible' }).Count)."

        [PSCustomObject]@{
            PimAvailable          = $true
            EligibleDataAvailable = $eligibleAvailable
            TotalActive           = @($rows | Where-Object { $_.AssignmentType -ne 'Eligible' }).Count
            PermanentCount        = $permanent.Count
            TimeBoundCount        = @($rows | Where-Object { $_.AssignmentType -eq 'TimeBound' }).Count
            ActivatedCount        = @($rows | Where-Object { $_.AssignmentType -eq 'Activated' }).Count
            EligibleCount         = @($rows | Where-Object { $_.AssignmentType -eq 'Eligible' }).Count
            PermanentGlobalAdmins = $permanentGa.Count
            Detail                = $detail
        }
    }
    catch {
        Add-ReportWarning -Section 'PrivilegedAccess' -Message $_.Exception.Message
        $null
    }
}

function Get-ConditionalAccessData {
    Write-Section 'Collecting Conditional Access policies'
    try {
        $policies = Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop
        [PSCustomObject]@{
            Total    = $policies.Count
            Enabled  = @($policies | Where-Object { $_.State -eq 'enabled' }).Count
            ReportOnly = @($policies | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' }).Count
            Disabled = @($policies | Where-Object { $_.State -eq 'disabled' }).Count
            Detail   = $policies | ForEach-Object {
                [PSCustomObject]@{
                    DisplayName  = $_.DisplayName
                    State        = $_.State
                    GrantControls = ($_.GrantControls.BuiltInControls -join ', ')
                    Users        = if ($_.Conditions.Users.IncludeUsers -contains 'All') { 'All users' } else { 'Scoped' }
                    Apps         = if ($_.Conditions.Applications.IncludeApplications -contains 'All') { 'All apps' } else { 'Scoped' }
                }
            }
        }
    }
    catch {
        Add-ReportWarning -Section 'ConditionalAccess' -Message $_.Exception.Message
        $null
    }
}

function Get-MfaData {
    param([switch]$Redact)

    Write-Section 'Collecting MFA / authentication method registration data'
    try {
        $reg = Get-MgReportAuthenticationMethodUserRegistrationDetail -All -ErrorAction Stop
        $total = $reg.Count
        $mfaCapable = @($reg | Where-Object { $_.IsMfaCapable }).Count
        $mfaRegistered = @($reg | Where-Object { $_.IsMfaRegistered }).Count
        $adminsNotMfaCapable = @($reg | Where-Object { $_.IsAdmin -and -not $_.IsMfaCapable })

        $secDefaults = $null
        try {
            $secDefaults = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy -ErrorAction Stop
        } catch { }

        $adminsDetail = if ($Redact) {
            ($adminsNotMfaCapable | ForEach-Object { "Admin-$(Get-RedactionHash -Value $_.Id)" }) -join ', '
        } else {
            ($adminsNotMfaCapable | Select-Object -ExpandProperty UserPrincipalName) -join ', '
        }

        [PSCustomObject]@{
            TotalUsersReported     = $total
            MfaCapable              = $mfaCapable
            MfaRegistered           = $mfaRegistered
            PercentMfaCapable       = if ($total -gt 0) { [math]::Round(($mfaCapable / $total) * 100, 1) } else { 0 }
            AdminsWithoutMfa        = $adminsNotMfaCapable.Count
            AdminsWithoutMfaDetail  = $adminsDetail
            SecurityDefaultsEnabled = if ($secDefaults) { [bool]$secDefaults.IsEnabled } else { $null }
        }
    }
    catch {
        Add-ReportWarning -Section 'Mfa' -Message $_.Exception.Message
        $null
    }
}

function Get-ApplicationsData {
    Write-Section 'Collecting application registrations / service principals'
    try {
        $apps = Get-MgApplication -All -Property Id, DisplayName, CreatedDateTime, RequiredResourceAccess -ErrorAction Stop

        # Flag apps requesting broad/high-privilege delegated or application permissions by common risky permission names
        $riskyKeywords = @('Mail.Read', 'Mail.ReadWrite', 'Files.ReadWrite.All', 'Directory.ReadWrite.All',
                           'User.ReadWrite.All', 'Mail.Send', 'Sites.FullControl.All', 'RoleManagement.ReadWrite.Directory')

        $detail = $apps | ForEach-Object {
            $permCount = ($_.RequiredResourceAccess | ForEach-Object { $_.ResourceAccess.Count } | Measure-Object -Sum).Sum
            [PSCustomObject]@{
                DisplayName = $_.DisplayName
                Created     = $_.CreatedDateTime
                ResourceApiCount = @($_.RequiredResourceAccess).Count
                PermissionCount  = $permCount
            }
        }

        [PSCustomObject]@{
            Total  = $apps.Count
            Detail = $detail | Sort-Object -Property PermissionCount -Descending | Select-Object -First 50
            Note   = 'Top 50 app registrations by requested permission count shown. Review high-permission-count apps first.'
        }
    }
    catch {
        Add-ReportWarning -Section 'Applications' -Message $_.Exception.Message
        $null
    }
}

function Get-AppCredentialsData {
    <#
    .SYNOPSIS
        Lists client secrets and certificates on app registrations that are expired, expiring within
        the configured warning window (default 90 days), or have no expiry set - the usual cause of
        silent M365 integration outages.
    #>
    param(
        [ValidateRange(2, 3650)][int]$WarnDays = 90,
        [ValidateRange(1, 3649)][int]$CriticalDays = 30
    )
    if ($CriticalDays -ge $WarnDays) { $CriticalDays = [math]::Max(1, $WarnDays - 1) }
    $midDays = [int][math]::Floor(($CriticalDays + $WarnDays) / 2)

    Write-Section 'Collecting application credential expiry (secrets and certificates)'
    try {
        $apps = @(Get-MgApplication -All -Property Id, DisplayName, AppId, PasswordCredentials, KeyCredentials, CreatedDateTime -ErrorAction Stop)
        $now = Get-Date

        $totalCredentials = 0
        $rows = [System.Collections.Generic.List[object]]::new()

        foreach ($app in $apps) {
            $credentials = @()
            foreach ($c in @($app.PasswordCredentials)) {
                if ($c) {
                    $credentials += [PSCustomObject]@{
                        Type  = 'Client secret'
                        Name  = [string]$c.DisplayName
                        KeyId = [string]$c.KeyId
                        Start = $c.StartDateTime
                        End   = $c.EndDateTime
                    }
                }
            }
            foreach ($c in @($app.KeyCredentials)) {
                if ($c) {
                    $credentials += [PSCustomObject]@{
                        Type  = 'Certificate'
                        Name  = [string]$c.DisplayName
                        KeyId = [string]$c.KeyId
                        Start = $c.StartDateTime
                        End   = $c.EndDateTime
                    }
                }
            }

            foreach ($cred in $credentials) {
                $totalCredentials++

                $daysRemaining = $null
                if ($cred.End) { $daysRemaining = [int][math]::Floor(([datetime]$cred.End - $now).TotalDays) }

                if ($null -eq $daysRemaining) { $bucket = 'NoExpiry' }
                elseif ($daysRemaining -lt 0) { $bucket = 'Expired' }
                elseif ($daysRemaining -le $CriticalDays) { $bucket = 'Within30' }
                elseif ($daysRemaining -le $midDays) { $bucket = 'Within60' }
                elseif ($daysRemaining -le $WarnDays) { $bucket = 'Within90' }
                else { $bucket = 'Healthy' }

                if ($bucket -eq 'Healthy') { continue }

                $rows.Add([PSCustomObject]@{
                    AppName        = if ($app.DisplayName) { [string]$app.DisplayName } else { [string]$app.AppId }
                    AppId          = [string]$app.AppId
                    CredentialType = $cred.Type
                    CredentialName = if ($cred.Name) { $cred.Name } else { $cred.KeyId }
                    Expires        = if ($cred.End) { ([datetime]$cred.End).ToString('yyyy-MM-dd') } else { 'No expiry date' }
                    DaysRemaining  = $daysRemaining
                    Bucket         = $bucket
                })
            }
        }

        $detail = @($rows | Sort-Object -Property @{ Expression = { if ($null -eq $_.DaysRemaining) { [int]::MaxValue } else { $_.DaysRemaining } } }, AppName)

        $expired = @($rows | Where-Object { $_.Bucket -eq 'Expired' }).Count
        $within30 = @($rows | Where-Object { $_.Bucket -eq 'Within30' }).Count
        $within60 = @($rows | Where-Object { $_.Bucket -eq 'Within60' }).Count
        $within90 = @($rows | Where-Object { $_.Bucket -eq 'Within90' }).Count
        $noExpiry = @($rows | Where-Object { $_.Bucket -eq 'NoExpiry' }).Count

        Write-Step "$($apps.Count) app registration(s), $totalCredentials credential(s) - $expired expired, $within30 expiring within 30 days, $noExpiry with no expiry set."

        [PSCustomObject]@{
            TotalApps        = $apps.Count
            TotalCredentials = $totalCredentials
            Expired          = $expired
            Within30         = $within30
            Within60         = $within60
            Within90         = $within90
            NoExpiry         = $noExpiry
            Healthy          = $totalCredentials - $rows.Count
            ActionRequired   = $rows.Count
            WarnDays         = $WarnDays
            CriticalDays     = $CriticalDays
            MidDays          = $midDays
            Detail           = $detail
        }
    }
    catch {
        Add-ReportWarning -Section 'AppCredentials' -Message $_.Exception.Message
        $null
    }
}

function Get-ExchangeOnlineData {
    Write-Section 'Collecting Exchange Online configuration'
    try {
        Write-Step 'Fetching mailboxes...'
        $mailboxes = Get-EXOMailbox -ResultSize Unlimited -ErrorAction Stop
        $byType = $mailboxes | Group-Object -Property RecipientTypeDetails |
            Sort-Object Count -Descending |
            ForEach-Object { [PSCustomObject]@{ Type = $_.Name; Count = $_.Count } }

        Write-Step 'Fetching transport (mail flow) rules...'
        $transportRules = Get-TransportRule -ErrorAction SilentlyContinue

        Write-Step 'Fetching connectors...'
        $inboundConnectors = Get-InboundConnector -ErrorAction SilentlyContinue
        $outboundConnectors = Get-OutboundConnector -ErrorAction SilentlyContinue

        [PSCustomObject]@{
            TotalMailboxes    = $mailboxes.Count
            MailboxesByType   = $byType
            TransportRuleCount   = @($transportRules).Count
            TransportRules       = $transportRules | Select-Object Name, State, Priority
            InboundConnectorCount  = @($inboundConnectors).Count
            OutboundConnectorCount = @($outboundConnectors).Count
        }
    }
    catch {
        Add-ReportWarning -Section 'ExchangeOnline' -Message $_.Exception.Message
        $null
    }
}

function Test-ExternalAddress {
    <#
    .SYNOPSIS
        True when an SMTP-style address belongs to a domain outside the tenant's accepted domains.
        Returns false when no '@' is present (e.g. an unresolved directory object).
    #>
    param(
        [string]$Address,
        [string[]]$AcceptedDomains
    )

    if (-not $Address) { return $false }
    $clean = ([string]$Address).Trim()
    # Exchange sometimes renders recipients as "Display Name [SMTP:user@domain]" or "smtp:user@domain".
    if ($clean -match '(?i)SMTP:([^\]\s>]+)') { $clean = $Matches[1] }
    $at = $clean.LastIndexOf('@')
    if ($at -lt 0) { return $false }
    $domain = $clean.Substring($at + 1).Trim().ToLowerInvariant()
    if (-not $domain) { return $false }

    foreach ($accepted in $AcceptedDomains) {
        if ($accepted -and $accepted.Trim().ToLowerInvariant() -eq $domain) { return $false }
    }
    return $true
}

function Get-RedactedAddress {
    <#
    .SYNOPSIS
        Returns the address unchanged, or a stable hashed placeholder under -Redact.
    #>
    param([string]$Address, [switch]$Redact)

    if (-not $Redact -or -not $Address) { return $Address }
    return "addr-$(Get-RedactionHash -Value $Address -Length 6)@redacted.example"
}

function Get-MailboxForwardingData {
    <#
    .SYNOPSIS
        Audits mailbox-level forwarding and inbox rules for BEC-style indicators: forwarding to
        external domains, rules that delete or hide messages, and rules that redirect mail.
    .DESCRIPTION
        Mailbox forwarding comes from Get-EXOMailbox in one call. Inbox rules need one Get-InboxRule
        call per mailbox, so the scan is capped by -MaxInboxRuleScan and truncation is reported.
    #>
    param(
        [int]$MaxInboxRuleScan = 500,
        [switch]$Redact
    )

    Write-Section 'Collecting mailbox forwarding and inbox rule exposure'
    try {
        Write-Step 'Fetching mailbox forwarding configuration...'
        $mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -Properties DisplayName, PrimarySmtpAddress, UserPrincipalName, ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward, RecipientTypeDetails -ErrorAction Stop)

        $acceptedDomains = @()
        try {
            $acceptedDomains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object { [string]$_.DomainName })
        }
        catch {
            Add-ReportWarning -Section 'MailboxForwarding' -Message "Could not retrieve accepted domains - every forwarding target will be treated as external: $($_.Exception.Message)"
        }
        $haveAccepted = $acceptedDomains.Count -gt 0

        $forwardRows = [System.Collections.Generic.List[object]]::new()
        foreach ($mbx in $mailboxes) {
            $smtpForward = [string]$mbx.ForwardingSmtpAddress
            $internalForward = [string]$mbx.ForwardingAddress
            if (-not $smtpForward -and -not $internalForward) { continue }

            $mailboxAddress = if ($mbx.PrimarySmtpAddress) { [string]$mbx.PrimarySmtpAddress } else { [string]$mbx.UserPrincipalName }
            $mailboxDisplay = Get-RedactedAddress -Address $mailboxAddress -Redact:$Redact

            if ($smtpForward) {
                $target = $smtpForward -replace '^smtp:', ''
                $isExternal = if ($haveAccepted) { Test-ExternalAddress -Address $smtpForward -AcceptedDomains $acceptedDomains } else { $true }
                $forwardRows.Add([PSCustomObject]@{
                    Mailbox                    = $mailboxDisplay
                    ForwardingTarget           = Get-RedactedAddress -Address $target -Redact:$Redact
                    IsExternal                 = $isExternal
                    DeliverToMailboxAndForward = [bool]$mbx.DeliverToMailboxAndForward
                    Kind                       = 'ForwardingSmtpAddress'
                })
            }
            if ($internalForward) {
                $forwardRows.Add([PSCustomObject]@{
                    Mailbox                    = $mailboxDisplay
                    ForwardingTarget           = Get-RedactedAddress -Address $internalForward -Redact:$Redact
                    IsExternal                 = $false
                    DeliverToMailboxAndForward = [bool]$mbx.DeliverToMailboxAndForward
                    Kind                       = 'ForwardingAddress'
                })
            }
        }

        $externalForwards = @($forwardRows | Where-Object { $_.IsExternal })
        $internalForwards = @($forwardRows | Where-Object { -not $_.IsExternal })

        Write-Step 'Scanning inbox rules (one call per mailbox)...'
        $scanMailboxes = @($mailboxes | Sort-Object PrimarySmtpAddress | Select-Object -First $MaxInboxRuleScan)
        $truncated = $mailboxes.Count -gt $scanMailboxes.Count
        if ($truncated) {
            Add-ReportWarning -Section 'MailboxForwarding' -Message "Inbox rule scan capped at $MaxInboxRuleScan of $($mailboxes.Count) mailbox(es). Re-run with a higher -MaxInboxRuleScan to cover the rest."
        }

        $ruleRows = [System.Collections.Generic.List[object]]::new()
        foreach ($mbx in $scanMailboxes) {
            $identity = if ($mbx.PrimarySmtpAddress) { [string]$mbx.PrimarySmtpAddress } else { [string]$mbx.UserPrincipalName }
            if (-not $identity) { continue }

            try {
                $rules = @(Get-InboxRule -Mailbox $identity -ErrorAction Stop)
            }
            catch {
                # One unreadable mailbox must not abort the whole scan.
                Write-Verbose "Could not read inbox rules for ${identity}: $($_.Exception.Message)"
                continue
            }

            foreach ($rule in $rules) {
                if (-not $rule) { continue }

                $forwardTargets = @()
                foreach ($t in @($rule.ForwardTo) + @($rule.ForwardAsAttachmentTo) + @($rule.RedirectTo)) {
                    if ($t) { $forwardTargets += [string]$t }
                }

                $externalTargets = @($forwardTargets | Where-Object {
                        if ($haveAccepted) { Test-ExternalAddress -Address $_ -AcceptedDomains $acceptedDomains }
                        else { $_ -match '@' }
                    })

                $movesToHidden = ([string]$rule.MoveToFolder) -match '(?i)deleted items|archive|rss|conversation history|junk'
                $deletes = [bool]$rule.DeleteMessage

                # Internal-only forwarding without deletion/hiding is common and usually benign; still
                # worth surfacing when combined with the other BEC indicators.
                $isSuspicious = ($externalTargets.Count -gt 0) -or $deletes -or $movesToHidden
                if (-not $isSuspicious) { continue }

                $reasons = [System.Collections.Generic.List[string]]::new()
                if ($externalTargets.Count -gt 0) { $reasons.Add('Forwards/redirects to external address') }
                elseif ($forwardTargets.Count -gt 0) { $reasons.Add('Forwards/redirects internally') }
                if ($deletes) { $reasons.Add('Deletes messages') }
                if ($movesToHidden) { $reasons.Add("Moves to hidden folder ($($rule.MoveToFolder))") }

                $displayTargets = @($forwardTargets | ForEach-Object { Get-RedactedAddress -Address $_ -Redact:$Redact })

                $ruleRows.Add([PSCustomObject]@{
                    Mailbox        = Get-RedactedAddress -Address $identity -Redact:$Redact
                    RuleName       = [string]$rule.Name
                    Enabled        = [bool]$rule.Enabled
                    ForwardTargets = ($displayTargets -join ', ')
                    DeleteMessage  = $deletes
                    MoveToFolder   = if ($rule.MoveToFolder) { [string]$rule.MoveToFolder } else { '' }
                    Reason         = ($reasons -join '; ')
                })
            }
        }

        Write-Step "$($externalForwards.Count) external forward(s), $($internalForwards.Count) internal forward(s), $($ruleRows.Count) suspicious inbox rule(s) across $($scanMailboxes.Count) mailbox(es)."

        [PSCustomObject]@{
            MailboxCount              = $mailboxes.Count
            ExternalForwardingCount   = $externalForwards.Count
            InternalForwardingCount   = $internalForwards.Count
            ExternalForwards          = $externalForwards
            InternalForwards          = $internalForwards
            InboxRuleMailboxesScanned = $scanMailboxes.Count
            InboxRuleScanTruncated    = $truncated
            InboxRuleSuspiciousCount  = $ruleRows.Count
            InboxRuleDetail           = @($ruleRows | Sort-Object Mailbox, RuleName)
        }
    }
    catch {
        Add-ReportWarning -Section 'MailboxForwarding' -Message $_.Exception.Message
        $null
    }
}

function Get-SharePointData {
    <#
    .SYNOPSIS
        Collects SharePoint Online / OneDrive tenant sharing settings and per-site overrides, plus
        anonymous-link expiration, external-user expiration, unmanaged sync restrictions, unmanaged
        device access policy and site owner coverage.
    #>
    param([switch]$Redact)

    Write-Section 'Collecting SharePoint Online / OneDrive configuration'
    try {
        Write-Step 'Fetching tenant sharing settings...'
        $tenant = Get-PnPTenant -ErrorAction Stop

        Write-Step 'Fetching site collections (this can take a while)...'
        $sites = @(Get-PnPTenantSite -Detailed -ErrorAction Stop | Where-Object { $null -ne $_ })
        $totalStorageGb = [math]::Round((($sites | Measure-Object -Property StorageUsageCurrent -Sum).Sum) / 1024, 1)
        $oneDriveSharing = [string](Get-FirstObjectProperty -InputObject $tenant -Names @('OneDriveSharingCapability', 'ODBSharingCapability') -Default $tenant.SharingCapability)

        # Per-site external sharing audit: flag sites whose SharingCapability overrides the tenant default,
        # most-permissive first, since those are the ones worth reviewing individually.
        $sharingRank = @{ 'Disabled' = 0; 'ExistingExternalUserSharingOnly' = 1; 'ExternalUserSharingOnly' = 2; 'ExternalUserAndGuestSharing' = 3 }
        $siteOverrides = @($sites |
            Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'SharingCapability' -Default '') -ne $tenant.SharingCapability } |
            ForEach-Object {
                $rank = if ($sharingRank.ContainsKey([string]$_.SharingCapability)) { $sharingRank[[string]$_.SharingCapability] } else { -1 }
                $owner = [string](Get-ObjectProperty -InputObject $_ -Name 'Owner' -Default '')
                [PSCustomObject]@{
                    Url               = [string](Get-ObjectProperty -InputObject $_ -Name 'Url' -Default '')
                    Title             = [string](Get-ObjectProperty -InputObject $_ -Name 'Title' -Default '')
                    Owner             = if ($Redact -and $owner) { Get-RedactedAddress -Address $owner -Redact } else { $owner }
                    SharingCapability = [string](Get-ObjectProperty -InputObject $_ -Name 'SharingCapability' -Default '')
                    StorageUsedGb     = [math]::Round(([double](Get-ObjectProperty -InputObject $_ -Name 'StorageUsageCurrent' -Default 0)) / 1024, 2)
                    RankValue         = $rank
                }
            } |
            Sort-Object -Property RankValue -Descending |
            Select-Object -First 25)

        $anonymousSites = @($sites | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'SharingCapability' -Default '') -eq 'ExternalUserAndGuestSharing' })

        # Site owner coverage (primary site collection admin). Only report ownerless information when the
        # site list actually contains Owner data - older PnP outputs without -Detailed would otherwise make
        # every site look ownerless.
        $siteOwnerDataAvailable = @($sites | Where-Object { $null -ne (Get-ObjectProperty -InputObject $_ -Name 'Owner' -Default $null) }).Count -gt 0
        $ownerlessSiteList = @()
        if ($siteOwnerDataAvailable) {
            $ownerlessSiteList = @($sites | Where-Object { -not [string](Get-ObjectProperty -InputObject $_ -Name 'Owner' -Default '') } | ForEach-Object {
                [PSCustomObject]@{
                    Url               = [string](Get-ObjectProperty -InputObject $_ -Name 'Url' -Default '')
                    Title             = [string](Get-ObjectProperty -InputObject $_ -Name 'Title' -Default '')
                    SharingCapability = [string](Get-ObjectProperty -InputObject $_ -Name 'SharingCapability' -Default '')
                    StorageUsedGb     = [math]::Round(([double](Get-ObjectProperty -InputObject $_ -Name 'StorageUsageCurrent' -Default 0)) / 1024, 2)
                }
            } | Sort-Object StorageUsedGb -Descending | Select-Object -First 25)
        }

        $sharingCapability = [string]$tenant.SharingCapability
        $anonymousSharingEnabled = ($sharingCapability -eq 'ExternalUserAndGuestSharing' -or $oneDriveSharing -eq 'ExternalUserAndGuestSharing')

        [PSCustomObject]@{
            SiteCount             = $sites.Count
            TotalStorageUsedGb    = $totalStorageGb
            SharingCapability     = $tenant.SharingCapability
            OneDriveSharingCapability = $oneDriveSharing
            DefaultLinkPermission = $tenant.DefaultLinkPermission
            LegacyAuthProtocolsEnabled = -not [bool]$tenant.LegacyAuthProtocolsEnabled
            SiteOverrideCount     = @($siteOverrides).Count
            SiteOverrides         = $siteOverrides

            AnonymousSharingEnabled = $anonymousSharingEnabled
            AnonymousSiteCount      = $anonymousSites.Count
            AnyoneLinkMaxExpirationDays = Get-FirstObjectProperty -InputObject $tenant -Names @('CoreAnyoneSharingLinkMaxExpirationInDays', 'RequireAnonymousLinksExpireInDays', 'OneDriveAnyoneSharingLinkMaxExpirationInDays') -Default $null
            OrganizationLinkMaxExpirationDays = Get-FirstObjectProperty -InputObject $tenant -Names @('CoreOrganizationSharingLinkMaxExpirationInDays', 'OneDriveOrganizationSharingLinkMaxExpirationInDays') -Default $null
            ExternalUserExpirationRequired = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $tenant -Name 'ExternalUserExpirationRequired' -Default $null)
            ExternalUserExpireInDays = Get-FirstObjectProperty -InputObject $tenant -Names @('ExternalUserExpireInDays', 'ExternalUserExpirationInDays') -Default $null
            DefaultSharingLinkType = [string](Get-ObjectProperty -InputObject $tenant -Name 'DefaultSharingLinkType' -Default '')
            SharingDomainRestrictionMode = [string](Get-ObjectProperty -InputObject $tenant -Name 'SharingDomainRestrictionMode' -Default '')
            SharingAllowedDomainList = [string](Get-ObjectProperty -InputObject $tenant -Name 'SharingAllowedDomainList' -Default '')
            SharingBlockedDomainList = [string](Get-ObjectProperty -InputObject $tenant -Name 'SharingBlockedDomainList' -Default '')

            UnmanagedSyncRestricted = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $tenant -Name 'IsUnmanagedSyncClientForTenantRestricted' -Default $null)
            BlockMacSync = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $tenant -Name 'BlockMacSync' -Default $null)
            SyncAllowedDomainList = [string](Get-ObjectProperty -InputObject $tenant -Name 'AllowedDomainListForSyncClient' -Default '')
            SyncExcludedFileExtensions = [string](Get-ObjectProperty -InputObject $tenant -Name 'ExcludedFileExtensionsForSyncClient' -Default '')
            ConditionalAccessPolicy = [string](Get-ObjectProperty -InputObject $tenant -Name 'ConditionalAccessPolicy' -Default '')
            BlockAccessOnUnmanagedDevices = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $tenant -Name 'BlockAccessOnUnmanagedDevices' -Default $null)
            AllowLimitedAccessOnUnmanagedDevices = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $tenant -Name 'AllowLimitedAccessOnUnmanagedDevices' -Default $null)
            BlockDownloadOnUnmanagedDevices = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $tenant -Name 'BlockDownloadOfAllFilesOnUnmanagedDevices' -Default $null)

            SiteOwnerDataAvailable = $siteOwnerDataAvailable
            OwnerlessSiteCount     = if ($siteOwnerDataAvailable) { @($sites | Where-Object { -not [string](Get-ObjectProperty -InputObject $_ -Name 'Owner' -Default '') }).Count } else { $null }
            OwnerlessSites         = $ownerlessSiteList
        }
    }
    catch {
        Add-ReportWarning -Section 'SharePoint' -Message $_.Exception.Message
        $null
    }
}

function Get-SecureScoreData {
    Write-Section 'Collecting Secure Score (all categories)'
    try {
        $score = Get-MgSecuritySecureScore -Top 1 -ErrorAction Stop | Select-Object -First 1
        if (-not $score) {
            Add-ReportWarning -Section 'SecureScore' -Message 'No secure score data returned by Graph.'
            return $null
        }

        Write-Step 'Fetching control profile definitions for accurate max-score join...'
        $profiles = Get-MgSecuritySecureScoreControlProfile -All -ErrorAction SilentlyContinue
        $profileByName = @{}
        foreach ($p in $profiles) {
            if ($p.Id) { $profileByName[$p.Id] = $p }
        }

        $overallPct = if ($score.MaxScore -gt 0) { [math]::Round(($score.CurrentScore / $score.MaxScore) * 100, 1) } else { 0 }

        function Get-CategoryBreakdown {
            param([string]$Category, $ControlScores, $ProfileByName)

            $controls = $ControlScores | Where-Object { $_.ControlCategory -eq $Category }
            $detail = $controls | ForEach-Object {
                $ctrl = $_
                $maxScore = $null
                if ($ProfileByName.ContainsKey($ctrl.ControlName)) {
                    $maxScore = $ProfileByName[$ctrl.ControlName].MaxScore
                }
                $gap = if ($maxScore) { [math]::Round($maxScore - $ctrl.Score, 2) } else { $null }
                [PSCustomObject]@{
                    Category    = $Category
                    ControlName = $ctrl.ControlName
                    Description = $ctrl.Description
                    Score       = [math]::Round($ctrl.Score, 2)
                    MaxScore    = $maxScore
                    Gap         = $gap
                    Implemented = if ($maxScore) { $ctrl.Score -ge $maxScore } else { $null }
                }
            }
            $achieved = ($detail | Measure-Object -Property Score -Sum).Sum
            $maxKnown = ($detail | Where-Object { $_.MaxScore } | Measure-Object -Property MaxScore -Sum).Sum
            $pct = if ($maxKnown -gt 0) { [math]::Round(($achieved / $maxKnown) * 100, 1) } else { $null }
            $topOpportunities = $detail | Where-Object { $_.MaxScore -and -not $_.Implemented } | Sort-Object -Property Gap -Descending | Select-Object -First 10

            [PSCustomObject]@{
                Percent          = $pct
                ControlCount     = @($detail).Count
                TopOpportunities = @($topOpportunities)
                AllControls      = @($detail | Sort-Object ControlName)
            }
        }

        # Generalise beyond Identity/Device: build a breakdown for every ControlCategory Graph returns.
        $categoryNames = @($score.ControlScores | Where-Object { $_.ControlCategory } | Select-Object -ExpandProperty ControlCategory -Unique | Sort-Object)
        $categories = @(foreach ($catName in $categoryNames) {
            $breakdown = Get-CategoryBreakdown -Category $catName -ControlScores $score.ControlScores -ProfileByName $profileByName
            [PSCustomObject]@{
                Name             = $catName
                Percent          = $breakdown.Percent
                ControlCount     = $breakdown.ControlCount
                TopOpportunities = $breakdown.TopOpportunities
                AllControls      = $breakdown.AllControls
            }
        })

        $identity = $categories | Where-Object { $_.Name -eq 'Identity' } | Select-Object -First 1
        $device   = $categories | Where-Object { $_.Name -eq 'Device' } | Select-Object -First 1

        $overallOpportunities = @(foreach ($cat in $categories) {
            foreach ($opp in @($cat.TopOpportunities)) {
                [PSCustomObject]@{
                    Category    = $cat.Name
                    ControlName = $opp.ControlName
                    Description = $opp.Description
                    Score       = $opp.Score
                    MaxScore    = $opp.MaxScore
                    Gap         = $opp.Gap
                }
            }
        })
        $overallOpportunities = @($overallOpportunities | Sort-Object -Property Gap -Descending | Select-Object -First 20)

        [PSCustomObject]@{
            OverallCurrentScore   = [math]::Round($score.CurrentScore, 1)
            OverallMaxScore       = [math]::Round($score.MaxScore, 1)
            OverallPercent        = $overallPct
            Categories            = $categories
            OverallTopOpportunities = $overallOpportunities
            IdentityPercent       = if ($identity) { $identity.Percent } else { $null }
            IdentityControlCount  = if ($identity) { $identity.ControlCount } else { 0 }
            TopOpportunities      = if ($identity) { $identity.TopOpportunities } else { @() }
            AllIdentityControls   = if ($identity) { $identity.AllControls } else { @() }
            DevicePercent         = if ($device) { $device.Percent } else { $null }
            DeviceControlCount    = if ($device) { $device.ControlCount } else { 0 }
            DeviceTopOpportunities = if ($device) { $device.TopOpportunities } else { @() }
            AllDeviceControls     = if ($device) { $device.AllControls } else { @() }
            CreatedDateTime       = $score.CreatedDateTime
        }
    }
    catch {
        Add-ReportWarning -Section 'SecureScore' -Message $_.Exception.Message
        $null
    }
}

function Get-UserSettingsData {
    Write-Section 'Collecting User settings (Entra admin center: Users > User settings)'
    try {
        $authPolicy = Get-MgPolicyAuthorizationPolicy -ErrorAction Stop | Select-Object -First 1
        $perms = $authPolicy.DefaultUserRolePermissions

        $groupCreationRestricted = $null
        try {
            $groupSetting = Get-MgGroupSetting -All -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -eq 'Group.Unified' } | Select-Object -First 1
            if ($groupSetting) {
                $enableGroupCreationVal = ($groupSetting.Values | Where-Object { $_.Name -eq 'EnableGroupCreation' }).Value
                $groupCreationRestricted = if ($null -ne $enableGroupCreationVal) { $enableGroupCreationVal -eq 'False' } else { $null }
            }
        }
        catch { }

        [PSCustomObject]@{
            UsersCanRegisterApps          = [bool]$perms.AllowedToCreateApps
            UsersCanCreateSecurityGroups  = [bool]$perms.AllowedToCreateSecurityGroups
            UsersCanCreateM365Groups      = if ($null -ne $groupCreationRestricted) { -not $groupCreationRestricted } else { $null }
            UsersCanCreateTenants         = [bool]$perms.AllowedToCreateTenants
            UsersCanReadOtherUsers        = [bool]$perms.AllowedToReadOtherUsers
            AdminsCanUseSspr              = [bool]$authPolicy.AllowedToUseSspr
            GuestInviteSetting            = $authPolicy.AllowInvitesFrom
            EmailVerifiedUsersCanJoin     = [bool]$authPolicy.AllowEmailVerifiedUsersToJoinOrganization
            LegacyMsolPowerShellBlocked   = [bool]$authPolicy.BlockMsolPowerShell
        }
    }
    catch {
        Add-ReportWarning -Section 'UserSettings' -Message $_.Exception.Message
        $null
    }
}

function Get-RiskyUsersData {
    <#
    .SYNOPSIS
        Collects Identity Protection risky users and recent risky sign-ins.
    .DESCRIPTION
        Risky users come from identityProtection/riskyUsers (Entra ID P2 feature; without P2 or
        permissions the call is warned and the section is skipped). Risky sign-ins come from the
        sign-in audit log filtered to riskLevelDuringSignIn ne 'none' and capped at 200 rows.
    #>
    param([switch]$Redact)

    Write-Section 'Collecting Identity Protection risky users / risky sign-ins'
    try {
        $usersRes = Invoke-SafeCollection -Section 'RiskyUsers' -Label 'GET identityProtection/riskyUsers' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers'
        }
        $riskyUsers = if ($usersRes.Ok) { @($usersRes.Data | Where-Object { $null -ne $_ }) } else { @() }

        $allDetail = @($riskyUsers | ForEach-Object {
            $upn = [string](Get-ObjectProperty -InputObject $_ -Name 'userPrincipalName' -Default '')
            $display = [string](Get-ObjectProperty -InputObject $_ -Name 'userDisplayName' -Default '')
            $id = [string](Get-ObjectProperty -InputObject $_ -Name 'id' -Default '')
            [PSCustomObject]@{
                Id                = if ($Redact) { "user-$(Get-RedactionHash -Value $id -Length 6)" } else { $id }
                DisplayName       = if ($Redact) { "User-$(Get-RedactionHash -Value $display -Length 6)" } elseif ($display) { $display } else { '(unknown)' }
                UserPrincipalName = if ($Redact) { Get-RedactedAddress -Address $upn -Redact } else { $upn }
                RiskLevel         = [string](Get-ObjectProperty -InputObject $_ -Name 'riskLevel' -Default 'unknown')
                RiskState         = [string](Get-ObjectProperty -InputObject $_ -Name 'riskState' -Default 'unknown')
                RiskDetail        = [string](Get-ObjectProperty -InputObject $_ -Name 'riskDetail' -Default '')
                LastUpdated       = [string](Get-ObjectProperty -InputObject $_ -Name 'riskLastUpdatedDateTime' -Default '')
            }
        })

        $openStates = @('atRisk', 'confirmedCompromised')
        $openDetail = @($allDetail | Where-Object { $_.RiskState -in $openStates } | Sort-Object -Property @{ Expression = {
            switch ($_.RiskLevel) { 'high' { 0 } 'medium' { 1 } 'low' { 2 } default { 3 } }
        } }, DisplayName)
        $atRisk = @($openDetail | Where-Object { $_.RiskState -eq 'atRisk' }).Count
        $confirmed = @($openDetail | Where-Object { $_.RiskState -eq 'confirmedCompromised' }).Count
        $highRisk = @($openDetail | Where-Object { $_.RiskLevel -eq 'high' }).Count
        $remediated = @($allDetail | Where-Object { $_.RiskState -notin $openStates }).Count

        # Risky sign-ins. Use encoded spaces/quotes so Invoke-MgGraphRequest receives a valid URI.
        $signInsAvailable = $false
        $signInDetail = @()
        $signInsRes = Invoke-SafeCollection -Section 'RiskyUsers' -Label 'GET auditLogs/signIns (risky)' -Script {
            Get-GraphPagedCollection -Uri "https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter=riskLevelDuringSignIn%20ne%20%27none%27&`$top=200" -MaxItems 200
        }
        if ($signInsRes.Ok) {
            $signInsAvailable = $true
            $signInDetail = @($signInsRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                $upn = [string](Get-ObjectProperty -InputObject $_ -Name 'userPrincipalName' -Default '')
                $ip = [string](Get-ObjectProperty -InputObject $_ -Name 'ipAddress' -Default '')
                $location = Get-ObjectProperty -InputObject $_ -Name 'location' -Default $null
                $city = [string](Get-ObjectProperty -InputObject $location -Name 'city' -Default '')
                $country = [string](Get-ObjectProperty -InputObject $location -Name 'countryOrRegion' -Default '')
                $locationText = if ($Redact) { if ($country) { $country } else { 'redacted' } } else { (@($city, $country) | Where-Object { $_ }) -join ', ' }
                $status = Get-ObjectProperty -InputObject $_ -Name 'status' -Default $null
                $errorCode = Get-ObjectProperty -InputObject $status -Name 'errorCode' -Default $null
                [PSCustomObject]@{
                    CreatedDateTime       = [string](Get-ObjectProperty -InputObject $_ -Name 'createdDateTime' -Default '')
                    UserPrincipalName     = if ($Redact) { Get-RedactedAddress -Address $upn -Redact } else { $upn }
                    AppDisplayName        = [string](Get-ObjectProperty -InputObject $_ -Name 'appDisplayName' -Default '')
                    IpAddress             = if ($Redact -and $ip) { "ip-$(Get-RedactionHash -Value $ip -Length 6)" } else { $ip }
                    Location              = $locationText
                    RiskLevelDuringSignIn = [string](Get-FirstObjectProperty -InputObject $_ -Names @('riskLevelDuringSignIn', 'riskLevelAggregated') -Default 'unknown')
                    RiskState             = [string](Get-ObjectProperty -InputObject $_ -Name 'riskState' -Default '')
                    Status                = if ($null -ne $errorCode -and [string]$errorCode -ne '0') { "Error $errorCode" } else { 'Success' }
                }
            })
        }

        [PSCustomObject]@{
            Total                  = @($allDetail).Count
            OpenCount              = $atRisk + $confirmed
            AtRisk                 = $atRisk
            ConfirmedCompromised   = $confirmed
            HighRisk               = $highRisk
            RemediatedCount        = $remediated
            Users                  = $openDetail
            RiskySignInsAvailable  = $signInsAvailable
            RiskySignInsCount      = @($signInDetail).Count
            RiskySignIns           = $signInDetail
        }
    }
    catch {
        Add-ReportWarning -Section 'RiskyUsers' -Message $_.Exception.Message
        $null
    }
}

function Get-AuthMethodsData {
    <#
    .SYNOPSIS
        Collects authentication method policy state, MFA/passwordless/SSPR registration uptake and
        Entra password protection settings.
    .DESCRIPTION
        Authentication method configurations come from the authentication methods policy; per-user
        registration/SSPR capability comes from the authentication methods user registration report.
        Password protection settings live in the Password Rule Settings directory setting (v1.0
        /settings, falling back to beta /settings). Tenant-level SSPR scope is not exposed by a
        supported Graph API, so per-user SSPR registration/capability is reported instead.
    #>
    Write-Section 'Collecting authentication methods, passwordless/SSPR and password protection'

    try {
        $policyRes = Invoke-SafeCollection -Section 'AuthMethods' -Label 'GET authenticationMethodsPolicy configurations' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations'
        }
        $methods = @()
        if ($policyRes.Ok) {
            $methods = @($policyRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                $id = [string](Get-ObjectProperty -InputObject $_ -Name 'id' -Default '')
                $state = [string](Get-ObjectProperty -InputObject $_ -Name 'state' -Default 'unknown')
                $include = @(Get-ObjectProperty -InputObject $_ -Name 'includeTargets' -Default @())
                $exclude = @(Get-ObjectProperty -InputObject $_ -Name 'excludeTargets' -Default @())
                $includesAll = @($include | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'id' -Default '') -eq 'all_users' }).Count -gt 0
                $targetSummary = if ($includesAll) { 'All users' } elseif ($include.Count -gt 0) { "$($include.Count) target(s)" } else { 'None' }
                [PSCustomObject]@{
                    Method             = Get-AuthMethodDisplayName -Method $id
                    Id                 = $id
                    State              = $state
                    Enabled            = ($state -eq 'enabled')
                    IncludeTargetCount = $include.Count
                    ExcludeTargetCount = $exclude.Count
                    TargetSummary      = $targetSummary
                }
            } | Sort-Object Method)
        }
        $enabledMethods = @($methods | Where-Object { $_.Enabled }).Count

        $regRes = Invoke-SafeCollection -Section 'AuthMethods' -Label 'GET reports/authenticationMethods/userRegistrationDetails' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails'
        }
        $registration = [PSCustomObject]@{
            RegistrationAvailable       = $regRes.Ok
            TotalUsers                  = 0
            MfaRegistered               = 0
            MfaCapable                  = 0
            MfaRegisteredPercent        = $null
            PasswordlessCapable         = 0
            PasswordlessCapablePercent  = $null
            SsprRegistered              = 0
            SsprEnabled                 = 0
            SsprCapable                 = 0
            SsprRegisteredPercent       = $null
            AdminsWithoutMfa            = 0
            MethodUsage                 = @()
        }
        if ($regRes.Ok) {
            $reg = @($regRes.Data | Where-Object { $null -ne $_ })
            $total = $reg.Count
            $mfaRegistered = @($reg | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'isMfaRegistered' -Default $false) -eq $true }).Count
            $mfaCapable = @($reg | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'isMfaCapable' -Default $false) -eq $true }).Count
            $passwordless = @($reg | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'isPasswordlessCapable' -Default $false) -eq $true }).Count
            $ssprRegistered = @($reg | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'isSsprRegistered' -Default $false) -eq $true }).Count
            $ssprEnabled = @($reg | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'isSsprEnabled' -Default $false) -eq $true }).Count
            $ssprCapable = @($reg | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'isSsprCapable' -Default $false) -eq $true }).Count
            $adminsNoMfa = @($reg | Where-Object {
                (Get-ObjectProperty -InputObject $_ -Name 'isAdmin' -Default $false) -eq $true -and
                (Get-ObjectProperty -InputObject $_ -Name 'isMfaRegistered' -Default $false) -ne $true
            }).Count

            $usage = @{}
            foreach ($row in $reg) {
                foreach ($m in @(Get-ObjectProperty -InputObject $row -Name 'methodsRegistered' -Default @())) {
                    if (-not $m) { continue }
                    $key = [string]$m
                    if (-not $usage.ContainsKey($key)) { $usage[$key] = 0 }
                    $usage[$key] = [int]$usage[$key] + 1
                }
            }
            $usageDetail = @($usage.GetEnumerator() | ForEach-Object {
                [PSCustomObject]@{ Method = Get-AuthMethodDisplayName -Method $_.Key; RawMethod = $_.Key; UserCount = $_.Value }
            } | Sort-Object UserCount -Descending)

            $registration = [PSCustomObject]@{
                RegistrationAvailable       = $true
                TotalUsers                  = $total
                MfaRegistered               = $mfaRegistered
                MfaCapable                  = $mfaCapable
                MfaRegisteredPercent        = if ($total -gt 0) { [math]::Round(($mfaRegistered / $total) * 100, 1) } else { $null }
                PasswordlessCapable         = $passwordless
                PasswordlessCapablePercent  = if ($total -gt 0) { [math]::Round(($passwordless / $total) * 100, 1) } else { $null }
                SsprRegistered              = $ssprRegistered
                SsprEnabled                 = $ssprEnabled
                SsprCapable                 = $ssprCapable
                SsprRegisteredPercent       = if ($total -gt 0) { [math]::Round(($ssprRegistered / $total) * 100, 1) } else { $null }
                AdminsWithoutMfa            = $adminsNoMfa
                MethodUsage                 = $usageDetail
            }
        }

        # Password protection settings (Password Rule Settings directory setting).
        $passwordRuleSetting = $null
        $passwordSettingsRes = Invoke-SafeCollection -Section 'AuthMethods' -Label 'GET /settings (Password Rule Settings)' -Script {
            $settings = @(Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/settings' | Where-Object { $null -ne $_ })
            $match = @($settings | Where-Object {
                [string](Get-ObjectProperty -InputObject $_ -Name 'templateId' -Default '') -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' -or
                [string](Get-ObjectProperty -InputObject $_ -Name 'DisplayName' -Default '') -eq 'Password Rule Settings'
            }) | Select-Object -First 1
            if (-not $match) {
                $betaSettings = @(Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/beta/settings' | Where-Object { $null -ne $_ })
                $match = @($betaSettings | Where-Object {
                    [string](Get-ObjectProperty -InputObject $_ -Name 'templateId' -Default '') -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' -or
                    [string](Get-ObjectProperty -InputObject $_ -Name 'DisplayName' -Default '') -eq 'Password Rule Settings'
                }) | Select-Object -First 1
            }
            return $match
        }
        if ($passwordSettingsRes.Ok -and $passwordSettingsRes.Data) { $passwordRuleSetting = $passwordSettingsRes.Data }

        $passwordProtectionAvailable = $null -ne $passwordRuleSetting
        $bannedCheckEnabled = $null
        $lockoutThreshold = $null
        $lockoutDuration = $null
        $customBannedCount = $null
        $onPremCheckEnabled = $null
        $onPremCheckMode = $null
        if ($passwordProtectionAvailable) {
            $map = Get-DirectorySettingValueMap -Setting $passwordRuleSetting
            $bannedCheckEnabled = ConvertTo-ReportBoolean -Value $map['EnableBannedPasswordCheck']
            $onPremCheckEnabled = ConvertTo-ReportBoolean -Value $map['EnableBannedPasswordCheckOnPremises']
            $onPremCheckMode = $map['BannedPasswordCheckOnPremisesMode']
            if ($null -ne $map['LockoutThreshold'] -and [string]$map['LockoutThreshold'] -match '^\d+$') { $lockoutThreshold = [int]$map['LockoutThreshold'] }
            if ($null -ne $map['LockoutDurationInSeconds'] -and [string]$map['LockoutDurationInSeconds'] -match '^\d+$') { $lockoutDuration = [int]$map['LockoutDurationInSeconds'] }
            $customList = [string]$map['BannedPasswordList']
            if ($customList) {
                $customBannedCount = @($customList -split "[`r`n,]+" | Where-Object { $_.Trim() }).Count
            }
            else {
                $customBannedCount = 0
            }
        }

        [PSCustomObject]@{
            PolicyAvailable                = $policyRes.Ok
            Methods                        = $methods
            EnabledMethodCount             = $enabledMethods

            RegistrationAvailable          = $registration.RegistrationAvailable
            TotalUsers                     = $registration.TotalUsers
            MfaRegistered                  = $registration.MfaRegistered
            MfaCapable                     = $registration.MfaCapable
            MfaRegisteredPercent           = $registration.MfaRegisteredPercent
            PasswordlessCapable            = $registration.PasswordlessCapable
            PasswordlessCapablePercent     = $registration.PasswordlessCapablePercent
            SsprRegistered                 = $registration.SsprRegistered
            SsprEnabled                    = $registration.SsprEnabled
            SsprCapable                    = $registration.SsprCapable
            SsprRegisteredPercent          = $registration.SsprRegisteredPercent
            AdminsWithoutMfa               = $registration.AdminsWithoutMfa
            MethodUsage                    = $registration.MethodUsage
            SsprScopeNote                  = 'Tenant-level SSPR scope (all/selected/none) is not exposed by a supported Microsoft Graph API; per-user SSPR registration and capability from the authentication methods registration report are shown instead.'

            PasswordProtectionAvailable    = $passwordProtectionAvailable
            BannedPasswordCheckEnabled     = $bannedCheckEnabled
            LockoutThreshold               = $lockoutThreshold
            LockoutDurationSeconds         = $lockoutDuration
            CustomBannedPasswordCount      = $customBannedCount
            OnPremBannedPasswordCheckEnabled = $onPremCheckEnabled
            OnPremBannedPasswordCheckMode  = $onPremCheckMode
        }
    }
    catch {
        Add-ReportWarning -Section 'AuthMethods' -Message $_.Exception.Message
        $null
    }
}

function Get-ExchangeSecurityData {
    <#
    .SYNOPSIS
        Collects the Exchange Online security baseline: unified audit logging, anti-phish/anti-spam/
        malware filter policies, Safe Links, Safe Attachments, DKIM signing configuration, sharing
        policies and outbound spam/auto-forwarding settings.
    .DESCRIPTION
        Each Exchange cmdlet is collected independently, so a missing cmdlet or permission only
        skips that sub-area instead of failing the whole section.
    #>
    Write-Section 'Collecting Exchange Online security baseline'

    try {
        $auditRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-AdminAuditLogConfig' -Script {
            Get-AdminAuditLogConfig -ErrorAction Stop | Select-Object -First 1
        }
        $audit = if ($auditRes.Ok) { $auditRes.Data } else { $null }
        $auditAgeDays = $null
        if ($audit) {
            $age = Get-ObjectProperty -InputObject $audit -Name 'AdminAuditLogAgeLimit' -Default $null
            if ($age -is [timespan]) { $auditAgeDays = [math]::Round($age.TotalDays, 0) }
            elseif ($null -ne $age) { $auditAgeDays = $age }
        }

        $antiPhishRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-AntiPhishPolicy' -Script { Get-AntiPhishPolicy -ErrorAction Stop }
        $antiPhish = if ($antiPhishRes.Ok) { @($antiPhishRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Name                                = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                Enabled                             = [bool](Get-FirstObjectProperty -InputObject $_ -Names @('Enabled', 'IsEnabled') -Default $false)
                PhishThresholdLevel                 = Get-ObjectProperty -InputObject $_ -Name 'PhishThresholdLevel' -Default $null
                MailboxIntelligenceProtectionAction = [string](Get-ObjectProperty -InputObject $_ -Name 'MailboxIntelligenceProtectionAction' -Default '')
                TargetedUserProtectionAction        = [string](Get-ObjectProperty -InputObject $_ -Name 'TargetedUserProtectionAction' -Default '')
                TargetedDomainProtectionAction      = [string](Get-ObjectProperty -InputObject $_ -Name 'TargetedDomainProtectionAction' -Default '')
            }
        }) } else { @() }

        $antiSpamRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-HostedContentFilterPolicy' -Script { Get-HostedContentFilterPolicy -ErrorAction Stop }
        $antiSpam = if ($antiSpamRes.Ok) { @($antiSpamRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Name                      = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                IsDefault                 = [bool](Get-ObjectProperty -InputObject $_ -Name 'IsDefault' -Default $false)
                SpamAction                = [string](Get-ObjectProperty -InputObject $_ -Name 'SpamAction' -Default '')
                HighConfidenceSpamAction  = [string](Get-ObjectProperty -InputObject $_ -Name 'HighConfidenceSpamAction' -Default '')
                PhishSpamAction           = [string](Get-ObjectProperty -InputObject $_ -Name 'PhishSpamAction' -Default '')
                BulkSpamAction            = [string](Get-ObjectProperty -InputObject $_ -Name 'BulkSpamAction' -Default '')
            }
        }) } else { @() }

        $malwareRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-MalwareFilterPolicy' -Script { Get-MalwareFilterPolicy -ErrorAction Stop }
        $malware = if ($malwareRes.Ok) { @($malwareRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Name             = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                IsDefault        = [bool](Get-ObjectProperty -InputObject $_ -Name 'IsDefault' -Default $false)
                EnableFileFilter = [bool](Get-ObjectProperty -InputObject $_ -Name 'EnableFileFilter' -Default $false)
                FileTypeAction   = [string](Get-ObjectProperty -InputObject $_ -Name 'FileTypeAction' -Default '')
                Action           = [string](Get-ObjectProperty -InputObject $_ -Name 'Action' -Default '')
            }
        }) } else { @() }

        $safeLinksRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-SafeLinksPolicy' -Script { Get-SafeLinksPolicy -ErrorAction Stop }
        $safeLinks = if ($safeLinksRes.Ok) { @($safeLinksRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Name                     = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                Enabled                  = [bool](Get-FirstObjectProperty -InputObject $_ -Names @('IsEnabled', 'Enabled') -Default $false)
                Email                    = [bool](Get-FirstObjectProperty -InputObject $_ -Names @('EnableSafeLinksForEmail', 'EnableForInternalSenders') -Default $false)
                Teams                    = [bool](Get-ObjectProperty -InputObject $_ -Name 'EnableSafeLinksForTeams' -Default $false)
                Office                   = [bool](Get-ObjectProperty -InputObject $_ -Name 'EnableSafeLinksForOffice' -Default $false)
                AllowClickThrough        = [bool](Get-ObjectProperty -InputObject $_ -Name 'AllowClickThrough' -Default $false)
                TrackClicks              = [bool](Get-ObjectProperty -InputObject $_ -Name 'TrackClicks' -Default $false)
                EnableForInternalSenders = [bool](Get-ObjectProperty -InputObject $_ -Name 'EnableForInternalSenders' -Default $false)
            }
        }) } else { @() }

        $safeAttachRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-SafeAttachmentPolicy' -Script { Get-SafeAttachmentPolicy -ErrorAction Stop }
        $safeAttachments = if ($safeAttachRes.Ok) { @($safeAttachRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Name          = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                Enabled       = [bool](Get-FirstObjectProperty -InputObject $_ -Names @('IsEnabled', 'Enabled') -Default $false)
                Action        = [string](Get-ObjectProperty -InputObject $_ -Name 'Action' -Default '')
                QuarantineTag = [string](Get-ObjectProperty -InputObject $_ -Name 'QuarantineTag' -Default '')
            }
        }) } else { @() }

        $dkimRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-DkimSigningConfig' -Script { Get-DkimSigningConfig -ErrorAction Stop }
        $dkim = if ($dkimRes.Ok) { @($dkimRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Domain  = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Domain', 'Name') -Default '')
                Enabled = [bool](Get-ObjectProperty -InputObject $_ -Name 'Enabled' -Default $false)
                Status  = [string](Get-ObjectProperty -InputObject $_ -Name 'Status' -Default '')
            }
        } | Sort-Object Domain) } else { @() }

        $sharingRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-SharingPolicy' -Script { Get-SharingPolicy -ErrorAction Stop }
        $sharing = if ($sharingRes.Ok) { @($sharingRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            $domains = @(Get-ObjectProperty -InputObject $_ -Name 'Domains' -Default @() | ForEach-Object {
                if ($_ -is [string]) { $_ }
                else {
                    $d = Get-ObjectProperty -InputObject $_ -Name 'Domain' -Default ''
                    $scope = Get-ObjectProperty -InputObject $_ -Name 'SharingPolicyScope' -Default ''
                    if ($d -and $scope) { "$d ($scope)" } elseif ($d) { [string]$d } else { [string]$_ }
                }
            })
            [PSCustomObject]@{
                Name    = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                Enabled = [bool](Get-ObjectProperty -InputObject $_ -Name 'Enabled' -Default $false)
                Default = [bool](Get-ObjectProperty -InputObject $_ -Name 'Default' -Default $false)
                Domains = ($domains -join ', ')
            }
        }) } else { @() }

        $outboundRes = Invoke-SafeCollection -Section 'ExchangeSecurity' -Label 'Get-HostedOutboundSpamFilterPolicy' -Script { Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop }
        $outbound = if ($outboundRes.Ok) { @($outboundRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
            [PSCustomObject]@{
                Name                       = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Name', 'Identity') -Default '')
                IsDefault                  = [bool](Get-ObjectProperty -InputObject $_ -Name 'IsDefault' -Default $false)
                AutoForwardingMode         = [string](Get-ObjectProperty -InputObject $_ -Name 'AutoForwardingMode' -Default '')
                BccSuspiciousOutboundMail  = [bool](Get-ObjectProperty -InputObject $_ -Name 'BccSuspiciousOutboundMail' -Default $false)
                NotifyOutboundSpam         = [bool](Get-ObjectProperty -InputObject $_ -Name 'NotifyOutboundSpam' -Default $false)
            }
        }) } else { @() }

        [PSCustomObject]@{
            AuditLogAvailable              = ($auditRes.Ok -and $null -ne $audit)
            UnifiedAuditLogEnabled         = if ($audit) { ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $audit -Name 'UnifiedAuditLogIngestionEnabled' -Default $null) } else { $null }
            AuditLogAgeLimitDays           = $auditAgeDays

            AntiPhishAvailable             = $antiPhishRes.Ok
            AntiPhishPolicies              = $antiPhish
            AntiPhishEnabledCount          = @($antiPhish | Where-Object { $_.Enabled }).Count

            AntiSpamAvailable              = $antiSpamRes.Ok
            AntiSpamPolicies               = $antiSpam

            MalwareAvailable               = $malwareRes.Ok
            MalwarePolicies                = $malware

            SafeLinksAvailable             = $safeLinksRes.Ok
            SafeLinksPolicies              = $safeLinks
            SafeLinksEnabledCount          = @($safeLinks | Where-Object { $_.Enabled }).Count

            SafeAttachmentsAvailable       = $safeAttachRes.Ok
            SafeAttachmentsPolicies        = $safeAttachments
            SafeAttachmentsEnabledCount    = @($safeAttachments | Where-Object { $_.Enabled }).Count

            DkimAvailable                  = $dkimRes.Ok
            DkimConfigs                    = $dkim
            DkimEnabledCount               = @($dkim | Where-Object { $_.Enabled }).Count
            DkimDisabledCount              = @($dkim | Where-Object { -not $_.Enabled }).Count

            SharingPoliciesAvailable       = $sharingRes.Ok
            SharingPolicies                = $sharing

            OutboundSpamAvailable          = $outboundRes.Ok
            OutboundSpamPolicies           = $outbound
        }
    }
    catch {
        Add-ReportWarning -Section 'ExchangeSecurity' -Message $_.Exception.Message
        $null
    }
}

function Get-TeamsData {
    <#
    .SYNOPSIS
        Collects Teams inventory plus external access/federation, guest access, meeting policies and
        app permission policies.
    .DESCRIPTION
        Team counts come from Microsoft Graph (GET /teams). Federation, guest, meeting policy and app
        permission policy settings are only exposed by the MicrosoftTeams PowerShell module
        (Get-Cs* cmdlets); when those cmdlets are unavailable the Graph data is still reported and the
        missing settings are noted with a warning.
    #>
    Write-Section 'Collecting Microsoft Teams configuration'

    try {
        $teamsRes = Invoke-SafeCollection -Section 'Teams' -Label 'GET /teams' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/teams?$select=id,displayName,visibility'
        }
        $teams = if ($teamsRes.Ok) { @($teamsRes.Data | Where-Object { $null -ne $_ }) } else { @() }
        $publicTeams = @($teams | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'visibility' -Default '') -eq 'Public' }).Count
        $privateTeams = @($teams | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'visibility' -Default '') -eq 'Private' }).Count

        $teamsPsAvailable = $null -ne (Get-Command -Name 'Get-CsTenantFederationConfiguration' -ErrorAction SilentlyContinue)
        $federationAvailable = $false
        $guestAccessAvailable = $false
        $meetingPoliciesAvailable = $false
        $appPoliciesAvailable = $false

        $allowFederated = $null
        $allowTeamsConsumer = $null
        $allowedDomains = @()
        $blockedDomains = @()
        $guestMessagingAllowGuestUser = $null
        $guestMeetingAllowIPVideo = $null
        $guestMeetingScreenSharingMode = $null
        $guestMeetingAllowMeetNow = $null
        $guestCallingAllowPrivateCalling = $null
        $meetingPolicies = @()
        $appPolicies = @()

        if (-not $teamsPsAvailable) {
            Add-ReportWarning -Section 'Teams' -Message 'MicrosoftTeams PowerShell cmdlets are not available - external access/federation, guest access, meeting policies and app permission policies were not collected. Install/import MicrosoftTeams to include them.'
        }
        else {
            $fedRes = Invoke-SafeCollection -Section 'Teams' -Label 'Get-CsTenantFederationConfiguration' -Script {
                Get-CsTenantFederationConfiguration -ErrorAction Stop | Select-Object -First 1
            }
            if ($fedRes.Ok -and $fedRes.Data) {
                $federationAvailable = $true
                $cfg = $fedRes.Data
                $allowFederated = ConvertTo-ReportBoolean -Value (Get-FirstObjectProperty -InputObject $cfg -Names @('AllowFederatedUsers') -Default $null)
                $allowTeamsConsumer = ConvertTo-ReportBoolean -Value (Get-FirstObjectProperty -InputObject $cfg -Names @('AllowTeamsConsumer', 'AllowTeamsConsumerInbound') -Default $null)
                $allowedDomains = @(Get-ObjectProperty -InputObject $cfg -Name 'AllowedDomains' -Default @() | ForEach-Object {
                    if ($_ -is [string]) { $_ } else { [string](Get-FirstObjectProperty -InputObject $_ -Names @('Domain', 'Name') -Default $_) }
                })
                $blockedDomains = @(Get-ObjectProperty -InputObject $cfg -Name 'BlockedDomains' -Default @() | ForEach-Object {
                    if ($_ -is [string]) { $_ } else { [string](Get-FirstObjectProperty -InputObject $_ -Names @('Domain', 'Name') -Default $_) }
                })
            }

            $guestMsgRes = Invoke-SafeCollection -Section 'Teams' -Label 'Get-CsTeamsGuestMessagingConfiguration' -Script { Get-CsTeamsGuestMessagingConfiguration -ErrorAction Stop | Select-Object -First 1 }
            $guestMeetRes = Invoke-SafeCollection -Section 'Teams' -Label 'Get-CsTeamsGuestMeetingConfiguration' -Script { Get-CsTeamsGuestMeetingConfiguration -ErrorAction Stop | Select-Object -First 1 }
            $guestCallRes = Invoke-SafeCollection -Section 'Teams' -Label 'Get-CsTeamsGuestCallingConfiguration' -Script { Get-CsTeamsGuestCallingConfiguration -ErrorAction Stop | Select-Object -First 1 }
            if ($guestMsgRes.Ok) { $guestAccessAvailable = $true; $guestMessagingAllowGuestUser = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $guestMsgRes.Data -Name 'AllowGuestUser' -Default $null) }
            if ($guestMeetRes.Ok -and $guestMeetRes.Data) {
                $guestAccessAvailable = $true
                $guestMeetingAllowIPVideo = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $guestMeetRes.Data -Name 'AllowIPVideo' -Default $null)
                $guestMeetingScreenSharingMode = [string](Get-ObjectProperty -InputObject $guestMeetRes.Data -Name 'ScreenSharingMode' -Default '')
                $guestMeetingAllowMeetNow = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $guestMeetRes.Data -Name 'AllowMeetNow' -Default $null)
            }
            if ($guestCallRes.Ok -and $guestCallRes.Data) { $guestAccessAvailable = $true; $guestCallingAllowPrivateCalling = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $guestCallRes.Data -Name 'AllowPrivateCalling' -Default $null) }

            $meetingRes = Invoke-SafeCollection -Section 'Teams' -Label 'Get-CsTeamsMeetingPolicy' -Script { Get-CsTeamsMeetingPolicy -ErrorAction Stop }
            if ($meetingRes.Ok) {
                $meetingPoliciesAvailable = $true
                $meetingPolicies = @($meetingRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                    [PSCustomObject]@{
                        Name                            = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Identity', 'Name') -Default '')
                        AllowAnonymousUsersToJoinMeeting = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $_ -Name 'AllowAnonymousUsersToJoinMeeting' -Default $null)
                        AllowAnonymousUsersToStartMeeting = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $_ -Name 'AllowAnonymousUsersToStartMeeting' -Default $null)
                        AllowCloudRecording             = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $_ -Name 'AllowCloudRecording' -Default $null)
                        AllowTranscription              = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $_ -Name 'AllowTranscription' -Default $null)
                        AutoAdmittedUsers               = [string](Get-ObjectProperty -InputObject $_ -Name 'AutoAdmittedUsers' -Default '')
                        AllowMeetNow                    = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $_ -Name 'AllowMeetNow' -Default $null)
                        ScreenSharingMode               = [string](Get-ObjectProperty -InputObject $_ -Name 'ScreenSharingMode' -Default '')
                    }
                })
            }

            $appRes = Invoke-SafeCollection -Section 'Teams' -Label 'Get-CsTeamsAppPermissionPolicy' -Script { Get-CsTeamsAppPermissionPolicy -ErrorAction Stop }
            if ($appRes.Ok) {
                $appPoliciesAvailable = $true
                $appPolicies = @($appRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                    [PSCustomObject]@{
                        Name                    = [string](Get-FirstObjectProperty -InputObject $_ -Names @('Identity', 'Name') -Default '')
                        DefaultCatalogAppsType  = [string](Get-ObjectProperty -InputObject $_ -Name 'DefaultCatalogAppsType' -Default '')
                        DefaultCatalogApps      = (@(Get-ObjectProperty -InputObject $_ -Name 'DefaultCatalogApps' -Default @()) -join ', ')
                        GlobalCatalogAppsType   = [string](Get-ObjectProperty -InputObject $_ -Name 'GlobalCatalogAppsType' -Default '')
                        GlobalCatalogApps       = (@(Get-ObjectProperty -InputObject $_ -Name 'GlobalCatalogApps' -Default @()) -join ', ')
                        PrivateCatalogAppsType  = [string](Get-ObjectProperty -InputObject $_ -Name 'PrivateCatalogAppsType' -Default '')
                        PrivateCatalogApps      = (@(Get-ObjectProperty -InputObject $_ -Name 'PrivateCatalogApps' -Default @()) -join ', ')
                    }
                })
            }
        }

        [PSCustomObject]@{
            TotalTeams                     = $teams.Count
            PublicTeams                    = $publicTeams
            PrivateTeams                   = $privateTeams

            TeamsPowerShellAvailable       = $teamsPsAvailable
            FederationAvailable            = $federationAvailable
            AllowFederatedUsers            = $allowFederated
            AllowTeamsConsumer             = $allowTeamsConsumer
            FederationAllowedDomains       = $allowedDomains
            FederationBlockedDomains       = $blockedDomains

            GuestAccessAvailable           = $guestAccessAvailable
            GuestMessagingAllowGuestUser   = $guestMessagingAllowGuestUser
            GuestMeetingAllowIPVideo       = $guestMeetingAllowIPVideo
            GuestMeetingScreenSharingMode  = $guestMeetingScreenSharingMode
            GuestMeetingAllowMeetNow       = $guestMeetingAllowMeetNow
            GuestCallingAllowPrivateCalling = $guestCallingAllowPrivateCalling

            MeetingPoliciesAvailable       = $meetingPoliciesAvailable
            MeetingPolicies                = $meetingPolicies
            AnonymousMeetingPolicyCount    = @($meetingPolicies | Where-Object { $_.AllowAnonymousUsersToJoinMeeting -eq $true }).Count

            AppPermissionPoliciesAvailable = $appPoliciesAvailable
            AppPermissionPolicies          = $appPolicies
        }
    }
    catch {
        Add-ReportWarning -Section 'Teams' -Message $_.Exception.Message
        $null
    }
}

function Get-ExternalCollaborationData {
    <#
    .SYNOPSIS
        Collects cross-tenant access policy defaults/partners and Entra external collaboration settings
        (guest invite, guest role, email-verified users, MSOL PowerShell).
    #>
    param([switch]$Redact)

    Write-Section 'Collecting cross-tenant / external collaboration settings'

    try {
        $policyRes = Invoke-SafeCollection -Section 'ExternalCollaboration' -Label 'GET policies/crossTenantAccessPolicy' -Script {
            Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy' -Method GET -ErrorAction Stop
        }
        $allowedCloudEndpoints = @()
        if ($policyRes.Ok -and $policyRes.Data) {
            $allowedCloudEndpoints = @(Get-ObjectProperty -InputObject $policyRes.Data -Name 'allowedCloudEndpoints' -Default @())
        }

        $defaultRes = Invoke-SafeCollection -Section 'ExternalCollaboration' -Label 'GET policies/crossTenantAccessPolicy/default' -Script {
            Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/default' -Method GET -ErrorAction Stop
        }
        $default = if ($defaultRes.Ok) { $defaultRes.Data } else { $null }
        function Get-DirectionAccessType {
            param($Policy, [string]$Direction)
            $dirCfg = Get-ObjectProperty -InputObject $Policy -Name $Direction -Default $null
            $uag = Get-ObjectProperty -InputObject $dirCfg -Name 'usersAndGroups' -Default $null
            return [string](Get-ObjectProperty -InputObject $uag -Name 'accessType' -Default 'unknown')
        }
        function Get-DirectionTargetCount {
            param($Policy, [string]$Direction)
            $dirCfg = Get-ObjectProperty -InputObject $Policy -Name $Direction -Default $null
            $uag = Get-ObjectProperty -InputObject $dirCfg -Name 'usersAndGroups' -Default $null
            return @(Get-ObjectProperty -InputObject $uag -Name 'targets' -Default @()).Count
        }
        $inboundTrust = Get-ObjectProperty -InputObject $default -Name 'inboundTrust' -Default $null

        $partnersRes = Invoke-SafeCollection -Section 'ExternalCollaboration' -Label 'GET policies/crossTenantAccessPolicy/partners' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners'
        }
        $partners = @()
        if ($partnersRes.Ok) {
            $partners = @($partnersRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                $tenantId = [string](Get-ObjectProperty -InputObject $_ -Name 'tenantId' -Default '')
                $inTrust = Get-ObjectProperty -InputObject $_ -Name 'inboundTrust' -Default $null
                [PSCustomObject]@{
                    TenantId               = if ($Redact -and $tenantId) { "tenant-$(Get-RedactionHash -Value $tenantId -Length 6)" } else { $tenantId }
                    InboundAccess          = Get-DirectionAccessType -Policy $_ -Direction 'b2bCollaborationInbound'
                    OutboundAccess         = Get-DirectionAccessType -Policy $_ -Direction 'b2bCollaborationOutbound'
                    MfaAccepted            = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $inTrust -Name 'isMfaAccepted' -Default $null)
                    CompliantDeviceAccepted = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $inTrust -Name 'isCompliantDeviceAccepted' -Default $null)
                    HybridJoinedAccepted   = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $inTrust -Name 'isHybridAzureADJoinedDeviceAccepted' -Default $null)
                }
            })
        }

        $authRes = Invoke-SafeCollection -Section 'ExternalCollaboration' -Label 'GET policies/authorizationPolicy' -Script {
            Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' -Method GET -ErrorAction Stop
        }
        $authPolicy = if ($authRes.Ok) { $authRes.Data } else { $null }
        $guestRoleId = [string](Get-ObjectProperty -InputObject $authPolicy -Name 'guestUserRoleId' -Default '')
        $guestRoleMap = @{
            '10dae51f-b6af-4016-8d66-8c2a99b929b3' = 'Limited guest access (default)'
            '2af84b1e-32c8-42b7-82bc-daa82404023b' = 'Restricted guest access (most restrictive)'
            'a0b1b346-4d3e-4e8b-98f8-753987be4970' = 'Guest has same access as members (most permissive)'
        }
        $guestRoleDisplay = if ($guestRoleId -and $guestRoleMap.ContainsKey($guestRoleId.ToLowerInvariant())) { $guestRoleMap[$guestRoleId.ToLowerInvariant()] }
                            elseif ($guestRoleId) { $guestRoleId } else { 'Unknown' }

        [PSCustomObject]@{
            AuthorizationPolicyAvailable     = ($authRes.Ok -and $null -ne $authPolicy)
            GuestInviteSetting               = [string](Get-ObjectProperty -InputObject $authPolicy -Name 'allowInvitesFrom' -Default '')
            GuestUserRoleId                  = if ($Redact -and $guestRoleId) { "role-$(Get-RedactionHash -Value $guestRoleId -Length 6)" } else { $guestRoleId }
            GuestUserRoleDisplay             = $guestRoleDisplay
            AllowEmailVerifiedUsersToJoin    = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $authPolicy -Name 'allowEmailVerifiedUsersToJoinOrganization' -Default $null)
            BlockMsolPowerShell              = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $authPolicy -Name 'blockMsolPowerShell' -Default $null)

            CrossTenantPolicyAvailable       = $policyRes.Ok
            AllowedCloudEndpoints            = $allowedCloudEndpoints
            DefaultPolicyAvailable           = ($defaultRes.Ok -and $null -ne $default)
            DefaultInboundAccessType         = if ($default) { Get-DirectionAccessType -Policy $default -Direction 'b2bCollaborationInbound' } else { 'unknown' }
            DefaultOutboundAccessType        = if ($default) { Get-DirectionAccessType -Policy $default -Direction 'b2bCollaborationOutbound' } else { 'unknown' }
            DefaultInboundTargetCount        = if ($default) { Get-DirectionTargetCount -Policy $default -Direction 'b2bCollaborationInbound' } else { 0 }
            DefaultOutboundTargetCount       = if ($default) { Get-DirectionTargetCount -Policy $default -Direction 'b2bCollaborationOutbound' } else { 0 }
            B2BDirectConnectInboundAccessType  = if ($default) { Get-DirectionAccessType -Policy $default -Direction 'b2bDirectConnectInbound' } else { 'unknown' }
            B2BDirectConnectOutboundAccessType = if ($default) { Get-DirectionAccessType -Policy $default -Direction 'b2bDirectConnectOutbound' } else { 'unknown' }
            InboundTrustMfaAccepted          = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $inboundTrust -Name 'isMfaAccepted' -Default $null)
            InboundTrustCompliantDeviceAccepted = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $inboundTrust -Name 'isCompliantDeviceAccepted' -Default $null)
            InboundTrustHybridJoinedDeviceAccepted = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $inboundTrust -Name 'isHybridAzureADJoinedDeviceAccepted' -Default $null)

            PartnersAvailable                = $partnersRes.Ok
            PartnerCount                     = @($partners).Count
            Partners                         = $partners
        }
    }
    catch {
        Add-ReportWarning -Section 'ExternalCollaboration' -Message $_.Exception.Message
        $null
    }
}

function Get-DevicesData {
    <#
    .SYNOPSIS
        Collects Entra registered/joined device inventory and Intune managed-device compliance posture.
    .DESCRIPTION
        Entra devices come from GET /devices (Device.Read.All). Intune managed devices come from
        GET /deviceManagement/managedDevices (DeviceManagementManagedDevices.Read.All); if that call
        fails (permission not consented or no Intune licence) the Entra device summary is still reported.
    #>
    param(
        [switch]$Redact,
        [ValidateRange(1, 3650)][int]$StaleDeviceDays = 90
    )

    Write-Section 'Collecting devices and Intune compliance'

    try {
        $devRes = Invoke-SafeCollection -Section 'Devices' -Label 'GET /devices' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,isCompliant,isManaged,trustType,accountEnabled,approximateLastSignInDateTime,registrationDateTime'
        }
        $devices = if ($devRes.Ok) { @($devRes.Data | Where-Object { $null -ne $_ }) } else { @() }
        $now = Get-Date
        $platformCounts = @{}
        $enabledCount = 0; $compliantCount = 0; $entraManagedCount = 0; $unmanagedCount = 0
        $registered = 0; $joined = 0; $hybridJoined = 0; $otherTrust = 0; $stale = 0

        foreach ($d in $devices) {
            $platform = [string](Get-ObjectProperty -InputObject $d -Name 'operatingSystem' -Default '')
            if (-not $platform) { $platform = 'Unknown' }
            if (-not $platformCounts.ContainsKey($platform)) { $platformCounts[$platform] = 0 }
            $platformCounts[$platform] = [int]$platformCounts[$platform] + 1

            $enabled = Get-FirstObjectProperty -InputObject $d -Names @('accountEnabled', 'enabled') -Default $null
            if ($enabled -eq $true) { $enabledCount++ }
            if ((Get-ObjectProperty -InputObject $d -Name 'isCompliant' -Default $false) -eq $true) { $compliantCount++ }
            if ((Get-ObjectProperty -InputObject $d -Name 'isManaged' -Default $false) -eq $true) { $entraManagedCount++ } else { $unmanagedCount++ }
            switch ([string](Get-ObjectProperty -InputObject $d -Name 'trustType' -Default '')) {
                'Workplace' { $registered++ }
                'AzureAD' { $joined++ }
                'ServerAd' { $hybridJoined++ }
                default { $otherTrust++ }
            }
            $last = Get-ObjectProperty -InputObject $d -Name 'approximateLastSignInDateTime' -Default $null
            if ($null -eq $last) { $stale++ }
            else {
                try {
                    $lastDate = [datetime]$last
                    if (($now - $lastDate).TotalDays -gt $StaleDeviceDays) { $stale++ }
                }
                catch { }
            }
        }
        $platformBreakdown = @($platformCounts.GetEnumerator() | ForEach-Object {
            [PSCustomObject]@{ Platform = $_.Key; Count = $_.Value }
        } | Sort-Object Count -Descending)

        $intuneRes = Invoke-SafeCollection -Section 'Devices' -Label 'GET /deviceManagement/managedDevices' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=id,deviceName,userPrincipalName,operatingSystem,complianceState,managedDeviceOwnerType,lastSyncDateTime,managementAgent'
        }
        $intuneAvailable = $intuneRes.Ok
        $intuneDevices = if ($intuneAvailable) { @($intuneRes.Data | Where-Object { $null -ne $_ }) } else { @() }
        $intuneCompliant = @($intuneDevices | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'complianceState' -Default '') -eq 'compliant' }).Count
        $intuneNonCompliant = @($intuneDevices | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'complianceState' -Default '') -eq 'noncompliant' }).Count
        $ownershipCounts = @{}
        foreach ($md in $intuneDevices) {
            $ownerType = [string](Get-ObjectProperty -InputObject $md -Name 'managedDeviceOwnerType' -Default 'unknown')
            if (-not $ownerType) { $ownerType = 'unknown' }
            if (-not $ownershipCounts.ContainsKey($ownerType)) { $ownershipCounts[$ownerType] = 0 }
            $ownershipCounts[$ownerType] = [int]$ownershipCounts[$ownerType] + 1
        }
        $ownershipBreakdown = @($ownershipCounts.GetEnumerator() | ForEach-Object {
            [PSCustomObject]@{ Ownership = $_.Key; Count = $_.Value }
        } | Sort-Object Count -Descending)

        $nonCompliantDetail = @($intuneDevices | Where-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'complianceState' -Default '') -eq 'noncompliant' } |
            Sort-Object -Property @{ Expression = { [string](Get-ObjectProperty -InputObject $_ -Name 'deviceName' -Default '') } } |
            Select-Object -First 50 | ForEach-Object {
                $upn = [string](Get-ObjectProperty -InputObject $_ -Name 'userPrincipalName' -Default '')
                [PSCustomObject]@{
                    DeviceName      = [string](Get-ObjectProperty -InputObject $_ -Name 'deviceName' -Default '')
                    UserPrincipalName = if ($Redact) { Get-RedactedAddress -Address $upn -Redact } else { $upn }
                    Platform        = [string](Get-ObjectProperty -InputObject $_ -Name 'operatingSystem' -Default '')
                    ComplianceState = [string](Get-ObjectProperty -InputObject $_ -Name 'complianceState' -Default '')
                    LastSync        = [string](Get-ObjectProperty -InputObject $_ -Name 'lastSyncDateTime' -Default '')
                    ManagedBy       = [string](Get-ObjectProperty -InputObject $_ -Name 'managementAgent' -Default '')
                }
            })

        [PSCustomObject]@{
            DevicesAvailable          = $devRes.Ok
            DevicesTotal              = $devices.Count
            DevicesEnabled            = $enabledCount
            EntraCompliantCount       = $compliantCount
            EntraManagedCount         = $entraManagedCount
            UnmanagedCount            = $unmanagedCount
            RegisteredCount           = $registered
            JoinedCount               = $joined
            HybridJoinedCount         = $hybridJoined
            OtherTrustCount           = $otherTrust
            StaleDeviceCount          = $stale
            StaleThresholdDays        = $StaleDeviceDays
            PlatformCount             = $platformBreakdown.Count
            PlatformBreakdown         = $platformBreakdown

            IntuneAvailable           = $intuneAvailable
            IntuneManagedTotal        = $intuneDevices.Count
            IntuneCompliant           = $intuneCompliant
            IntuneNonCompliant        = $intuneNonCompliant
            IntuneOtherState          = [math]::Max(0, $intuneDevices.Count - $intuneCompliant - $intuneNonCompliant)
            IntuneCompliancePercent   = if ($intuneDevices.Count -gt 0) { [math]::Round(($intuneCompliant / $intuneDevices.Count) * 100, 1) } else { $null }
            OwnershipBreakdown        = $ownershipBreakdown
            NonCompliantDeviceCount   = $intuneNonCompliant
            NonCompliantDevices       = $nonCompliantDetail
        }
    }
    catch {
        Add-ReportWarning -Section 'Devices' -Message $_.Exception.Message
        $null
    }
}

function Get-AuditGovernanceData {
    <#
    .SYNOPSIS
        Collects audit logging configuration (Exchange unified audit log and Entra diagnostic settings)
        plus governance signals: access reviews, access packages and group expiration settings.
    .DESCRIPTION
        Entra diagnostic settings are an Azure Monitor resource (microsoft.aadiam); they can only be
        read when the Az.Accounts/Az.Monitor cmdlets and Azure RBAC are available. Access reviews and
        access packages need Entra ID P2 / Governance licences and the corresponding Graph permissions.
    #>
    param(
        [switch]$Redact,
        [switch]$ExchangeConnected
    )

    Write-Section 'Collecting audit logging and governance'

    try {
        $auditAvailable = $false
        $unified = $null
        $ageDays = $null
        $auditNote = $null
        if ($ExchangeConnected) {
            $auditRes = Invoke-SafeCollection -Section 'AuditGovernance' -Label 'Get-AdminAuditLogConfig' -Script {
                Get-AdminAuditLogConfig -ErrorAction Stop | Select-Object -First 1
            }
            if ($auditRes.Ok -and $auditRes.Data) {
                $auditAvailable = $true
                $unified = ConvertTo-ReportBoolean -Value (Get-ObjectProperty -InputObject $auditRes.Data -Name 'UnifiedAuditLogIngestionEnabled' -Default $null)
                $age = Get-ObjectProperty -InputObject $auditRes.Data -Name 'AdminAuditLogAgeLimit' -Default $null
                if ($age -is [timespan]) { $ageDays = [math]::Round($age.TotalDays, 0) } elseif ($null -ne $age) { $ageDays = $age }
            }
        }
        else {
            $auditNote = 'Exchange Online was not connected, so the unified audit log configuration was not collected.'
        }

        $diagAvailable = $false
        $diagNote = $null
        $diagSettings = @()
        if (Get-Command -Name 'Get-AzDiagnosticSetting' -ErrorAction SilentlyContinue) {
            $diagRes = Invoke-SafeCollection -Section 'AuditGovernance' -Label 'Get-AzDiagnosticSetting (microsoft.aadiam)' -Script {
                Get-AzDiagnosticSetting -ResourceId '/providers/microsoft.aadiam' -ErrorAction Stop
            }
            if ($diagRes.Ok) {
                $diagAvailable = $true
                $diagSettings = @($diagRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                    $logs = @(Get-ObjectProperty -InputObject $_ -Name 'Logs' -Default @())
                    $enabledLogs = @($logs | Where-Object { (Get-ObjectProperty -InputObject $_ -Name 'enabled' -Default $false) -eq $true } | ForEach-Object {
                        $label = [string](Get-FirstObjectProperty -InputObject $_ -Names @('CategoryGroup', 'Category') -Default '')
                        if ($label) { $label } else { 'log' }
                    } | Select-Object -Unique)
                    $workspaceId = [string](Get-ObjectProperty -InputObject $_ -Name 'WorkspaceId' -Default '')
                    $storageId = [string](Get-ObjectProperty -InputObject $_ -Name 'StorageAccountId' -Default '')
                    [PSCustomObject]@{
                        Name          = [string](Get-ObjectProperty -InputObject $_ -Name 'Name' -Default '')
                        WorkspaceId   = if ($Redact -and $workspaceId) { "workspace-$(Get-RedactionHash -Value $workspaceId -Length 6)" } else { $workspaceId }
                        EventHubName  = [string](Get-ObjectProperty -InputObject $_ -Name 'EventHubName' -Default '')
                        StorageAccountId = if ($Redact -and $storageId) { "storage-$(Get-RedactionHash -Value $storageId -Length 6)" } else { $storageId }
                        EnabledLogs   = ($enabledLogs -join ', ')
                    }
                })
            }
        }
        else {
            $diagNote = 'Entra diagnostic settings are an Azure Monitor resource and require the Az.Accounts/Az.Monitor modules plus Azure RBAC access (Get-AzDiagnosticSetting). Not available in this session.'
        }

        $reviewsRes = Invoke-SafeCollection -Section 'AuditGovernance' -Label 'GET identityGovernance/accessReviews/definitions' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/identityGovernance/accessReviews/definitions'
        }
        $reviews = @()
        if ($reviewsRes.Ok) {
            $reviews = @($reviewsRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                $scopeObj = Get-ObjectProperty -InputObject $_ -Name 'scope' -Default $null
                $reviewers = @(Get-ObjectProperty -InputObject $_ -Name 'reviewers' -Default @())
                $settings = Get-ObjectProperty -InputObject $_ -Name 'settings' -Default $null
                [PSCustomObject]@{
                    DisplayName   = [string](Get-ObjectProperty -InputObject $_ -Name 'displayName' -Default '')
                    Status        = [string](Get-ObjectProperty -InputObject $_ -Name 'status' -Default '')
                    Scope         = [string](Get-ObjectProperty -InputObject $scopeObj -Name 'query' -Default '')
                    ReviewerCount = $reviewers.Count
                    DurationDays  = Get-ObjectProperty -InputObject $settings -Name 'instanceDurationInDays' -Default $null
                }
            })
        }

        $packagesRes = Invoke-SafeCollection -Section 'AuditGovernance' -Label 'GET entitlementManagement/accessPackages' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$expand=catalog($select=displayName)'
        }
        $packages = @()
        if ($packagesRes.Ok) {
            $packages = @($packagesRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                $catalog = Get-ObjectProperty -InputObject $_ -Name 'catalog' -Default $null
                [PSCustomObject]@{
                    DisplayName     = [string](Get-ObjectProperty -InputObject $_ -Name 'displayName' -Default '')
                    Catalog         = [string](Get-ObjectProperty -InputObject $catalog -Name 'displayName' -Default '')
                    IsHidden        = [bool](Get-ObjectProperty -InputObject $_ -Name 'isHidden' -Default $false)
                    CreatedDateTime = [string](Get-ObjectProperty -InputObject $_ -Name 'createdDateTime' -Default '')
                }
            })
        }

        $groupSettingRes = Invoke-SafeCollection -Section 'AuditGovernance' -Label 'GET /settings (Group.Unified)' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/settings'
        }
        $groupUnifiedFound = $false
        $lifetimeDays = $null
        $groupExpirationEnabled = $null
        $groupCreationRestricted = $null
        $allowGuestsToAccessGroups = $null
        $allowGuestsToBeGroupOwner = $null
        if ($groupSettingRes.Ok) {
            $groupSetting = @($groupSettingRes.Data | Where-Object {
                $null -ne $_ -and (
                    [string](Get-ObjectProperty -InputObject $_ -Name 'templateId' -Default '') -eq '62375ab9-6b52-47ed-826b-58e47e0e304b' -or
                    [string](Get-ObjectProperty -InputObject $_ -Name 'DisplayName' -Default '') -eq 'Group.Unified'
                )
            }) | Select-Object -First 1
            if ($groupSetting) {
                $groupUnifiedFound = $true
                $map = Get-DirectorySettingValueMap -Setting $groupSetting
                if ($null -ne $map['GroupLifetimeInDays'] -and [string]$map['GroupLifetimeInDays'] -match '^\d+$') {
                    $lifetimeDays = [int]$map['GroupLifetimeInDays']
                    $groupExpirationEnabled = ($lifetimeDays -gt 0)
                }
                elseif ($null -ne $map['GroupLifetimeInDays']) {
                    $groupExpirationEnabled = $false
                }
                if ($null -ne $map['EnableGroupCreation']) {
                    $allowCreation = ConvertTo-ReportBoolean -Value $map['EnableGroupCreation']
                    if ($null -ne $allowCreation) { $groupCreationRestricted = -not $allowCreation }
                }
                $allowGuestsToAccessGroups = ConvertTo-ReportBoolean -Value $map['AllowGuestsToAccessGroups']
                $allowGuestsToBeGroupOwner = ConvertTo-ReportBoolean -Value $map['AllowGuestsToBeGroupOwner']
            }
        }

        [PSCustomObject]@{
            AuditLogConfigAvailable          = $auditAvailable
            UnifiedAuditLogEnabled           = $unified
            AuditLogAgeLimitDays             = $ageDays
            AuditLogNote                     = $auditNote

            DiagnosticSettingsAvailable      = $diagAvailable
            DiagnosticSettingsNote           = $diagNote
            DiagnosticSettingCount           = $diagSettings.Count
            DiagnosticSettings               = $diagSettings

            AccessReviewsAvailable           = $reviewsRes.Ok
            AccessReviewCount                = $reviews.Count
            InProgressAccessReviewCount      = @($reviews | Where-Object { $_.Status -eq 'InProgress' }).Count
            AccessReviews                    = $reviews

            AccessPackagesAvailable          = $packagesRes.Ok
            AccessPackageCount               = $packages.Count
            AccessPackages                   = $packages

            GroupUnifiedSettingFound         = $groupUnifiedFound
            GroupLifetimeInDays              = $lifetimeDays
            GroupExpirationEnabled           = $groupExpirationEnabled
            GroupCreationRestricted          = $groupCreationRestricted
            AllowGuestsToAccessGroups        = $allowGuestsToAccessGroups
            AllowGuestsToBeGroupOwner        = $allowGuestsToBeGroupOwner
        }
    }
    catch {
        Add-ReportWarning -Section 'AuditGovernance' -Message $_.Exception.Message
        $null
    }
}

function Get-LicenseIntelligenceData {
    <#
    .SYNOPSIS
        Derives licence capability intelligence from subscribed SKU service plans (Entra ID P1/P2,
        Defender for Office 365 P1/P2, Intune), group-based licence assignment errors, and commerce
        subscription lifecycle dates.
    #>
    param(
        [switch]$Redact,
        [ValidateRange(1, 3650)][int]$SubscriptionExpiryWarnDays = 90
    )

    Write-Section 'Collecting licensing intelligence (capabilities, group licensing errors, subscription lifecycle)'

    try {
        $skuRes = Invoke-SafeCollection -Section 'LicenseIntelligence' -Label 'Get-MgSubscribedSku' -Script {
            Get-MgSubscribedSku -All -ErrorAction Stop
        }
        $skus = if ($skuRes.Ok) { @($skuRes.Data | Where-Object { $null -ne $_ }) } else { @() }
        $skuPartById = @{}
        $planInfo = @{}
        foreach ($sku in $skus) {
            $skuPart = [string](Get-ObjectProperty -InputObject $sku -Name 'SkuPartNumber' -Default '')
            $skuId = [string](Get-ObjectProperty -InputObject $sku -Name 'SkuId' -Default '')
            if ($skuId) { $skuPartById[$skuId.ToLowerInvariant()] = $skuPart }
            $prepaid = Get-ObjectProperty -InputObject $sku -Name 'PrepaidUnits' -Default $null
            $seats = [int](Get-ObjectProperty -InputObject $prepaid -Name 'Enabled' -Default 0)
            if ($seats -le 0) { continue }
            foreach ($sp in @(Get-ObjectProperty -InputObject $sku -Name 'ServicePlans' -Default @())) {
                $status = [string](Get-ObjectProperty -InputObject $sp -Name 'ProvisioningStatus' -Default '')
                if ($status -and $status -ne 'Success') { continue }
                $plan = [string](Get-ObjectProperty -InputObject $sp -Name 'ServicePlanName' -Default '')
                if (-not $plan) { continue }
                $key = $plan.ToLowerInvariant()
                if (-not $planInfo.ContainsKey($key)) {
                    $planInfo[$key] = [PSCustomObject]@{ Seats = 0; Skus = [System.Collections.Generic.HashSet[string]]::new() }
                }
                if ($seats -gt $planInfo[$key].Seats) { $planInfo[$key].Seats = $seats }
                if ($skuPart) { [void]$planInfo[$key].Skus.Add($skuPart) }
            }
        }

        $intuneKeys = @($planInfo.Keys | Where-Object { $_ -like 'intune*' })
        $capabilityDefs = @(
            [PSCustomObject]@{ Capability = 'Microsoft Entra ID P1'; Keys = @('aad_premium', 'aad_premium_p2') }
            [PSCustomObject]@{ Capability = 'Microsoft Entra ID P2'; Keys = @('aad_premium_p2') }
            [PSCustomObject]@{ Capability = 'Defender for Office 365 P1'; Keys = @('atp_enterprise', 'threat_intelligence') }
            [PSCustomObject]@{ Capability = 'Defender for Office 365 P2'; Keys = @('threat_intelligence') }
            [PSCustomObject]@{ Capability = 'Microsoft Intune'; Keys = $intuneKeys }
        )
        $capabilities = @(foreach ($def in $capabilityDefs) {
            $matched = @($def.Keys | Where-Object { $planInfo.ContainsKey($_) })
            $seats = 0
            $skuSet = [System.Collections.Generic.HashSet[string]]::new()
            foreach ($k in $matched) {
                if ($planInfo[$k].Seats -gt $seats) { $seats = $planInfo[$k].Seats }
                foreach ($s in $planInfo[$k].Skus) { [void]$skuSet.Add($s) }
            }
            [PSCustomObject]@{
                Capability = $def.Capability
                Detected   = ($matched.Count -gt 0)
                Seats      = $seats
                Skus       = @($skuSet | Sort-Object)
            }
        })
        $capByName = @{}
        foreach ($c in $capabilities) { $capByName[$c.Capability] = $c }

        # Group-based licensing errors: users whose licenseAssignmentStates carry a non-empty error.
        $errRes = Invoke-SafeCollection -Section 'LicenseIntelligence' -Label 'GET /users (licenseAssignmentStates)' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,licenseAssignmentStates&$top=999'
        }
        $groupLicenseErrors = @()
        if ($errRes.Ok) {
            $errorRows = @(foreach ($usr in @($errRes.Data | Where-Object { $null -ne $_ })) {
                foreach ($state in @(Get-ObjectProperty -InputObject $usr -Name 'licenseAssignmentStates' -Default @())) {
                    $err = [string](Get-ObjectProperty -InputObject $state -Name 'error' -Default '')
                    if (-not $err) { continue }
                    $skuId = [string](Get-ObjectProperty -InputObject $state -Name 'skuId' -Default '')
                    $upn = [string](Get-ObjectProperty -InputObject $usr -Name 'userPrincipalName' -Default '')
                    $displayName = [string](Get-ObjectProperty -InputObject $usr -Name 'displayName' -Default '')
                    $usrId = [string](Get-ObjectProperty -InputObject $usr -Name 'id' -Default '')
                    [PSCustomObject]@{
                        User              = if ($Redact) { "User-$(Get-RedactionHash -Value $usrId -Length 6)" } elseif ($displayName) { $displayName } else { $upn }
                        UserPrincipalName = if ($Redact) { Get-RedactedAddress -Address $upn -Redact } else { $upn }
                        Sku               = if ($skuId -and $skuPartById.ContainsKey($skuId.ToLowerInvariant())) { $skuPartById[$skuId.ToLowerInvariant()] } else { $skuId }
                        AssignedByGroup   = [string](Get-ObjectProperty -InputObject $state -Name 'assignedByGroup' -Default '')
                        State             = [string](Get-ObjectProperty -InputObject $state -Name 'state' -Default '')
                        Error             = $err
                    }
                }
            })
            $groupLicenseErrors = @($errorRows | Select-Object -First 100)
        }

        # Commerce subscription lifecycle (directory/subscriptions).
        $subRes = Invoke-SafeCollection -Section 'LicenseIntelligence' -Label 'GET /directory/subscriptions' -Script {
            Get-GraphPagedCollection -Uri 'https://graph.microsoft.com/v1.0/directory/subscriptions'
        }
        $subscriptions = @()
        if ($subRes.Ok) {
            $utcNow = (Get-Date).ToUniversalTime()
            $subscriptions = @($subRes.Data | Where-Object { $null -ne $_ } | ForEach-Object {
                $next = Get-ObjectProperty -InputObject $_ -Name 'nextLifecycleDateTime' -Default $null
                $days = $null
                $nextText = ''
                if ($next) {
                    try {
                        $nextDate = ([datetime]$next).ToUniversalTime()
                        $days = [int][math]::Floor(($nextDate - $utcNow).TotalDays)
                        $nextText = $nextDate.ToString('yyyy-MM-dd')
                    }
                    catch {
                        $nextText = [string]$next
                    }
                }
                [PSCustomObject]@{
                    SkuPartNumber         = [string](Get-ObjectProperty -InputObject $_ -Name 'skuPartNumber' -Default '')
                    Status                = [string](Get-FirstObjectProperty -InputObject $_ -Names @('status', 'serviceStatus') -Default '')
                    TotalLicenses         = Get-ObjectProperty -InputObject $_ -Name 'totalLicenses' -Default $null
                    IsTrial               = [bool](Get-ObjectProperty -InputObject $_ -Name 'isTrial' -Default $false)
                    NextLifecycleDateTime = $nextText
                    DaysUntilLifecycle    = $days
                    ExpiringSoon          = ($null -ne $days -and $days -le $SubscriptionExpiryWarnDays)
                }
            } | Sort-Object DaysUntilLifecycle)
        }

        [PSCustomObject]@{
            SkuDataAvailable            = $skuRes.Ok
            Capabilities                = $capabilities
            HasEntraIdP1                = [bool]$capByName['Microsoft Entra ID P1'].Detected
            HasEntraIdP2                = [bool]$capByName['Microsoft Entra ID P2'].Detected
            HasDefenderForOfficeP1      = [bool]$capByName['Defender for Office 365 P1'].Detected
            HasDefenderForOfficeP2      = [bool]$capByName['Defender for Office 365 P2'].Detected
            HasIntune                   = [bool]$capByName['Microsoft Intune'].Detected

            GroupLicenseErrorsAvailable = $errRes.Ok
            GroupLicenseErrorCount      = @($groupLicenseErrors).Count
            GroupLicenseErrors          = $groupLicenseErrors

            SubscriptionDataAvailable   = $subRes.Ok
            SubscriptionCount           = $subscriptions.Count
            TrialCount                  = @($subscriptions | Where-Object { $_.IsTrial }).Count
            ExpiringWithin90Days        = @($subscriptions | Where-Object { $_.ExpiringSoon }).Count
            SubscriptionExpiryWarnDays  = $SubscriptionExpiryWarnDays
            Subscriptions               = $subscriptions
        }
    }
    catch {
        Add-ReportWarning -Section 'LicenseIntelligence' -Message $_.Exception.Message
        $null
    }
}

#endregion Data Collection

#region Report Rendering

function Format-Number {
    param($Value)
    if ($null -eq $Value) { return 'N/A' }
    return ('{0:N0}' -f $Value)
}

function Get-ReportThresholds {
    <#
    .SYNOPSIS
        Returns the effective assessment thresholds for a report, starting from defaults and
        overlaying any values stored in $Data.Meta.Thresholds.
    #>
    param($Data)

    $values = [ordered]@{
        StaleAccountDays           = 90
        StaleDeviceDays            = 90
        LicenseNearLimitPercent    = 90
        AppCredentialWarnDays      = 90
        AppCredentialCriticalDays  = 30
        SubscriptionExpiryWarnDays = 90
        MfaGoodPercent             = 90
        MfaWarnPercent             = 60
        SecureScoreGoodPercent     = 70
        SecureScoreWarnPercent     = 40
    }

    $meta = $null
    if ($Data -and $Data.Contains('Meta')) { $meta = $Data['Meta'] }
    if ($meta) {
        $metaThresholds = $null
        if ($meta -is [System.Collections.IDictionary]) {
            if ($meta.Contains('Thresholds')) { $metaThresholds = $meta['Thresholds'] }
        }
        elseif ($meta.PSObject.Properties['Thresholds']) {
            $metaThresholds = $meta.Thresholds
        }

        if ($metaThresholds) {
            foreach ($key in @($values.Keys)) {
                $raw = $null
                $found = $false
                if ($metaThresholds -is [System.Collections.IDictionary]) {
                    if ($metaThresholds.Contains($key) -and $null -ne $metaThresholds[$key]) {
                        $raw = $metaThresholds[$key]; $found = $true
                    }
                }
                elseif ($metaThresholds.PSObject.Properties[$key] -and $null -ne $metaThresholds.$key) {
                    $raw = $metaThresholds.$key; $found = $true
                }
                if ($found) {
                    $num = 0
                    if ([int]::TryParse([string]$raw, [ref]$num)) { $values[$key] = $num }
                }
            }
        }
    }

    # Keep pairs sensible even if a caller overrides only one side of a pair.
    if ($values.AppCredentialCriticalDays -ge $values.AppCredentialWarnDays) {
        $values.AppCredentialCriticalDays = [math]::Max(1, $values.AppCredentialWarnDays - 1)
    }
    if ($values.MfaWarnPercent -ge $values.MfaGoodPercent) {
        $values.MfaWarnPercent = [math]::Max(0, $values.MfaGoodPercent - 1)
    }
    if ($values.SecureScoreWarnPercent -ge $values.SecureScoreGoodPercent) {
        $values.SecureScoreWarnPercent = [math]::Max(0, $values.SecureScoreGoodPercent - 1)
    }

    return [PSCustomObject]$values
}

function Format-MarkdownCell {
    <#
    .SYNOPSIS
        Formats a value for safe use inside a Markdown table cell.
    #>
    param($Value)
    if ($null -eq $Value) { return '' }
    return ([string]$Value -replace '\|', '\|' -replace "`r?`n", ' ')
}

function Get-ReportFindings {
    <#
    .SYNOPSIS
        Builds the flat, actionable findings list used by the Findings & Remediation section and
        by CSV export. Each row includes the check result and suggested remediation guidance.
    #>
    param([Parameter(Mandatory)]$Data)

    $t = Get-ReportThresholds -Data $Data
    $findings = [System.Collections.Generic.List[object]]::new()
    $add = {
        param([string]$Section, [string]$Check, [string]$Status, [string]$Detail, [string]$Remediation)
        [void]$findings.Add([PSCustomObject]@{
            Section     = $Section
            Check       = $Check
            Status      = $Status
            Detail      = $Detail
            Remediation = $Remediation
        })
    }

    $u = $Data.Users
    $g = $Data.Groups
    $roles = $Data.AdminRoles
    $mfa = $Data.Mfa
    $ca = $Data.ConditionalAccess
    $usettings = $Data.UserSettings
    $sscore = $Data.SecureScore
    $da = $Data.DomainAuth
    $pim = $Data.PrivilegedAccess
    $appc = $Data.AppCredentials
    $mf = $Data.MailboxForwarding
    $li = $Data.LicenseIntelligence
    $am = $Data.AuthMethods
    $ru = $Data.RiskyUsers
    $exs = $Data.ExchangeSecurity
    $teams = $Data.Teams
    $ext = $Data.ExternalCollaboration
    $dev = $Data.Devices
    $ag = $Data.AuditGovernance
    $spo = $Data.SharePoint

    # ---- Users & groups ----
    if ($u) {
        if ($null -ne $u.StaleOver90Days -and $u.StaleOver90Days -gt 0) {
            & $add 'Users' 'Stale enabled accounts' 'Warning' "$(Format-Number $u.StaleOver90Days) enabled account(s) with no sign-in in $($t.StaleAccountDays)+ days" 'Review and disable or delete stale enabled accounts. Confirm service and break-glass accounts are documented and excluded from stale-account reporting.'
        }
        else {
            & $add 'Users' 'Stale enabled accounts' 'OK' "No enabled accounts were found stale beyond $($t.StaleAccountDays) days (or sign-in data was unavailable)." 'No action required; re-check on the next run.'
        }
    }
    if ($g) {
        if ($g.OwnerlessGroups -gt 0) {
            & $add 'Groups' 'Ownerless groups' 'Warning' "$(Format-Number $g.OwnerlessGroups) group(s) have no owner" 'Assign at least two owners to every Microsoft 365 group so membership and lifecycle can be managed and reviewed.'
        }
        else {
            & $add 'Groups' 'Ownerless groups' 'OK' 'No groups without an owner were found.' 'No action required.'
        }
    }

    # ---- Admin roles, MFA and Conditional Access ----
    if ($roles) {
        if ($roles.GlobalAdminCount -lt 2) {
            & $add 'Admin Roles' 'Global Administrator count' 'Critical' "Only $($roles.GlobalAdminCount) Global Admin(s) - below the recommended minimum of 2" 'Maintain at least two Global Administrators (ideally break-glass cloud-only accounts) so the tenant is not locked out; use PIM for day-to-day administration.'
        }
        elseif ($roles.GlobalAdminCount -gt 4) {
            & $add 'Admin Roles' 'Global Administrator count' 'Warning' "$($roles.GlobalAdminCount) Global Admins - outside the recommended 2-4 range" 'Reduce standing Global Administrator membership to 2-4 accounts and move other privileged access to PIM-eligible role assignments.'
        }
        else {
            & $add 'Admin Roles' 'Global Administrator count' 'OK' "$($roles.GlobalAdminCount) Global Admins (within the recommended 2-4 range)" 'No action required; review membership periodically.'
        }
    }
    if ($mfa) {
        if ($mfa.AdminsWithoutMfa -gt 0) {
            & $add 'MFA' 'Admins without MFA' 'Critical' "$($mfa.AdminsWithoutMfa) admin account(s) have no MFA registered" 'Require phishing-resistant MFA for all privileged accounts via Conditional Access and the Authentication methods policy, then register methods for the affected admins and remove legacy exceptions.'
        }
        else {
            & $add 'MFA' 'Admins without MFA' 'OK' 'No admin accounts without MFA were reported.' 'No action required.'
        }
        if ($null -ne $mfa.PercentMfaCapable) {
            if ($mfa.PercentMfaCapable -lt $t.MfaWarnPercent) {
                & $add 'MFA' 'MFA capable users' 'Critical' "$($mfa.PercentMfaCapable)% of reported users are MFA capable (target at least $($t.MfaWarnPercent)%)" 'Enable MFA for all users with Conditional Access, enforce registration with an Authentication methods policy, and block legacy authentication protocols.'
            }
            elseif ($mfa.PercentMfaCapable -lt $t.MfaGoodPercent) {
                & $add 'MFA' 'MFA capable users' 'Warning' "$($mfa.PercentMfaCapable)% of reported users are MFA capable (target at least $($t.MfaGoodPercent)%)" 'Close the remaining MFA coverage gap with Conditional Access exclusion reviews and a targeted MFA registration campaign.'
            }
            else {
                & $add 'MFA' 'MFA capable users' 'OK' "$($mfa.PercentMfaCapable)% of reported users are MFA capable (target at least $($t.MfaGoodPercent)%)" 'No action required.'
            }
        }
    }
    if ($ca) {
        if ($ca.Total -eq 0) {
            & $add 'Conditional Access' 'Conditional Access baseline' 'Critical' 'No Conditional Access policies are configured.' 'Create baseline Conditional Access policies: require MFA for all users, block legacy authentication, require compliant or managed devices for admins, and protect privileged role activation.'
        }
        elseif ($ca.ReportOnly -gt 0 -and $ca.Enabled -eq 0) {
            & $add 'Conditional Access' 'Conditional Access baseline' 'Warning' "$($ca.Total) Conditional Access polic(ies) exist but none are enabled (all report-only or disabled)" 'Review report-only policy impact, then enable policies that are ready; monitor sign-in logs before enforcing.'
        }
        else {
            & $add 'Conditional Access' 'Conditional Access baseline' 'OK' "$($ca.Enabled) enabled, $($ca.ReportOnly) report-only, $($ca.Disabled) disabled policy(ies)" 'No action required; review report-only policies periodically.'
        }
    }
    if ($usettings) {
        $permissive = @(
            @{ Name = 'app registration'; Value = $usettings.UsersCanRegisterApps }
            @{ Name = 'security group creation'; Value = $usettings.UsersCanCreateSecurityGroups }
            @{ Name = 'tenant creation'; Value = $usettings.UsersCanCreateTenants }
        ) | Where-Object { $_.Value -eq $true } | ForEach-Object { $_.Name }
        if ($permissive.Count -gt 0) {
            & $add 'User Settings' 'Permissive user defaults' 'Warning' "Permissive settings enabled: $($permissive -join ', ')" 'In the Entra admin center under Users -> User settings, restrict app registration, security group creation and tenant creation to administrators or approved groups.'
        }
        else {
            & $add 'User Settings' 'Permissive user defaults' 'OK' 'App registration, security group creation and tenant creation are restricted.' 'No action required.'
        }
    }

    # ---- Authentication methods, risky users and PIM ----
    if ($am) {
        if ($null -ne $am.MfaRegisteredPercent) {
            if ($am.MfaRegisteredPercent -lt $t.MfaWarnPercent) {
                & $add 'Auth Methods' 'MFA registration coverage' 'Critical' "$($am.MfaRegisteredPercent)% of users are registered for MFA (target at least $($t.MfaGoodPercent)%)" 'Enable the Authentication methods policy, require MFA for all users, and run an MFA registration campaign for unregistered accounts.'
            }
            elseif ($am.MfaRegisteredPercent -lt $t.MfaGoodPercent) {
                & $add 'Auth Methods' 'MFA registration coverage' 'Warning' "$($am.MfaRegisteredPercent)% of users are registered for MFA (target at least $($t.MfaGoodPercent)%)" 'Identify unregistered users in the registration report and require them to register MFA, or exclude documented service accounts with compensating controls.'
            }
            else {
                & $add 'Auth Methods' 'MFA registration coverage' 'OK' "$($am.MfaRegisteredPercent)% of users are registered for MFA (target at least $($t.MfaGoodPercent)%)" 'No action required.'
            }
        }
        if ($am.PasswordProtectionAvailable -and $am.BannedPasswordCheckEnabled -eq $false) {
            & $add 'Auth Methods' 'Custom banned password check' 'Warning' 'Entra custom banned password check is disabled' 'Enable the custom banned password list under Authentication methods -> Password protection and add organisation-specific terms.'
        }
        elseif ($am.PasswordProtectionAvailable) {
            & $add 'Auth Methods' 'Custom banned password check' 'OK' 'Entra custom banned password check is enabled.' 'No action required.'
        }
    }
    if ($ru) {
        if ($ru.ConfirmedCompromised -gt 0) {
            & $add 'Risky Users' 'Compromised users' 'Critical' "$($ru.ConfirmedCompromised) user(s) are confirmed compromised in Identity Protection" 'Force password reset and revoke active sessions for compromised users, review their sign-in activity and recent mailbox/rule changes, then confirm remediation in Identity Protection.'
        }
        elseif ($ru.AtRisk -gt 0) {
            & $add 'Risky Users' 'Risky users' 'Warning' "$($ru.AtRisk) user(s) are flagged at risk in Identity Protection" 'Review risky sign-ins and users, require MFA/password reset for high-risk detections, and dismiss or confirm remediation after investigation.'
        }
        else {
            & $add 'Risky Users' 'Risky users' 'OK' 'No open risky users were reported by Identity Protection.' 'No action required.'
        }
    }
    if ($pim) {
        if ($pim.PermanentGlobalAdmins -gt 0) {
            & $add 'Privileged Access' 'Permanent Global Administrators' 'Critical' "$($pim.PermanentGlobalAdmins) permanent Global Admin assignment(s) are not eligible via PIM" 'Convert permanent Global Administrator assignments to PIM-eligible or time-bound assignments, keep break-glass accounts documented, and require approval/justification for activation.'
        }
        elseif ($pim.PermanentCount -gt 0) {
            & $add 'Privileged Access' 'Permanent privileged assignments' 'Warning' "$($pim.PermanentCount) permanent privileged role assignment(s) remain active" 'Review permanent role assignments and move them to PIM-eligible or time-bound assignments where operationally possible.'
        }
        else {
            & $add 'Privileged Access' 'Permanent privileged assignments' 'OK' 'No permanent privileged role assignments were found.' 'No action required.'
        }
    }

    # ---- Licenses and application credentials ----
    if ($lic -and $lic.Detail) {
        $near = @($lic.Detail | Where-Object { $_.NearLimit })
        if ($near.Count -gt 0) {
            & $add 'Licenses' 'License capacity near limit' 'Warning' "$($near.Count) SKU(s) are at or above $($t.LicenseNearLimitPercent)% consumed" 'Request additional licenses or reclaim unused seats from disabled/inactive users; review group-based licensing rules that may be consuming seats.'
        }
        else {
            & $add 'Licenses' 'License capacity near limit' 'OK' "No license SKU is at or above $($t.LicenseNearLimitPercent)% consumed." 'No action required.'
        }
    }
    if ($appc) {
        $urgent = $appc.Expired + $appc.Within30
        if ($urgent -gt 0) {
            & $add 'App Credentials' 'Expiring or expired app credentials' 'Critical' "$urgent credential(s) are expired or expire within $($t.AppCredentialCriticalDays) days" 'Rotate expiring secrets and certificates before they expire and remove unused credentials. Prefer managed identities or workload identity federation over client secrets.'
        }
        elseif ($appc.ActionRequired -gt 0) {
            & $add 'App Credentials' 'Expiring or expired app credentials' 'Warning' "$($appc.ActionRequired) credential(s) expire within $($t.AppCredentialWarnDays) days or have no expiry date" 'Schedule rotation for expiring client secrets and certificates, and set an expiry date on credentials that currently have none.'
        }
        else {
            & $add 'App Credentials' 'Expiring or expired app credentials' 'OK' "No app credentials are expired, expiring within $($t.AppCredentialWarnDays) days, or missing an expiry date." 'No action required; track upcoming expirations.'
        }
    }
    if ($li) {
        if ($li.GroupLicenseErrorCount -gt 0) {
            & $add 'License Intelligence' 'Group-based licensing errors' 'Warning' "$($li.GroupLicenseErrorCount) group-based licensing assignment error(s)" 'Resolve the reported user/SKU errors by ensuring enough licenses are available and group membership does not exceed licensed capacity.'
        }
        if ($li.ExpiringWithin90Days -gt 0) {
            & $add 'License Intelligence' 'Subscriptions nearing lifecycle action' 'Warning' "$($li.ExpiringWithin90Days) subscription(s) have a lifecycle action due within $($t.SubscriptionExpiryWarnDays) days" 'Review expiring trials and subscription lifecycle dates in the Microsoft 365 admin center and renew or replace licenses before they lapse.'
        }
        elseif ($li.SubscriptionDataAvailable) {
            & $add 'License Intelligence' 'Subscriptions nearing lifecycle action' 'OK' "No subscription lifecycle action is due within $($t.SubscriptionExpiryWarnDays) days." 'No action required.'
        }
    }

    # ---- Domains, Exchange and mailbox forwarding ----
    if ($da) {
        $dmarcGaps = $da.DmarcMissing + $da.DmarcNone
        if ($dmarcGaps -gt 0) {
            & $add 'Domain Auth' 'DMARC enforcement' 'Warning' "$dmarcGaps domain(s) are missing DMARC or use p=none" 'Publish a DMARC record (or move from p=none) to p=quarantine/p=reject after reviewing reports; monitor DMARC aggregate reports before enforcing.'
        }
        else {
            & $add 'Domain Auth' 'DMARC enforcement' 'OK' 'All checked domains have DMARC enforcement.' 'No action required.'
        }
        $spfGaps = $da.SpfMissing + $da.SpfPermissive
        if ($spfGaps -gt 0) {
            & $add 'Domain Auth' 'SPF record quality' 'Warning' "$spfGaps domain(s) have a missing or permissive SPF record" 'Publish a single SPF record that includes all sending services and ends with -all; remove duplicate or permissive ~all/?all records.'
        }
        else {
            & $add 'Domain Auth' 'SPF record quality' 'OK' 'All checked domains have strict single SPF records.' 'No action required.'
        }
        $dkimGaps = $da.DkimMissing + $da.DkimPartial
        if ($dkimGaps -gt 0) {
            & $add 'Domain Auth' 'DKIM signing' 'Warning' "$dkimGaps domain(s) have missing or partial DKIM signing" 'Enable DKIM for each custom domain in Defender/Exchange admin center and publish both CNAME selectors in public DNS.'
        }
        else {
            & $add 'Domain Auth' 'DKIM signing' 'OK' 'DKIM signing is configured on the checked domains.' 'No action required.'
        }
    }
    if ($mf) {
        if ($mf.ExternalForwardingCount -gt 0) {
            & $add 'Mail Forwarding' 'External mailbox forwarding' 'Critical' "$($mf.ExternalForwardingCount) mailbox(es) forward mail to external domains" 'Review each external forwarding rule and remove it unless explicitly required. Restrict automatic external forwarding with the outbound spam policy and add compensating controls for approved exceptions.'
        }
        else {
            & $add 'Mail Forwarding' 'External mailbox forwarding' 'OK' 'No mailbox-level external forwarding was found.' 'No action required.'
        }
        if ($mf.InboxRuleSuspiciousCount -gt 0) {
            & $add 'Mail Forwarding' 'Suspicious inbox rules' 'Critical' "$($mf.InboxRuleSuspiciousCount) inbox rule(s) forward externally, delete mail or move it to hidden folders" 'Inspect and remove suspicious inbox rules, reset affected mailbox credentials and sessions, and review mailbox audit logs for related activity.'
        }
        else {
            & $add 'Mail Forwarding' 'Suspicious inbox rules' 'OK' 'No suspicious inbox rules were found.' 'No action required.'
        }
    }

    $auditFindingAdded = $false
    if ($exs) {
        if ($exs.AuditLogAvailable) {
            $auditFindingAdded = $true
            if ($exs.UnifiedAuditLogEnabled -eq $false) {
                & $add 'Exchange Security' 'Unified audit log' 'Critical' 'Exchange Online unified audit log ingestion is disabled' 'Enable unified audit log ingestion in Exchange Online (or the Microsoft Purview audit settings) so mailbox and admin activity is recorded.'
            }
            else {
                & $add 'Exchange Security' 'Unified audit log' 'OK' 'Exchange Online unified audit log ingestion is enabled.' 'No action required.'
            }
        }
        if ($exs.AntiPhishAvailable) {
            if ($exs.AntiPhishEnabledCount -eq 0) {
                & $add 'Exchange Security' 'Anti-phish policies' 'Warning' 'No enabled Exchange anti-phish policies were found' 'Enable and tune anti-phish policies (Defender for Office 365) with impersonation protection, mailbox intelligence and safety tips; raise thresholds above default only after tuning.'
            }
            else {
                & $add 'Exchange Security' 'Anti-phish policies' 'OK' "$($exs.AntiPhishEnabledCount) enabled anti-phish polic(ies)." 'No action required; review policy thresholds periodically.'
            }
        }
        if ($exs.SafeLinksAvailable) {
            if ($exs.SafeLinksEnabledCount -eq 0) {
                & $add 'Exchange Security' 'Safe Links policies' 'Warning' 'No enabled Safe Links policies were found' 'Enable Safe Links for email, Teams and Office apps, with click tracking and real-time URL scanning; consider blocking click-through.'
            }
            else {
                & $add 'Exchange Security' 'Safe Links policies' 'OK' "$($exs.SafeLinksEnabledCount) enabled Safe Links polic(ies)." 'No action required; review coverage periodically.'
            }
        }
        if ($exs.SafeAttachmentsAvailable) {
            if ($exs.SafeAttachmentsEnabledCount -eq 0) {
                & $add 'Exchange Security' 'Safe Attachments policies' 'Warning' 'No enabled Safe Attachments policies were found' 'Enable Safe Attachments policies to detonate unknown attachments before delivery or use the built-in Safe Attachments policy.'
            }
            else {
                & $add 'Exchange Security' 'Safe Attachments policies' 'OK' "$($exs.SafeAttachmentsEnabledCount) enabled Safe Attachments polic(ies)." 'No action required; review coverage periodically.'
            }
        }
        if ($exs.DkimAvailable) {
            if ($exs.DkimDisabledCount -gt 0) {
                & $add 'Exchange Security' 'DKIM signing configuration' 'Warning' "$($exs.DkimDisabledCount) domain(s) have DKIM signing disabled" 'Enable DKIM signing for each custom domain and verify the selector CNAME records resolve publicly.'
            }
            else {
                & $add 'Exchange Security' 'DKIM signing configuration' 'OK' 'DKIM signing is enabled for all checked domains.' 'No action required.'
            }
        }
    }

    # ---- SharePoint, Teams, external collaboration ----
    if ($spo) {
        if ($spo.AnonymousSharingEnabled -eq $true -or $spo.AnonymousSiteCount -gt 0) {
            $detailText = if ($spo.AnonymousSharingEnabled -eq $true) { "SharePoint anonymous (Anyone) sharing is enabled at tenant level ($($spo.AnonymousSiteCount) anonymous-capable site(s))" } else { "$($spo.AnonymousSiteCount) SharePoint site(s) allow anonymous sharing" }
            & $add 'SharePoint' 'Anonymous sharing' 'Warning' $detailText 'Restrict tenant and OneDrive sharing to "New and existing guests" or lower, and audit individual sites with anonymous links; set expiration on anyone links.'
        }
        else {
            & $add 'SharePoint' 'Anonymous sharing' 'OK' 'Anonymous sharing is not enabled at tenant level and no anonymous-capable sites were found.' 'No action required.'
        }
        if ($spo.SiteOwnerDataAvailable -eq $true) {
            if ($spo.OwnerlessSiteCount -gt 0) {
                & $add 'SharePoint' 'Site ownership' 'Warning' "$($spo.OwnerlessSiteCount) SharePoint site(s) have no primary owner" 'Assign at least two site collection administrators/owners to each ownerless site and review inactive sites for archival or deletion.'
            }
            else {
                & $add 'SharePoint' 'Site ownership' 'OK' 'All site collections have a primary owner.' 'No action required.'
            }
        }
        if ($spo.ExternalUserExpirationRequired -eq $false) {
            & $add 'SharePoint' 'External user expiration' 'Warning' 'External user expiration is not required' 'Require external users (guests) to re-authenticate after a defined period in SharePoint sharing settings.'
        }
        elseif ($spo.ExternalUserExpirationRequired -eq $true) {
            & $add 'SharePoint' 'External user expiration' 'OK' "External user expiration is required (after $($spo.ExternalUserExpireInDays) days)." 'No action required.'
        }
        if ($spo.UnmanagedSyncRestricted -eq $false) {
            & $add 'SharePoint' 'Unmanaged sync clients' 'Warning' 'Unmanaged sync clients are not restricted' 'Restrict sync to domain-joined or compliant devices and block unmanaged sync clients in SharePoint/OneDrive admin center.'
        }
        elseif ($spo.UnmanagedSyncRestricted -eq $true) {
            & $add 'SharePoint' 'Unmanaged sync clients' 'OK' 'Unmanaged sync clients are restricted.' 'No action required.'
        }
    }
    if ($teams) {
        if ($teams.AllowFederatedUsers -eq $true -and @($teams.FederationAllowedDomains).Count -eq 0) {
            & $add 'Teams' 'External access (federation)' 'Warning' 'Teams external access allows all federated domains (no allow-list)' 'Restrict external access to an allow-list of trusted partner domains in Teams external access settings, or disable federation if not required.'
        }
        elseif ($teams.FederationAvailable) {
            & $add 'Teams' 'External access (federation)' 'OK' 'Teams external access is not open to all federated domains.' 'No action required.'
        }
        if ($teams.AnonymousMeetingPolicyCount -gt 0) {
            & $add 'Teams' 'Anonymous meeting join' 'Warning' "$($teams.AnonymousMeetingPolicyCount) Teams meeting policy(ies) allow anonymous users to join" 'Disable anonymous join in meeting policies unless required, or restrict it to a documented policy for external events.'
        }
        elseif ($teams.MeetingPoliciesAvailable) {
            & $add 'Teams' 'Anonymous meeting join' 'OK' 'No meeting policy allows anonymous users to join.' 'No action required.'
        }
    }
    if ($ext) {
        if ($ext.GuestInviteSetting -eq 'everyone') {
            & $add 'External Collaboration' 'Guest invite permissions' 'Warning' 'Guest invitations are open to everyone (including guests)' 'Restrict guest invitations to admins and selected guest inviter roles in Entra external collaboration settings.'
        }
        else {
            & $add 'External Collaboration' 'Guest invite permissions' 'OK' "Guest invitations are restricted to: $($ext.GuestInviteSetting)." 'No action required.'
        }
        if ($ext.GuestUserRoleDisplay -match 'same access as members') {
            & $add 'External Collaboration' 'Guest user role' 'Warning' 'Guest user role grants guests the same directory access as members' 'Change the guest user access level to restricted (or most restrictive) in Entra external collaboration settings.'
        }
        elseif ($ext.GuestUserRoleDisplay) {
            & $add 'External Collaboration' 'Guest user role' 'OK' "Guest user role: $($ext.GuestUserRoleDisplay)." 'No action required.'
        }
    }

    # ---- Devices and governance ----
    if ($dev) {
        if ($dev.IntuneAvailable -and $dev.IntuneNonCompliant -gt 0) {
            & $add 'Devices' 'Intune compliance' 'Critical' "$($dev.IntuneNonCompliant) Intune-managed device(s) are non-compliant" 'Remediate non-compliant devices and enforce compliance via Conditional Access so non-compliant devices cannot access corporate data.'
        }
        elseif ($dev.IntuneAvailable) {
            & $add 'Devices' 'Intune compliance' 'OK' 'No non-compliant Intune-managed devices were reported.' 'No action required.'
        }
        if ($dev.DevicesAvailable) {
            if ($dev.UnmanagedCount -gt 0) {
                & $add 'Devices' 'Entra device management' 'Warning' "$($dev.UnmanagedCount) Entra device(s) are not marked as managed" 'Review unmanaged device registrations, require Intune enrollment for corporate devices via Conditional Access, and remove stale registrations.'
            }
            else {
                & $add 'Devices' 'Entra device management' 'OK' 'All Entra devices are marked as managed.' 'No action required.'
            }
            if ($dev.StaleDeviceCount -gt 0) {
                & $add 'Devices' 'Stale devices' 'Warning' "$($dev.StaleDeviceCount) device(s) have not signed in for $($t.StaleDeviceDays)+ days or have never signed in" 'Review stale device records and delete devices that are no longer in use to reduce the attack surface and keep compliance reporting accurate.'
            }
            else {
                & $add 'Devices' 'Stale devices' 'OK' "No devices are stale beyond $($t.StaleDeviceDays) days." 'No action required.'
            }
        }
    }
    if ($ag) {
        if (-not $auditFindingAdded -and $ag.AuditLogConfigAvailable) {
            if ($ag.UnifiedAuditLogEnabled -eq $false) {
                & $add 'Audit & Governance' 'Unified audit log' 'Critical' 'Exchange Online unified audit log ingestion is disabled' 'Enable unified audit log ingestion so mailbox, admin and sign-in activity is retained for investigation.'
            }
            else {
                & $add 'Audit & Governance' 'Unified audit log' 'OK' 'Unified audit log ingestion is enabled.' 'No action required.'
            }
        }
        if ($ag.DiagnosticSettingsAvailable) {
            if ($ag.DiagnosticSettingCount -eq 0) {
                & $add 'Audit & Governance' 'Entra diagnostic settings' 'Warning' 'No Entra diagnostic settings export sign-in/audit logs' 'Create an Entra diagnostic setting to send sign-in and audit logs to a Log Analytics workspace, Event Hub or storage account for retention/SIEM.'
            }
            else {
                & $add 'Audit & Governance' 'Entra diagnostic settings' 'OK' "$($ag.DiagnosticSettingCount) Entra diagnostic setting(s) export sign-in/audit logs." 'No action required.'
            }
        }
        if ($ag.GroupUnifiedSettingFound) {
            if ($ag.GroupExpirationEnabled -eq $false) {
                & $add 'Audit & Governance' 'Group expiration' 'Warning' 'Microsoft 365 group expiration is not configured' 'Configure a group expiration policy (for example 180 or 365 days) and an owner notification/approval workflow to keep unused groups from accumulating.'
            }
            else {
                & $add 'Audit & Governance' 'Group expiration' 'OK' "Microsoft 365 group expiration is enabled ($($ag.GroupLifetimeInDays) days)." 'No action required.'
            }
        }
    }
    if ($sscore -and $null -ne $sscore.OverallPercent) {
        if ($sscore.OverallPercent -lt $t.SecureScoreWarnPercent) {
            & $add 'Secure Score' 'Overall Secure Score' 'Critical' "$($sscore.OverallPercent)% overall (below the $($t.SecureScoreWarnPercent)% warning floor)" 'Review Secure Score improvement actions, prioritising identity protection (MFA, Privileged Identity Management), device compliance and data protection controls.'
        }
        elseif ($sscore.OverallPercent -lt $t.SecureScoreGoodPercent) {
            & $add 'Secure Score' 'Overall Secure Score' 'Warning' "$($sscore.OverallPercent)% overall (target at least $($t.SecureScoreGoodPercent)%)" 'Work through the top unimplemented Secure Score controls listed in this report, starting with the highest points available.'
        }
        else {
            & $add 'Secure Score' 'Overall Secure Score' 'OK' "$($sscore.OverallPercent)% overall (target at least $($t.SecureScoreGoodPercent)%)" 'No action required; continue reviewing new recommendations.'
        }
    }

    $rowOrder = @{ Critical = 0; Warning = 1; Info = 2; OK = 3 }
    return @($findings | Sort-Object -Property @{ Expression = { $rowOrder[$_.Status] } }, Section, Check)
}

function ConvertTo-ReportCsv {
    <#
    .SYNOPSIS
        Serialises the findings list (including remediation guidance) to CSV text.
    #>
    param([Parameter(Mandatory)]$Data)

    $rows = @(Get-ReportFindings -Data $Data | Select-Object Status, Section, Check, Detail, Remediation)
    # Windows PowerShell 5.1 emits a type-name line unless -NoTypeInformation is passed; PowerShell 6+
    # omits it by default and marks the switch obsolete, so only pass it on 5.1.
    $csvLines = if ($PSVersionTable.PSVersion.Major -ge 6) { $rows | ConvertTo-Csv } else { $rows | ConvertTo-Csv -NoTypeInformation }
    return ($csvLines -join [Environment]::NewLine)
}

function ConvertTo-ReportJson {
    <#
    .SYNOPSIS
        Serialises the complete report data structure (including findings) to indented JSON text.
    #>
    param([Parameter(Mandatory)]$Data)

    $payload = [ordered]@{}
    foreach ($key in @($Data.Keys)) { $payload[$key] = $Data[$key] }
    if (-not $payload.Contains('Findings')) {
        $payload['Findings'] = @(Get-ReportFindings -Data $Data)
    }
    return ($payload | ConvertTo-Json -Depth 10)
}

function Get-ReportCss {
    <#
    .SYNOPSIS
        Loads the report's CSS from Templates/ReportStyles.css (sibling of this module file).
        Falls back to a minimal inline stylesheet if the template file can't be found, so the
        module still produces a readable (if plainer) report even if it's copied out on its own.
    #>
    $templatePath = Join-Path $PSScriptRoot 'Templates/ReportStyles.css'
    if (Test-Path $templatePath) {
        try {
            return (Get-Content -Path $templatePath -Raw -ErrorAction Stop)
        }
        catch {
            Add-ReportWarning -Section 'Rendering' -Message "Could not read $templatePath - using fallback styles: $($_.Exception.Message)"
        }
    }
    else {
        Add-ReportWarning -Section 'Rendering' -Message "Template file not found at $templatePath - using fallback styles."
    }
    return @'
:root { --bg:#0f172a; --panel:#fff; --panel-border:#e2e8f0; --text:#1e293b; --muted:#64748b; --good:#16a34a; --warn:#d97706; --bad:#dc2626; --bg-page:#f1f5f9; }
body { font-family: Segoe UI, Arial, sans-serif; margin:0; background:var(--bg-page); color:var(--text); }
header { background:var(--bg); color:#fff; padding:24px; } main { padding:24px; max-width:1100px; margin:0 auto; }
table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--panel-border); margin-top:10px; }
th, td { text-align:left; padding:8px 12px; border-bottom:1px solid var(--panel-border); }
.pill { padding:2px 9px; border-radius:999px; font-size:11px; font-weight:600; }
.pill-good { background:#dcfce7; color:var(--good); } .pill-warn { background:#fef3c7; color:var(--warn); } .pill-bad { background:#fee2e2; color:var(--bad); }
'@
}

function New-HtmlReport {
    param([Parameter(Mandatory)][hashtable]$Data)

    $ti   = $Data.TenantInfo
    $u    = $Data.Users
    $g    = $Data.Groups
    $lic  = $Data.Licenses
    $roles = $Data.AdminRoles
    $ca   = $Data.ConditionalAccess
    $mfa  = $Data.Mfa
    $apps = $Data.Applications
    $exo  = $Data.ExchangeOnline
    $spo  = $Data.SharePoint
    $sscore = $Data.SecureScore
    $usettings = $Data.UserSettings
    $da   = $Data.DomainAuth
    $pim  = $Data.PrivilegedAccess
    $appc = $Data.AppCredentials
    $mf   = $Data.MailboxForwarding
    $li   = $Data.LicenseIntelligence
    $am   = $Data.AuthMethods
    $ru   = $Data.RiskyUsers
    $exs  = $Data.ExchangeSecurity
    $teams = $Data.Teams
    $ext  = $Data.ExternalCollaboration
    $dev  = $Data.Devices
    $ag   = $Data.AuditGovernance
    $t    = Get-ReportThresholds -Data $Data
    if ($Data.Contains('Findings') -and $null -ne $Data['Findings']) {
        $findings = @($Data['Findings'])
    }
    else {
        $findings = @(Get-ReportFindings -Data $Data)
    }
    $critCount = @($findings | Where-Object { $_.Status -eq 'Critical' }).Count
    $warnCount = @($findings | Where-Object { $_.Status -eq 'Warning' }).Count
    $okCount = @($findings | Where-Object { $_.Status -eq 'OK' }).Count

    $sb = [System.Text.StringBuilder]::new()

    [void]$sb.AppendLine(@"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Tenant Configuration Report$(if ($ti) { " - $([System.Net.WebUtility]::HtmlEncode($ti.DisplayName))" })</title>
<style>
$(Get-ReportCss)
</style>
</head>
<body>
<header>
  <h1>Tenant Configuration Report$(if ($ti) { " &mdash; $([System.Net.WebUtility]::HtmlEncode($ti.DisplayName))" })</h1>
  <div class="meta">Generated $($Data.Meta.GeneratedAt) by $($Data.Meta.RunBy) &nbsp;|&nbsp; Tenant ID: $($Data.Meta.TenantId)</div>
  $(if ($Data.Meta.IsSample) { '<div class="meta" style="margin-top:8px;color:#fcd34d;font-weight:600;">SAMPLE REPORT &mdash; built-in fictitious data. No live tenant was queried.</div>' })
</header>
<nav>
  <a href="#dashboard">Dashboard</a>
  <a href="#findings">Findings</a>
  <a href="#tenant">Tenant</a>
  <a href="#domainauth">Domain Auth</a>
  <a href="#users">Users</a>
  <a href="#groups">Groups</a>
  <a href="#licenses">Licenses</a>
  <a href="#licenseintelligence">License Intelligence</a>
  <a href="#roles">Admin Roles</a>
  <a href="#pim">Privileged Access</a>
  <a href="#ca">Conditional Access</a>
  <a href="#mfa">MFA</a>
  <a href="#authmethods">Auth Methods</a>
  <a href="#riskyusers">Risky Users</a>
  <a href="#apps">Applications</a>
  <a href="#appcreds">App Credentials</a>
  <a href="#exo">Exchange Online</a>
  <a href="#exosecurity">Exchange Security</a>
  <a href="#mailforwarding">Mail Forwarding</a>
  <a href="#spo">SharePoint</a>
  <a href="#teams">Teams</a>
  <a href="#externalcollab">External Collaboration</a>
  <a href="#devices">Devices</a>
  <a href="#auditgovernance">Audit &amp; Governance</a>
  <a href="#securescore">Secure Score</a>
  <a href="#usersettings">User Settings</a>
  <a href="#drift">Change Since Last Run</a>
</nav>
<main>
<div class="toolbar no-print">
  <input type="search" id="tableSearch" placeholder="Search all tables (e.g. critical, admin, MFA, forwarding)..." aria-label="Search report tables">
  <button type="button" id="clearSearch">Clear</button>
  <span id="searchSummary" class="search-summary" aria-live="polite"></span>
</div>
"@)

    $narrative = New-NarrativeSummary -Data $Data
    [void]$sb.AppendLine("<div class=""card"" style=""margin-bottom:20px;""><div class=""label"">Executive Summary</div><p style=""margin:8px 0 0 0; font-size:14px; line-height:1.5;"">$([System.Net.WebUtility]::HtmlEncode($narrative))</p></div>")

    # ---- Dashboard ----
    [void]$sb.AppendLine('<h2 id="dashboard">Dashboard</h2><div class="dashboard">')

    if ($findings.Count -gt 0) {
        $findCls = if ($critCount -gt 0) { 'pill-bad' } elseif ($warnCount -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Actionable Findings</div><div class="value"><span class="pill $findCls">$critCount critical</span></div><div class="sub">$warnCount warning(s) &middot; $okCount ok</div></div>
"@)
    }
    if ($ti) {
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Tenant</div><div class="value" style="font-size:16px">$([System.Net.WebUtility]::HtmlEncode($ti.DisplayName))</div><div class="sub">$($ti.DefaultDomain)</div></div>
"@)
    }
    if ($u) {
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Users</div><div class="value">$(Format-Number $u.Total)</div><div class="sub">$(Format-Number $u.Enabled) enabled &middot; $(Format-Number $u.Guests) guests</div></div>
<div class="card"><div class="label">Stale Accounts ($($t.StaleAccountDays)d+)</div><div class="value">$(Format-Number $u.StaleOver90Days)</div><div class="sub">no recent sign-in</div></div>
"@)
    }
    if ($g) {
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Groups</div><div class="value">$(Format-Number $g.Total)</div><div class="sub">$(Format-Number $g.OwnerlessGroups) ownerless</div></div>
"@)
    }
    if ($lic -and $lic.Detail) {
        $avgUsed = if (@($lic.Detail).Count -gt 0) { [math]::Round((($lic.Detail | Measure-Object -Property PercentUsed -Average).Average), 0) } else { 0 }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">License SKUs</div><div class="value">$(@($lic.Detail).Count)</div><div class="sub">avg $avgUsed% consumed</div></div>
"@)
    }
    if ($roles) {
        $gaClass = if ($roles.GlobalAdminCount -ge 2 -and $roles.GlobalAdminCount -le 4) { 'pill-good' } elseif ($roles.GlobalAdminCount -gt 4) { 'pill-warn' } else { 'pill-bad' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Global Admins</div><div class="value">$($roles.GlobalAdminCount)</div><div class="sub"><span class="pill $gaClass">$(if ($roles.GlobalAdminCount -ge 2 -and $roles.GlobalAdminCount -le 4) { 'healthy range' } elseif ($roles.GlobalAdminCount -gt 4) { 'review - high count' } else { 'below recommended min (2)' })</span></div></div>
"@)
    }
    if ($ca) {
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Conditional Access</div><div class="value">$($ca.Total)</div><div class="sub">$($ca.Enabled) enabled &middot; $($ca.ReportOnly) report-only</div></div>
"@)
    }
    if ($mfa) {
        $mfaClass = if ($mfa.PercentMfaCapable -ge $t.MfaGoodPercent) { 'pill-good' } elseif ($mfa.PercentMfaCapable -ge $t.MfaWarnPercent) { 'pill-warn' } else { 'pill-bad' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">MFA Capable</div><div class="value">$($mfa.PercentMfaCapable)%</div><div class="sub"><span class="pill $mfaClass">$(Format-Number $mfa.AdminsWithoutMfa) admins without MFA</span></div></div>
"@)
    }
    if ($exo) {
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Mailboxes</div><div class="value">$(Format-Number $exo.TotalMailboxes)</div><div class="sub">$($exo.TransportRuleCount) mail flow rules</div></div>
"@)
    }
    if ($spo) {
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">SharePoint Storage</div><div class="value">$($spo.TotalStorageUsedGb) GB</div><div class="sub">$(Format-Number $spo.SiteCount) sites</div></div>
"@)
    }
    if ($sscore) {
        $ssCls = if ($sscore.OverallPercent -ge $t.SecureScoreGoodPercent) { 'pill-good' } elseif ($sscore.OverallPercent -ge $t.SecureScoreWarnPercent) { 'pill-warn' } else { 'pill-bad' }
        $catSummary = if ($sscore.Categories -and @($sscore.Categories).Count -gt 0) {
            $catParts = @($sscore.Categories | ForEach-Object {
                $pctText = if ($null -ne $_.Percent) { "$($_.Percent)%" } else { 'N/A' }
                "$($_.Name): $pctText"
            })
            $catParts -join ' &middot; '
        }
        else {
            $idPctText = if ($null -ne $sscore.IdentityPercent) { "$($sscore.IdentityPercent)%" } else { 'N/A' }
            $devPctText = if ($null -ne $sscore.DevicePercent) { "$($sscore.DevicePercent)%" } else { 'N/A' }
            "Identity: $idPctText &middot; Device: $devPctText"
        }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Secure Score</div><div class="value"><span class="pill $ssCls">$($sscore.OverallPercent)%</span></div><div class="sub">$catSummary</div></div>
"@)
    }
    if ($usettings) {
        $riskyCount = @(
            $usettings.UsersCanRegisterApps, $usettings.UsersCanCreateSecurityGroups, $usettings.UsersCanCreateTenants
        ) | Where-Object { $_ -eq $true } | Measure-Object | Select-Object -ExpandProperty Count
        $usCls = if ($riskyCount -eq 0) { 'pill-good' } elseif ($riskyCount -le 1) { 'pill-warn' } else { 'pill-bad' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">User Settings</div><div class="value"><span class="pill $usCls">$riskyCount</span></div><div class="sub">permissive default(s) enabled</div></div>
"@)
    }
    if ($da) {
        $daCls = if ($da.DomainsWithIssues -eq 0) { 'pill-good' } elseif ($da.DomainsWithIssues -lt $da.DomainsChecked) { 'pill-warn' } else { 'pill-bad' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Domain Auth</div><div class="value">$(Format-Number $da.DomainsChecked)</div><div class="sub"><span class="pill $daCls">$(Format-Number $da.DomainsWithIssues) with SPF/DKIM/DMARC gaps</span></div></div>
"@)
    }
    if ($pim) {
        $pimCls = if ($pim.PermanentCount -eq 0) { 'pill-good' } elseif ($pim.PermanentGlobalAdmins -gt 0) { 'pill-bad' } else { 'pill-warn' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Permanent Role Assignments</div><div class="value">$(Format-Number $pim.PermanentCount)</div><div class="sub"><span class="pill $pimCls">$(Format-Number $pim.PermanentGlobalAdmins) permanent Global Admin(s)</span></div></div>
"@)
    }
    if ($appc) {
        $acCls = if ($appc.Expired -gt 0 -or $appc.Within30 -gt 0) { 'pill-bad' } elseif ($appc.ActionRequired -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">App Credentials &le;$($t.AppCredentialWarnDays)d</div><div class="value">$(Format-Number $appc.ActionRequired)</div><div class="sub"><span class="pill $acCls">$(Format-Number $appc.Expired) expired &middot; $(Format-Number $appc.Within30) &le;$($t.AppCredentialCriticalDays)d</span></div></div>
"@)
    }
    if ($mf) {
        $mfCls = if ($mf.ExternalForwardingCount -gt 0 -or $mf.InboxRuleSuspiciousCount -gt 0) { 'pill-bad' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">External Mail Forwarding</div><div class="value">$(Format-Number $mf.ExternalForwardingCount)</div><div class="sub"><span class="pill $mfCls">$(Format-Number $mf.InboxRuleSuspiciousCount) suspicious inbox rule(s)</span></div></div>
"@)
    }
    if ($li) {
        $capCount = @($li.Capabilities | Where-Object { $_.Detected }).Count
        $capTotal = @($li.Capabilities).Count
        $liCls = if ($li.GroupLicenseErrorCount -gt 0) { 'pill-bad' } elseif ($li.ExpiringWithin90Days -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">License Intelligence</div><div class="value">$capCount / $capTotal</div><div class="sub"><span class="pill $liCls">$(Format-Number $li.GroupLicenseErrorCount) group license error(s)</span></div></div>
"@)
    }
    if ($ru) {
        $ruCls = if ($ru.ConfirmedCompromised -gt 0) { 'pill-bad' } elseif ($ru.OpenCount -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Risky Users</div><div class="value">$(Format-Number $ru.OpenCount)</div><div class="sub"><span class="pill $ruCls">$(Format-Number $ru.ConfirmedCompromised) confirmed compromised</span></div></div>
"@)
    }
    if ($am) {
        $amPctText = if ($null -ne $am.MfaRegisteredPercent) { "$($am.MfaRegisteredPercent)%" } else { 'N/A' }
        $amCls = if ($null -ne $am.MfaRegisteredPercent -and $am.MfaRegisteredPercent -ge $t.MfaGoodPercent) { 'pill-good' } elseif ($null -ne $am.MfaRegisteredPercent -and $am.MfaRegisteredPercent -ge $t.MfaWarnPercent) { 'pill-warn' } else { 'pill-bad' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">MFA Registered (Registration Report)</div><div class="value">$amPctText</div><div class="sub"><span class="pill $amCls">$(Format-Number $am.PasswordlessCapable) passwordless capable</span></div></div>
"@)
    }
    if ($exs) {
        $exsCore = @(
            ($exs.UnifiedAuditLogEnabled -eq $true),
            ($exs.AntiPhishEnabledCount -gt 0),
            ($exs.SafeLinksEnabledCount -gt 0),
            ($exs.SafeAttachmentsEnabledCount -gt 0)
        ) | Where-Object { $_ } | Measure-Object | Select-Object -ExpandProperty Count
        $exsCls = if ($exsCore -eq 4) { 'pill-good' } elseif ($exsCore -ge 2) { 'pill-warn' } else { 'pill-bad' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Exchange Security Baseline</div><div class="value">$exsCore / 4</div><div class="sub"><span class="pill $exsCls">audit log, anti-phish, Safe Links, Safe Attachments</span></div></div>
"@)
    }
    if ($teams) {
        $teamsCls = if ($teams.AnonymousMeetingPolicyCount -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Teams</div><div class="value">$(Format-Number $teams.TotalTeams)</div><div class="sub"><span class="pill $teamsCls">$(Format-Number $teams.AnonymousMeetingPolicyCount) policy(ies) allow anonymous join</span></div></div>
"@)
    }
    if ($ext) {
        $extInbound = $ext.DefaultInboundAccessType
        $extCls = if ($extInbound -eq 'blocked') { 'pill-good' } elseif ($extInbound -eq 'allowed') { 'pill-warn' } else { 'pill-neutral' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Cross-Tenant Default</div><div class="value"><span class="pill $extCls">Inbound: $([System.Net.WebUtility]::HtmlEncode([string]$extInbound))</span></div><div class="sub">$(Format-Number $ext.PartnerCount) configured partner(s)</div></div>
"@)
    }
    if ($dev) {
        $devValue = if ($dev.IntuneAvailable -and $null -ne $dev.IntuneCompliancePercent) { "$($dev.IntuneCompliancePercent)%" } else { Format-Number $dev.DevicesTotal }
        $devCls = if ($dev.IntuneNonCompliant -gt 0) { 'pill-bad' } elseif ($dev.StaleDeviceCount -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Devices</div><div class="value">$devValue</div><div class="sub"><span class="pill $devCls">$(Format-Number $dev.IntuneNonCompliant) non-compliant &middot; $(Format-Number $dev.DevicesTotal) total</span></div></div>
"@)
    }
    if ($ag) {
        $agCls = if ($ag.GroupExpirationEnabled -eq $false) { 'pill-warn' } elseif ($ag.InProgressAccessReviewCount -gt 0) { 'pill-good' } else { 'pill-neutral' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">Governance</div><div class="value">$(Format-Number $ag.AccessReviewCount) / $(Format-Number $ag.AccessPackageCount)</div><div class="sub"><span class="pill $agCls">$(Format-Number $ag.InProgressAccessReviewCount) access review(s) in progress</span></div></div>
"@)
    }
    if ($spo -and $spo.SiteOwnerDataAvailable) {
        $spoOwnCls = if ($spo.OwnerlessSiteCount -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<div class="card"><div class="label">SharePoint Ownerless Sites</div><div class="value">$(Format-Number $spo.OwnerlessSiteCount)</div><div class="sub"><span class="pill $spoOwnCls">$(Format-Number $spo.AnonymousSiteCount) site(s) allow anonymous sharing</span></div></div>
"@)
    }
    [void]$sb.AppendLine('</div>')

    # ---- Findings & Remediation ----
    [void]$sb.AppendLine('<h2 id="findings">Findings &amp; Remediation</h2>')
    [void]$sb.AppendLine('<p class="note">Actionable checks across the report with suggested remediation guidance. Use the search box above to filter rows, or click a column heading to sort.</p>')
    if ($findings.Count -gt 0) {
        [void]$sb.AppendLine("<p class=""note"">$critCount critical, $warnCount warning, $okCount ok.</p>")
        [void]$sb.AppendLine('<table class="findings"><tr><th>Status</th><th>Section</th><th>Check</th><th>Detail</th><th>Remediation</th></tr>')
        foreach ($f in $findings) {
            $fCls = switch ($f.Status) { 'Critical' { 'pill-bad' } 'Warning' { 'pill-warn' } 'OK' { 'pill-good' } default { 'pill-warn' } }
            [void]$sb.AppendLine("<tr><td><span class=""pill $fCls"">$([System.Net.WebUtility]::HtmlEncode([string]$f.Status))</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$f.Section))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$f.Check))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$f.Detail))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$f.Remediation))</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }
    else {
        [void]$sb.AppendLine('<p class="note">No findings were generated from the collected data.</p>')
    }

    # ---- Tenant / Domains ----
    [void]$sb.AppendLine('<h2 id="tenant">Tenant &amp; Domains</h2>')
    if ($ti) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Display Name</th><td>$([System.Net.WebUtility]::HtmlEncode($ti.DisplayName))</td></tr>
<tr><th>Tenant ID</th><td>$($ti.TenantId)</td></tr>
<tr><th>Default Domain</th><td>$($ti.DefaultDomain)</td></tr>
<tr><th>Country / City</th><td>$($ti.Country) / $($ti.City)</td></tr>
<tr><th>Hybrid / On-Prem Sync</th><td>$($ti.OnPremisesSyncOn)</td></tr>
<tr><th>Technical Notification Emails</th><td>$([System.Net.WebUtility]::HtmlEncode($ti.TechNotifyEmails))</td></tr>
</table>
<table><tr><th>Domain</th><th>Default</th><th>Type</th></tr>
"@)
        foreach ($d in $ti.VerifiedDomains) {
            [void]$sb.AppendLine("<tr><td>$($d.Name)</td><td>$($d.IsDefault)</td><td>$($d.Type)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Tenant info unavailable - see warnings.</div>')
    }

    # ---- Domain Auth (SPF / DKIM / DMARC) ----
    [void]$sb.AppendLine('<h2 id="domainauth">Domain Email Authentication (SPF / DKIM / DMARC)</h2>')
    if ($da -and $da.Detail) {
        [void]$sb.AppendLine(@"
<p class="note">DNS records for customer-owned verified domains. Microsoft-managed *.onmicrosoft.com domains are excluded.</p>
<table>
<tr><th>Domains Checked</th><td>$(Format-Number $da.DomainsChecked)</td></tr>
<tr><th>SPF: strict (-all)</th><td>$(Format-Number $da.SpfStrict)</td></tr>
<tr><th>SPF: permissive / weak</th><td>$(Format-Number $da.SpfPermissive)</td></tr>
<tr><th>SPF: missing</th><td>$(Format-Number $da.SpfMissing)</td></tr>
<tr><th>DMARC: enforced (quarantine/reject)</th><td>$(Format-Number $da.DmarcEnforced)</td></tr>
<tr><th>DMARC: p=none</th><td>$(Format-Number $da.DmarcNone)</td></tr>
<tr><th>DMARC: missing</th><td>$(Format-Number $da.DmarcMissing)</td></tr>
<tr><th>DKIM: missing</th><td>$(Format-Number $da.DkimMissing)</td></tr>
</table>
<table><tr><th>Domain</th><th>SPF</th><th>SPF Record</th><th>DMARC</th><th>DMARC Record</th><th>DKIM selector1</th><th>DKIM selector2</th></tr>
"@)
        foreach ($d in $da.Detail) {
            $spfCls = switch ($d.SpfStatus) { 'HardFail' { 'pill-good' }; 'Missing' { 'pill-bad' }; default { 'pill-warn' } }
            $dmarcCls = switch ($d.DmarcPolicy) { 'Reject' { 'pill-good' }; 'Quarantine' { 'pill-good' }; 'Missing' { 'pill-bad' }; default { 'pill-warn' } }
            $dkim1Cls = if ($d.DkimSelector1) { 'pill-good' } else { 'pill-bad' }
            $dkim2Cls = if ($d.DkimSelector2) { 'pill-good' } else { 'pill-bad' }
            [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($d.Domain))</td><td><span class=""pill $spfCls"">$($d.SpfStatus)</span></td><td><code>$([System.Net.WebUtility]::HtmlEncode($d.SpfRecord))</code></td><td><span class=""pill $dmarcCls"">$($d.DmarcPolicy)</span></td><td><code>$([System.Net.WebUtility]::HtmlEncode($d.DmarcRecord))</code></td><td><span class=""pill $dkim1Cls"">$(if ($d.DkimSelector1) { 'Configured' } else { 'Missing' })</span></td><td><span class=""pill $dkim2Cls"">$(if ($d.DkimSelector2) { 'Configured' } else { 'Missing' })</span></td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Domain authentication data unavailable - see warnings.</div>')
    }

    # ---- Users ----
    [void]$sb.AppendLine('<h2 id="users">Users</h2>')
    if ($u) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Total</th><td>$(Format-Number $u.Total)</td></tr>
<tr><th>Enabled / Disabled</th><td>$(Format-Number $u.Enabled) / $(Format-Number $u.Disabled)</td></tr>
<tr><th>Members / Guests</th><td>$(Format-Number $u.Members) / $(Format-Number $u.Guests)</td></tr>
<tr><th>Cloud-only / Hybrid-synced</th><td>$(Format-Number $u.CloudOnly) / $(Format-Number $u.HybridSynced)</td></tr>
<tr><th>Licensed / Unlicensed</th><td>$(Format-Number $u.Licensed) / $(Format-Number $u.Unlicensed)</td></tr>
<tr><th>No sign-in in $($t.StaleAccountDays)+ days</th><td>$(Format-Number $u.StaleOver90Days)</td></tr>
</table>
<p class="note">Full per-user detail ($(Format-Number $u.Total) rows) is included in the Markdown/CSV-friendly export; the HTML dashboard shows summary counts only to keep this page readable.</p>
"@)
    } else {
        [void]$sb.AppendLine('<div class="skipped">User data unavailable - see warnings.</div>')
    }

    # ---- Groups ----
    [void]$sb.AppendLine('<h2 id="groups">Groups</h2>')
    if ($g) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Total</th><td>$(Format-Number $g.Total)</td></tr>
<tr><th>Microsoft 365 Groups</th><td>$(Format-Number $g.Microsoft365Groups)</td></tr>
<tr><th>Security Groups</th><td>$(Format-Number $g.SecurityGroups)</td></tr>
<tr><th>Mail-Enabled Security</th><td>$(Format-Number $g.MailEnabledSecurity)</td></tr>
<tr><th>Distribution Groups</th><td>$(Format-Number $g.DistributionGroups)</td></tr>
<tr><th>Dynamic Groups</th><td>$(Format-Number $g.DynamicGroups)</td></tr>
<tr><th>Ownerless Groups</th><td>$(Format-Number $g.OwnerlessGroups)</td></tr>
</table>
"@)
    } else {
        [void]$sb.AppendLine('<div class="skipped">Group data unavailable - see warnings.</div>')
    }

    # ---- Licenses ----
    [void]$sb.AppendLine('<h2 id="licenses">Licenses</h2>')
    if ($lic -and $lic.Detail) {
        [void]$sb.AppendLine('<table><tr><th>SKU</th><th>Consumed</th><th>Enabled</th><th>Available</th><th>% Used</th></tr>')
        foreach ($s in ($lic.Detail | Sort-Object PercentUsed -Descending)) {
            $licWarnThreshold = [math]::Max(0, $t.LicenseNearLimitPercent - 15)
            $cls = if ($s.NearLimit) { 'pill-bad' } elseif ($s.PercentUsed -ge $licWarnThreshold) { 'pill-warn' } else { 'pill-good' }
            [void]$sb.AppendLine("<tr><td>$($s.SkuPartNumber)</td><td>$(Format-Number $s.Consumed)</td><td>$(Format-Number $s.Enabled)</td><td>$(Format-Number $s.Available)</td><td><span class=""pill $cls"">$($s.PercentUsed)%</span></td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">License data unavailable - see warnings.</div>')
    }

    # ---- Licensing Intelligence ----
    [void]$sb.AppendLine('<h2 id="licenseintelligence">Licensing Intelligence</h2>')
    if ($li) {
        [void]$sb.AppendLine(@"
<p class="note">Capabilities are derived from enabled service plans in subscribed SKUs. Subscription lifecycle dates come from Entra commerce subscriptions; group-based licensing errors come from per-user license assignment states.</p>
<table>
<tr><th>Entra ID P1</th><td><span class="pill $(if ($li.HasEntraIdP1) { 'pill-good' } else { 'pill-bad' })">$(if ($li.HasEntraIdP1) { 'Detected' } else { 'Not detected' })</span></td></tr>
<tr><th>Entra ID P2</th><td><span class="pill $(if ($li.HasEntraIdP2) { 'pill-good' } else { 'pill-warn' })">$(if ($li.HasEntraIdP2) { 'Detected' } else { 'Not detected' })</span></td></tr>
<tr><th>Defender for Office 365 P1</th><td><span class="pill $(if ($li.HasDefenderForOfficeP1) { 'pill-good' } else { 'pill-warn' })">$(if ($li.HasDefenderForOfficeP1) { 'Detected' } else { 'Not detected' })</span></td></tr>
<tr><th>Defender for Office 365 P2</th><td><span class="pill $(if ($li.HasDefenderForOfficeP2) { 'pill-good' } else { 'pill-warn' })">$(if ($li.HasDefenderForOfficeP2) { 'Detected' } else { 'Not detected' })</span></td></tr>
<tr><th>Microsoft Intune</th><td><span class="pill $(if ($li.HasIntune) { 'pill-good' } else { 'pill-warn' })">$(if ($li.HasIntune) { 'Detected' } else { 'Not detected' })</span></td></tr>
</table>
<table><tr><th>Capability</th><th>Detected</th><th>Seats</th><th>SKUs</th></tr>
"@)
        foreach ($cap in $li.Capabilities) {
            [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($cap.Capability))</td><td><span class=""pill $(if ($cap.Detected) { 'pill-good' } else { 'pill-bad' })"">$(if ($cap.Detected) { 'Yes' } else { 'No' })</span></td><td>$(Format-Number $cap.Seats)</td><td>$([System.Net.WebUtility]::HtmlEncode((@($cap.Skus) -join ', ')))</td></tr>")
        }
        [void]$sb.AppendLine('</table>')

        if (-not $li.GroupLicenseErrorsAvailable) {
            [void]$sb.AppendLine('<p class="note">Group-based licensing errors could not be read from Graph - see warnings.</p>')
        }
        elseif ($li.GroupLicenseErrorCount -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Group-based licensing errors: $($li.GroupLicenseErrorCount) (showing up to 100):</p>")
            [void]$sb.AppendLine('<table><tr><th>User</th><th>UPN</th><th>SKU</th><th>Assigned By Group</th><th>State</th><th>Error</th></tr>')
            foreach ($e in $li.GroupLicenseErrors) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$e.User))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$e.UserPrincipalName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$e.Sku))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$e.AssignedByGroup))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$e.State))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$e.Error))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">No group-based licensing assignment errors found.</p>')
        }

        if (-not $li.SubscriptionDataAvailable) {
            [void]$sb.AppendLine('<p class="note">Commerce subscription lifecycle data could not be read from Graph - see warnings.</p>')
        }
        elseif ($li.SubscriptionCount -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Subscriptions: $($li.SubscriptionCount) &middot; trials: $($li.TrialCount) &middot; due for lifecycle action within $($t.SubscriptionExpiryWarnDays) days: $($li.ExpiringWithin90Days)</p>")
            [void]$sb.AppendLine('<table><tr><th>SKU</th><th>Status</th><th>Licenses</th><th>Trial</th><th>Next Lifecycle</th><th>Days Remaining</th></tr>')
            foreach ($sub in $li.Subscriptions) {
                $subCls = if ($sub.ExpiringSoon) { 'pill-bad' } else { 'pill-good' }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$sub.SkuPartNumber))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sub.Status))</td><td>$(Format-Number $sub.TotalLicenses)</td><td>$($sub.IsTrial)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sub.NextLifecycleDateTime))</td><td><span class=""pill $subCls"">$(if ($null -ne $sub.DaysUntilLifecycle) { [string]$sub.DaysUntilLifecycle } else { 'n/a' })</span></td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">No commerce subscription records were returned.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Licensing intelligence unavailable - see warnings.</div>')
    }

    # ---- Admin Roles ----
    [void]$sb.AppendLine('<h2 id="roles">Admin Roles</h2>')
    if ($roles -and $roles.Detail) {
        [void]$sb.AppendLine('<table><tr><th>Role</th><th>Members</th><th>Who</th></tr>')
        foreach ($r in $roles.Detail) {
            [void]$sb.AppendLine("<tr><td>$($r.RoleName)</td><td>$($r.MemberCount)</td><td>$([System.Net.WebUtility]::HtmlEncode($r.Members))</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Admin role data unavailable - see warnings.</div>')
    }

    # ---- Privileged Access (PIM) ----
    [void]$sb.AppendLine('<h2 id="pim">Privileged Access (PIM)</h2>')
    if ($pim) {
        [void]$sb.AppendLine(@"
<p class="note">Permanent assignments are always active; eligible assignments are activated on demand via PIM. Time-bound = active but expires.</p>
<table>
<tr><th>Active privileged assignments</th><td>$(Format-Number $pim.TotalActive)</td></tr>
<tr><th>Permanent</th><td>$(Format-Number $pim.PermanentCount)</td></tr>
<tr><th>Time-bound</th><td>$(Format-Number $pim.TimeBoundCount)</td></tr>
<tr><th>Activated (from eligible)</th><td>$(Format-Number $pim.ActivatedCount)</td></tr>
<tr><th>Eligible (not currently active)</th><td>$(Format-Number $pim.EligibleCount)</td></tr>
<tr><th>Permanent Global Admins</th><td>$(Format-Number $pim.PermanentGlobalAdmins)</td></tr>
</table>
"@)
        if (-not $pim.EligibleDataAvailable) {
            [void]$sb.AppendLine('<p class="note">Eligible (PIM) assignments could not be read - likely no Entra ID P2 on this tenant. Active and permanent assignments are still shown.</p>')
        }
        if ($pim.Detail -and @($pim.Detail).Count -gt 0) {
            [void]$sb.AppendLine('<table><tr><th>Role</th><th>Principal</th><th>Type</th><th>Start</th><th>End</th><th>Scope</th></tr>')
            foreach ($row in $pim.Detail) {
                $typeCls = switch ($row.AssignmentType) {
                    'Permanent' { 'pill-bad' }
                    'TimeBound' { 'pill-warn' }
                    'Activated' { 'pill-warn' }
                    default { 'pill-good' }
                }
                $typeLabel = switch ($row.AssignmentType) { 'TimeBound' { 'Time-bound' } default { $row.AssignmentType } }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($row.RoleName))</td><td>$([System.Net.WebUtility]::HtmlEncode($row.PrincipalName))</td><td><span class=""pill $typeCls"">$typeLabel</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$row.StartDateTime))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$row.EndDateTime))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$row.Scope))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        } else {
            [void]$sb.AppendLine('<p class="note">No privileged role assignment schedules returned.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Privileged access (PIM) data unavailable - see warnings.</div>')
    }

    # ---- Conditional Access ----
    [void]$sb.AppendLine('<h2 id="ca">Conditional Access</h2>')
    if ($ca -and $ca.Detail) {
        [void]$sb.AppendLine('<table><tr><th>Policy</th><th>State</th><th>Users</th><th>Apps</th><th>Grant Controls</th></tr>')
        foreach ($p in $ca.Detail) {
            $cls = switch ($p.State) { 'enabled' { 'pill-good' }; 'enabledForReportingButNotEnforced' { 'pill-warn' }; default { 'pill-bad' } }
            [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($p.DisplayName))</td><td><span class=""pill $cls"">$($p.State)</span></td><td>$($p.Users)</td><td>$($p.Apps)</td><td>$($p.GrantControls)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Conditional Access data unavailable - see warnings.</div>')
    }

    # ---- MFA ----
    [void]$sb.AppendLine('<h2 id="mfa">MFA &amp; Authentication Methods</h2>')
    if ($mfa) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Users Reported</th><td>$(Format-Number $mfa.TotalUsersReported)</td></tr>
<tr><th>MFA Capable</th><td>$(Format-Number $mfa.MfaCapable) ($($mfa.PercentMfaCapable)%)</td></tr>
<tr><th>MFA Registered</th><td>$(Format-Number $mfa.MfaRegistered)</td></tr>
<tr><th>Security Defaults Enabled</th><td>$($mfa.SecurityDefaultsEnabled)</td></tr>
<tr><th>Admins without MFA</th><td>$(Format-Number $mfa.AdminsWithoutMfa)$(if ($mfa.AdminsWithoutMfaDetail) { " - $([System.Net.WebUtility]::HtmlEncode($mfa.AdminsWithoutMfaDetail))" })</td></tr>
</table>
"@)
    } else {
        [void]$sb.AppendLine('<div class="skipped">MFA data unavailable - see warnings.</div>')
    }

    # ---- Authentication Methods / Passwordless / Password Protection ----
    [void]$sb.AppendLine('<h2 id="authmethods">Authentication Methods, Passwordless &amp; Password Protection</h2>')
    if ($am) {
        [void]$sb.AppendLine(@"
<p class="note">Authentication method policy state, per-user MFA/passwordless/SSPR registration uptake, and Entra password protection (smart lockout + custom banned passwords).</p>
<table>
<tr><th>Authentication methods policy available</th><td>$($am.PolicyAvailable)</td></tr>
<tr><th>Enabled method configurations</th><td>$(Format-Number $am.EnabledMethodCount)</td></tr>
<tr><th>MFA registered (registration report)</th><td>$(if ($am.RegistrationAvailable) { "$(Format-Number $am.MfaRegistered) / $(Format-Number $am.TotalUsers) ($(if ($null -ne $am.MfaRegisteredPercent) { "$($am.MfaRegisteredPercent)%" } else { 'N/A' }))" } else { 'Unavailable' })</td></tr>
<tr><th>Passwordless capable</th><td>$(if ($am.RegistrationAvailable) { "$(Format-Number $am.PasswordlessCapable) ($(if ($null -ne $am.PasswordlessCapablePercent) { "$($am.PasswordlessCapablePercent)%" } else { 'N/A' }))" } else { 'Unavailable' })</td></tr>
<tr><th>SSPR registered / enabled / capable</th><td>$(if ($am.RegistrationAvailable) { "$(Format-Number $am.SsprRegistered) / $(Format-Number $am.SsprEnabled) / $(Format-Number $am.SsprCapable)" } else { 'Unavailable' })</td></tr>
<tr><th>Admins without MFA registered</th><td>$(if ($am.RegistrationAvailable) { Format-Number $am.AdminsWithoutMfa } else { 'Unavailable' })</td></tr>
</table>
<p class="note">$([System.Net.WebUtility]::HtmlEncode([string]$am.SsprScopeNote))</p>
"@)
        if ($am.Methods -and @($am.Methods).Count -gt 0) {
            [void]$sb.AppendLine('<table><tr><th>Method</th><th>Policy State</th><th>Included Targets</th><th>Excluded Targets</th><th>Scope Summary</th></tr>')
            foreach ($m in $am.Methods) {
                $mCls = switch ($m.State) { 'enabled' { 'pill-good' } 'disabled' { 'pill-warn' } default { 'pill-neutral' } }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$m.Method))</td><td><span class=""pill $mCls"">$([System.Net.WebUtility]::HtmlEncode([string]$m.State))</span></td><td>$($m.IncludeTargetCount)</td><td>$($m.ExcludeTargetCount)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$m.TargetSummary))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        if ($am.RegistrationAvailable -and $am.MethodUsage -and @($am.MethodUsage).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Registered authentication methods across users:</p><table><tr><th>Method</th><th>Users</th></tr>')
            foreach ($mu in $am.MethodUsage) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$mu.Method))</td><td>$(Format-Number $mu.UserCount)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        [void]$sb.AppendLine('<table><tr><th>Password Protection Setting</th><th>Value</th></tr>')
        if ($am.PasswordProtectionAvailable) {
            $bannedCell = if ($null -ne $am.BannedPasswordCheckEnabled) {
                $bannedCls = if ($am.BannedPasswordCheckEnabled) { 'pill-good' } else { 'pill-warn' }
                "<span class=""pill $bannedCls"">$($am.BannedPasswordCheckEnabled)</span>"
            } else { 'Unknown' }
            [void]$sb.AppendLine("<tr><td>Custom banned password check enabled</td><td>$bannedCell</td></tr>")
            [void]$sb.AppendLine("<tr><td>Smart lockout threshold</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$am.LockoutThreshold))</td></tr>")
            [void]$sb.AppendLine("<tr><td>Smart lockout duration (seconds)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$am.LockoutDurationSeconds))</td></tr>")
            [void]$sb.AppendLine("<tr><td>Custom banned passwords configured</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$am.CustomBannedPasswordCount))</td></tr>")
            [void]$sb.AppendLine("<tr><td>On-premises password protection enabled / mode</td><td>$($am.OnPremBannedPasswordCheckEnabled) / $([System.Net.WebUtility]::HtmlEncode([string]$am.OnPremBannedPasswordCheckMode))</td></tr>")
        }
        else {
            [void]$sb.AppendLine('<tr><td colspan="2">Password Rule Settings could not be read from Graph - see warning.</td></tr>')
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Authentication methods data unavailable - see warnings.</div>')
    }

    # ---- Risky Users & Sign-ins ----
    [void]$sb.AppendLine('<h2 id="riskyusers">Identity Protection - Risky Users &amp; Sign-ins</h2>')
    if ($ru) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Open risky users (at risk + confirmed compromised)</th><td>$(Format-Number $ru.OpenCount)</td></tr>
<tr><th>At risk</th><td>$(Format-Number $ru.AtRisk)</td></tr>
<tr><th>Confirmed compromised</th><td>$(Format-Number $ru.ConfirmedCompromised)</td></tr>
<tr><th>High risk (open)</th><td>$(Format-Number $ru.HighRisk)</td></tr>
<tr><th>Remediated / dismissed / confirmed safe</th><td>$(Format-Number $ru.RemediatedCount)</td></tr>
</table>
"@)
        if ($ru.Users -and @($ru.Users).Count -gt 0) {
            [void]$sb.AppendLine('<table><tr><th>User</th><th>UPN</th><th>Risk Level</th><th>Risk State</th><th>Detail</th><th>Last Updated</th></tr>')
            foreach ($uRow in $ru.Users) {
                $rlCls = switch ([string]$uRow.RiskLevel) { 'high' { 'pill-bad' } 'medium' { 'pill-warn' } default { 'pill-good' } }
                $rsCls = if ($uRow.RiskState -eq 'confirmedCompromised') { 'pill-bad' } else { 'pill-warn' }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$uRow.DisplayName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$uRow.UserPrincipalName))</td><td><span class=""pill $rlCls"">$([System.Net.WebUtility]::HtmlEncode([string]$uRow.RiskLevel))</span></td><td><span class=""pill $rsCls"">$([System.Net.WebUtility]::HtmlEncode([string]$uRow.RiskState))</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$uRow.RiskDetail))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$uRow.LastUpdated))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">No open risky users.</p>')
        }
        if (-not $ru.RiskySignInsAvailable) {
            [void]$sb.AppendLine('<p class="note">Risky sign-ins could not be read (requires Entra ID P2 / AuditLog.Read.All) - see warning.</p>')
        }
        elseif ($ru.RiskySignInsCount -gt 0) {
            $shownSignIns = @($ru.RiskySignIns | Select-Object -First 50)
            [void]$sb.AppendLine("<p class=""note"">Risky sign-ins: $($ru.RiskySignInsCount)$(if ($ru.RiskySignInsCount -gt 50) { ' (showing 50 most recent)' })</p>")
            [void]$sb.AppendLine('<table><tr><th>Time</th><th>User</th><th>App</th><th>IP</th><th>Location</th><th>Risk Level</th><th>Status</th></tr>')
            foreach ($sRow in $shownSignIns) {
                $slCls = switch ([string]$sRow.RiskLevelDuringSignIn) { 'high' { 'pill-bad' } 'medium' { 'pill-warn' } default { 'pill-good' } }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$sRow.CreatedDateTime))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sRow.UserPrincipalName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sRow.AppDisplayName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sRow.IpAddress))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sRow.Location))</td><td><span class=""pill $slCls"">$([System.Net.WebUtility]::HtmlEncode([string]$sRow.RiskLevelDuringSignIn))</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$sRow.Status))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">No risky sign-ins returned in the recent sign-in log.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Risky users data unavailable - see warnings.</div>')
    }

    # ---- Applications ----
    [void]$sb.AppendLine('<h2 id="apps">Applications / Service Principals</h2>')
    if ($apps -and $apps.Detail) {
        [void]$sb.AppendLine("<p class=""note"">Total app registrations: $(Format-Number $apps.Total). $($apps.Note)</p>")
        [void]$sb.AppendLine('<table><tr><th>App</th><th>APIs Requested</th><th>Permission Count</th><th>Created</th></tr>')
        foreach ($a in $apps.Detail) {
            [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($a.DisplayName))</td><td>$($a.ResourceApiCount)</td><td>$($a.PermissionCount)</td><td>$($a.Created)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Application data unavailable - see warnings.</div>')
    }

    # ---- Application Credential Expiry ----
    [void]$sb.AppendLine('<h2 id="appcreds">Application Credential Expiry</h2>')
    if ($appc) {
        $appMid = [int][math]::Floor(($t.AppCredentialCriticalDays + $t.AppCredentialWarnDays) / 2)
        [void]$sb.AppendLine(@"
<p class="note">Client secrets and certificates on app registrations that are expired, expire within $($t.AppCredentialWarnDays) days, or have no expiry set. An expired secret breaks integrations silently.</p>
<table>
<tr><th>App registrations</th><td>$(Format-Number $appc.TotalApps)</td></tr>
<tr><th>Credentials (secrets + certificates)</th><td>$(Format-Number $appc.TotalCredentials)</td></tr>
<tr><th>Expired</th><td>$(Format-Number $appc.Expired)</td></tr>
<tr><th>Expiring within $($t.AppCredentialCriticalDays) days</th><td>$(Format-Number $appc.Within30)</td></tr>
<tr><th>Expiring in $($t.AppCredentialCriticalDays + 1)-$appMid days</th><td>$(Format-Number $appc.Within60)</td></tr>
<tr><th>Expiring in $($appMid + 1)-$($t.AppCredentialWarnDays) days</th><td>$(Format-Number $appc.Within90)</td></tr>
<tr><th>No expiry set</th><td>$(Format-Number $appc.NoExpiry)</td></tr>
<tr><th>Healthy (&gt;$($t.AppCredentialWarnDays) days)</th><td>$(Format-Number $appc.Healthy)</td></tr>
</table>
"@)
        if ($appc.Detail -and @($appc.Detail).Count -gt 0) {
            $shown = @($appc.Detail | Select-Object -First 100)
            if (@($appc.Detail).Count -gt 100) {
                [void]$sb.AppendLine("<p class=""note"">Showing the 100 most urgent of $(@($appc.Detail).Count) credential(s); the full list is in the Markdown report.</p>")
            }
            [void]$sb.AppendLine('<table><tr><th>App</th><th>Credential Type</th><th>Credential Name</th><th>Expires</th><th>Days Remaining</th><th>Status</th></tr>')
            foreach ($c in $shown) {
                $cls = switch ($c.Bucket) { 'Expired' { 'pill-bad' }; 'Within30' { 'pill-bad' }; 'Within60' { 'pill-warn' }; 'Within90' { 'pill-warn' }; default { 'pill-warn' } }
                $appMid = [int][math]::Floor(($t.AppCredentialCriticalDays + $t.AppCredentialWarnDays) / 2)
                $label = switch ($c.Bucket) { 'Expired' { 'Expired' }; 'Within30' { "<=$($t.AppCredentialCriticalDays) days" }; 'Within60' { "$($t.AppCredentialCriticalDays + 1)-$appMid days" }; 'Within90' { "$($appMid + 1)-$($t.AppCredentialWarnDays) days" }; default { 'No expiry set' } }
                $daysText = if ($null -eq $c.DaysRemaining) { 'n/a' } elseif ($c.DaysRemaining -lt 0) { "$([math]::Abs($c.DaysRemaining)) day(s) ago" } else { "$($c.DaysRemaining)" }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($c.AppName))</td><td>$($c.CredentialType)</td><td>$([System.Net.WebUtility]::HtmlEncode($c.CredentialName))</td><td>$($c.Expires)</td><td>$daysText</td><td><span class=""pill $cls"">$label</span></td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        } else {
            [void]$sb.AppendLine("<p class=""note"">No credentials are expired, expiring within $($t.AppCredentialWarnDays) days, or missing an expiry date.</p>")
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Application credential data unavailable - see warnings.</div>')
    }

    # ---- Exchange Online ----
    [void]$sb.AppendLine('<h2 id="exo">Exchange Online</h2>')
    if ($exo) {
        [void]$sb.AppendLine('<table><tr><th>Mailbox Type</th><th>Count</th></tr>')
        foreach ($mbxType in $exo.MailboxesByType) {
            [void]$sb.AppendLine("<tr><td>$($mbxType.Type)</td><td>$(Format-Number $mbxType.Count)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
        [void]$sb.AppendLine(@"
<table>
<tr><th>Total Mailboxes</th><td>$(Format-Number $exo.TotalMailboxes)</td></tr>
<tr><th>Mail Flow (Transport) Rules</th><td>$($exo.TransportRuleCount)</td></tr>
<tr><th>Inbound Connectors</th><td>$($exo.InboundConnectorCount)</td></tr>
<tr><th>Outbound Connectors</th><td>$($exo.OutboundConnectorCount)</td></tr>
</table>
"@)
    } else {
        [void]$sb.AppendLine('<div class="skipped">Exchange Online section skipped or unavailable - see warnings.</div>')
    }

    # ---- Exchange Online Security Baseline ----
    [void]$sb.AppendLine('<h2 id="exosecurity">Exchange Online Security Baseline</h2>')
    if ($exs) {
        [void]$sb.AppendLine(@"
<p class="note">Defender for Office 365 / Exchange Online Protection policy posture, DKIM signing, sharing policies, outbound spam and unified audit logging.</p>
<table>
<tr><th>Unified audit log ingestion</th><td>$(if ($exs.AuditLogAvailable) { "<span class=""pill $(if ($exs.UnifiedAuditLogEnabled -eq $true) { 'pill-good' } else { 'pill-bad' })"">$($exs.UnifiedAuditLogEnabled)</span>" } else { 'Unavailable' })</td></tr>
<tr><th>Audit log age limit (days)</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$exs.AuditLogAgeLimitDays))</td></tr>
<tr><th>Anti-phish policies (enabled / total)</th><td>$($exs.AntiPhishEnabledCount) / $(@($exs.AntiPhishPolicies).Count)</td></tr>
<tr><th>Safe Links policies (enabled / total)</th><td>$($exs.SafeLinksEnabledCount) / $(@($exs.SafeLinksPolicies).Count)</td></tr>
<tr><th>Safe Attachments policies (enabled / total)</th><td>$($exs.SafeAttachmentsEnabledCount) / $(@($exs.SafeAttachmentsPolicies).Count)</td></tr>
<tr><th>DKIM signing domains (enabled / disabled)</th><td>$($exs.DkimEnabledCount) / $($exs.DkimDisabledCount)</td></tr>
</table>
"@)
        if ($exs.AntiPhishAvailable -and @($exs.AntiPhishPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Anti-phish policies:</p><table><tr><th>Policy</th><th>Enabled</th><th>Threshold</th><th>Mailbox Intel Action</th><th>Targeted User Action</th><th>Targeted Domain Action</th></tr>')
            foreach ($p in $exs.AntiPhishPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td><span class=""pill $(if ($p.Enabled) { 'pill-good' } else { 'pill-warn' })"">$($p.Enabled)</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.PhishThresholdLevel))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.MailboxIntelligenceProtectionAction))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.TargetedUserProtectionAction))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.TargetedDomainProtectionAction))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.AntiPhishAvailable) { [void]$sb.AppendLine('<p class="note">Anti-phish policies unavailable - see warnings.</p>') }

        if ($exs.AntiSpamAvailable -and @($exs.AntiSpamPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Anti-spam (hosted content filter) policies:</p><table><tr><th>Policy</th><th>Default</th><th>Spam Action</th><th>High Confidence Spam</th><th>Phish Action</th><th>Bulk Action</th></tr>')
            foreach ($p in $exs.AntiSpamPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td>$($p.IsDefault)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.SpamAction))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.HighConfidenceSpamAction))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.PhishSpamAction))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.BulkSpamAction))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.AntiSpamAvailable) { [void]$sb.AppendLine('<p class="note">Anti-spam policies unavailable - see warnings.</p>') }

        if ($exs.MalwareAvailable -and @($exs.MalwarePolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Malware filter policies:</p><table><tr><th>Policy</th><th>Default</th><th>File Filter</th><th>File Type Action</th><th>Action</th></tr>')
            foreach ($p in $exs.MalwarePolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td>$($p.IsDefault)</td><td>$($p.EnableFileFilter)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.FileTypeAction))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Action))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.MalwareAvailable) { [void]$sb.AppendLine('<p class="note">Malware filter policies unavailable - see warnings.</p>') }

        if ($exs.SafeLinksAvailable -and @($exs.SafeLinksPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Safe Links policies:</p><table><tr><th>Policy</th><th>Enabled</th><th>Email</th><th>Teams</th><th>Office</th><th>Click-through Allowed</th><th>Track Clicks</th><th>Internal Senders</th></tr>')
            foreach ($p in $exs.SafeLinksPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td><span class=""pill $(if ($p.Enabled) { 'pill-good' } else { 'pill-warn' })"">$($p.Enabled)</span></td><td>$($p.Email)</td><td>$($p.Teams)</td><td>$($p.Office)</td><td>$($p.AllowClickThrough)</td><td>$($p.TrackClicks)</td><td>$($p.EnableForInternalSenders)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.SafeLinksAvailable) { [void]$sb.AppendLine('<p class="note">Safe Links policies unavailable - see warnings.</p>') }

        if ($exs.SafeAttachmentsAvailable -and @($exs.SafeAttachmentsPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Safe Attachments policies:</p><table><tr><th>Policy</th><th>Enabled</th><th>Action</th><th>Quarantine Tag</th></tr>')
            foreach ($p in $exs.SafeAttachmentsPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td><span class=""pill $(if ($p.Enabled) { 'pill-good' } else { 'pill-warn' })"">$($p.Enabled)</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Action))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.QuarantineTag))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.SafeAttachmentsAvailable) { [void]$sb.AppendLine('<p class="note">Safe Attachments policies unavailable - see warnings.</p>') }

        if ($exs.DkimAvailable -and @($exs.DkimConfigs).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">DKIM signing configuration:</p><table><tr><th>Domain</th><th>Enabled</th><th>Status</th></tr>')
            foreach ($p in $exs.DkimConfigs) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Domain))</td><td><span class=""pill $(if ($p.Enabled) { 'pill-good' } else { 'pill-bad' })"">$($p.Enabled)</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Status))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.DkimAvailable) { [void]$sb.AppendLine('<p class="note">DKIM signing configuration unavailable - see warnings.</p>') }

        if ($exs.SharingPoliciesAvailable -and @($exs.SharingPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Exchange sharing policies:</p><table><tr><th>Policy</th><th>Enabled</th><th>Default</th><th>Domains</th></tr>')
            foreach ($p in $exs.SharingPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td>$($p.Enabled)</td><td>$($p.Default)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Domains))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.SharingPoliciesAvailable) { [void]$sb.AppendLine('<p class="note">Sharing policies unavailable - see warnings.</p>') }

        if ($exs.OutboundSpamAvailable -and @($exs.OutboundSpamPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Outbound spam policies (external auto-forwarding control):</p><table><tr><th>Policy</th><th>Default</th><th>Auto-forwarding Mode</th><th>BCC Suspicious Outbound</th><th>Notify Outbound Spam</th></tr>')
            foreach ($p in $exs.OutboundSpamPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td>$($p.IsDefault)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.AutoForwardingMode))</td><td>$($p.BccSuspiciousOutboundMail)</td><td>$($p.NotifyOutboundSpam)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif (-not $exs.OutboundSpamAvailable) { [void]$sb.AppendLine('<p class="note">Outbound spam policies unavailable - see warnings.</p>') }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Exchange Online security baseline unavailable - Exchange Online was skipped or unreachable.</div>')
    }

    # ---- Mailbox Forwarding & Inbox Rules ----
    [void]$sb.AppendLine('<h2 id="mailforwarding">Mailbox Forwarding &amp; Inbox Rules</h2>')
    if ($mf) {
        [void]$sb.AppendLine(@"
<p class="note">Per-mailbox forwarding and inbox rules - the usual business email compromise indicators. Internal-only forwarding rules that neither delete nor hide mail are not listed.</p>
<table>
<tr><th>Mailboxes</th><td>$(Format-Number $mf.MailboxCount)</td></tr>
<tr><th>Forwarding to external domains</th><td>$(Format-Number $mf.ExternalForwardingCount)</td></tr>
<tr><th>Internal forwarding</th><td>$(Format-Number $mf.InternalForwardingCount)</td></tr>
<tr><th>Mailboxes scanned for inbox rules</th><td>$(Format-Number $mf.InboxRuleMailboxesScanned)$(if ($mf.InboxRuleScanTruncated) { ' (truncated - see warnings)' })</td></tr>
<tr><th>Suspicious inbox rules</th><td>$(Format-Number $mf.InboxRuleSuspiciousCount)</td></tr>
</table>
"@)
        if ($mf.ExternalForwardingCount -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Mailboxes forwarding to external domains ($($mf.ExternalForwardingCount)):</p>")
            [void]$sb.AppendLine('<table><tr><th>Mailbox</th><th>Forward To</th><th>Keep Copy</th><th>Mechanism</th></tr>')
            foreach ($f in @($mf.ExternalForwards | Select-Object -First 100)) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($f.Mailbox))</td><td>$([System.Net.WebUtility]::HtmlEncode($f.ForwardingTarget))</td><td>$($f.DeliverToMailboxAndForward)</td><td>$($f.Kind)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        } else {
            [void]$sb.AppendLine('<p class="note">No mailboxes forward to external domains.</p>')
        }
        if ($mf.InboxRuleSuspiciousCount -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Suspicious inbox rules ($($mf.InboxRuleSuspiciousCount)):</p>")
            [void]$sb.AppendLine('<table><tr><th>Mailbox</th><th>Rule</th><th>Enabled</th><th>Forward / Redirect To</th><th>Deletes</th><th>Moves To</th><th>Why</th></tr>')
            foreach ($r in @($mf.InboxRuleDetail | Select-Object -First 100)) {
                $enabledCls = if ($r.Enabled) { 'pill-bad' } else { 'pill-warn' }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($r.Mailbox))</td><td>$([System.Net.WebUtility]::HtmlEncode($r.RuleName))</td><td><span class=""pill $enabledCls"">$($r.Enabled)</span></td><td>$([System.Net.WebUtility]::HtmlEncode($r.ForwardTargets))</td><td>$($r.DeleteMessage)</td><td>$([System.Net.WebUtility]::HtmlEncode($r.MoveToFolder))</td><td>$([System.Net.WebUtility]::HtmlEncode($r.Reason))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        } else {
            [void]$sb.AppendLine('<p class="note">No suspicious inbox rules found in the scanned mailboxes.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Mailbox forwarding data unavailable - Exchange Online was skipped or unreachable.</div>')
    }

    # ---- SharePoint ----
    [void]$sb.AppendLine('<h2 id="spo">SharePoint &amp; OneDrive</h2>')
    if ($spo) {
        $anonCls = if ($spo.AnonymousSharingEnabled) { 'pill-bad' } elseif ($spo.AnonymousSiteCount -gt 0) { 'pill-warn' } else { 'pill-good' }
        [void]$sb.AppendLine(@"
<table>
<tr><th>Site Collections</th><td>$(Format-Number $spo.SiteCount)</td></tr>
<tr><th>Total Storage Used</th><td>$($spo.TotalStorageUsedGb) GB</td></tr>
<tr><th>Tenant Sharing Capability</th><td>$($spo.SharingCapability)</td></tr>
<tr><th>OneDrive Sharing Capability</th><td>$($spo.OneDriveSharingCapability)</td></tr>
<tr><th>Anonymous ("Anyone") Sharing Enabled</th><td><span class="pill $anonCls">$(if ($spo.AnonymousSharingEnabled) { 'Yes' } else { 'No' })</span> &middot; $(Format-Number $spo.AnonymousSiteCount) anonymous-capable site(s)</td></tr>
<tr><th>Anyone Link Max Expiration (days)</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.AnyoneLinkMaxExpirationDays))</td></tr>
<tr><th>Organization Link Max Expiration (days)</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.OrganizationLinkMaxExpirationDays))</td></tr>
<tr><th>External User Expiration Required / Days</th><td>$($spo.ExternalUserExpirationRequired) / $([System.Net.WebUtility]::HtmlEncode([string]$spo.ExternalUserExpireInDays))</td></tr>
<tr><th>Default Sharing Link Type</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.DefaultSharingLinkType))</td></tr>
<tr><th>Default Link Permission</th><td>$($spo.DefaultLinkPermission)</td></tr>
<tr><th>Sharing Domain Restriction Mode</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.SharingDomainRestrictionMode))</td></tr>
<tr><th>Allowed / Blocked Sharing Domains</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.SharingAllowedDomainList)) / $([System.Net.WebUtility]::HtmlEncode([string]$spo.SharingBlockedDomainList))</td></tr>
<tr><th>Unmanaged Sync Client Restricted</th><td><span class="pill $(if ($spo.UnmanagedSyncRestricted -eq $true) { 'pill-good' } else { 'pill-warn' })">$($spo.UnmanagedSyncRestricted)</span> &middot; Block Mac sync: $($spo.BlockMacSync)</td></tr>
<tr><th>Sync Allowed Domains / Excluded Extensions</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.SyncAllowedDomainList)) / $([System.Net.WebUtility]::HtmlEncode([string]$spo.SyncExcludedFileExtensions))</td></tr>
<tr><th>Unmanaged Device Access Policy</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$spo.ConditionalAccessPolicy)) &middot; Block: $($spo.BlockAccessOnUnmanagedDevices) &middot; Limited: $($spo.AllowLimitedAccessOnUnmanagedDevices) &middot; Block download: $($spo.BlockDownloadOnUnmanagedDevices)</td></tr>
<tr><th>Legacy Auth Protocols Blocked</th><td>$($spo.LegacyAuthProtocolsEnabled)</td></tr>
</table>
"@)
        if ($spo.SiteOwnerDataAvailable -and $spo.OwnerlessSiteCount -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">$($spo.OwnerlessSiteCount) site(s) have no primary site collection owner/admin (showing up to 25 largest):</p>")
            [void]$sb.AppendLine('<table><tr><th>Site</th><th>URL</th><th>Sharing Capability</th><th>Storage (GB)</th></tr>')
            foreach ($os in $spo.OwnerlessSites) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$os.Title))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$os.Url))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$os.SharingCapability))</td><td>$($os.StorageUsedGb)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif ($spo.SiteOwnerDataAvailable) {
            [void]$sb.AppendLine('<p class="note">All site collections have a primary owner/site collection admin.</p>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">Site owner data was not returned by SharePoint - owner coverage not assessed.</p>')
        }
        if ($spo.SiteOverrides -and $spo.SiteOverrides.Count -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">$($spo.SiteOverrideCount) site(s) override the tenant-default sharing capability (showing up to 25, most permissive first):</p>")
            [void]$sb.AppendLine('<table><tr><th>Site</th><th>Owner</th><th>Sharing Capability</th><th>Storage (GB)</th></tr>')
            foreach ($s in $spo.SiteOverrides) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($s.Title)) <span class=""note"">($([System.Net.WebUtility]::HtmlEncode($s.Url)))</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string](Get-ObjectProperty -InputObject $s -Name 'Owner' -Default '')))</td><td>$($s.SharingCapability)</td><td>$($s.StorageUsedGb)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">No sites override the tenant-default sharing capability.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">SharePoint section skipped or unavailable - see warnings.</div>')
    }

    # ---- Microsoft Teams ----
    [void]$sb.AppendLine('<h2 id="teams">Microsoft Teams</h2>')
    if ($teams) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Total Teams</th><td>$(Format-Number $teams.TotalTeams)</td></tr>
<tr><th>Public / Private</th><td>$(Format-Number $teams.PublicTeams) / $(Format-Number $teams.PrivateTeams)</td></tr>
<tr><th>MicrosoftTeams PowerShell available</th><td>$($teams.TeamsPowerShellAvailable)</td></tr>
<tr><th>Meeting policies allowing anonymous join</th><td>$(Format-Number $teams.AnonymousMeetingPolicyCount)</td></tr>
</table>
"@)
        if ($teams.FederationAvailable) {
            [void]$sb.AppendLine(@"
<p class="note">External access / federation (Get-CsTenantFederationConfiguration):</p>
<table>
<tr><th>Allow federated users</th><td><span class="pill $(if ($teams.AllowFederatedUsers -eq $true) { 'pill-warn' } else { 'pill-good' })">$($teams.AllowFederatedUsers)</span></td></tr>
<tr><th>Allow Teams consumer (personal accounts)</th><td>$($teams.AllowTeamsConsumer)</td></tr>
<tr><th>Allowed domains</th><td>$([System.Net.WebUtility]::HtmlEncode((@($teams.FederationAllowedDomains) -join ', ')))</td></tr>
<tr><th>Blocked domains</th><td>$([System.Net.WebUtility]::HtmlEncode((@($teams.FederationBlockedDomains) -join ', ')))</td></tr>
</table>
"@)
        }
        elseif ($teams.TeamsPowerShellAvailable) {
            [void]$sb.AppendLine('<p class="note">External access / federation settings unavailable - see warnings.</p>')
        }

        if ($teams.GuestAccessAvailable) {
            [void]$sb.AppendLine(@"
<p class="note">Guest access settings:</p>
<table>
<tr><th>Guest messaging - allow guest user</th><td>$($teams.GuestMessagingAllowGuestUser)</td></tr>
<tr><th>Guest meeting - allow IP video / allow Meet Now / screen sharing</th><td>$($teams.GuestMeetingAllowIPVideo) / $($teams.GuestMeetingAllowMeetNow) / $([System.Net.WebUtility]::HtmlEncode([string]$teams.GuestMeetingScreenSharingMode))</td></tr>
<tr><th>Guest calling - allow private calling</th><td>$($teams.GuestCallingAllowPrivateCalling)</td></tr>
</table>
"@)
        }

        if ($teams.MeetingPoliciesAvailable -and @($teams.MeetingPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Meeting policies:</p><table><tr><th>Policy</th><th>Anonymous Join</th><th>Anonymous Start</th><th>Cloud Recording</th><th>Transcription</th><th>Auto Admitted Users</th><th>Meet Now</th><th>Screen Sharing</th></tr>')
            foreach ($p in $teams.MeetingPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td>$($p.AllowAnonymousUsersToJoinMeeting)</td><td>$($p.AllowAnonymousUsersToStartMeeting)</td><td>$($p.AllowCloudRecording)</td><td>$($p.AllowTranscription)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.AutoAdmittedUsers))</td><td>$($p.AllowMeetNow)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.ScreenSharingMode))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif ($teams.TeamsPowerShellAvailable -and -not $teams.MeetingPoliciesAvailable) {
            [void]$sb.AppendLine('<p class="note">Meeting policies unavailable - see warnings.</p>')
        }

        if ($teams.AppPermissionPoliciesAvailable -and @($teams.AppPermissionPolicies).Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">App permission policies:</p><table><tr><th>Policy</th><th>Microsoft Apps Type</th><th>Microsoft Apps</th><th>Third-party Apps Type</th><th>Third-party Apps</th><th>Custom Apps Type</th><th>Custom Apps</th></tr>')
            foreach ($p in $teams.AppPermissionPolicies) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Name))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.DefaultCatalogAppsType))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.DefaultCatalogApps))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.GlobalCatalogAppsType))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.GlobalCatalogApps))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.PrivateCatalogAppsType))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.PrivateCatalogApps))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        elseif ($teams.TeamsPowerShellAvailable -and -not $teams.AppPermissionPoliciesAvailable) {
            [void]$sb.AppendLine('<p class="note">App permission policies unavailable - see warnings.</p>')
        }
        if (-not $teams.TeamsPowerShellAvailable) {
            [void]$sb.AppendLine('<p class="note">MicrosoftTeams PowerShell cmdlets were not available, so external access/federation, guest access, meeting policies and app permission policies were not collected. Team counts above still come from Microsoft Graph.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Teams data unavailable - see warnings.</div>')
    }

    # ---- Cross-Tenant & External Collaboration ----
    [void]$sb.AppendLine('<h2 id="externalcollab">Cross-Tenant &amp; External Collaboration</h2>')
    if ($ext) {
        [void]$sb.AppendLine(@"
<p class="note">Cross-tenant access policy defaults/partners and Entra external collaboration (guest invite, guest role, email-verified join, legacy MSOL PowerShell).</p>
<table>
<tr><th>Guest invite setting</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$ext.GuestInviteSetting))</td></tr>
<tr><th>Guest user role</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$ext.GuestUserRoleDisplay))</td></tr>
<tr><th>Email-verified users can join organisation</th><td>$($ext.AllowEmailVerifiedUsersToJoin)</td></tr>
<tr><th>Legacy MSOL PowerShell blocked</th><td>$($ext.BlockMsolPowerShell)</td></tr>
<tr><th>Allowed cloud endpoints</th><td>$([System.Net.WebUtility]::HtmlEncode((@($ext.AllowedCloudEndpoints) -join ', ')))</td></tr>
</table>
"@)
        if ($ext.DefaultPolicyAvailable) {
            [void]$sb.AppendLine(@"
<p class="note">Default cross-tenant access policy (all external organisations unless a partner override exists):</p>
<table>
<tr><th>B2B collaboration inbound access</th><td><span class="pill $(if ($ext.DefaultInboundAccessType -eq 'blocked') { 'pill-good' } elseif ($ext.DefaultInboundAccessType -eq 'allowed') { 'pill-warn' } else { 'pill-neutral' })">$([System.Net.WebUtility]::HtmlEncode([string]$ext.DefaultInboundAccessType))</span> &middot; $(Format-Number $ext.DefaultInboundTargetCount) target(s)</td></tr>
<tr><th>B2B collaboration outbound access</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$ext.DefaultOutboundAccessType)) &middot; $(Format-Number $ext.DefaultOutboundTargetCount) target(s)</td></tr>
<tr><th>B2B direct connect inbound / outbound</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$ext.B2BDirectConnectInboundAccessType)) / $([System.Net.WebUtility]::HtmlEncode([string]$ext.B2BDirectConnectOutboundAccessType))</td></tr>
<tr><th>Inbound trust: MFA accepted</th><td>$($ext.InboundTrustMfaAccepted)</td></tr>
<tr><th>Inbound trust: compliant device accepted</th><td>$($ext.InboundTrustCompliantDeviceAccepted)</td></tr>
<tr><th>Inbound trust: hybrid joined device accepted</th><td>$($ext.InboundTrustHybridJoinedDeviceAccepted)</td></tr>
</table>
"@)
        }
        else {
            [void]$sb.AppendLine('<p class="note">Cross-tenant default policy could not be read - see warnings.</p>')
        }
        if ($ext.PartnersAvailable -and $ext.PartnerCount -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Configured cross-tenant partners: $($ext.PartnerCount)</p>")
            [void]$sb.AppendLine('<table><tr><th>Partner Tenant</th><th>Inbound</th><th>Outbound</th><th>MFA Accepted</th><th>Compliant Device</th><th>Hybrid Joined</th></tr>')
            foreach ($p in $ext.Partners) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.TenantId))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.InboundAccess))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.OutboundAccess))</td><td>$($p.MfaAccepted)</td><td>$($p.CompliantDeviceAccepted)</td><td>$($p.HybridJoinedAccepted)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Cross-tenant / external collaboration data unavailable - see warnings.</div>')
    }

    # ---- Devices & Intune ----
    [void]$sb.AppendLine('<h2 id="devices">Devices &amp; Intune Compliance</h2>')
    if ($dev) {
        [void]$sb.AppendLine(@"
<table>
<tr><th>Total devices (Entra)</th><td>$(Format-Number $dev.DevicesTotal)</td></tr>
<tr><th>Enabled</th><td>$(Format-Number $dev.DevicesEnabled)</td></tr>
<tr><th>Entra compliant / managed</th><td>$(Format-Number $dev.EntraCompliantCount) / $(Format-Number $dev.EntraManagedCount)</td></tr>
<tr><th>Unmanaged devices</th><td>$(Format-Number $dev.UnmanagedCount)</td></tr>
<tr><th>Registered / Joined / Hybrid joined</th><td>$(Format-Number $dev.RegisteredCount) / $(Format-Number $dev.JoinedCount) / $(Format-Number $dev.HybridJoinedCount)</td></tr>
<tr><th>No sign-in in $($t.StaleDeviceDays)+ days or never</th><td>$(Format-Number $dev.StaleDeviceCount)</td></tr>
</table>
"@)
        if ($dev.PlatformBreakdown -and @($dev.PlatformBreakdown).Count -gt 0) {
            [void]$sb.AppendLine('<table><tr><th>Platform</th><th>Devices</th></tr>')
            foreach ($p in $dev.PlatformBreakdown) { [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Platform))</td><td>$(Format-Number $p.Count)</td></tr>") }
            [void]$sb.AppendLine('</table>')
        }
        if ($dev.IntuneAvailable) {
            $compCls = if ($dev.IntuneNonCompliant -gt 0) { 'pill-bad' } elseif ($null -ne $dev.IntuneCompliancePercent -and $dev.IntuneCompliancePercent -ge 90) { 'pill-good' } else { 'pill-warn' }
            [void]$sb.AppendLine(@"
<p class="note">Intune managed devices:</p>
<table>
<tr><th>Managed devices</th><td>$(Format-Number $dev.IntuneManagedTotal)</td></tr>
<tr><th>Compliant</th><td>$(Format-Number $dev.IntuneCompliant)</td></tr>
<tr><th>Non-compliant</th><td>$(Format-Number $dev.IntuneNonCompliant)</td></tr>
<tr><th>Other / unknown state</th><td>$(Format-Number $dev.IntuneOtherState)</td></tr>
<tr><th>Compliance rate</th><td><span class="pill $compCls">$(if ($null -ne $dev.IntuneCompliancePercent) { "$($dev.IntuneCompliancePercent)%" } else { 'N/A' })</span></td></tr>
</table>
"@)
            if ($dev.OwnershipBreakdown -and @($dev.OwnershipBreakdown).Count -gt 0) {
                [void]$sb.AppendLine('<table><tr><th>Ownership</th><th>Devices</th></tr>')
                foreach ($o in $dev.OwnershipBreakdown) { [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$o.Ownership))</td><td>$(Format-Number $o.Count)</td></tr>") }
                [void]$sb.AppendLine('</table>')
            }
            if ($dev.NonCompliantDeviceCount -gt 0) {
                [void]$sb.AppendLine("<p class=""note"">Non-compliant Intune devices (showing up to 50 of $($dev.NonCompliantDeviceCount)):</p>")
                [void]$sb.AppendLine('<table><tr><th>Device</th><th>User</th><th>Platform</th><th>Compliance</th><th>Last Sync</th><th>Managed By</th></tr>')
                foreach ($nd in $dev.NonCompliantDevices) {
                    [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$nd.DeviceName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$nd.UserPrincipalName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$nd.Platform))</td><td><span class=""pill pill-bad"">$([System.Net.WebUtility]::HtmlEncode([string]$nd.ComplianceState))</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$nd.LastSync))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$nd.ManagedBy))</td></tr>")
                }
                [void]$sb.AppendLine('</table>')
            }
        }
        else {
            [void]$sb.AppendLine('<p class="note">Intune managed-device compliance data unavailable (requires DeviceManagementManagedDevices.Read.All / Intune) - see warnings.</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Device / Intune data unavailable - see warnings.</div>')
    }

    # ---- Audit Logging & Governance ----
    [void]$sb.AppendLine('<h2 id="auditgovernance">Audit Logging &amp; Governance</h2>')
    if ($ag) {
        [void]$sb.AppendLine('<p class="note">Audit log configuration, Entra diagnostic settings, access reviews, access packages and group expiration settings.</p>')
        if ($ag.AuditLogConfigAvailable) {
            [void]$sb.AppendLine(@"
<table>
<tr><th>Unified audit log ingestion</th><td><span class="pill $(if ($ag.UnifiedAuditLogEnabled -eq $true) { 'pill-good' } else { 'pill-bad' })">$($ag.UnifiedAuditLogEnabled)</span></td></tr>
<tr><th>Audit log age limit (days)</th><td>$([System.Net.WebUtility]::HtmlEncode([string]$ag.AuditLogAgeLimitDays))</td></tr>
</table>
"@)
        }
        else {
            [void]$sb.AppendLine("<p class=""note"">Audit log configuration unavailable: $([System.Net.WebUtility]::HtmlEncode([string]$ag.AuditLogNote))</p>")
        }

        if ($ag.DiagnosticSettingsAvailable) {
            if ($ag.DiagnosticSettingCount -gt 0) {
                [void]$sb.AppendLine('<p class="note">Entra diagnostic settings:</p><table><tr><th>Name</th><th>Log Analytics Workspace</th><th>Event Hub</th><th>Storage Account</th><th>Enabled Logs</th></tr>')
                foreach ($d in $ag.DiagnosticSettings) {
                    [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$d.Name))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$d.WorkspaceId))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$d.EventHubName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$d.StorageAccountId))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$d.EnabledLogs))</td></tr>")
                }
                [void]$sb.AppendLine('</table>')
            }
            else {
                [void]$sb.AppendLine('<p class="note">No Entra diagnostic settings found - sign-in/audit logs are not exported to Log Analytics, Event Hub or Storage.</p>')
            }
        }
        else {
            [void]$sb.AppendLine("<p class=""note"">Diagnostic settings: $([System.Net.WebUtility]::HtmlEncode([string]$ag.DiagnosticSettingsNote))</p>")
        }

        if ($ag.AccessReviewsAvailable) {
            if ($ag.AccessReviewCount -gt 0) {
                [void]$sb.AppendLine("<p class=""note"">Access reviews: $($ag.AccessReviewCount) definition(s), $($ag.InProgressAccessReviewCount) in progress:</p>")
                [void]$sb.AppendLine('<table><tr><th>Review</th><th>Status</th><th>Scope</th><th>Reviewers</th><th>Duration (days)</th></tr>')
                foreach ($r in $ag.AccessReviews) {
                    [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$r.DisplayName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$r.Status))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$r.Scope))</td><td>$($r.ReviewerCount)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$r.DurationDays))</td></tr>")
                }
                [void]$sb.AppendLine('</table>')
            }
            else { [void]$sb.AppendLine('<p class="note">No access reviews configured.</p>') }
        }
        else { [void]$sb.AppendLine('<p class="note">Access reviews unavailable (requires AccessReview.Read.All / Entra ID P2) - see warnings.</p>') }

        if ($ag.AccessPackagesAvailable) {
            if ($ag.AccessPackageCount -gt 0) {
                [void]$sb.AppendLine("<p class=""note"">Access packages: $($ag.AccessPackageCount)</p>")
                [void]$sb.AppendLine('<table><tr><th>Package</th><th>Catalog</th><th>Hidden</th><th>Created</th></tr>')
                foreach ($p in $ag.AccessPackages) {
                    [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.DisplayName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.Catalog))</td><td>$($p.IsHidden)</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$p.CreatedDateTime))</td></tr>")
                }
                [void]$sb.AppendLine('</table>')
            }
            else { [void]$sb.AppendLine('<p class="note">No access packages configured.</p>') }
        }
        else { [void]$sb.AppendLine('<p class="note">Access packages unavailable (requires EntitlementManagement.Read.All / Entra ID Governance) - see warnings.</p>') }

        [void]$sb.AppendLine('<table><tr><th>Group Governance Setting</th><th>Value</th></tr>')
        if ($ag.GroupUnifiedSettingFound) {
            [void]$sb.AppendLine("<tr><td>Group expiration enabled (lifetime days)</td><td><span class=""pill $(if ($ag.GroupExpirationEnabled -eq $true) { 'pill-good' } else { 'pill-warn' })"">$(if ($ag.GroupExpirationEnabled -eq $true) { 'Yes' } else { 'No' })</span> &middot; $([System.Net.WebUtility]::HtmlEncode([string]$ag.GroupLifetimeInDays))</td></tr>")
            [void]$sb.AppendLine("<tr><td>Group creation restricted to selected group</td><td>$($ag.GroupCreationRestricted)</td></tr>")
            [void]$sb.AppendLine("<tr><td>Guests can access groups</td><td>$($ag.AllowGuestsToAccessGroups)</td></tr>")
            [void]$sb.AppendLine("<tr><td>Guests can be group owners</td><td>$($ag.AllowGuestsToBeGroupOwner)</td></tr>")
        }
        else {
            [void]$sb.AppendLine('<tr><td colspan="2">Group.Unified directory setting not found (tenant defaults apply).</td></tr>')
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<div class="skipped">Audit logging &amp; governance data unavailable - see warnings.</div>')
    }

    # ---- Secure Score (all categories) ----
    [void]$sb.AppendLine('<h2 id="securescore">Secure Score - All Categories</h2>')
    if ($sscore) {
        $categories = @($sscore.Categories | Where-Object { $null -ne $_ })
        if ($categories.Count -eq 0 -and ($null -ne $sscore.IdentityPercent -or $null -ne $sscore.DevicePercent)) {
            $categories = @(
                [PSCustomObject]@{ Name = 'Identity'; Percent = $sscore.IdentityPercent; ControlCount = $sscore.IdentityControlCount; TopOpportunities = @($sscore.TopOpportunities) }
                [PSCustomObject]@{ Name = 'Device'; Percent = $sscore.DevicePercent; ControlCount = $sscore.DeviceControlCount; TopOpportunities = @($sscore.DeviceTopOpportunities) }
            )
        }
        [void]$sb.AppendLine(@"
<table>
<tr><th>Overall Secure Score</th><td>$($sscore.OverallCurrentScore) / $($sscore.OverallMaxScore) ($($sscore.OverallPercent)%)</td></tr>
<tr><th>Score Snapshot Date</th><td>$($sscore.CreatedDateTime)</td></tr>
</table>
<table><tr><th>Category</th><th>Score</th><th>Controls Tracked</th></tr>
"@)
        foreach ($cat in $categories) {
            $catPct = if ($null -ne $cat.Percent) { "$($cat.Percent)%" } else { 'N/A' }
            $catCls = if ($null -ne $cat.Percent -and $cat.Percent -ge $t.SecureScoreGoodPercent) { 'pill-good' } elseif ($null -ne $cat.Percent -and $cat.Percent -ge $t.SecureScoreWarnPercent) { 'pill-warn' } else { 'pill-bad' }
            [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$cat.Name))</td><td><span class=""pill $catCls"">$catPct</span></td><td>$($cat.ControlCount)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')

        $overallOpps = @($sscore.OverallTopOpportunities | Where-Object { $null -ne $_ })
        if ($overallOpps.Count -eq 0) {
            $overallOpps = @(foreach ($cat in $categories) {
                foreach ($opp in @($cat.TopOpportunities)) {
                    [PSCustomObject]@{ Category = $cat.Name; ControlName = $opp.ControlName; Description = $opp.Description; Score = $opp.Score; MaxScore = $opp.MaxScore; Gap = $opp.Gap }
                }
            })
            $overallOpps = @($overallOpps | Sort-Object Gap -Descending | Select-Object -First 20)
        }
        if ($overallOpps.Count -gt 0) {
            [void]$sb.AppendLine('<p class="note">Top unimplemented controls across all categories, ranked by points available:</p>')
            [void]$sb.AppendLine('<table><tr><th>Category</th><th>Control</th><th>Description</th><th>Current</th><th>Max</th><th>Points Available</th></tr>')
            foreach ($c in $overallOpps) {
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$c.Category))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$c.ControlName))</td><td>$([System.Net.WebUtility]::HtmlEncode([string]$c.Description))</td><td>$($c.Score)</td><td>$($c.MaxScore)</td><td>$($c.Gap)</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        else {
            [void]$sb.AppendLine('<p class="note">No outstanding Secure Score control opportunities found (or max-score data was unavailable to calculate gaps).</p>')
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">Secure Score data unavailable - see warnings.</div>')
    }

    # ---- User Settings ----
    [void]$sb.AppendLine('<h2 id="usersettings">User Settings</h2>')
    if ($usettings) {
        function Get-SettingPill {
            param($Value, [bool]$TrueIsRisky = $true)
            if ($null -eq $Value) { return '<span class="pill">unknown</span>' }
            $cls = if ($Value -eq $TrueIsRisky) { 'pill-warn' } else { 'pill-good' }
            return "<span class=""pill $cls"">$Value</span>"
        }
        [void]$sb.AppendLine(@"
<p class="note">Mirrors the Entra admin center &rarr; Users &rarr; User settings blade. Amber flags a permissive default Microsoft recommends reviewing.</p>
<table>
<tr><th>Setting</th><th>Value</th></tr>
<tr><td>Users can register applications</td><td>$(Get-SettingPill $usettings.UsersCanRegisterApps)</td></tr>
<tr><td>Users can create security groups</td><td>$(Get-SettingPill $usettings.UsersCanCreateSecurityGroups)</td></tr>
<tr><td>Users can create Microsoft 365 groups</td><td>$(Get-SettingPill $usettings.UsersCanCreateM365Groups)</td></tr>
<tr><td>Users can create tenants</td><td>$(Get-SettingPill $usettings.UsersCanCreateTenants)</td></tr>
<tr><td>Users can read other users' full profiles</td><td>$(Get-SettingPill $usettings.UsersCanReadOtherUsers)</td></tr>
<tr><td>Admins can use Self-Service Password Reset</td><td>$(Get-SettingPill $usettings.AdminsCanUseSspr $false)</td></tr>
<tr><td>Guest invite setting</td><td>$($usettings.GuestInviteSetting)</td></tr>
<tr><td>Email-verified users can join org</td><td>$(Get-SettingPill $usettings.EmailVerifiedUsersCanJoin)</td></tr>
<tr><td>Legacy MSOL PowerShell blocked</td><td>$(Get-SettingPill $usettings.LegacyMsolPowerShellBlocked $false)</td></tr>
</table>
"@)
    } else {
        [void]$sb.AppendLine('<div class="skipped">User settings data unavailable - see warnings.</div>')
    }

    # ---- Change Since Last Run ----
    [void]$sb.AppendLine('<h2 id="drift">Change Since Last Run</h2>')
    $drift = $Data.Drift
    if ($Data.Meta.IsSample) {
        [void]$sb.AppendLine('<div class="skipped">Sample report - drift comparison is disabled in sample mode and no snapshot was written.</div>')
    }
    elseif ($drift -and $drift.PreviousCapturedAt) {
        $metricChanges = @($drift.Changes | Where-Object { $null -ne $_ })
        $objectChanges = @()
        if ($drift.PSObject.Properties['ObjectChanges'] -and $drift.ObjectChanges) {
            $objectChanges = @($drift.ObjectChanges | Where-Object { $null -ne $_ })
        }
        if ($metricChanges.Count -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Metric changes compared against the run captured $($drift.PreviousCapturedAt):</p><table><tr><th>Change</th></tr>")
            foreach ($c in $metricChanges) { [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode($c))</td></tr>") }
            [void]$sb.AppendLine('</table>')
        }
        if ($objectChanges.Count -gt 0) {
            [void]$sb.AppendLine("<p class=""note"">Per-object changes compared against the run captured $($drift.PreviousCapturedAt):</p><table><tr><th>Area</th><th>Change</th><th>Object</th></tr>")
            foreach ($oc in $objectChanges) {
                $ocCls = if ($oc.ChangeType -eq 'Added') { 'pill-warn' } else { 'pill-neutral' }
                [void]$sb.AppendLine("<tr><td>$([System.Net.WebUtility]::HtmlEncode([string]$oc.Area))</td><td><span class=""pill $ocCls"">$([System.Net.WebUtility]::HtmlEncode([string]$oc.ChangeType))</span></td><td>$([System.Net.WebUtility]::HtmlEncode([string]$oc.Object))</td></tr>")
            }
            [void]$sb.AppendLine('</table>')
        }
        if ($metricChanges.Count -eq 0 -and $objectChanges.Count -eq 0) {
            [void]$sb.AppendLine("<p class=""note"">No change in tracked metrics or objects since the run captured $($drift.PreviousCapturedAt).</p>")
        }
    } else {
        [void]$sb.AppendLine('<div class="skipped">No prior run found for this tenant in this output location - this is the baseline. Future runs will show drift here.</div>')
    }

    # ---- Warnings ----
    if ($Data.Meta.Warnings -and $Data.Meta.Warnings.Count -gt 0) {
        [void]$sb.AppendLine('<div class="warnings"><h3>Collection Warnings</h3><ul>')
        foreach ($w in $Data.Meta.Warnings) {
            [void]$sb.AppendLine("<li>$([System.Net.WebUtility]::HtmlEncode($w))</li>")
        }
        [void]$sb.AppendLine('</ul></div>')
    }

    [void]$sb.AppendLine(@"
</main>
<footer>Generated $($Data.Meta.GeneratedAt) &middot; Get-TenantConfigReport.ps1</footer>
"@)

    $reportScript = @'
<script>
(function () {
  'use strict';
  var searchInput = document.getElementById('tableSearch');
  var searchSummary = document.getElementById('searchSummary');

  function isHeaderRow(row) {
    if (!row || !row.cells || row.cells.length === 0) { return false; }
    for (var i = 0; i < row.cells.length; i++) {
      if (row.cells[i].tagName !== 'TH') { return false; }
    }
    return true;
  }

  function cellSortValue(row, index) {
    var cell = row.cells[index];
    if (!cell) { return ''; }
    var explicit = cell.getAttribute('data-sort');
    if (explicit !== null) { return explicit; }
    return (cell.textContent || '').trim();
  }

  function parseNumber(value) {
    var cleaned = value.replace(/,/g, '').replace(/%$/, '').trim();
    if (cleaned === '' || !/^-?\d+(\.\d+)?$/.test(cleaned)) { return null; }
    var n = parseFloat(cleaned);
    return isNaN(n) ? null : n;
  }

  function compareValues(a, b) {
    var na = parseNumber(a);
    var nb = parseNumber(b);
    if (na !== null && nb !== null) { return na - nb; }
    return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
  }

  var tables = Array.prototype.slice.call(document.querySelectorAll('table'));
  tables.forEach(function (table) {
    var rows = Array.prototype.slice.call(table.rows);
    if (rows.length === 0 || !isHeaderRow(rows[0])) { return; }
    var headerRow = rows[0];
    table.classList.add('sortable');
    Array.prototype.forEach.call(headerRow.cells, function (th, index) {
      th.setAttribute('tabindex', '0');
      th.setAttribute('role', 'button');
      th.classList.add('sortable-header');
      function sortByColumn() {
        var ascending = th.getAttribute('aria-sort') !== 'ascending';
        Array.prototype.forEach.call(headerRow.cells, function (other) {
          other.removeAttribute('aria-sort');
        });
        th.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
        var dataRows = Array.prototype.slice.call(table.rows).filter(function (r) { return r !== headerRow; });
        dataRows.sort(function (r1, r2) {
          var cmp = compareValues(cellSortValue(r1, index), cellSortValue(r2, index));
          return ascending ? cmp : -cmp;
        });
        var body = headerRow.parentNode;
        dataRows.forEach(function (r) { body.appendChild(r); });
      }
      th.addEventListener('click', sortByColumn);
      th.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); sortByColumn(); }
      });
    });
  });

  function applySearch() {
    var query = (searchInput && searchInput.value ? searchInput.value : '').trim().toLowerCase();
    var total = 0;
    var shown = 0;
    tables.forEach(function (table) {
      Array.prototype.forEach.call(table.rows, function (row) {
        if (isHeaderRow(row)) { return; }
        total++;
        var text = (row.textContent || '').toLowerCase();
        var match = !query || text.indexOf(query) !== -1;
        row.style.display = match ? '' : 'none';
        if (match) { shown++; }
      });
    });
    if (searchSummary) {
      searchSummary.textContent = query ? (shown + ' of ' + total + ' rows match "' + query + '"') : '';
    }
  }

  if (searchInput) {
    searchInput.addEventListener('input', applySearch);
    var clearButton = document.getElementById('clearSearch');
    if (clearButton) {
      clearButton.addEventListener('click', function () {
        searchInput.value = '';
        applySearch();
        searchInput.focus();
      });
    }
  }
})();
</script>
'@
    [void]$sb.AppendLine($reportScript)
    [void]$sb.AppendLine('</body>')
    [void]$sb.AppendLine('</html>')

    return $sb.ToString()
}

function New-MarkdownReport {
    param([Parameter(Mandatory)][hashtable]$Data)

    $ti   = $Data.TenantInfo
    $u    = $Data.Users
    $g    = $Data.Groups
    $lic  = $Data.Licenses
    $roles = $Data.AdminRoles
    $ca   = $Data.ConditionalAccess
    $mfa  = $Data.Mfa
    $apps = $Data.Applications
    $exo  = $Data.ExchangeOnline
    $spo  = $Data.SharePoint
    $sscore = $Data.SecureScore
    $usettings = $Data.UserSettings
    $da   = $Data.DomainAuth
    $pim  = $Data.PrivilegedAccess
    $appc = $Data.AppCredentials
    $mf   = $Data.MailboxForwarding
    $li   = $Data.LicenseIntelligence
    $am   = $Data.AuthMethods
    $ru   = $Data.RiskyUsers
    $exs  = $Data.ExchangeSecurity
    $teams = $Data.Teams
    $ext  = $Data.ExternalCollaboration
    $dev  = $Data.Devices
    $ag   = $Data.AuditGovernance
    $t    = Get-ReportThresholds -Data $Data
    if ($Data.Contains('Findings') -and $null -ne $Data['Findings']) {
        $findings = @($Data['Findings'])
    }
    else {
        $findings = @(Get-ReportFindings -Data $Data)
    }

    $md = [System.Text.StringBuilder]::new()
    [void]$md.AppendLine("# Tenant Configuration Report$(if ($ti) { " - $($ti.DisplayName)" })")
    [void]$md.AppendLine("`nGenerated $($Data.Meta.GeneratedAt) by $($Data.Meta.RunBy)  ")
    [void]$md.AppendLine("Tenant ID: $($Data.Meta.TenantId)`n")
    if ($Data.Meta.IsSample) { [void]$md.AppendLine("> **Sample report:** built-in fictitious data. No live tenant was queried.`n") }

    $narrative = New-NarrativeSummary -Data $Data
    [void]$md.AppendLine("> **Executive Summary:** $narrative`n")

    [void]$md.AppendLine("## Dashboard Summary`n")
    if ($ti)  { [void]$md.AppendLine("- **Tenant:** $($ti.DisplayName) ($($ti.DefaultDomain))") }
    if ($u)   { [void]$md.AppendLine("- **Users:** $($u.Total) total, $($u.Enabled) enabled, $($u.Guests) guests, $($u.StaleOver90Days) stale ($($t.StaleAccountDays)d+)") }
    if ($g)   { [void]$md.AppendLine("- **Groups:** $($g.Total) total, $($g.OwnerlessGroups) ownerless") }
    if ($lic -and $lic.Detail) { [void]$md.AppendLine("- **License SKUs:** $(@($lic.Detail).Count)") }
    if ($roles) { [void]$md.AppendLine("- **Global Admins:** $($roles.GlobalAdminCount)") }
    if ($ca)  { [void]$md.AppendLine("- **Conditional Access Policies:** $($ca.Total) ($($ca.Enabled) enabled)") }
    if ($mfa) { [void]$md.AppendLine("- **MFA Capable:** $($mfa.PercentMfaCapable)% ($($mfa.AdminsWithoutMfa) admins without MFA)") }
    if ($exo) { [void]$md.AppendLine("- **Mailboxes:** $($exo.TotalMailboxes)") }
    if ($spo) { [void]$md.AppendLine("- **SharePoint Storage:** $($spo.TotalStorageUsedGb) GB across $($spo.SiteCount) sites") }
    if ($sscore) { [void]$md.AppendLine("- **Secure Score:** $($sscore.OverallPercent)% overall, Identity: $(if ($null -ne $sscore.IdentityPercent) { "$($sscore.IdentityPercent)%" } else { 'N/A' }), Device: $(if ($null -ne $sscore.DevicePercent) { "$($sscore.DevicePercent)%" } else { 'N/A' })") }
    if ($da) { [void]$md.AppendLine("- **Domain Auth:** $($da.DomainsChecked) domain(s) checked, $($da.DomainsWithIssues) with SPF/DKIM/DMARC gaps") }
    if ($pim) { [void]$md.AppendLine("- **Privileged Access:** $($pim.TotalActive) active assignment(s), $($pim.PermanentCount) permanent, $($pim.EligibleCount) eligible") }
    if ($appc) { [void]$md.AppendLine("- **App Credentials:** $($appc.ActionRequired) actionable ($($appc.Expired) expired, $($appc.Within30) expiring within $($t.AppCredentialCriticalDays) days)") }
    if ($mf) { [void]$md.AppendLine("- **Mail Forwarding:** $($mf.ExternalForwardingCount) external forward(s), $($mf.InboxRuleSuspiciousCount) suspicious inbox rule(s)") }
    if ($li) { [void]$md.AppendLine("- **License Intelligence:** $(@($li.Capabilities | Where-Object { $_.Detected }).Count)/$(@($li.Capabilities).Count) capabilities detected, $($li.GroupLicenseErrorCount) group license error(s), $($li.ExpiringWithin90Days) subscription(s) expiring within $($t.SubscriptionExpiryWarnDays) days") }
    if ($ru) { [void]$md.AppendLine("- **Risky Users:** $($ru.OpenCount) open ($($ru.AtRisk) at risk, $($ru.ConfirmedCompromised) confirmed compromised)") }
    if ($am) { [void]$md.AppendLine("- **Auth Methods Registration:** MFA registered $(if ($null -ne $am.MfaRegisteredPercent) { "$($am.MfaRegisteredPercent)%" } else { 'N/A' }), passwordless capable $($am.PasswordlessCapable)") }
    if ($exs) { [void]$md.AppendLine("- **Exchange Security:** unified audit log $(if ($exs.UnifiedAuditLogEnabled -eq $true) { 'enabled' } elseif ($exs.UnifiedAuditLogEnabled -eq $false) { 'disabled' } else { 'unknown' }), Safe Links policies $($exs.SafeLinksEnabledCount), Safe Attachments policies $($exs.SafeAttachmentsEnabledCount)") }
    if ($teams) { [void]$md.AppendLine("- **Teams:** $($teams.TotalTeams) team(s) ($($teams.PublicTeams) public), anonymous join allowed in $($teams.AnonymousMeetingPolicyCount) meeting policy(ies)") }
    if ($ext) { [void]$md.AppendLine("- **External Collaboration:** default inbound $($ext.DefaultInboundAccessType), $($ext.PartnerCount) configured partner(s)") }
    if ($dev) { [void]$md.AppendLine("- **Devices:** $($dev.DevicesTotal) Entra device(s), $($dev.UnmanagedCount) unmanaged, $($dev.IntuneNonCompliant) non-compliant Intune device(s)") }
    if ($ag) { [void]$md.AppendLine("- **Audit & Governance:** audit log config $(if ($ag.AuditLogConfigAvailable) { 'available' } else { 'unavailable' }), $($ag.AccessReviewCount) access review(s), $($ag.AccessPackageCount) access package(s)") }

    [void]$md.AppendLine("`n## Findings & Remediation`n")
    if ($findings.Count -gt 0) {
        $mdCrit = @($findings | Where-Object { $_.Status -eq 'Critical' }).Count
        $mdWarn = @($findings | Where-Object { $_.Status -eq 'Warning' }).Count
        $mdOk = @($findings | Where-Object { $_.Status -eq 'OK' }).Count
        [void]$md.AppendLine("$mdCrit critical, $mdWarn warning, $mdOk ok. Remediation guidance is included for every check.`n")
        [void]$md.AppendLine("| Status | Section | Check | Detail | Remediation |`n|---|---|---|---|---|")
        foreach ($f in $findings) {
            [void]$md.AppendLine("| $(Format-MarkdownCell $f.Status) | $(Format-MarkdownCell $f.Section) | $(Format-MarkdownCell $f.Check) | $(Format-MarkdownCell $f.Detail) | $(Format-MarkdownCell $f.Remediation) |")
        }
    }
    else {
        [void]$md.AppendLine('No findings were generated from the collected data.')
    }

    if ($ti) {
        [void]$md.AppendLine("`n## Tenant & Domains`n")
        [void]$md.AppendLine("| Property | Value |`n|---|---|")
        [void]$md.AppendLine("| Display Name | $($ti.DisplayName) |")
        [void]$md.AppendLine("| Tenant ID | $($ti.TenantId) |")
        [void]$md.AppendLine("| Default Domain | $($ti.DefaultDomain) |")
        [void]$md.AppendLine("| Hybrid Sync | $($ti.OnPremisesSyncOn) |")
        [void]$md.AppendLine("`n| Domain | Default | Type |`n|---|---|---|")
        foreach ($d in $ti.VerifiedDomains) { [void]$md.AppendLine("| $($d.Name) | $($d.IsDefault) | $($d.Type) |") }
    }

    if ($da) {
        [void]$md.AppendLine("`n## Domain Email Authentication (SPF / DKIM / DMARC)`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Domains Checked | $($da.DomainsChecked) |`n| SPF strict (-all) | $($da.SpfStrict) |`n| SPF permissive / weak | $($da.SpfPermissive) |`n| SPF missing | $($da.SpfMissing) |`n| DMARC enforced | $($da.DmarcEnforced) |`n| DMARC p=none | $($da.DmarcNone) |`n| DMARC missing | $($da.DmarcMissing) |`n| DKIM missing | $($da.DkimMissing) |")
        [void]$md.AppendLine("`n| Domain | SPF | SPF Record | DMARC | DMARC Record | DKIM selector1 | DKIM selector2 |`n|---|---|---|---|---|---|---|")
        foreach ($d in $da.Detail) {
            [void]$md.AppendLine("| $($d.Domain) | $($d.SpfStatus) | $($d.SpfRecord) | $($d.DmarcPolicy) | $($d.DmarcRecord) | $($d.DkimSelector1) | $($d.DkimSelector2) |")
        }
    }

    if ($u) {
        [void]$md.AppendLine("`n## Users`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Total | $($u.Total) |`n| Enabled / Disabled | $($u.Enabled) / $($u.Disabled) |`n| Members / Guests | $($u.Members) / $($u.Guests) |`n| Cloud-only / Hybrid | $($u.CloudOnly) / $($u.HybridSynced) |`n| Licensed / Unlicensed | $($u.Licensed) / $($u.Unlicensed) |`n| Stale $($t.StaleAccountDays)d+ | $($u.StaleOver90Days) |")
        [void]$md.AppendLine("`n### Full User Detail`n")
        [void]$md.AppendLine("| Name | UPN | Enabled | Type | Synced | Licensed | Last Sign-in |`n|---|---|---|---|---|---|---|")
        foreach ($row in $u.Detail) {
            [void]$md.AppendLine("| $($row.DisplayName) | $($row.UserPrincipalName) | $($row.Enabled) | $($row.Type) | $($row.Synced) | $($row.Licensed) | $($row.LastSignIn) |")
        }
    }

    if ($g) {
        [void]$md.AppendLine("`n## Groups`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Total | $($g.Total) |`n| Microsoft 365 | $($g.Microsoft365Groups) |`n| Security | $($g.SecurityGroups) |`n| Mail-Enabled Security | $($g.MailEnabledSecurity) |`n| Distribution | $($g.DistributionGroups) |`n| Dynamic | $($g.DynamicGroups) |`n| Ownerless | $($g.OwnerlessGroups) |")
        [void]$md.AppendLine("`n### Group Detail`n")
        [void]$md.AppendLine("| Name | Type | Dynamic | Owners |`n|---|---|---|---|")
        foreach ($row in $g.Detail) { [void]$md.AppendLine("| $($row.DisplayName) | $($row.Type) | $($row.Dynamic) | $($row.OwnerCount) |") }
    }

    if ($lic -and $lic.Detail) {
        [void]$md.AppendLine("`n## Licenses`n")
        [void]$md.AppendLine("| SKU | Consumed | Enabled | Available | % Used |`n|---|---|---|---|---|")
        foreach ($s in ($lic.Detail | Sort-Object PercentUsed -Descending)) {
            [void]$md.AppendLine("| $($s.SkuPartNumber) | $($s.Consumed) | $($s.Enabled) | $($s.Available) | $($s.PercentUsed)% |")
        }
    }

    if ($li) {
        [void]$md.AppendLine("`n## Licensing Intelligence`n")
        [void]$md.AppendLine("| Capability | Detected | Seats | SKUs |`n|---|---|---|---|")
        foreach ($cap in $li.Capabilities) {
            [void]$md.AppendLine("| $($cap.Capability) | $($cap.Detected) | $($cap.Seats) | $(@($cap.Skus) -join ', ') |")
        }
        if (-not $li.GroupLicenseErrorsAvailable) {
            [void]$md.AppendLine("`nGroup-based licensing errors could not be read from Graph.")
        }
        elseif ($li.GroupLicenseErrorCount -gt 0) {
            [void]$md.AppendLine("`n### Group-Based Licensing Errors ($($li.GroupLicenseErrorCount) total, showing up to 100)`n")
            [void]$md.AppendLine("| User | UPN | SKU | Assigned By Group | State | Error |`n|---|---|---|---|---|---|")
            foreach ($e in $li.GroupLicenseErrors) {
                [void]$md.AppendLine("| $($e.User) | $($e.UserPrincipalName) | $($e.Sku) | $($e.AssignedByGroup) | $($e.State) | $($e.Error) |")
            }
        }
        else {
            [void]$md.AppendLine("`nNo group-based licensing assignment errors found.")
        }
        if ($li.SubscriptionDataAvailable -and $li.SubscriptionCount -gt 0) {
            [void]$md.AppendLine("`n### Commerce Subscriptions`n")
            [void]$md.AppendLine("Subscriptions: $($li.SubscriptionCount) · trials: $($li.TrialCount) · due for lifecycle action within $($t.SubscriptionExpiryWarnDays) days: $($li.ExpiringWithin90Days)`n")
            [void]$md.AppendLine("| SKU | Status | Licenses | Trial | Next Lifecycle | Days Remaining |`n|---|---|---|---|---|---|")
            foreach ($sub in $li.Subscriptions) {
                $daysText = if ($null -ne $sub.DaysUntilLifecycle) { "$($sub.DaysUntilLifecycle)" } else { 'n/a' }
                [void]$md.AppendLine("| $($sub.SkuPartNumber) | $($sub.Status) | $($sub.TotalLicenses) | $($sub.IsTrial) | $($sub.NextLifecycleDateTime) | $daysText |")
            }
        }
        elseif (-not $li.SubscriptionDataAvailable) {
            [void]$md.AppendLine("`nCommerce subscription lifecycle data could not be read from Graph.")
        }
    }

    if ($roles -and $roles.Detail) {
        [void]$md.AppendLine("`n## Admin Roles`n")
        [void]$md.AppendLine("| Role | Members | Who |`n|---|---|---|")
        foreach ($r in $roles.Detail) { [void]$md.AppendLine("| $($r.RoleName) | $($r.MemberCount) | $($r.Members) |") }
    }

    if ($pim) {
        [void]$md.AppendLine("`n## Privileged Access (PIM)`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Active privileged assignments | $($pim.TotalActive) |`n| Permanent | $($pim.PermanentCount) |`n| Time-bound | $($pim.TimeBoundCount) |`n| Activated (from eligible) | $($pim.ActivatedCount) |`n| Eligible (not currently active) | $($pim.EligibleCount) |`n| Permanent Global Admins | $($pim.PermanentGlobalAdmins) |")
        if (-not $pim.EligibleDataAvailable) {
            [void]$md.AppendLine("`nEligible (PIM) assignments could not be read - likely no Entra ID P2 on this tenant. Active and permanent assignments are still shown.")
        }
        if ($pim.Detail -and @($pim.Detail).Count -gt 0) {
            [void]$md.AppendLine("`n| Role | Principal | Type | Start | End | Scope |`n|---|---|---|---|---|---|")
            foreach ($row in $pim.Detail) {
                $typeLabel = switch ($row.AssignmentType) { 'TimeBound' { 'Time-bound' } default { $row.AssignmentType } }
                [void]$md.AppendLine("| $($row.RoleName) | $($row.PrincipalName) | $typeLabel | $($row.StartDateTime) | $($row.EndDateTime) | $($row.Scope) |")
            }
        }
    }

    if ($ca -and $ca.Detail) {
        [void]$md.AppendLine("`n## Conditional Access`n")
        [void]$md.AppendLine("| Policy | State | Users | Apps | Grant Controls |`n|---|---|---|---|---|")
        foreach ($p in $ca.Detail) { [void]$md.AppendLine("| $($p.DisplayName) | $($p.State) | $($p.Users) | $($p.Apps) | $($p.GrantControls) |") }
    }

    if ($mfa) {
        [void]$md.AppendLine("`n## MFA & Authentication Methods`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Users Reported | $($mfa.TotalUsersReported) |`n| MFA Capable | $($mfa.MfaCapable) ($($mfa.PercentMfaCapable)%) |`n| MFA Registered | $($mfa.MfaRegistered) |`n| Security Defaults Enabled | $($mfa.SecurityDefaultsEnabled) |`n| Admins without MFA | $($mfa.AdminsWithoutMfa) |")
        if ($mfa.AdminsWithoutMfaDetail) { [void]$md.AppendLine("`nAdmins lacking MFA: $($mfa.AdminsWithoutMfaDetail)") }
    }

    if ($am) {
        [void]$md.AppendLine("`n## Authentication Methods, Passwordless & Password Protection`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        $mfaRegText = if ($am.RegistrationAvailable) { "$($am.MfaRegistered) / $($am.TotalUsers) ($(if ($null -ne $am.MfaRegisteredPercent) { "$($am.MfaRegisteredPercent)%" } else { 'N/A' }))" } else { 'Unavailable' }
        $pwlessText = if ($am.RegistrationAvailable) { "$($am.PasswordlessCapable) ($(if ($null -ne $am.PasswordlessCapablePercent) { "$($am.PasswordlessCapablePercent)%" } else { 'N/A' }))" } else { 'Unavailable' }
        $ssprText = if ($am.RegistrationAvailable) { "$($am.SsprRegistered) registered / $($am.SsprEnabled) enabled / $($am.SsprCapable) capable" } else { 'Unavailable' }
        [void]$md.AppendLine("| Authentication methods policy available | $($am.PolicyAvailable) |")
        [void]$md.AppendLine("| Enabled method configurations | $($am.EnabledMethodCount) |")
        [void]$md.AppendLine("| MFA registered (registration report) | $mfaRegText |")
        [void]$md.AppendLine("| Passwordless capable | $pwlessText |")
        [void]$md.AppendLine("| SSPR | $ssprText |")
        [void]$md.AppendLine("| Admins without MFA registered | $(if ($am.RegistrationAvailable) { $am.AdminsWithoutMfa } else { 'Unavailable' }) |")
        [void]$md.AppendLine("`n$($am.SsprScopeNote)")
        if ($am.Methods -and @($am.Methods).Count -gt 0) {
            [void]$md.AppendLine("`n| Method | Policy State | Included Targets | Excluded Targets | Scope Summary |`n|---|---|---|---|---|")
            foreach ($m in $am.Methods) {
                [void]$md.AppendLine("| $($m.Method) | $($m.State) | $($m.IncludeTargetCount) | $($m.ExcludeTargetCount) | $($m.TargetSummary) |")
            }
        }
        if ($am.RegistrationAvailable -and $am.MethodUsage -and @($am.MethodUsage).Count -gt 0) {
            [void]$md.AppendLine("`n| Registered Method | Users |`n|---|---|")
            foreach ($mu in $am.MethodUsage) { [void]$md.AppendLine("| $($mu.Method) | $($mu.UserCount) |") }
        }
        [void]$md.AppendLine("`n| Password Protection Setting | Value |`n|---|---|")
        if ($am.PasswordProtectionAvailable) {
            [void]$md.AppendLine("| Custom banned password check enabled | $($am.BannedPasswordCheckEnabled) |")
            [void]$md.AppendLine("| Smart lockout threshold | $($am.LockoutThreshold) |")
            [void]$md.AppendLine("| Smart lockout duration (seconds) | $($am.LockoutDurationSeconds) |")
            [void]$md.AppendLine("| Custom banned passwords configured | $($am.CustomBannedPasswordCount) |")
            [void]$md.AppendLine("| On-premises password protection enabled / mode | $($am.OnPremBannedPasswordCheckEnabled) / $($am.OnPremBannedPasswordCheckMode) |")
        }
        else {
            [void]$md.AppendLine("| Password Rule Settings | Unavailable |")
        }
    }

    if ($ru) {
        [void]$md.AppendLine("`n## Identity Protection - Risky Users & Sign-ins`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Open risky users | $($ru.OpenCount) |`n| At risk | $($ru.AtRisk) |`n| Confirmed compromised | $($ru.ConfirmedCompromised) |`n| High risk (open) | $($ru.HighRisk) |`n| Remediated / dismissed / confirmed safe | $($ru.RemediatedCount) |")
        if ($ru.Users -and @($ru.Users).Count -gt 0) {
            [void]$md.AppendLine("`n| User | UPN | Risk Level | Risk State | Detail | Last Updated |`n|---|---|---|---|---|---|")
            foreach ($uRow in $ru.Users) {
                [void]$md.AppendLine("| $($uRow.DisplayName) | $($uRow.UserPrincipalName) | $($uRow.RiskLevel) | $($uRow.RiskState) | $($uRow.RiskDetail) | $($uRow.LastUpdated) |")
            }
        }
        else { [void]$md.AppendLine("`nNo open risky users.") }
        if (-not $ru.RiskySignInsAvailable) {
            [void]$md.AppendLine("`nRisky sign-ins could not be read (requires Entra ID P2 / AuditLog.Read.All).")
        }
        elseif ($ru.RiskySignInsCount -gt 0) {
            $shownSignIns = @($ru.RiskySignIns | Select-Object -First 50)
            [void]$md.AppendLine("`n### Risky Sign-ins ($($ru.RiskySignInsCount) total$(if ($ru.RiskySignInsCount -gt 50) { ', showing 50 most recent' }))`n")
            [void]$md.AppendLine("| Time | User | App | IP | Location | Risk Level | Status |`n|---|---|---|---|---|---|---|")
            foreach ($sRow in $shownSignIns) {
                [void]$md.AppendLine("| $($sRow.CreatedDateTime) | $($sRow.UserPrincipalName) | $($sRow.AppDisplayName) | $($sRow.IpAddress) | $($sRow.Location) | $($sRow.RiskLevelDuringSignIn) | $($sRow.Status) |")
            }
        }
        else { [void]$md.AppendLine("`nNo risky sign-ins returned in the recent sign-in log.") }
    }

    if ($apps -and $apps.Detail) {
        [void]$md.AppendLine("`n## Applications / Service Principals`n")
        [void]$md.AppendLine("Total app registrations: $($apps.Total). $($apps.Note)`n")
        [void]$md.AppendLine("| App | APIs Requested | Permission Count | Created |`n|---|---|---|---|")
        foreach ($a in $apps.Detail) { [void]$md.AppendLine("| $($a.DisplayName) | $($a.ResourceApiCount) | $($a.PermissionCount) | $($a.Created) |") }
    }

    if ($appc) {
        [void]$md.AppendLine("`n## Application Credential Expiry`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        $mdAppMid = [int][math]::Floor(($t.AppCredentialCriticalDays + $t.AppCredentialWarnDays) / 2)
        [void]$md.AppendLine("| App registrations | $($appc.TotalApps) |`n| Credentials (secrets + certificates) | $($appc.TotalCredentials) |`n| Expired | $($appc.Expired) |`n| Expiring within $($t.AppCredentialCriticalDays) days | $($appc.Within30) |`n| Expiring in $($t.AppCredentialCriticalDays + 1)-$mdAppMid days | $($appc.Within60) |`n| Expiring in $($mdAppMid + 1)-$($t.AppCredentialWarnDays) days | $($appc.Within90) |`n| No expiry set | $($appc.NoExpiry) |`n| Healthy (>$($t.AppCredentialWarnDays) days) | $($appc.Healthy) |")
        if ($appc.Detail -and @($appc.Detail).Count -gt 0) {
            [void]$md.AppendLine("`n| App | Credential Type | Credential Name | Expires | Days Remaining | Status |`n|---|---|---|---|---|---|")
            foreach ($c in $appc.Detail) {
                $mdAppMid = [int][math]::Floor(($t.AppCredentialCriticalDays + $t.AppCredentialWarnDays) / 2)
                $label = switch ($c.Bucket) { 'Expired' { 'Expired' }; 'Within30' { "<=$($t.AppCredentialCriticalDays) days" }; 'Within60' { "$($t.AppCredentialCriticalDays + 1)-$mdAppMid days" }; 'Within90' { "$($mdAppMid + 1)-$($t.AppCredentialWarnDays) days" }; default { 'No expiry set' } }
                $daysText = if ($null -eq $c.DaysRemaining) { 'n/a' } elseif ($c.DaysRemaining -lt 0) { "$([math]::Abs($c.DaysRemaining)) day(s) ago" } else { "$($c.DaysRemaining)" }
                [void]$md.AppendLine("| $($c.AppName) | $($c.CredentialType) | $($c.CredentialName) | $($c.Expires) | $daysText | $label |")
            }
        } else {
            [void]$md.AppendLine("`nNo credentials are expired, expiring within $($t.AppCredentialWarnDays) days, or missing an expiry date.")
        }
    }

    if ($exo) {
        [void]$md.AppendLine("`n## Exchange Online`n")
        [void]$md.AppendLine("| Mailbox Type | Count |`n|---|---|")
        foreach ($mbxType in $exo.MailboxesByType) { [void]$md.AppendLine("| $($mbxType.Type) | $($mbxType.Count) |") }
        [void]$md.AppendLine("`n| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Total Mailboxes | $($exo.TotalMailboxes) |`n| Mail Flow Rules | $($exo.TransportRuleCount) |`n| Inbound Connectors | $($exo.InboundConnectorCount) |`n| Outbound Connectors | $($exo.OutboundConnectorCount) |")
    }

    if ($exs) {
        [void]$md.AppendLine("`n## Exchange Online Security Baseline`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        $auditText = if ($exs.AuditLogAvailable) { "$($exs.UnifiedAuditLogEnabled)" } else { 'Unavailable' }
        [void]$md.AppendLine("| Unified audit log ingestion | $auditText |")
        [void]$md.AppendLine("| Audit log age limit (days) | $($exs.AuditLogAgeLimitDays) |")
        [void]$md.AppendLine("| Anti-phish policies (enabled / total) | $($exs.AntiPhishEnabledCount) / $(@($exs.AntiPhishPolicies).Count) |")
        [void]$md.AppendLine("| Safe Links policies (enabled / total) | $($exs.SafeLinksEnabledCount) / $(@($exs.SafeLinksPolicies).Count) |")
        [void]$md.AppendLine("| Safe Attachments policies (enabled / total) | $($exs.SafeAttachmentsEnabledCount) / $(@($exs.SafeAttachmentsPolicies).Count) |")
        [void]$md.AppendLine("| DKIM signing domains (enabled / disabled) | $($exs.DkimEnabledCount) / $($exs.DkimDisabledCount) |")
        if ($exs.AntiPhishAvailable -and @($exs.AntiPhishPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Anti-Phish Policies`n")
            [void]$md.AppendLine("| Policy | Enabled | Threshold | Mailbox Intel Action | Targeted User Action | Targeted Domain Action |`n|---|---|---|---|---|---|")
            foreach ($p in $exs.AntiPhishPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.Enabled) | $($p.PhishThresholdLevel) | $($p.MailboxIntelligenceProtectionAction) | $($p.TargetedUserProtectionAction) | $($p.TargetedDomainProtectionAction) |")
            }
        }
        if ($exs.AntiSpamAvailable -and @($exs.AntiSpamPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Anti-Spam Policies`n")
            [void]$md.AppendLine("| Policy | Default | Spam Action | High Confidence Spam | Phish Action | Bulk Action |`n|---|---|---|---|---|---|")
            foreach ($p in $exs.AntiSpamPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.IsDefault) | $($p.SpamAction) | $($p.HighConfidenceSpamAction) | $($p.PhishSpamAction) | $($p.BulkSpamAction) |")
            }
        }
        if ($exs.MalwareAvailable -and @($exs.MalwarePolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Malware Filter Policies`n")
            [void]$md.AppendLine("| Policy | Default | File Filter | File Type Action | Action |`n|---|---|---|---|---|")
            foreach ($p in $exs.MalwarePolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.IsDefault) | $($p.EnableFileFilter) | $($p.FileTypeAction) | $($p.Action) |")
            }
        }
        if ($exs.SafeLinksAvailable -and @($exs.SafeLinksPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Safe Links Policies`n")
            [void]$md.AppendLine("| Policy | Enabled | Email | Teams | Office | Click-through Allowed | Track Clicks | Internal Senders |`n|---|---|---|---|---|---|---|---|")
            foreach ($p in $exs.SafeLinksPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.Enabled) | $($p.Email) | $($p.Teams) | $($p.Office) | $($p.AllowClickThrough) | $($p.TrackClicks) | $($p.EnableForInternalSenders) |")
            }
        }
        if ($exs.SafeAttachmentsAvailable -and @($exs.SafeAttachmentsPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Safe Attachments Policies`n")
            [void]$md.AppendLine("| Policy | Enabled | Action | Quarantine Tag |`n|---|---|---|---|")
            foreach ($p in $exs.SafeAttachmentsPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.Enabled) | $($p.Action) | $($p.QuarantineTag) |")
            }
        }
        if ($exs.DkimAvailable -and @($exs.DkimConfigs).Count -gt 0) {
            [void]$md.AppendLine("`n### DKIM Signing Configuration`n")
            [void]$md.AppendLine("| Domain | Enabled | Status |`n|---|---|---|")
            foreach ($p in $exs.DkimConfigs) { [void]$md.AppendLine("| $($p.Domain) | $($p.Enabled) | $($p.Status) |") }
        }
        if ($exs.SharingPoliciesAvailable -and @($exs.SharingPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Sharing Policies`n")
            [void]$md.AppendLine("| Policy | Enabled | Default | Domains |`n|---|---|---|---|")
            foreach ($p in $exs.SharingPolicies) { [void]$md.AppendLine("| $($p.Name) | $($p.Enabled) | $($p.Default) | $($p.Domains) |") }
        }
        if ($exs.OutboundSpamAvailable -and @($exs.OutboundSpamPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Outbound Spam Policies`n")
            [void]$md.AppendLine("| Policy | Default | Auto-forwarding Mode | BCC Suspicious Outbound | Notify Outbound Spam |`n|---|---|---|---|---|")
            foreach ($p in $exs.OutboundSpamPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.IsDefault) | $($p.AutoForwardingMode) | $($p.BccSuspiciousOutboundMail) | $($p.NotifyOutboundSpam) |")
            }
        }
        foreach ($pair in @(
            @{ Ok = $exs.AntiPhishAvailable; Label = 'Anti-phish policies' }
            @{ Ok = $exs.AntiSpamAvailable; Label = 'Anti-spam policies' }
            @{ Ok = $exs.MalwareAvailable; Label = 'Malware filter policies' }
            @{ Ok = $exs.SafeLinksAvailable; Label = 'Safe Links policies' }
            @{ Ok = $exs.SafeAttachmentsAvailable; Label = 'Safe Attachments policies' }
            @{ Ok = $exs.DkimAvailable; Label = 'DKIM signing configuration' }
            @{ Ok = $exs.SharingPoliciesAvailable; Label = 'Sharing policies' }
            @{ Ok = $exs.OutboundSpamAvailable; Label = 'Outbound spam policies' }
        )) {
            if (-not $pair.Ok) { [void]$md.AppendLine("`n$($pair.Label) unavailable - see Collection Warnings.") }
        }
    }

    if ($mf) {
        [void]$md.AppendLine("`n## Mailbox Forwarding & Inbox Rules`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Mailboxes | $($mf.MailboxCount) |`n| Forwarding to external domains | $($mf.ExternalForwardingCount) |`n| Internal forwarding | $($mf.InternalForwardingCount) |`n| Mailboxes scanned for inbox rules | $($mf.InboxRuleMailboxesScanned)$(if ($mf.InboxRuleScanTruncated) { ' (truncated)' }) |`n| Suspicious inbox rules | $($mf.InboxRuleSuspiciousCount) |")
        if ($mf.ExternalForwardingCount -gt 0) {
            [void]$md.AppendLine("`n### Mailboxes Forwarding to External Domains`n")
            [void]$md.AppendLine("| Mailbox | Forward To | Keep Copy | Mechanism |`n|---|---|---|---|")
            foreach ($f in $mf.ExternalForwards) {
                [void]$md.AppendLine("| $($f.Mailbox) | $($f.ForwardingTarget) | $($f.DeliverToMailboxAndForward) | $($f.Kind) |")
            }
        }
        if ($mf.InboxRuleSuspiciousCount -gt 0) {
            [void]$md.AppendLine("`n### Suspicious Inbox Rules`n")
            [void]$md.AppendLine("| Mailbox | Rule | Enabled | Forward / Redirect To | Deletes | Moves To | Why |`n|---|---|---|---|---|---|---|")
            foreach ($r in $mf.InboxRuleDetail) {
                [void]$md.AppendLine("| $($r.Mailbox) | $($r.RuleName) | $($r.Enabled) | $($r.ForwardTargets) | $($r.DeleteMessage) | $($r.MoveToFolder) | $($r.Reason) |")
            }
        }
    }

    if ($spo) {
        [void]$md.AppendLine("`n## SharePoint & OneDrive`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Site Collections | $($spo.SiteCount) |`n| Storage Used | $($spo.TotalStorageUsedGb) GB |`n| Sharing Capability | $($spo.SharingCapability) |`n| OneDrive Sharing Capability | $($spo.OneDriveSharingCapability) |`n| Default Link Permission | $($spo.DefaultLinkPermission) |`n| Legacy Auth Blocked | $($spo.LegacyAuthProtocolsEnabled) |")
        [void]$md.AppendLine("| Anonymous (Anyone) sharing enabled | $($spo.AnonymousSharingEnabled) ($($spo.AnonymousSiteCount) anonymous-capable site(s)) |")
        [void]$md.AppendLine("| Anyone link max expiration (days) | $($spo.AnyoneLinkMaxExpirationDays) |")
        [void]$md.AppendLine("| Organization link max expiration (days) | $($spo.OrganizationLinkMaxExpirationDays) |")
        [void]$md.AppendLine("| External user expiration required / days | $($spo.ExternalUserExpirationRequired) / $($spo.ExternalUserExpireInDays) |")
        [void]$md.AppendLine("| Default sharing link type | $($spo.DefaultSharingLinkType) |")
        [void]$md.AppendLine("| Sharing domain restriction mode | $($spo.SharingDomainRestrictionMode) |")
        [void]$md.AppendLine("| Allowed / blocked sharing domains | $($spo.SharingAllowedDomainList) / $($spo.SharingBlockedDomainList) |")
        [void]$md.AppendLine("| Unmanaged sync client restricted | $($spo.UnmanagedSyncRestricted) |")
        [void]$md.AppendLine("| Block Mac sync | $($spo.BlockMacSync) |")
        [void]$md.AppendLine("| Sync allowed domains / excluded extensions | $($spo.SyncAllowedDomainList) / $($spo.SyncExcludedFileExtensions) |")
        [void]$md.AppendLine("| Unmanaged device access policy | $($spo.ConditionalAccessPolicy) (block: $($spo.BlockAccessOnUnmanagedDevices), limited: $($spo.AllowLimitedAccessOnUnmanagedDevices), block download: $($spo.BlockDownloadOnUnmanagedDevices)) |")
        if ($spo.SiteOwnerDataAvailable -and $spo.OwnerlessSiteCount -gt 0) {
            [void]$md.AppendLine("`n### Sites Without a Primary Owner ($($spo.OwnerlessSiteCount) total, showing up to 25 largest)`n")
            [void]$md.AppendLine("| Site | URL | Sharing Capability | Storage (GB) |`n|---|---|---|---|")
            foreach ($os in $spo.OwnerlessSites) {
                [void]$md.AppendLine("| $($os.Title) | $($os.Url) | $($os.SharingCapability) | $($os.StorageUsedGb) |")
            }
        }
        elseif ($spo.SiteOwnerDataAvailable) {
            [void]$md.AppendLine("`nAll site collections have a primary owner/site collection admin.")
        }
        if ($spo.SiteOverrides -and $spo.SiteOverrides.Count -gt 0) {
            [void]$md.AppendLine("`n### Sites Overriding Tenant-Default Sharing ($($spo.SiteOverrideCount) total, showing up to 25)`n")
            [void]$md.AppendLine("| Site | URL | Owner | Sharing Capability | Storage (GB) |`n|---|---|---|---|---|")
            foreach ($s in $spo.SiteOverrides) {
                $overrideOwner = Get-ObjectProperty -InputObject $s -Name 'Owner' -Default ''
                [void]$md.AppendLine("| $($s.Title) | $($s.Url) | $overrideOwner | $($s.SharingCapability) | $($s.StorageUsedGb) |")
            }
        }
    }

    if ($teams) {
        [void]$md.AppendLine("`n## Microsoft Teams`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Total Teams | $($teams.TotalTeams) |`n| Public / Private | $($teams.PublicTeams) / $($teams.PrivateTeams) |`n| MicrosoftTeams PowerShell available | $($teams.TeamsPowerShellAvailable) |`n| Meeting policies allowing anonymous join | $($teams.AnonymousMeetingPolicyCount) |")
        if ($teams.FederationAvailable) {
            [void]$md.AppendLine("`n### External Access / Federation`n")
            [void]$md.AppendLine("| Setting | Value |`n|---|---|")
            [void]$md.AppendLine("| Allow federated users | $($teams.AllowFederatedUsers) |")
            [void]$md.AppendLine("| Allow Teams consumer (personal accounts) | $($teams.AllowTeamsConsumer) |")
            [void]$md.AppendLine("| Allowed domains | $(@($teams.FederationAllowedDomains) -join ', ') |")
            [void]$md.AppendLine("| Blocked domains | $(@($teams.FederationBlockedDomains) -join ', ') |")
        }
        if ($teams.GuestAccessAvailable) {
            [void]$md.AppendLine("`n### Guest Access`n")
            [void]$md.AppendLine("| Setting | Value |`n|---|---|")
            [void]$md.AppendLine("| Guest messaging - allow guest user | $($teams.GuestMessagingAllowGuestUser) |")
            [void]$md.AppendLine("| Guest meeting - allow IP video | $($teams.GuestMeetingAllowIPVideo) |")
            [void]$md.AppendLine("| Guest meeting - allow Meet Now | $($teams.GuestMeetingAllowMeetNow) |")
            [void]$md.AppendLine("| Guest meeting - screen sharing mode | $($teams.GuestMeetingScreenSharingMode) |")
            [void]$md.AppendLine("| Guest calling - allow private calling | $($teams.GuestCallingAllowPrivateCalling) |")
        }
        if ($teams.MeetingPoliciesAvailable -and @($teams.MeetingPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### Meeting Policies`n")
            [void]$md.AppendLine("| Policy | Anonymous Join | Anonymous Start | Cloud Recording | Transcription | Auto Admitted Users | Meet Now | Screen Sharing |`n|---|---|---|---|---|---|---|---|")
            foreach ($p in $teams.MeetingPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.AllowAnonymousUsersToJoinMeeting) | $($p.AllowAnonymousUsersToStartMeeting) | $($p.AllowCloudRecording) | $($p.AllowTranscription) | $($p.AutoAdmittedUsers) | $($p.AllowMeetNow) | $($p.ScreenSharingMode) |")
            }
        }
        if ($teams.AppPermissionPoliciesAvailable -and @($teams.AppPermissionPolicies).Count -gt 0) {
            [void]$md.AppendLine("`n### App Permission Policies`n")
            [void]$md.AppendLine("| Policy | Microsoft Apps Type | Microsoft Apps | Third-party Apps Type | Third-party Apps | Custom Apps Type | Custom Apps |`n|---|---|---|---|---|---|---|")
            foreach ($p in $teams.AppPermissionPolicies) {
                [void]$md.AppendLine("| $($p.Name) | $($p.DefaultCatalogAppsType) | $($p.DefaultCatalogApps) | $($p.GlobalCatalogAppsType) | $($p.GlobalCatalogApps) | $($p.PrivateCatalogAppsType) | $($p.PrivateCatalogApps) |")
            }
        }
        if (-not $teams.TeamsPowerShellAvailable) {
            [void]$md.AppendLine("`nMicrosoftTeams PowerShell cmdlets were not available, so external access/federation, guest access, meeting policies and app permission policies were not collected.")
        }
    }

    if ($ext) {
        [void]$md.AppendLine("`n## Cross-Tenant & External Collaboration`n")
        [void]$md.AppendLine("| Setting | Value |`n|---|---|")
        [void]$md.AppendLine("| Guest invite setting | $($ext.GuestInviteSetting) |")
        [void]$md.AppendLine("| Guest user role | $($ext.GuestUserRoleDisplay) |")
        [void]$md.AppendLine("| Email-verified users can join organisation | $($ext.AllowEmailVerifiedUsersToJoin) |")
        [void]$md.AppendLine("| Legacy MSOL PowerShell blocked | $($ext.BlockMsolPowerShell) |")
        [void]$md.AppendLine("| Allowed cloud endpoints | $(@($ext.AllowedCloudEndpoints) -join ', ') |")
        if ($ext.DefaultPolicyAvailable) {
            [void]$md.AppendLine("`n### Default Cross-Tenant Access Policy`n")
            [void]$md.AppendLine("| Setting | Value |`n|---|---|")
            [void]$md.AppendLine("| B2B collaboration inbound access | $($ext.DefaultInboundAccessType) ($($ext.DefaultInboundTargetCount) target(s)) |")
            [void]$md.AppendLine("| B2B collaboration outbound access | $($ext.DefaultOutboundAccessType) ($($ext.DefaultOutboundTargetCount) target(s)) |")
            [void]$md.AppendLine("| B2B direct connect inbound / outbound | $($ext.B2BDirectConnectInboundAccessType) / $($ext.B2BDirectConnectOutboundAccessType) |")
            [void]$md.AppendLine("| Inbound trust - MFA accepted | $($ext.InboundTrustMfaAccepted) |")
            [void]$md.AppendLine("| Inbound trust - compliant device accepted | $($ext.InboundTrustCompliantDeviceAccepted) |")
            [void]$md.AppendLine("| Inbound trust - hybrid joined device accepted | $($ext.InboundTrustHybridJoinedDeviceAccepted) |")
        }
        if ($ext.PartnersAvailable -and $ext.PartnerCount -gt 0) {
            [void]$md.AppendLine("`n### Configured Cross-Tenant Partners ($($ext.PartnerCount))`n")
            [void]$md.AppendLine("| Partner Tenant | Inbound | Outbound | MFA Accepted | Compliant Device | Hybrid Joined |`n|---|---|---|---|---|---|")
            foreach ($p in $ext.Partners) {
                [void]$md.AppendLine("| $($p.TenantId) | $($p.InboundAccess) | $($p.OutboundAccess) | $($p.MfaAccepted) | $($p.CompliantDeviceAccepted) | $($p.HybridJoinedAccepted) |")
            }
        }
    }

    if ($dev) {
        [void]$md.AppendLine("`n## Devices & Intune Compliance`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Total devices (Entra) | $($dev.DevicesTotal) |")
        [void]$md.AppendLine("| Enabled | $($dev.DevicesEnabled) |")
        [void]$md.AppendLine("| Entra compliant / managed | $($dev.EntraCompliantCount) / $($dev.EntraManagedCount) |")
        [void]$md.AppendLine("| Unmanaged | $($dev.UnmanagedCount) |")
        [void]$md.AppendLine("| Registered / Joined / Hybrid joined | $($dev.RegisteredCount) / $($dev.JoinedCount) / $($dev.HybridJoinedCount) |")
        [void]$md.AppendLine("| No sign-in in $($t.StaleDeviceDays)+ days or never | $($dev.StaleDeviceCount) |")
        if ($dev.PlatformBreakdown -and @($dev.PlatformBreakdown).Count -gt 0) {
            [void]$md.AppendLine("`n| Platform | Devices |`n|---|---|")
            foreach ($p in $dev.PlatformBreakdown) { [void]$md.AppendLine("| $($p.Platform) | $($p.Count) |") }
        }
        if ($dev.IntuneAvailable) {
            [void]$md.AppendLine("`n### Intune Managed Devices`n")
            [void]$md.AppendLine("| Managed | Compliant | Non-compliant | Other / unknown | Compliance Rate |`n|---|---|---|---|---|")
            [void]$md.AppendLine("| $($dev.IntuneManagedTotal) | $($dev.IntuneCompliant) | $($dev.IntuneNonCompliant) | $($dev.IntuneOtherState) | $(if ($null -ne $dev.IntuneCompliancePercent) { "$($dev.IntuneCompliancePercent)%" } else { 'N/A' }) |")
            if ($dev.OwnershipBreakdown -and @($dev.OwnershipBreakdown).Count -gt 0) {
                [void]$md.AppendLine("`n| Ownership | Devices |`n|---|---|")
                foreach ($o in $dev.OwnershipBreakdown) { [void]$md.AppendLine("| $($o.Ownership) | $($o.Count) |") }
            }
            if ($dev.NonCompliantDeviceCount -gt 0) {
                [void]$md.AppendLine("`n### Non-Compliant Intune Devices (showing up to 50 of $($dev.NonCompliantDeviceCount))`n")
                [void]$md.AppendLine("| Device | User | Platform | Compliance | Last Sync | Managed By |`n|---|---|---|---|---|---|")
                foreach ($nd in $dev.NonCompliantDevices) {
                    [void]$md.AppendLine("| $($nd.DeviceName) | $($nd.UserPrincipalName) | $($nd.Platform) | $($nd.ComplianceState) | $($nd.LastSync) | $($nd.ManagedBy) |")
                }
            }
        }
        else {
            [void]$md.AppendLine("`nIntune managed-device compliance data unavailable - see Collection Warnings.")
        }
    }

    if ($ag) {
        [void]$md.AppendLine("`n## Audit Logging & Governance`n")
        if ($ag.AuditLogConfigAvailable) {
            [void]$md.AppendLine("| Metric | Value |`n|---|---|")
            [void]$md.AppendLine("| Unified audit log ingestion | $($ag.UnifiedAuditLogEnabled) |")
            [void]$md.AppendLine("| Audit log age limit (days) | $($ag.AuditLogAgeLimitDays) |")
        }
        else {
            [void]$md.AppendLine("Audit log configuration unavailable: $($ag.AuditLogNote)")
        }
        if ($ag.DiagnosticSettingsAvailable) {
            if ($ag.DiagnosticSettingCount -gt 0) {
                [void]$md.AppendLine("`n### Entra Diagnostic Settings`n")
                [void]$md.AppendLine("| Name | Log Analytics Workspace | Event Hub | Storage Account | Enabled Logs |`n|---|---|---|---|---|")
                foreach ($d in $ag.DiagnosticSettings) {
                    [void]$md.AppendLine("| $($d.Name) | $($d.WorkspaceId) | $($d.EventHubName) | $($d.StorageAccountId) | $($d.EnabledLogs) |")
                }
            }
            else {
                [void]$md.AppendLine("`nNo Entra diagnostic settings found - sign-in/audit logs are not exported to Log Analytics, Event Hub or Storage.")
            }
        }
        else {
            [void]$md.AppendLine("`nDiagnostic settings: $($ag.DiagnosticSettingsNote)")
        }
        if ($ag.AccessReviewsAvailable) {
            if ($ag.AccessReviewCount -gt 0) {
                [void]$md.AppendLine("`n### Access Reviews ($($ag.AccessReviewCount) definition(s), $($ag.InProgressAccessReviewCount) in progress)`n")
                [void]$md.AppendLine("| Review | Status | Scope | Reviewers | Duration (days) |`n|---|---|---|---|---|")
                foreach ($r in $ag.AccessReviews) {
                    [void]$md.AppendLine("| $($r.DisplayName) | $($r.Status) | $($r.Scope) | $($r.ReviewerCount) | $($r.DurationDays) |")
                }
            }
            else { [void]$md.AppendLine("`nNo access reviews configured.") }
        }
        else { [void]$md.AppendLine("`nAccess reviews unavailable - see Collection Warnings.") }
        if ($ag.AccessPackagesAvailable) {
            if ($ag.AccessPackageCount -gt 0) {
                [void]$md.AppendLine("`n### Access Packages ($($ag.AccessPackageCount))`n")
                [void]$md.AppendLine("| Package | Catalog | Hidden | Created |`n|---|---|---|---|")
                foreach ($p in $ag.AccessPackages) {
                    [void]$md.AppendLine("| $($p.DisplayName) | $($p.Catalog) | $($p.IsHidden) | $($p.CreatedDateTime) |")
                }
            }
            else { [void]$md.AppendLine("`nNo access packages configured.") }
        }
        else { [void]$md.AppendLine("`nAccess packages unavailable - see Collection Warnings.") }
        [void]$md.AppendLine("`n### Group Governance Settings`n")
        [void]$md.AppendLine("| Setting | Value |`n|---|---|")
        if ($ag.GroupUnifiedSettingFound) {
            [void]$md.AppendLine("| Group expiration enabled | $($ag.GroupExpirationEnabled) |")
            [void]$md.AppendLine("| Group lifetime (days) | $($ag.GroupLifetimeInDays) |")
            [void]$md.AppendLine("| Group creation restricted to selected group | $($ag.GroupCreationRestricted) |")
            [void]$md.AppendLine("| Guests can access groups | $($ag.AllowGuestsToAccessGroups) |")
            [void]$md.AppendLine("| Guests can be group owners | $($ag.AllowGuestsToBeGroupOwner) |")
        }
        else {
            [void]$md.AppendLine("| Group.Unified directory setting | Not found (tenant defaults apply) |")
        }
    }

    if ($sscore) {
        [void]$md.AppendLine("`n## Secure Score - All Categories`n")
        [void]$md.AppendLine("| Metric | Value |`n|---|---|")
        [void]$md.AppendLine("| Overall Score | $($sscore.OverallCurrentScore) / $($sscore.OverallMaxScore) ($($sscore.OverallPercent)%) |")
        [void]$md.AppendLine("| Snapshot Date | $($sscore.CreatedDateTime) |")
        $categories = @($sscore.Categories | Where-Object { $null -ne $_ })
        if ($categories.Count -eq 0 -and ($null -ne $sscore.IdentityPercent -or $null -ne $sscore.DevicePercent)) {
            $categories = @(
                [PSCustomObject]@{ Name = 'Identity'; Percent = $sscore.IdentityPercent; ControlCount = $sscore.IdentityControlCount; TopOpportunities = @($sscore.TopOpportunities) }
                [PSCustomObject]@{ Name = 'Device'; Percent = $sscore.DevicePercent; ControlCount = $sscore.DeviceControlCount; TopOpportunities = @($sscore.DeviceTopOpportunities) }
            )
        }
        [void]$md.AppendLine("`n| Category | Score | Controls Tracked |`n|---|---|---|")
        foreach ($cat in $categories) {
            $catPct = if ($null -ne $cat.Percent) { "$($cat.Percent)%" } else { 'N/A' }
            [void]$md.AppendLine("| $($cat.Name) | $catPct | $($cat.ControlCount) |")
        }
        $mdOpps = @($sscore.OverallTopOpportunities | Where-Object { $null -ne $_ })
        if ($mdOpps.Count -eq 0) {
            $mdOpps = @(foreach ($cat in $categories) {
                foreach ($opp in @($cat.TopOpportunities)) {
                    [PSCustomObject]@{ Category = $cat.Name; ControlName = $opp.ControlName; Description = $opp.Description; Score = $opp.Score; MaxScore = $opp.MaxScore; Gap = $opp.Gap }
                }
            })
            $mdOpps = @($mdOpps | Sort-Object Gap -Descending | Select-Object -First 20)
        }
        if ($mdOpps.Count -gt 0) {
            [void]$md.AppendLine("`n### Top Unimplemented Controls (all categories)`n")
            [void]$md.AppendLine("| Category | Control | Description | Current | Max | Points Available |`n|---|---|---|---|---|---|")
            foreach ($c in $mdOpps) {
                [void]$md.AppendLine("| $($c.Category) | $($c.ControlName) | $($c.Description) | $($c.Score) | $($c.MaxScore) | $($c.Gap) |")
            }
        }
        else {
            [void]$md.AppendLine("`nNo outstanding Secure Score control opportunities found (or max-score data was unavailable to calculate gaps).")
        }
    }

    if ($usettings) {
        [void]$md.AppendLine("`n## User Settings`n")
        [void]$md.AppendLine("Mirrors Entra admin center -> Users -> User settings.`n")
        [void]$md.AppendLine("| Setting | Value |`n|---|---|")
        [void]$md.AppendLine("| Users can register applications | $($usettings.UsersCanRegisterApps) |")
        [void]$md.AppendLine("| Users can create security groups | $($usettings.UsersCanCreateSecurityGroups) |")
        [void]$md.AppendLine("| Users can create Microsoft 365 groups | $($usettings.UsersCanCreateM365Groups) |")
        [void]$md.AppendLine("| Users can create tenants | $($usettings.UsersCanCreateTenants) |")
        [void]$md.AppendLine("| Users can read other users' full profiles | $($usettings.UsersCanReadOtherUsers) |")
        [void]$md.AppendLine("| Admins can use SSPR | $($usettings.AdminsCanUseSspr) |")
        [void]$md.AppendLine("| Guest invite setting | $($usettings.GuestInviteSetting) |")
        [void]$md.AppendLine("| Email-verified users can join org | $($usettings.EmailVerifiedUsersCanJoin) |")
        [void]$md.AppendLine("| Legacy MSOL PowerShell blocked | $($usettings.LegacyMsolPowerShellBlocked) |")
    }

    $drift = $Data.Drift
    [void]$md.AppendLine("`n## Change Since Last Run`n")
    if ($Data.Meta.IsSample) {
        [void]$md.AppendLine('Sample report - drift comparison is disabled in sample mode and no snapshot was written.')
    }
    elseif ($drift -and $drift.PreviousCapturedAt) {
        $mdMetricChanges = @($drift.Changes | Where-Object { $null -ne $_ })
        $mdObjectChanges = @()
        if ($drift.PSObject.Properties['ObjectChanges'] -and $drift.ObjectChanges) {
            $mdObjectChanges = @($drift.ObjectChanges | Where-Object { $null -ne $_ })
        }
        if ($mdMetricChanges.Count -gt 0) {
            [void]$md.AppendLine("Metric changes compared against the run captured $($drift.PreviousCapturedAt):`n")
            foreach ($c in $mdMetricChanges) { [void]$md.AppendLine("- $c") }
        }
        if ($mdObjectChanges.Count -gt 0) {
            [void]$md.AppendLine("`nPer-object changes compared against the run captured $($drift.PreviousCapturedAt):`n")
            [void]$md.AppendLine("| Area | Change | Object |`n|---|---|---|")
            foreach ($oc in $mdObjectChanges) {
                [void]$md.AppendLine("| $(Format-MarkdownCell $oc.Area) | $(Format-MarkdownCell $oc.ChangeType) | $(Format-MarkdownCell $oc.Object) |")
            }
        }
        if ($mdMetricChanges.Count -eq 0 -and $mdObjectChanges.Count -eq 0) {
            [void]$md.AppendLine("No change in tracked metrics or objects since the run captured $($drift.PreviousCapturedAt).")
        }
    } else {
        [void]$md.AppendLine('No prior run found for this tenant in this output location - this is the baseline.')
    }

    if ($Data.Meta.Warnings -and $Data.Meta.Warnings.Count -gt 0) {
        [void]$md.AppendLine("`n## Collection Warnings`n")
        foreach ($w in $Data.Meta.Warnings) { [void]$md.AppendLine("- $w") }
    }

    return $md.ToString()
}

function Export-ReportToPdf {
    param(
        [Parameter(Mandatory)][string]$HtmlPath,
        [Parameter(Mandatory)][string]$PdfPath
    )

    $edgeCandidates = @(
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    )
    $edge = $edgeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

    if (-not $edge) {
        Add-ReportWarning -Section 'PDF' -Message 'msedge.exe not found - PDF export skipped. HTML and Markdown were still generated.'
        return $false
    }

    try {
        $fileUri = ([uri]$HtmlPath).AbsoluteUri
        $args = @('--headless', '--disable-gpu', "--print-to-pdf=`"$PdfPath`"", $fileUri)
        Start-Process -FilePath $edge -ArgumentList $args -Wait -NoNewWindow -ErrorAction Stop
        if (Test-Path $PdfPath) {
            return $true
        }
        Add-ReportWarning -Section 'PDF' -Message 'Edge ran but no PDF file was produced.'
        return $false
    }
    catch {
        Add-ReportWarning -Section 'PDF' -Message "PDF export failed: $($_.Exception.Message)"
        return $false
    }
}

function New-NarrativeSummary {
    param([Parameter(Mandatory)][hashtable]$Data)

    $u    = $Data.Users
    $roles = $Data.AdminRoles
    $lic  = $Data.Licenses
    $mfa  = $Data.Mfa
    $ca   = $Data.ConditionalAccess
    $usettings = $Data.UserSettings
    $sscore = $Data.SecureScore
    $da   = $Data.DomainAuth
    $pim  = $Data.PrivilegedAccess
    $appc = $Data.AppCredentials
    $mf   = $Data.MailboxForwarding
    $li   = $Data.LicenseIntelligence
    $am   = $Data.AuthMethods
    $ru   = $Data.RiskyUsers
    $exs  = $Data.ExchangeSecurity
    $teams = $Data.Teams
    $ext  = $Data.ExternalCollaboration
    $dev  = $Data.Devices
    $ag   = $Data.AuditGovernance
    $spo  = $Data.SharePoint
    $t    = Get-ReportThresholds -Data $Data

    # Informational lead - not a concern, just orients the reader. Kept separate from $points
    # so the "N item(s) worth a closer look" count below only reflects actual concerns.
    $overview = if ($u) { "$(Format-Number $u.Total) users ($(Format-Number $u.Enabled) enabled, $(Format-Number $u.Guests) guests)." } else { $null }

    $points = [System.Collections.Generic.List[string]]::new()

    if ($u -and $null -ne $u.StaleOver90Days -and $u.StaleOver90Days -gt 0) {
        $points.Add("$(Format-Number $u.StaleOver90Days) enabled account(s) with no sign-in in $($t.StaleAccountDays)+ days")
    }
    if ($roles) {
        if ($roles.GlobalAdminCount -lt 2) {
            $points.Add("only $($roles.GlobalAdminCount) Global Admin(s) - below the recommended minimum of 2")
        }
        elseif ($roles.GlobalAdminCount -gt 4) {
            $points.Add("$($roles.GlobalAdminCount) Global Admins - worth reviewing against the recommended 2-4 range")
        }
    }
    $adminMfaNoted = $false
    if ($mfa -and $mfa.AdminsWithoutMfa -gt 0) {
        $points.Add("$($mfa.AdminsWithoutMfa) admin account(s) without MFA registered")
        $adminMfaNoted = $true
    }
    if ($lic -and $lic.Detail) {
        $near = @($lic.Detail | Where-Object { $_.NearLimit })
        if ($near.Count -gt 0) {
            $points.Add("$($near.Count) license SKU(s) at or near capacity ($(($near | Select-Object -ExpandProperty SkuPartNumber) -join ', '))")
        }
    }
    if ($ca -and $ca.Total -eq 0) {
        $points.Add('no Conditional Access policies configured')
    }
    if ($usettings) {
        $permissive = @(
            @{ Name = 'app registration'; Value = $usettings.UsersCanRegisterApps }
            @{ Name = 'security group creation'; Value = $usettings.UsersCanCreateSecurityGroups }
            @{ Name = 'tenant creation'; Value = $usettings.UsersCanCreateTenants }
        ) | Where-Object { $_.Value -eq $true } | ForEach-Object { $_.Name }
        if ($permissive.Count -gt 0) {
            $points.Add("permissive user settings still enabled: $($permissive -join ', ')")
        }
    }
    if ($sscore -and $sscore.OverallPercent -lt $t.SecureScoreWarnPercent) {
        $points.Add("overall Secure Score is low at $($sscore.OverallPercent)%")
    }
    if ($appc) {
        $urgent = $appc.Expired + $appc.Within30
        if ($urgent -gt 0) {
            $points.Add("$urgent app credential(s) expired or expiring within $($t.AppCredentialCriticalDays) days")
        }
        elseif ($appc.ActionRequired -gt 0) {
            $points.Add("$($appc.ActionRequired) app credential(s) expiring within $($t.AppCredentialWarnDays) days or with no expiry set")
        }
    }
    if ($mf) {
        if ($mf.ExternalForwardingCount -gt 0) {
            $points.Add("$($mf.ExternalForwardingCount) mailbox(es) forwarding mail to external domains")
        }
        if ($mf.InboxRuleSuspiciousCount -gt 0) {
            $points.Add("$($mf.InboxRuleSuspiciousCount) suspicious inbox rule(s) (external forwarding, deletion or hidden-folder moves)")
        }
    }
    if ($pim) {
        if ($pim.PermanentGlobalAdmins -gt 0) {
            $points.Add("$($pim.PermanentGlobalAdmins) permanent Global Admin assignment(s) - not eligible via PIM")
        }
        elseif ($pim.PermanentCount -gt 0) {
            $points.Add("$($pim.PermanentCount) permanent privileged role assignment(s) - consider PIM eligibility")
        }
    }
    if ($da) {
        $dmarcGaps = $da.DmarcMissing + $da.DmarcNone
        if ($dmarcGaps -gt 0) {
            $points.Add("$dmarcGaps domain(s) without DMARC enforcement (missing or p=none)")
        }
        $spfGaps = $da.SpfMissing + $da.SpfPermissive
        if ($spfGaps -gt 0) {
            $points.Add("$spfGaps domain(s) with missing or permissive SPF")
        }
    }
    if ($ru) {
        if ($ru.ConfirmedCompromised -gt 0) {
            $points.Add("$($ru.ConfirmedCompromised) confirmed-compromised user(s) flagged by Identity Protection")
        }
        elseif ($ru.AtRisk -gt 0) {
            $points.Add("$($ru.AtRisk) user(s) flagged at risk by Identity Protection")
        }
    }
    if ($am) {
        if ($null -ne $am.MfaRegisteredPercent -and $am.MfaRegisteredPercent -lt $t.MfaGoodPercent) {
            $points.Add("only $($am.MfaRegisteredPercent)% of users are registered for MFA (authentication methods registration report)")
        }
        if (-not $adminMfaNoted -and $am.AdminsWithoutMfa -gt 0) {
            $points.Add("$($am.AdminsWithoutMfa) admin account(s) without MFA in the authentication methods registration report")
        }
        if ($am.PasswordProtectionAvailable -and $am.BannedPasswordCheckEnabled -eq $false) {
            $points.Add('Entra custom banned password check is disabled')
        }
    }
    $auditLogDisabledNoted = $false
    if ($exs) {
        if ($exs.AuditLogAvailable -and $exs.UnifiedAuditLogEnabled -eq $false) {
            $points.Add('Exchange Online unified audit log ingestion is disabled')
            $auditLogDisabledNoted = $true
        }
        if ($exs.AntiPhishAvailable -and $exs.AntiPhishEnabledCount -eq 0) {
            $points.Add('no enabled Exchange anti-phish policies')
        }
        if ($exs.SafeLinksAvailable -and $exs.SafeLinksEnabledCount -eq 0) {
            $points.Add('no enabled Safe Links policies')
        }
        if ($exs.SafeAttachmentsAvailable -and $exs.SafeAttachmentsEnabledCount -eq 0) {
            $points.Add('no enabled Safe Attachments policies')
        }
        if ($exs.DkimAvailable -and $exs.DkimDisabledCount -gt 0) {
            $points.Add("$($exs.DkimDisabledCount) domain(s) with DKIM signing disabled")
        }
    }
    if ($spo) {
        if ($spo.AnonymousSharingEnabled -eq $true) {
            $points.Add('SharePoint anonymous ("Anyone") sharing is enabled')
        }
        elseif ($spo.AnonymousSiteCount -gt 0) {
            $points.Add("$($spo.AnonymousSiteCount) SharePoint site(s) allow anonymous sharing")
        }
        if ($spo.SiteOwnerDataAvailable -eq $true -and $spo.OwnerlessSiteCount -gt 0) {
            $points.Add("$($spo.OwnerlessSiteCount) SharePoint site(s) have no primary owner")
        }
        if ($spo.ExternalUserExpirationRequired -eq $false) {
            $points.Add('SharePoint external user expiration is not required')
        }
        if ($spo.UnmanagedSyncRestricted -eq $false) {
            $points.Add('SharePoint unmanaged sync clients are not restricted')
        }
    }
    if ($teams) {
        if ($teams.AllowFederatedUsers -eq $true -and @($teams.FederationAllowedDomains).Count -eq 0) {
            $points.Add('Teams external access is open to all federated domains (no allow-list)')
        }
        if ($teams.AnonymousMeetingPolicyCount -gt 0) {
            $points.Add("$($teams.AnonymousMeetingPolicyCount) Teams meeting policy(ies) allow anonymous users to join")
        }
    }
    if ($ext) {
        if ($ext.GuestInviteSetting -eq 'everyone') {
            $points.Add('guest invitations are open to everyone (including guests)')
        }
        if ($ext.GuestUserRoleDisplay -match 'same access as members') {
            $points.Add('guest user role grants guests the same directory access as members')
        }
    }
    if ($dev) {
        if ($dev.IntuneAvailable -and $dev.IntuneNonCompliant -gt 0) {
            $points.Add("$($dev.IntuneNonCompliant) non-compliant Intune managed device(s)")
        }
        if ($dev.DevicesAvailable -and $dev.UnmanagedCount -gt 0) {
            $points.Add("$($dev.UnmanagedCount) Entra device(s) are not marked as managed")
        }
    }
    if ($ag) {
        if (-not $auditLogDisabledNoted -and $ag.AuditLogConfigAvailable -and $ag.UnifiedAuditLogEnabled -eq $false) {
            $points.Add('Exchange Online unified audit log ingestion is disabled')
        }
        if ($ag.DiagnosticSettingsAvailable -and $ag.DiagnosticSettingCount -eq 0) {
            $points.Add('no Entra diagnostic settings export sign-in/audit logs')
        }
        if ($ag.GroupUnifiedSettingFound -and $ag.GroupExpirationEnabled -eq $false) {
            $points.Add('Microsoft 365 group expiration is not configured')
        }
    }
    if ($li) {
        if ($li.GroupLicenseErrorCount -gt 0) {
            $points.Add("$($li.GroupLicenseErrorCount) group-based licensing assignment error(s)")
        }
        if ($li.ExpiringWithin90Days -gt 0) {
            $points.Add("$($li.ExpiringWithin90Days) subscription(s) due for lifecycle action within $($t.SubscriptionExpiryWarnDays) days")
        }
    }

    if ($points.Count -eq 0) {
        $concernText = 'No significant configuration concerns were identified in the areas this report covers.'
    }
    else {
        $concernText = "This tenant has $($points.Count) item(s) worth a closer look: " + ($points -join '; ') + '.'
    }

    if ($overview) { return "$overview $concernText" }
    return $concernText
}

function Get-DriftSnapshotPath {
    param([Parameter(Mandatory)][string]$OutputPath, [Parameter(Mandatory)][string]$TenantId)
    $historyDir = Join-Path $OutputPath '.trc-history'
    if (-not (Test-Path $historyDir)) { New-Item -Path $historyDir -ItemType Directory -Force | Out-Null }
    return Join-Path $historyDir "$TenantId.json"
}

function Get-CurrentMetricsSnapshot {
    param([Parameter(Mandatory)][hashtable]$Data)

    # Per-object lists captured alongside the scalar metrics so drift detection can report which
    # specific objects were added or removed between runs. Each list stays $null when its source
    # section was unavailable, so older snapshots (and skipped collections) remain comparable.
    $globalAdminMembers = $null
    if ($Data.AdminRoles -and $Data.AdminRoles.Detail) {
        $globalAdminMembers = [string[]]@($Data.AdminRoles.Detail |
            Where-Object { $_.RoleName -eq 'Global Administrator' } |
            ForEach-Object { ([string]$_.Members) -split ',\s*' } |
            Where-Object { $_ } |
            Sort-Object -Unique)
    }

    $allAdminRoleMembers = $null
    if ($Data.AdminRoles -and $Data.AdminRoles.Detail) {
        $allAdminRoleMembers = [string[]]@($Data.AdminRoles.Detail |
            ForEach-Object {
                $roleName = [string]$_.RoleName
                ([string]$_.Members) -split ',\s*' | Where-Object { $_ } | ForEach-Object { "$roleName|$_" }
            } |
            Sort-Object -Unique)
    }

    $conditionalAccessPolicies = $null
    if ($Data.ConditionalAccess -and $null -ne $Data.ConditionalAccess.Detail) {
        $conditionalAccessPolicies = [string[]]@($Data.ConditionalAccess.Detail |
            Where-Object { $_ } |
            ForEach-Object { "$($_.DisplayName) [$($_.State)]" } |
            Sort-Object -Unique)
    }

    $permanentPrivilegedAssignments = $null
    if ($Data.PrivilegedAccess -and $null -ne $Data.PrivilegedAccess.Detail) {
        $permanentPrivilegedAssignments = [string[]]@($Data.PrivilegedAccess.Detail |
            Where-Object { $_.AssignmentType -eq 'Permanent' } |
            ForEach-Object { "$($_.RoleName)|$($_.PrincipalName)" } |
            Sort-Object -Unique)
    }

    $riskyUserNames = $null
    if ($Data.RiskyUsers -and $null -ne $Data.RiskyUsers.Users) {
        $riskyUserNames = [string[]]@($Data.RiskyUsers.Users |
            Where-Object { $_ } |
            ForEach-Object { if ($_.DisplayName) { [string]$_.DisplayName } else { [string]$_.UserPrincipalName } } |
            Where-Object { $_ } |
            Sort-Object -Unique)
    }

    $appCredentialKeys = $null
    if ($Data.AppCredentials -and $null -ne $Data.AppCredentials.Detail) {
        $appCredentialKeys = [string[]]@($Data.AppCredentials.Detail |
            Where-Object { $_ } |
            ForEach-Object { "$($_.AppName)|$($_.CredentialType)|$($_.CredentialName)|$($_.Expires)" } |
            Sort-Object -Unique)
    }

    $externalForwardingKeys = $null
    if ($Data.MailboxForwarding -and $null -ne $Data.MailboxForwarding.ExternalForwards) {
        $externalForwardingKeys = [string[]]@($Data.MailboxForwarding.ExternalForwards |
            Where-Object { $_ } |
            ForEach-Object { "$($_.Mailbox) -> $($_.ForwardingTarget)" } |
            Sort-Object -Unique)
    }

    $nonCompliantDeviceNames = $null
    if ($Data.Devices -and $null -ne $Data.Devices.NonCompliantDevices) {
        $nonCompliantDeviceNames = [string[]]@($Data.Devices.NonCompliantDevices |
            Where-Object { $_ } |
            ForEach-Object { [string]$_.DeviceName } |
            Where-Object { $_ } |
            Sort-Object -Unique)
    }

    $domainsWithoutDmarcKeys = $null
    if ($Data.DomainAuth -and $null -ne $Data.DomainAuth.Detail) {
        $domainsWithoutDmarcKeys = [string[]]@($Data.DomainAuth.Detail |
            Where-Object { $_ -and $_.DmarcPolicy -notin @('Reject', 'Quarantine') } |
            ForEach-Object { [string]$_.Domain } |
            Where-Object { $_ } |
            Sort-Object -Unique)
    }

    $anonymousSharingSiteUrls = $null
    if ($Data.SharePoint -and $null -ne $Data.SharePoint.SiteOverrides) {
        $anonymousSharingSiteUrls = [string[]]@($Data.SharePoint.SiteOverrides |
            Where-Object { $_ -and $_.SharingCapability -eq 'ExternalUserAndGuestSharing' } |
            ForEach-Object { [string]$_.Url } |
            Where-Object { $_ } |
            Sort-Object -Unique)
    }

    $ownerlessSiteKeys = $null
    if ($Data.SharePoint -and $null -ne $Data.SharePoint.OwnerlessSites) {
        $ownerlessSiteKeys = [string[]]@($Data.SharePoint.OwnerlessSites |
            Where-Object { $_ } |
            ForEach-Object { if ($_.Url) { [string]$_.Url } else { [string]$_.Title } } |
            Where-Object { $_ } |
            Sort-Object -Unique)
    }

    [PSCustomObject]@{
        CapturedAt          = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        GlobalAdminCount    = if ($Data.AdminRoles) { $Data.AdminRoles.GlobalAdminCount } else { $null }
        ConditionalAccessTotal = if ($Data.ConditionalAccess) { $Data.ConditionalAccess.Total } else { $null }
        SecureScorePercent  = if ($Data.SecureScore) { $Data.SecureScore.OverallPercent } else { $null }
        LicensesNearLimit   = if ($Data.Licenses -and $Data.Licenses.Detail) { @($Data.Licenses.Detail | Where-Object { $_.NearLimit }).Count } else { $null }
        UserTotal           = if ($Data.Users) { $Data.Users.Total } else { $null }
        MfaPercent          = if ($Data.Mfa) { $Data.Mfa.PercentMfaCapable } else { $null }
        AppCredsActionRequired = if ($Data.AppCredentials) { $Data.AppCredentials.ActionRequired } else { $null }
        ExternalMailForwarding = if ($Data.MailboxForwarding) { $Data.MailboxForwarding.ExternalForwardingCount } else { $null }
        PermanentPrivilegedAssignments = if ($Data.PrivilegedAccess) { $Data.PrivilegedAccess.PermanentCount } else { $null }
        DomainsWithoutDmarcEnforcement = if ($Data.DomainAuth) { $Data.DomainAuth.DmarcMissing + $Data.DomainAuth.DmarcNone } else { $null }
        RiskyUsersAtRisk                 = if ($Data.RiskyUsers) { $Data.RiskyUsers.AtRisk } else { $null }
        RiskyUsersConfirmedCompromised   = if ($Data.RiskyUsers) { $Data.RiskyUsers.ConfirmedCompromised } else { $null }
        AuthMethodsMfaRegisteredPercent  = if ($Data.AuthMethods) { $Data.AuthMethods.MfaRegisteredPercent } else { $null }
        ExchangeAuditLogEnabled          = if ($Data.ExchangeSecurity) { $Data.ExchangeSecurity.UnifiedAuditLogEnabled } else { $null }
        ExchangeSafeLinksEnabledCount    = if ($Data.ExchangeSecurity) { $Data.ExchangeSecurity.SafeLinksEnabledCount } else { $null }
        TeamsTotal                       = if ($Data.Teams) { $Data.Teams.TotalTeams } else { $null }
        DevicesTotal                     = if ($Data.Devices) { $Data.Devices.DevicesTotal } else { $null }
        NonCompliantDevices              = if ($Data.Devices) { $Data.Devices.IntuneNonCompliant } else { $null }
        AccessReviewCount                = if ($Data.AuditGovernance) { $Data.AuditGovernance.AccessReviewCount } else { $null }
        ActiveAccessReviews              = if ($Data.AuditGovernance) { $Data.AuditGovernance.InProgressAccessReviewCount } else { $null }
        AccessPackageCount               = if ($Data.AuditGovernance) { $Data.AuditGovernance.AccessPackageCount } else { $null }
        GroupLicenseErrorCount           = if ($Data.LicenseIntelligence) { $Data.LicenseIntelligence.GroupLicenseErrorCount } else { $null }
        SubscriptionsExpiringSoon        = if ($Data.LicenseIntelligence) { $Data.LicenseIntelligence.ExpiringWithin90Days } else { $null }
        AnonymousSharingSites            = if ($Data.SharePoint) { $Data.SharePoint.AnonymousSiteCount } else { $null }
        OwnerlessSites                   = if ($Data.SharePoint) { $Data.SharePoint.OwnerlessSiteCount } else { $null }

        # Per-object arrays (richer drift detail)
        GlobalAdminMembers               = $globalAdminMembers
        AllAdminRoleMembers              = $allAdminRoleMembers
        ConditionalAccessPolicies        = $conditionalAccessPolicies
        PermanentPrivilegedAssignmentKeys = $permanentPrivilegedAssignments
        RiskyUserNames                   = $riskyUserNames
        AppCredentialKeys                = $appCredentialKeys
        ExternalForwardingKeys           = $externalForwardingKeys
        NonCompliantDeviceNames          = $nonCompliantDeviceNames
        DomainsWithoutDmarcKeys          = $domainsWithoutDmarcKeys
        AnonymousSharingSiteUrls         = $anonymousSharingSiteUrls
        OwnerlessSiteKeys                = $ownerlessSiteKeys
    }
}

function Get-DriftComparison {
    param([Parameter(Mandatory)][PSCustomObject]$Previous, [Parameter(Mandatory)][PSCustomObject]$Current)

    $lines = [System.Collections.Generic.List[string]]::new()
    $fields = @(
        @{ Name = 'GlobalAdminCount'; Label = 'Global Admins' }
        @{ Name = 'ConditionalAccessTotal'; Label = 'Conditional Access policies' }
        @{ Name = 'SecureScorePercent'; Label = 'Secure Score'; Suffix = '%' }
        @{ Name = 'LicensesNearLimit'; Label = 'License SKUs near limit' }
        @{ Name = 'UserTotal'; Label = 'Total users' }
        @{ Name = 'MfaPercent'; Label = 'MFA capable'; Suffix = '%' }
        @{ Name = 'AppCredsActionRequired'; Label = 'App credentials expired/expiring' }
        @{ Name = 'ExternalMailForwarding'; Label = 'External mail forwarding' }
        @{ Name = 'PermanentPrivilegedAssignments'; Label = 'Permanent privileged assignments' }
        @{ Name = 'DomainsWithoutDmarcEnforcement'; Label = 'Domains without DMARC enforcement' }
        @{ Name = 'RiskyUsersAtRisk'; Label = 'Risky users (at risk)' }
        @{ Name = 'RiskyUsersConfirmedCompromised'; Label = 'Risky users (confirmed compromised)' }
        @{ Name = 'AuthMethodsMfaRegisteredPercent'; Label = 'MFA registered (registration report)'; Suffix = '%' }
        @{ Name = 'ExchangeAuditLogEnabled'; Label = 'Exchange unified audit log enabled' }
        @{ Name = 'ExchangeSafeLinksEnabledCount'; Label = 'Enabled Safe Links policies' }
        @{ Name = 'TeamsTotal'; Label = 'Teams' }
        @{ Name = 'DevicesTotal'; Label = 'Devices' }
        @{ Name = 'NonCompliantDevices'; Label = 'Non-compliant Intune devices' }
        @{ Name = 'AccessReviewCount'; Label = 'Access review definitions' }
        @{ Name = 'ActiveAccessReviews'; Label = 'Access reviews in progress' }
        @{ Name = 'AccessPackageCount'; Label = 'Access packages' }
        @{ Name = 'GroupLicenseErrorCount'; Label = 'Group license errors' }
        @{ Name = 'SubscriptionsExpiringSoon'; Label = 'Subscriptions expiring within 90 days' }
        @{ Name = 'AnonymousSharingSites'; Label = 'Anonymous-sharing SharePoint sites' }
        @{ Name = 'OwnerlessSites'; Label = 'Ownerless SharePoint sites' }
    )
    foreach ($f in $fields) {
        $prevVal = $Previous.($f.Name)
        $curVal  = $Current.($f.Name)
        if ($null -ne $prevVal -and $null -ne $curVal -and $prevVal -ne $curVal) {
            $suffix = if ($f.Suffix) { $f.Suffix } else { '' }
            $lines.Add("$($f.Label): $prevVal$suffix -> $curVal$suffix")
        }
    }

    # Per-object comparison: only compare an array when BOTH snapshots carry it as an array, so
    # snapshots written before these fields existed (or sections that failed to collect) stay quiet.
    $objectChanges = [System.Collections.Generic.List[object]]::new()
    $objectFields = @(
        @{ Name = 'GlobalAdminMembers'; Area = 'Global Administrator member' }
        @{ Name = 'AllAdminRoleMembers'; Area = 'Admin role member' }
        @{ Name = 'ConditionalAccessPolicies'; Area = 'Conditional Access policy' }
        @{ Name = 'PermanentPrivilegedAssignmentKeys'; Area = 'Permanent privileged assignment' }
        @{ Name = 'RiskyUserNames'; Area = 'Risky user' }
        @{ Name = 'AppCredentialKeys'; Area = 'App credential needing action' }
        @{ Name = 'ExternalForwardingKeys'; Area = 'External mail forwarding' }
        @{ Name = 'NonCompliantDeviceNames'; Area = 'Non-compliant device' }
        @{ Name = 'DomainsWithoutDmarcKeys'; Area = 'Domain without DMARC enforcement' }
        @{ Name = 'AnonymousSharingSiteUrls'; Area = 'Anonymous-sharing site' }
        @{ Name = 'OwnerlessSiteKeys'; Area = 'Ownerless site' }
    )
    foreach ($of in $objectFields) {
        if (-not $Previous.PSObject.Properties[$of.Name] -or -not $Current.PSObject.Properties[$of.Name]) { continue }
        $prevRaw = $Previous.($of.Name)
        $curRaw  = $Current.($of.Name)
        if ($null -eq $prevRaw -or $null -eq $curRaw) { continue }
        $prevList = @($prevRaw | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
        $curList  = @($curRaw  | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
        $added = @($curList | Where-Object { $_ -notin $prevList } | Sort-Object -Unique)
        $removed = @($prevList | Where-Object { $_ -notin $curList } | Sort-Object -Unique)
        foreach ($a in $added) {
            $objectChanges.Add([PSCustomObject]@{ Area = $of.Area; ChangeType = 'Added'; Object = $a })
        }
        foreach ($r in $removed) {
            $objectChanges.Add([PSCustomObject]@{ Area = $of.Area; ChangeType = 'Removed'; Object = $r })
        }
    }

    return @{
        PreviousCapturedAt = $Previous.CapturedAt
        Changes            = $lines
        ObjectChanges      = $objectChanges
    }
}

#endregion Report Rendering

#region Sample Data

function Get-SampleReportData {
    <#
    .SYNOPSIS
        Returns a complete, fictitious report data set for -Sample mode (no tenant connection needed).
    .DESCRIPTION
        Every value is invented (fictitious Contoso tenant). The data deliberately includes a mix of
        healthy, warning and bad findings so the sample report previews every card, pill and table.
    #>
    $now = Get-Date
    $sampleTenantId = '11111111-2222-3333-4444-555555555555'

    [ordered]@{
        Meta = [PSCustomObject]@{
            GeneratedAt = $now.ToString('yyyy-MM-dd HH:mm:ss')
            RunBy       = 'admin@contoso.com'
            TenantId    = $sampleTenantId
            IsSample    = $true
            Warnings    = @()
        }
        TenantInfo = [PSCustomObject]@{
            DisplayName       = 'Contoso Ltd (Sample)'
            TenantId          = $sampleTenantId
            DefaultDomain     = 'contoso.com'
            VerifiedDomains   = @(
                [PSCustomObject]@{ Name = 'contoso.com'; IsDefault = $true; IsInitial = $false; Type = 'Managed' }
                [PSCustomObject]@{ Name = 'contoso-uk.com'; IsDefault = $false; IsInitial = $false; Type = 'Managed' }
                [PSCustomObject]@{ Name = 'contoso.onmicrosoft.com'; IsDefault = $false; IsInitial = $true; Type = 'Managed' }
            )
            City              = 'London'
            Country           = 'GB'
            TechNotifyEmails  = 'admin@contoso.com, itops@contoso.com'
            CreatedDateTime   = $now.AddYears(-3)
            OnPremisesSyncOn  = $true
        }
        DomainAuth = [PSCustomObject]@{
            DomainsChecked    = 2
            SpfStrict         = 1
            SpfPermissive     = 1
            SpfMissing        = 0
            DmarcEnforced     = 1
            DmarcNone         = 1
            DmarcMissing      = 0
            DkimMissing       = 0
            DkimPartial       = 1
            DomainsWithIssues = 1
            Detail            = @(
                [PSCustomObject]@{
                    Domain        = 'contoso.com'
                    SpfRecord     = 'v=spf1 include:spf.protection.outlook.com -all'
                    SpfStatus     = 'HardFail'
                    DmarcRecord   = 'v=DMARC1; p=reject; rua=mailto:dmarc@contoso.com'
                    DmarcPolicy   = 'Reject'
                    DkimSelector1 = $true
                    DkimSelector2 = $true
                    Healthy       = $true
                }
                [PSCustomObject]@{
                    Domain        = 'contoso-uk.com'
                    SpfRecord     = 'v=spf1 include:spf.protection.outlook.com ~all'
                    SpfStatus     = 'SoftFail'
                    DmarcRecord   = 'v=DMARC1; p=none; rua=mailto:dmarc@contoso.com'
                    DmarcPolicy   = 'None'
                    DkimSelector1 = $true
                    DkimSelector2 = $false
                    Healthy       = $false
                }
            )
        }
        Users = [PSCustomObject]@{
            Total           = 150
            Enabled         = 140
            Disabled        = 10
            Guests          = 5
            Members         = 145
            CloudOnly       = 100
            HybridSynced    = 50
            Licensed        = 130
            Unlicensed      = 20
            StaleOver90Days = 12
            Detail          = @(
                [PSCustomObject]@{ DisplayName = 'Jane Doe'; UserPrincipalName = 'jane@contoso.com'; Enabled = $true; Type = 'Member'; Synced = $false; Licensed = $true; LastSignIn = $now.AddDays(-2); Created = $now.AddYears(-2) }
                [PSCustomObject]@{ DisplayName = 'John Smith'; UserPrincipalName = 'john@contoso.com'; Enabled = $true; Type = 'Member'; Synced = $true; Licensed = $true; LastSignIn = $now.AddDays(-45); Created = $now.AddYears(-3) }
                [PSCustomObject]@{ DisplayName = 'Admin User'; UserPrincipalName = 'admin@contoso.com'; Enabled = $true; Type = 'Member'; Synced = $false; Licensed = $true; LastSignIn = $now.AddHours(-1); Created = $now.AddYears(-3) }
                [PSCustomObject]@{ DisplayName = 'Guest Partner'; UserPrincipalName = 'partner_external.com#EXT#@contoso.onmicrosoft.com'; Enabled = $true; Type = 'Guest'; Synced = $false; Licensed = $false; LastSignIn = $now.AddDays(-120); Created = $now.AddYears(-1) }
            )
        }
        Groups = [PSCustomObject]@{
            Total               = 40
            Microsoft365Groups  = 15
            DynamicGroups       = 2
            SecurityGroups      = 15
            MailEnabledSecurity = 3
            DistributionGroups  = 5
            OwnerlessGroups     = 4
            Detail              = @(
                [PSCustomObject]@{ DisplayName = 'All Staff'; Type = 'Microsoft 365'; Dynamic = $false; OwnerCount = 1 }
                [PSCustomObject]@{ DisplayName = 'Finance Team'; Type = 'Security'; Dynamic = $true; OwnerCount = 1 }
                [PSCustomObject]@{ DisplayName = 'Legacy Project'; Type = 'Security'; Dynamic = $false; OwnerCount = 0 }
            )
        }
        Licenses = [PSCustomObject]@{
            Detail = @(
                [PSCustomObject]@{ SkuPartNumber = 'ENTERPRISEPACK'; Enabled = 150; Consumed = 130; Available = 20; PercentUsed = 86.7; NearLimit = $false }
                [PSCustomObject]@{ SkuPartNumber = 'ENTERPRISESECURITY'; Enabled = 50; Consumed = 47; Available = 3; PercentUsed = 94.0; NearLimit = $true }
            )
        }
        LicenseIntelligence = [PSCustomObject]@{
            SkuDataAvailable = $true
            Capabilities = @(
                [PSCustomObject]@{ Capability = 'Microsoft Entra ID P1'; Detected = $true; Seats = 50; Skus = @('ENTERPRISESECURITY', 'SPE_E3') }
                [PSCustomObject]@{ Capability = 'Microsoft Entra ID P2'; Detected = $true; Seats = 25; Skus = @('SPE_E5') }
                [PSCustomObject]@{ Capability = 'Defender for Office 365 P1'; Detected = $true; Seats = 50; Skus = @('ENTERPRISESECURITY') }
                [PSCustomObject]@{ Capability = 'Defender for Office 365 P2'; Detected = $false; Seats = 0; Skus = @() }
                [PSCustomObject]@{ Capability = 'Microsoft Intune'; Detected = $true; Seats = 130; Skus = @('INTUNE_A', 'SPE_E3') }
            )
            HasEntraIdP1 = $true
            HasEntraIdP2 = $true
            HasDefenderForOfficeP1 = $true
            HasDefenderForOfficeP2 = $false
            HasIntune = $true
            GroupLicenseErrorsAvailable = $true
            GroupLicenseErrorCount = 2
            GroupLicenseErrors = @(
                [PSCustomObject]@{
                    User = 'John Smith'; UserPrincipalName = 'john@contoso.com'; Sku = 'ENTERPRISESECURITY'
                    AssignedByGroup = 'Sales Team'; State = 'Failed'; Error = 'MutuallyExclusiveSkuConflict'
                }
                [PSCustomObject]@{
                    User = 'Guest Partner'; UserPrincipalName = 'partner_external.com#EXT#@contoso.onmicrosoft.com'; Sku = 'SPE_E3'
                    AssignedByGroup = 'All Staff'; State = 'Failed'; Error = 'LicenseCountExceeded'
                }
            )
            SubscriptionDataAvailable = $true
            SubscriptionCount = 3
            TrialCount = 1
            ExpiringWithin90Days = 2
            Subscriptions = @(
                [PSCustomObject]@{ SkuPartNumber = 'SPE_E5'; Status = 'Enabled'; TotalLicenses = 25; IsTrial = $false; NextLifecycleDateTime = $now.AddDays(45).ToString('yyyy-MM-dd'); DaysUntilLifecycle = 45; ExpiringSoon = $true }
                [PSCustomObject]@{ SkuPartNumber = 'ENTERPRISESECURITY'; Status = 'Enabled'; TotalLicenses = 50; IsTrial = $false; NextLifecycleDateTime = $now.AddDays(300).ToString('yyyy-MM-dd'); DaysUntilLifecycle = 300; ExpiringSoon = $false }
                [PSCustomObject]@{ SkuPartNumber = 'INTUNE_A'; Status = 'Enabled'; TotalLicenses = 30; IsTrial = $true; NextLifecycleDateTime = $now.AddDays(14).ToString('yyyy-MM-dd'); DaysUntilLifecycle = 14; ExpiringSoon = $true }
            )
        }
        AdminRoles = [PSCustomObject]@{
            GlobalAdminCount = 3
            RolesInUse       = 3
            Detail           = @(
                [PSCustomObject]@{ RoleName = 'Global Administrator'; MemberCount = 3; Members = 'Jane Doe, John Smith, Admin User' }
                [PSCustomObject]@{ RoleName = 'Exchange Administrator'; MemberCount = 2; Members = 'John Smith, Helpdesk Lead' }
                [PSCustomObject]@{ RoleName = 'User Administrator'; MemberCount = 1; Members = 'Helpdesk Lead' }
            )
        }
        PrivilegedAccess = [PSCustomObject]@{
            PimAvailable          = $true
            EligibleDataAvailable = $true
            TotalActive           = 4
            PermanentCount        = 2
            TimeBoundCount        = 1
            ActivatedCount        = 1
            EligibleCount         = 2
            PermanentGlobalAdmins = 1
            Detail                = @(
                [PSCustomObject]@{
                    RoleName = 'Global Administrator'; PrincipalName = 'Jane Doe'; PrincipalType = 'User'
                    AssignmentType = 'Permanent'; StartDateTime = $now.AddYears(-2).ToString('yyyy-MM-dd') + 'T00:00:00Z'
                    EndDateTime = 'Never (permanent)'; Scope = 'Directory'
                }
                [PSCustomObject]@{
                    RoleName = 'Exchange Administrator'; PrincipalName = 'John Smith'; PrincipalType = 'User'
                    AssignmentType = 'Permanent'; StartDateTime = $now.AddYears(-1).ToString('yyyy-MM-dd') + 'T00:00:00Z'
                    EndDateTime = 'Never (permanent)'; Scope = 'Directory'
                }
                [PSCustomObject]@{
                    RoleName = 'User Administrator'; PrincipalName = 'Helpdesk Lead'; PrincipalType = 'User'
                    AssignmentType = 'TimeBound'; StartDateTime = $now.AddDays(-30).ToString('yyyy-MM-dd') + 'T00:00:00Z'
                    EndDateTime = $now.AddDays(60).ToString('yyyy-MM-dd') + 'T00:00:00Z'; Scope = 'Directory'
                }
                [PSCustomObject]@{
                    RoleName = 'Exchange Administrator'; PrincipalName = 'John Smith'; PrincipalType = 'User'
                    AssignmentType = 'Activated'; StartDateTime = $now.AddHours(-2).ToString('yyyy-MM-dd') + 'T09:00:00Z'
                    EndDateTime = $now.AddHours(6).ToString('yyyy-MM-dd') + 'T17:00:00Z'; Scope = 'Directory'
                }
                [PSCustomObject]@{
                    RoleName = 'Global Administrator'; PrincipalName = 'Admin User'; PrincipalType = 'User'
                    AssignmentType = 'Eligible'; StartDateTime = ''; EndDateTime = 'No expiry set'; Scope = 'Directory'
                }
                [PSCustomObject]@{
                    RoleName = 'Security Administrator'; PrincipalName = 'Cara Analyst'; PrincipalType = 'User'
                    AssignmentType = 'Eligible'; StartDateTime = ''; EndDateTime = 'No expiry set'; Scope = 'Directory'
                }
            )
        }
        ConditionalAccess = [PSCustomObject]@{
            Total      = 3
            Enabled    = 2
            ReportOnly = 1
            Disabled   = 0
            Detail     = @(
                [PSCustomObject]@{ DisplayName = 'Require MFA for all users'; State = 'enabled'; GrantControls = 'mfa'; Users = 'All users'; Apps = 'All apps' }
                [PSCustomObject]@{ DisplayName = 'Block legacy authentication'; State = 'enabled'; GrantControls = 'block'; Users = 'All users'; Apps = 'All apps' }
                [PSCustomObject]@{ DisplayName = 'Pilot: require compliant device'; State = 'enabledForReportingButNotEnforced'; GrantControls = 'compliantDevice'; Users = 'Scoped'; Apps = 'Scoped' }
            )
        }
        Mfa = [PSCustomObject]@{
            TotalUsersReported       = 150
            MfaCapable               = 120
            MfaRegistered            = 115
            PercentMfaCapable        = 80.0
            AdminsWithoutMfa         = 1
            AdminsWithoutMfaDetail   = 'admin2@contoso.com'
            SecurityDefaultsEnabled  = $false
        }
        AuthMethods = [PSCustomObject]@{
            PolicyAvailable = $true
            Methods = @(
                [PSCustomObject]@{ Method = 'Microsoft Authenticator'; Id = 'microsoftAuthenticator'; State = 'enabled'; Enabled = $true; IncludeTargetCount = 1; ExcludeTargetCount = 0; TargetSummary = 'All users' }
                [PSCustomObject]@{ Method = 'FIDO2 security key'; Id = 'fido2'; State = 'enabled'; Enabled = $true; IncludeTargetCount = 1; ExcludeTargetCount = 0; TargetSummary = 'All users' }
                [PSCustomObject]@{ Method = 'Temporary Access Pass'; Id = 'temporaryAccessPass'; State = 'enabled'; Enabled = $true; IncludeTargetCount = 1; ExcludeTargetCount = 1; TargetSummary = 'All users' }
                [PSCustomObject]@{ Method = 'SMS'; Id = 'sms'; State = 'disabled'; Enabled = $false; IncludeTargetCount = 0; ExcludeTargetCount = 0; TargetSummary = 'None' }
                [PSCustomObject]@{ Method = 'Voice call'; Id = 'voice'; State = 'disabled'; Enabled = $false; IncludeTargetCount = 0; ExcludeTargetCount = 0; TargetSummary = 'None' }
            )
            EnabledMethodCount = 3
            RegistrationAvailable = $true
            TotalUsers = 150
            MfaRegistered = 112
            MfaCapable = 118
            MfaRegisteredPercent = 74.7
            PasswordlessCapable = 42
            PasswordlessCapablePercent = 28.0
            SsprRegistered = 96
            SsprEnabled = 130
            SsprCapable = 112
            SsprRegisteredPercent = 64.0
            AdminsWithoutMfa = 1
            MethodUsage = @(
                [PSCustomObject]@{ Method = 'Microsoft Authenticator'; RawMethod = 'microsoftAuthenticatorPush'; UserCount = 98 }
                [PSCustomObject]@{ Method = 'SMS'; RawMethod = 'sms'; UserCount = 54 }
                [PSCustomObject]@{ Method = 'Software OATH token'; RawMethod = 'softwareOath'; UserCount = 21 }
                [PSCustomObject]@{ Method = 'FIDO2 security key'; RawMethod = 'fido2'; UserCount = 8 }
            )
            SsprScopeNote = 'Tenant-level SSPR scope (all/selected/none) is not exposed by a supported Microsoft Graph API; per-user SSPR registration and capability from the authentication methods registration report are shown instead.'
            PasswordProtectionAvailable = $true
            BannedPasswordCheckEnabled = $true
            LockoutThreshold = 10
            LockoutDurationSeconds = 60
            CustomBannedPasswordCount = 12
            OnPremBannedPasswordCheckEnabled = $true
            OnPremBannedPasswordCheckMode = 'Enforce'
        }
        RiskyUsers = [PSCustomObject]@{
            Total = 6
            OpenCount = 3
            AtRisk = 1
            ConfirmedCompromised = 2
            HighRisk = 2
            RemediatedCount = 3
            Users = @(
                [PSCustomObject]@{ Id = 'u1'; DisplayName = 'Priya Nair'; UserPrincipalName = 'priya@contoso.com'; RiskLevel = 'high'; RiskState = 'confirmedCompromised'; RiskDetail = 'AI confirmed sign-in compromise'; LastUpdated = $now.AddHours(-6).ToString('yyyy-MM-ddTHH:mm:ssZ') }
                [PSCustomObject]@{ Id = 'u2'; DisplayName = 'Tom Becker'; UserPrincipalName = 'tom@contoso.com'; RiskLevel = 'high'; RiskState = 'atRisk'; RiskDetail = 'Unfamiliar sign-in properties'; LastUpdated = $now.AddHours(-18).ToString('yyyy-MM-ddTHH:mm:ssZ') }
                [PSCustomObject]@{ Id = 'u3'; DisplayName = 'Guest Partner'; UserPrincipalName = 'partner@external.example'; RiskLevel = 'medium'; RiskState = 'confirmedCompromised'; RiskDetail = 'Malicious IP address'; LastUpdated = $now.AddDays(-2).ToString('yyyy-MM-ddTHH:mm:ssZ') }
            )
            RiskySignInsAvailable = $true
            RiskySignInsCount = 2
            RiskySignIns = @(
                [PSCustomObject]@{ CreatedDateTime = $now.AddHours(-6).ToString('yyyy-MM-ddTHH:mm:ssZ'); UserPrincipalName = 'priya@contoso.com'; AppDisplayName = 'Office 365 Exchange Online'; IpAddress = '203.0.113.24'; Location = 'Lagos, NG'; RiskLevelDuringSignIn = 'high'; RiskState = 'atRisk'; Status = 'Success' }
                [PSCustomObject]@{ CreatedDateTime = $now.AddDays(-1).ToString('yyyy-MM-ddTHH:mm:ssZ'); UserPrincipalName = 'tom@contoso.com'; AppDisplayName = 'Microsoft Teams'; IpAddress = '198.51.100.9'; Location = 'Kyiv, UA'; RiskLevelDuringSignIn = 'medium'; RiskState = 'atRisk'; Status = 'Error 50057' }
            )
        }
        Applications = [PSCustomObject]@{
            Total  = 25
            Note   = 'Top 50 shown.'
            Detail = @(
                [PSCustomObject]@{ DisplayName = 'HR App'; Created = $now.AddYears(-2); ResourceApiCount = 2; PermissionCount = 6 }
                [PSCustomObject]@{ DisplayName = 'Payroll Connector'; Created = $now.AddMonths(-8); ResourceApiCount = 3; PermissionCount = 5 }
                [PSCustomObject]@{ DisplayName = 'Reporting API'; Created = $now.AddMonths(-4); ResourceApiCount = 1; PermissionCount = 2 }
            )
        }
        AppCredentials = [PSCustomObject]@{
            TotalApps        = 25
            TotalCredentials = 30
            Expired          = 1
            Within30         = 1
            Within60         = 1
            Within90         = 1
            NoExpiry         = 1
            Healthy          = 25
            ActionRequired   = 5
            Detail           = @(
                [PSCustomObject]@{
                    AppName = 'Payroll Connector'; AppId = 'aaaaaaaa-1111-4111-8111-111111111111'
                    CredentialType = 'Certificate'; CredentialName = 'payroll-cert'
                    Expires = $now.AddDays(-120).ToString('yyyy-MM-dd'); DaysRemaining = -120; Bucket = 'Expired'
                }
                [PSCustomObject]@{
                    AppName = 'HR Sync'; AppId = 'bbbbbbbb-2222-4222-8222-222222222222'
                    CredentialType = 'Client secret'; CredentialName = 'sync-secret'
                    Expires = $now.AddDays(15).ToString('yyyy-MM-dd'); DaysRemaining = 15; Bucket = 'Within30'
                }
                [PSCustomObject]@{
                    AppName = 'Invoice Bot'; AppId = 'cccccccc-3333-4333-8333-333333333333'
                    CredentialType = 'Client secret'; CredentialName = 'invoice-bot-secret'
                    Expires = $now.AddDays(50).ToString('yyyy-MM-dd'); DaysRemaining = 50; Bucket = 'Within60'
                }
                [PSCustomObject]@{
                    AppName = 'Reporting API'; AppId = 'dddddddd-4444-4444-8444-444444444444'
                    CredentialType = 'Certificate'; CredentialName = 'reporting-cert'
                    Expires = $now.AddDays(80).ToString('yyyy-MM-dd'); DaysRemaining = 80; Bucket = 'Within90'
                }
                [PSCustomObject]@{
                    AppName = 'Legacy Sync'; AppId = 'eeeeeeee-5555-4555-8555-555555555555'
                    CredentialType = 'Client secret'; CredentialName = 'legacy-secret-no-expiry'
                    Expires = 'No expiry date'; DaysRemaining = $null; Bucket = 'NoExpiry'
                }
            )
        }
        ExchangeOnline = [PSCustomObject]@{
            TotalMailboxes        = 140
            MailboxesByType       = @(
                [PSCustomObject]@{ Type = 'UserMailbox'; Count = 130 }
                [PSCustomObject]@{ Type = 'SharedMailbox'; Count = 8 }
                [PSCustomObject]@{ Type = 'RoomMailbox'; Count = 2 }
            )
            TransportRuleCount    = 4
            TransportRules        = @()
            InboundConnectorCount = 1
            OutboundConnectorCount = 1
        }
        MailboxForwarding = [PSCustomObject]@{
            MailboxCount              = 140
            ExternalForwardingCount   = 1
            InternalForwardingCount   = 2
            ExternalForwards          = @(
                [PSCustomObject]@{
                    Mailbox = 'ceo@contoso.com'; ForwardingTarget = 'archive@external.example'
                    IsExternal = $true; DeliverToMailboxAndForward = $true; Kind = 'ForwardingSmtpAddress'
                }
            )
            InternalForwards          = @(
                [PSCustomObject]@{
                    Mailbox = 'shared@contoso.com'; ForwardingTarget = 'delegate@contoso.com'
                    IsExternal = $false; DeliverToMailboxAndForward = $true; Kind = 'ForwardingAddress'
                }
            )
            InboxRuleMailboxesScanned = 140
            InboxRuleScanTruncated    = $false
            InboxRuleSuspiciousCount  = 2
            InboxRuleDetail           = @(
                [PSCustomObject]@{
                    Mailbox = 'ceo@contoso.com'; RuleName = 'Exfil invoices'; Enabled = $true
                    ForwardTargets = 'drop@external.example'; DeleteMessage = $true; MoveToFolder = 'RSS Feeds'
                    Reason = 'Forwards/redirects to external address; Deletes messages; Moves to hidden folder (RSS Feeds)'
                }
                [PSCustomObject]@{
                    Mailbox = 'finance@contoso.com'; RuleName = 'Hide payroll alerts'; Enabled = $true
                    ForwardTargets = ''; DeleteMessage = $true; MoveToFolder = 'Deleted Items'
                    Reason = 'Deletes messages; Moves to hidden folder (Deleted Items)'
                }
            )
        }
        ExchangeSecurity = [PSCustomObject]@{
            AuditLogAvailable = $true
            UnifiedAuditLogEnabled = $true
            AuditLogAgeLimitDays = 90
            AntiPhishAvailable = $true
            AntiPhishPolicies = @(
                [PSCustomObject]@{ Name = 'Office365 AntiPhish Default'; Enabled = $true; PhishThresholdLevel = 2; MailboxIntelligenceProtectionAction = 'Quarantine'; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine' }
                [PSCustomObject]@{ Name = 'Strict AntiPhish'; Enabled = $true; PhishThresholdLevel = 3; MailboxIntelligenceProtectionAction = 'Quarantine'; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine' }
            )
            AntiPhishEnabledCount = 2
            AntiSpamAvailable = $true
            AntiSpamPolicies = @(
                [PSCustomObject]@{ Name = 'Default'; IsDefault = $true; SpamAction = 'MoveToJmf'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; BulkSpamAction = 'MoveToJmf' }
                [PSCustomObject]@{ Name = 'Strict AntiSpam'; IsDefault = $false; SpamAction = 'Quarantine'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; BulkSpamAction = 'Quarantine' }
            )
            MalwareAvailable = $true
            MalwarePolicies = @(
                [PSCustomObject]@{ Name = 'Default'; IsDefault = $true; EnableFileFilter = $true; FileTypeAction = 'Reject'; Action = 'DeleteMessage' }
            )
            SafeLinksAvailable = $true
            SafeLinksPolicies = @(
                [PSCustomObject]@{ Name = 'Default'; Enabled = $true; Email = $true; Teams = $true; Office = $true; AllowClickThrough = $false; TrackClicks = $true; EnableForInternalSenders = $false }
            )
            SafeLinksEnabledCount = 1
            SafeAttachmentsAvailable = $true
            SafeAttachmentsPolicies = @(
                [PSCustomObject]@{ Name = 'Default'; Enabled = $true; Action = 'Block'; QuarantineTag = 'AdminOnlyAccessPolicy' }
            )
            SafeAttachmentsEnabledCount = 1
            DkimAvailable = $true
            DkimConfigs = @(
                [PSCustomObject]@{ Domain = 'contoso.com'; Enabled = $true; Status = 'Valid' }
                [PSCustomObject]@{ Domain = 'contoso-uk.com'; Enabled = $false; Status = 'CnameMissing' }
            )
            DkimEnabledCount = 1
            DkimDisabledCount = 1
            SharingPoliciesAvailable = $true
            SharingPolicies = @(
                [PSCustomObject]@{ Name = 'Default Sharing Policy'; Enabled = $true; Default = $true; Domains = 'Anonymous: CalendarSharingFreeBusySimple' }
            )
            OutboundSpamAvailable = $true
            OutboundSpamPolicies = @(
                [PSCustomObject]@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Automatic'; BccSuspiciousOutboundMail = $true; NotifyOutboundSpam = $true }
            )
        }
        SharePoint = [PSCustomObject]@{
            SiteCount                 = 60
            TotalStorageUsedGb        = 245.6
            SharingCapability         = 'ExternalUserSharingOnly'
            OneDriveSharingCapability = 'ExternalUserSharingOnly'
            DefaultLinkPermission     = 'View'
            LegacyAuthProtocolsEnabled = $true
            SiteOverrideCount         = 1
            SiteOverrides             = @(
                [PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/hr'; Title = 'HR Site'; Owner = 'jane@contoso.com'; SharingCapability = 'ExternalUserAndGuestSharing'; StorageUsedGb = 12.4 }
            )
            AnonymousSharingEnabled = $false
            AnonymousSiteCount      = 1
            AnyoneLinkMaxExpirationDays = 30
            OrganizationLinkMaxExpirationDays = 60
            ExternalUserExpirationRequired = $true
            ExternalUserExpireInDays = 90
            DefaultSharingLinkType = 'Internal'
            SharingDomainRestrictionMode = 'None'
            SharingAllowedDomainList = ''
            SharingBlockedDomainList = ''
            UnmanagedSyncRestricted = $true
            BlockMacSync = $false
            SyncAllowedDomainList = ''
            SyncExcludedFileExtensions = ''
            ConditionalAccessPolicy = 'AllowFullAccess'
            BlockAccessOnUnmanagedDevices = $false
            AllowLimitedAccessOnUnmanagedDevices = $true
            BlockDownloadOnUnmanagedDevices = $false
            SiteOwnerDataAvailable = $true
            OwnerlessSiteCount     = 2
            OwnerlessSites         = @(
                [PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/legacy-project'; Title = 'Legacy Project'; SharingCapability = 'ExternalUserSharingOnly'; StorageUsedGb = 8.7 }
                [PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/marketing-archive'; Title = 'Marketing Archive'; SharingCapability = 'ExternalUserAndGuestSharing'; StorageUsedGb = 3.2 }
            )
        }
        Teams = [PSCustomObject]@{
            TotalTeams = 28
            PublicTeams = 9
            PrivateTeams = 19
            TeamsPowerShellAvailable = $true
            FederationAvailable = $true
            AllowFederatedUsers = $true
            AllowTeamsConsumer = $true
            FederationAllowedDomains = @()
            FederationBlockedDomains = @('blocked.example')
            GuestAccessAvailable = $true
            GuestMessagingAllowGuestUser = $true
            GuestMeetingAllowIPVideo = $true
            GuestMeetingScreenSharingMode = 'EntireScreen'
            GuestMeetingAllowMeetNow = $true
            GuestCallingAllowPrivateCalling = $false
            MeetingPoliciesAvailable = $true
            MeetingPolicies = @(
                [PSCustomObject]@{ Name = 'Global'; AllowAnonymousUsersToJoinMeeting = $true; AllowAnonymousUsersToStartMeeting = $false; AllowCloudRecording = $true; AllowTranscription = $true; AutoAdmittedUsers = 'EveryoneInCompany'; AllowMeetNow = $true; ScreenSharingMode = 'EntireScreen' }
                [PSCustomObject]@{ Name = 'Restricted Meetings'; AllowAnonymousUsersToJoinMeeting = $false; AllowAnonymousUsersToStartMeeting = $false; AllowCloudRecording = $false; AllowTranscription = $false; AutoAdmittedUsers = 'EveryoneInCompany'; AllowMeetNow = $true; ScreenSharingMode = 'SingleApplication' }
            )
            AnonymousMeetingPolicyCount = 1
            AppPermissionPoliciesAvailable = $true
            AppPermissionPolicies = @(
                [PSCustomObject]@{ Name = 'Global'; DefaultCatalogAppsType = 'AllowedAppList'; DefaultCatalogApps = '0d38933a-0bbd-41ca-9ebd-7f9d1e5e1e2a'; GlobalCatalogAppsType = 'AllowedAppList'; GlobalCatalogApps = '0d38933a-0bbd-41ca-9ebd-7f9d1e5e1e2a'; PrivateCatalogAppsType = 'AllowedAppList'; PrivateCatalogApps = '' }
            )
        }
        ExternalCollaboration = [PSCustomObject]@{
            AuthorizationPolicyAvailable = $true
            GuestInviteSetting = 'everyone'
            GuestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3'
            GuestUserRoleDisplay = 'Limited guest access (default)'
            AllowEmailVerifiedUsersToJoin = $false
            BlockMsolPowerShell = $false
            CrossTenantPolicyAvailable = $true
            AllowedCloudEndpoints = @('microsoftonline.com')
            DefaultPolicyAvailable = $true
            DefaultInboundAccessType = 'allowed'
            DefaultOutboundAccessType = 'allowed'
            DefaultInboundTargetCount = 0
            DefaultOutboundTargetCount = 0
            B2BDirectConnectInboundAccessType = 'blocked'
            B2BDirectConnectOutboundAccessType = 'allowed'
            InboundTrustMfaAccepted = $true
            InboundTrustCompliantDeviceAccepted = $true
            InboundTrustHybridJoinedDeviceAccepted = $false
            PartnersAvailable = $true
            PartnerCount = 1
            Partners = @(
                [PSCustomObject]@{ TenantId = '22222222-3333-4444-5555-666666666666'; InboundAccess = 'allowed'; OutboundAccess = 'allowed'; MfaAccepted = $true; CompliantDeviceAccepted = $true; HybridJoinedAccepted = $false }
            )
        }
        Devices = [PSCustomObject]@{
            DevicesAvailable = $true
            DevicesTotal = 64
            DevicesEnabled = 60
            EntraCompliantCount = 48
            EntraManagedCount = 55
            UnmanagedCount = 9
            RegisteredCount = 22
            JoinedCount = 28
            HybridJoinedCount = 11
            OtherTrustCount = 3
            StaleDeviceCount = 7
            PlatformCount = 4
            PlatformBreakdown = @(
                [PSCustomObject]@{ Platform = 'Windows'; Count = 40 }
                [PSCustomObject]@{ Platform = 'iOS'; Count = 12 }
                [PSCustomObject]@{ Platform = 'macOS'; Count = 7 }
                [PSCustomObject]@{ Platform = 'Android'; Count = 5 }
            )
            IntuneAvailable = $true
            IntuneManagedTotal = 55
            IntuneCompliant = 51
            IntuneNonCompliant = 2
            IntuneOtherState = 2
            IntuneCompliancePercent = 92.7
            OwnershipBreakdown = @(
                [PSCustomObject]@{ Ownership = 'corporate'; Count = 42 }
                [PSCustomObject]@{ Ownership = 'personal'; Count = 13 }
            )
            NonCompliantDeviceCount = 2
            NonCompliantDevices = @(
                [PSCustomObject]@{ DeviceName = 'LAPTOP-042'; UserPrincipalName = 'tom@contoso.com'; Platform = 'Windows'; ComplianceState = 'noncompliant'; LastSync = $now.AddHours(-5).ToString('yyyy-MM-ddTHH:mm:ssZ'); ManagedBy = 'mdm' }
                [PSCustomObject]@{ DeviceName = 'IPAD-017'; UserPrincipalName = 'priya@contoso.com'; Platform = 'iOS'; ComplianceState = 'noncompliant'; LastSync = $now.AddDays(-3).ToString('yyyy-MM-ddTHH:mm:ssZ'); ManagedBy = 'mdm' }
            )
        }
        AuditGovernance = [PSCustomObject]@{
            AuditLogConfigAvailable = $true
            UnifiedAuditLogEnabled = $true
            AuditLogAgeLimitDays = 90
            AuditLogNote = $null
            DiagnosticSettingsAvailable = $true
            DiagnosticSettingsNote = $null
            DiagnosticSettingCount = 1
            DiagnosticSettings = @(
                [PSCustomObject]@{ Name = 'sentinel-export'; WorkspaceId = '/subscriptions/0000/resourceGroups/rg-soc/providers/Microsoft.OperationalInsights/workspaces/law-soc'; EventHubName = ''; StorageAccountId = ''; EnabledLogs = 'SignInLogs, AuditLogs' }
            )
            AccessReviewsAvailable = $true
            AccessReviewCount = 2
            InProgressAccessReviewCount = 1
            AccessReviews = @(
                [PSCustomObject]@{ DisplayName = 'Quarterly Global Admin review'; Status = 'InProgress'; Scope = '/roleDefinitions/62e90394-69f5-4237-9190-012177145e10/members'; ReviewerCount = 2; DurationDays = 14 }
                [PSCustomObject]@{ DisplayName = 'Guest access review'; Status = 'Completed'; Scope = '/groups/00000000-0000-0000-0000-000000000001/members'; ReviewerCount = 1; DurationDays = 7 }
            )
            AccessPackagesAvailable = $true
            AccessPackageCount = 1
            AccessPackages = @(
                [PSCustomObject]@{ DisplayName = 'Sales Team Access'; Catalog = 'General'; IsHidden = $false; CreatedDateTime = $now.AddMonths(-8).ToString('yyyy-MM-ddTHH:mm:ssZ') }
            )
            GroupUnifiedSettingFound = $true
            GroupLifetimeInDays = 180
            GroupExpirationEnabled = $true
            GroupCreationRestricted = $true
            AllowGuestsToAccessGroups = $true
            AllowGuestsToBeGroupOwner = $false
        }
        SecureScore = [PSCustomObject]@{
            OverallCurrentScore = 210.5
            OverallMaxScore     = 300
            OverallPercent      = 70.2
            Categories          = @(
                [PSCustomObject]@{
                    Name = 'Identity'; Percent = 74.0; ControlCount = 20
                    TopOpportunities = @(
                        [PSCustomObject]@{ ControlName = 'MFARegistrationV2'; Description = 'Ensure all users can complete MFA registration'; Score = 2.0; MaxScore = 10; Gap = 8.0 }
                    )
                    AllControls = @()
                }
                [PSCustomObject]@{
                    Name = 'Device'; Percent = 55.5; ControlCount = 10
                    TopOpportunities = @(
                        [PSCustomObject]@{ ControlName = 'DeviceComplianceV2'; Description = 'Ensure device compliance'; Score = 1.0; MaxScore = 8; Gap = 7.0 }
                    )
                    AllControls = @()
                }
                [PSCustomObject]@{
                    Name = 'Apps'; Percent = 62.0; ControlCount = 6
                    TopOpportunities = @(
                        [PSCustomObject]@{ ControlName = 'AppConsentPolicy'; Description = 'Restrict user consent to verified publishers'; Score = 1.5; MaxScore = 6; Gap = 4.5 }
                    )
                    AllControls = @()
                }
                [PSCustomObject]@{
                    Name = 'Data'; Percent = 81.0; ControlCount = 8
                    TopOpportunities = @(
                        [PSCustomObject]@{ ControlName = 'DLPEnabled'; Description = 'Enable data loss prevention policies'; Score = 2.0; MaxScore = 5; Gap = 3.0 }
                    )
                    AllControls = @()
                }
            )
            OverallTopOpportunities = @(
                [PSCustomObject]@{ Category = 'Identity'; ControlName = 'MFARegistrationV2'; Description = 'Ensure all users can complete MFA registration'; Score = 2.0; MaxScore = 10; Gap = 8.0 }
                [PSCustomObject]@{ Category = 'Device'; ControlName = 'DeviceComplianceV2'; Description = 'Ensure device compliance'; Score = 1.0; MaxScore = 8; Gap = 7.0 }
                [PSCustomObject]@{ Category = 'Apps'; ControlName = 'AppConsentPolicy'; Description = 'Restrict user consent to verified publishers'; Score = 1.5; MaxScore = 6; Gap = 4.5 }
                [PSCustomObject]@{ Category = 'Data'; ControlName = 'DLPEnabled'; Description = 'Enable data loss prevention policies'; Score = 2.0; MaxScore = 5; Gap = 3.0 }
            )
            IdentityPercent     = 74.0
            IdentityControlCount = 20
            TopOpportunities    = @(
                [PSCustomObject]@{ ControlName = 'MFARegistrationV2'; Description = 'Ensure all users can complete MFA registration'; Score = 2.0; MaxScore = 10; Gap = 8.0 }
            )
            AllIdentityControls = @()
            DevicePercent       = 55.5
            DeviceControlCount  = 10
            DeviceTopOpportunities = @(
                [PSCustomObject]@{ ControlName = 'DeviceComplianceV2'; Description = 'Ensure device compliance'; Score = 1.0; MaxScore = 8; Gap = 7.0 }
            )
            AllDeviceControls   = @()
            CreatedDateTime     = $now
        }
        UserSettings = [PSCustomObject]@{
            UsersCanRegisterApps        = $true
            UsersCanCreateSecurityGroups = $true
            UsersCanCreateM365Groups    = $true
            UsersCanCreateTenants       = $false
            UsersCanReadOtherUsers      = $true
            AdminsCanUseSspr            = $true
            GuestInviteSetting          = 'everyone'
            EmailVerifiedUsersCanJoin   = $false
            LegacyMsolPowerShellBlocked = $false
        }
        Drift = $null
    }
}

#endregion Sample Data

#region Orchestration

function Invoke-TenantConfigReport {
    <#
    .SYNOPSIS
        Connects to a Microsoft 365 tenant and produces the full HTML/Markdown/PDF configuration report.
        This is the function the launcher script (Get-TenantConfigReport.ps1) calls; see that script's
        comment-based help for full parameter documentation - the parameters here are identical.
    .DESCRIPTION
        With -Sample, no tenant connection is made: a complete report is rendered from built-in
        fictitious data, clearly marked as a sample, and no drift snapshot is written.
    #>
    [CmdletBinding()]
    param(
        [Parameter()][string]$OutputPath = (Get-Location).Path,
        [Parameter()][string]$TenantId,
        [Parameter()][switch]$SkipExchange,
        [Parameter()][switch]$SkipSharePoint,
        [Parameter()][switch]$SkipPdf,
        [Parameter()][ValidateRange(1, 100000)][int]$MaxInboxRuleScan = 500,
        [Parameter()][switch]$Redact,
        [Parameter()][switch]$Sample,
        [Parameter()][switch]$ExportCsv,
        [Parameter()][switch]$ExportJson,

        [Parameter()][ValidateRange(1, 3650)][int]$StaleAccountDays = 90,
        [Parameter()][ValidateRange(1, 3650)][int]$StaleDeviceDays = 90,
        [Parameter()][ValidateRange(1, 100)][int]$LicenseNearLimitPercent = 90,
        [Parameter()][ValidateRange(2, 3650)][int]$AppCredentialWarnDays = 90,
        [Parameter()][ValidateRange(1, 3649)][int]$AppCredentialCriticalDays = 30,
        [Parameter()][ValidateRange(1, 3650)][int]$SubscriptionExpiryWarnDays = 90,
        [Parameter()][ValidateRange(1, 100)][int]$MfaGoodPercent = 90,
        [Parameter()][ValidateRange(0, 99)][int]$MfaWarnPercent = 60,
        [Parameter()][ValidateRange(1, 100)][int]$SecureScoreGoodPercent = 70,
        [Parameter()][ValidateRange(0, 99)][int]$SecureScoreWarnPercent = 40
    )

    $ErrorActionPreference = 'Stop'
    $sampleMode = [bool]$Sample
    Initialize-TenantReportState

    if ($AppCredentialCriticalDays -ge $AppCredentialWarnDays) {
        throw "-AppCredentialCriticalDays ($AppCredentialCriticalDays) must be less than -AppCredentialWarnDays ($AppCredentialWarnDays)."
    }
    if ($MfaWarnPercent -ge $MfaGoodPercent) {
        throw "-MfaWarnPercent ($MfaWarnPercent) must be less than -MfaGoodPercent ($MfaGoodPercent)."
    }
    if ($SecureScoreWarnPercent -ge $SecureScoreGoodPercent) {
        throw "-SecureScoreWarnPercent ($SecureScoreWarnPercent) must be less than -SecureScoreGoodPercent ($SecureScoreGoodPercent)."
    }
    $thresholds = [PSCustomObject]@{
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

    try {
        Write-Section 'Get-TenantConfigReport starting'

        if ($sampleMode) {
            Write-Step 'Sample mode - generating report from built-in fictitious data; no tenant connection is made and no drift snapshot is written.'
            $script:Report = Get-SampleReportData
            $script:Report.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue $thresholds -Force
            $script:Report.Meta.Warnings = $script:Warnings
        }
        else {
            $ctx = Connect-TenantGraph -TenantId $TenantId

            $exoConnected = $false
            if (-not $SkipExchange) {
                $exoConnected = Connect-TenantExchange -TenantId $TenantId
            }
            else {
                Write-Step 'Exchange Online skipped (-SkipExchange).'
            }

            $spoConnected = $false
            if (-not $SkipSharePoint) {
                try {
                    $org = Get-MgOrganization -ErrorAction Stop | Select-Object -First 1
                    $initialDomain = $org.VerifiedDomains | Where-Object { $_.IsInitial } | Select-Object -ExpandProperty Name -First 1
                    if ($initialDomain) {
                        $tenantPrefix = $initialDomain.Split('.')[0]
                        $adminUrl = "https://$tenantPrefix-admin.sharepoint.com"
                        $spoConnected = Connect-TenantSharePoint -AdminUrl $adminUrl
                    }
                    else {
                        Add-ReportWarning -Section 'SharePoint' -Message 'Could not determine SharePoint admin URL from initial domain - section skipped.'
                    }
                }
                catch {
                    Add-ReportWarning -Section 'SharePoint' -Message "Could not determine SharePoint admin URL: $($_.Exception.Message)"
                }
            }
            else {
                Write-Step 'SharePoint Online skipped (-SkipSharePoint).'
            }

            # ---- Collect ----
            $script:Report.TenantInfo        = Get-TenantInfoData -Redact:$Redact
            $script:Report.DomainAuth        = Get-DomainAuthData -Redact:$Redact
            $script:Report.Users             = Get-UsersData -Redact:$Redact -StaleAccountDays $StaleAccountDays
            $script:Report.Groups            = Get-GroupsData
            $script:Report.Licenses          = Get-LicensesData -NearLimitPercent $LicenseNearLimitPercent
            $script:Report.LicenseIntelligence = Get-LicenseIntelligenceData -Redact:$Redact -SubscriptionExpiryWarnDays $SubscriptionExpiryWarnDays
            $script:Report.AdminRoles        = Get-AdminRolesData -Redact:$Redact
            $script:Report.PrivilegedAccess  = Get-PrivilegedAccessData -Redact:$Redact
            $script:Report.ConditionalAccess = Get-ConditionalAccessData
            $script:Report.Mfa               = Get-MfaData -Redact:$Redact
            $script:Report.AuthMethods       = Get-AuthMethodsData
            $script:Report.RiskyUsers        = Get-RiskyUsersData -Redact:$Redact
            $script:Report.Applications      = Get-ApplicationsData
            $script:Report.AppCredentials    = Get-AppCredentialsData -WarnDays $AppCredentialWarnDays -CriticalDays $AppCredentialCriticalDays
            $script:Report.ExchangeOnline    = if ($exoConnected) { Get-ExchangeOnlineData } else { $null }
            $script:Report.ExchangeSecurity  = if ($exoConnected) { Get-ExchangeSecurityData } else { $null }
            $script:Report.MailboxForwarding = if ($exoConnected) { Get-MailboxForwardingData -MaxInboxRuleScan $MaxInboxRuleScan -Redact:$Redact } else { $null }
            $script:Report.SharePoint        = if ($spoConnected) { Get-SharePointData -Redact:$Redact } else { $null }
            $script:Report.Teams             = Get-TeamsData
            $script:Report.ExternalCollaboration = Get-ExternalCollaborationData -Redact:$Redact
            $script:Report.Devices           = Get-DevicesData -Redact:$Redact -StaleDeviceDays $StaleDeviceDays
            $script:Report.AuditGovernance   = Get-AuditGovernanceData -ExchangeConnected:$exoConnected -Redact:$Redact
            $script:Report.SecureScore       = Get-SecureScoreData
            $script:Report.UserSettings      = Get-UserSettingsData

            $script:Report.Meta = [PSCustomObject]@{
                GeneratedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
                RunBy       = if ($Redact) { "admin-$(Get-RedactionHash -Value $ctx.Account)@redacted.example" } else { $ctx.Account }
                TenantId    = if ($Redact) { $script:Report.TenantInfo.TenantId } else { $ctx.TenantId }
                Warnings    = $script:Warnings
                Thresholds  = $thresholds
            }

            # ---- Drift detection ----
            # Note: the drift snapshot is always keyed on the REAL tenant ID ($ctx.TenantId), even under
            # -Redact, so run-over-run comparison keeps working correctly. This file is written locally to
            # OutputPath\.trc-history and is never included in the HTML/MD/PDF report itself.
            Write-Section 'Comparing against last run for this tenant'
            $snapshotPath = Get-DriftSnapshotPath -OutputPath $OutputPath -TenantId $ctx.TenantId
            $currentSnapshot = Get-CurrentMetricsSnapshot -Data $script:Report
            if (Test-Path $snapshotPath) {
                try {
                    $previousSnapshot = Get-Content -Path $snapshotPath -Raw | ConvertFrom-Json -ErrorAction Stop
                    $script:Report.Drift = Get-DriftComparison -Previous $previousSnapshot -Current $currentSnapshot
                    Write-Step "Found a prior run from $($previousSnapshot.CapturedAt) - $($script:Report.Drift.Changes.Count) metric(s) changed."
                }
                catch {
                    Add-ReportWarning -Section 'Drift' -Message "Could not read prior run snapshot: $($_.Exception.Message)"
                }
            }
            else {
                Write-Step 'No prior run found for this tenant - this run establishes the baseline.'
            }
            try {
                $currentSnapshot | ConvertTo-Json | Set-Content -Path $snapshotPath -Encoding UTF8 -ErrorAction Stop
            }
            catch {
                Add-ReportWarning -Section 'Drift' -Message "Could not save run snapshot for future comparison: $($_.Exception.Message)"
            }
        }

        # ---- Render & Export ----
        Write-Section 'Rendering report'

        $stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
        # When -Redact is set, TenantInfo.DefaultDomain is already a redacted placeholder (see
        # Get-TenantInfoData), so this naturally produces a redacted folder name too - no separate
        # branch needed here.
        $tenantSlug = if ($script:Report.TenantInfo) {
            ($script:Report.TenantInfo.DefaultDomain -replace '[^a-zA-Z0-9.-]', '') -replace '\.onmicrosoft\.com$', ''
        } else { 'tenant' }
        $folderName = "TenantReport_${tenantSlug}_$stamp"
        $outDir = Join-Path -Path $OutputPath -ChildPath $folderName
        New-Item -Path $outDir -ItemType Directory -Force | Out-Null

        # Build the actionable findings once so the HTML, Markdown, JSON export and return object all
        # share exactly the same list.
        $script:Report.Findings = @(Get-ReportFindings -Data $script:Report)

        $htmlPath = Join-Path $outDir 'TenantReport.html'
        $mdPath   = Join-Path $outDir 'TenantReport.md'
        $pdfPath  = Join-Path $outDir 'TenantReport.pdf'
        $csvPath  = $null
        $jsonPath = $null

        $htmlContent = New-HtmlReport -Data $script:Report
        Set-Content -Path $htmlPath -Value $htmlContent -Encoding UTF8
        Write-Step "HTML report written: $htmlPath"

        $mdContent = New-MarkdownReport -Data $script:Report
        Set-Content -Path $mdPath -Value $mdContent -Encoding UTF8
        Write-Step "Markdown report written: $mdPath"

        if (-not $SkipPdf) {
            Write-Step 'Rendering PDF via headless Edge...'
            if (Export-ReportToPdf -HtmlPath $htmlPath -PdfPath $pdfPath) {
                Write-Step "PDF report written: $pdfPath"
            }
        }
        else {
            Write-Step 'PDF export skipped (-SkipPdf).'
        }

        if ($ExportCsv) {
            $csvPath = Join-Path $outDir 'TenantReport.csv'
            Set-Content -Path $csvPath -Value (ConvertTo-ReportCsv -Data $script:Report) -Encoding UTF8
            Write-Step "CSV export written: $csvPath"
        }
        if ($ExportJson) {
            $jsonPath = Join-Path $outDir 'TenantReport.json'
            Set-Content -Path $jsonPath -Value (ConvertTo-ReportJson -Data $script:Report) -Encoding UTF8
            Write-Step "JSON export written: $jsonPath"
        }

        # ---- Summary ----
        $elapsed = (Get-Date) - $script:StartTime
        Write-Section "Done in $([math]::Round($elapsed.TotalMinutes, 1)) minute(s)"
        Write-Host "Output folder: $outDir" -ForegroundColor Green
        if ($script:Warnings.Count -gt 0) {
            Write-Host "`n$($script:Warnings.Count) warning(s) were recorded - see the Collection Warnings section in the report." -ForegroundColor Yellow
        }

        return [PSCustomObject]@{
            OutputFolder = $outDir
            HtmlPath     = $htmlPath
            MarkdownPath = $mdPath
            PdfPath      = if (Test-Path $pdfPath) { $pdfPath } else { $null }
            CsvPath      = $csvPath
            JsonPath     = $jsonPath
            WarningCount = $script:Warnings.Count
            IsSample     = $sampleMode
            Report       = $script:Report
        }
    }
    catch {
        Write-Error "Report generation failed: $($_.Exception.Message)"
        throw
    }
    finally {
        if (-not $sampleMode) {
            Write-Section 'Disconnecting'
            try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
            try { if (Get-Command Disconnect-ExchangeOnline -ErrorAction SilentlyContinue) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } } catch { }
            try { if (Get-Command Disconnect-PnPOnline -ErrorAction SilentlyContinue) { Disconnect-PnPOnline -ErrorAction SilentlyContinue | Out-Null } } catch { }
        }
    }
}

#endregion Orchestration

Export-ModuleMember -Function *
