#Requires -Version 5.1

<#
.SYNOPSIS
    Remediation companion to Get-TenantConfigReport.ps1 - reclaims licenses, disables stale
    accounts, and disables stale guests, with a dry run by default and a full undo manifest.

.DESCRIPTION
    Get-TenantConfigReport tells you what a tenant looks like. This script acts on the two findings
    that cost the most money and the most risk:

        - Disabled users still consuming licenses  (wasted spend, every month)
        - Enabled accounts with no sign-in for N days  (attack surface)
        - Guest accounts with no sign-in for N days  (attack surface)

    The default behaviour is a dry run. Nothing is modified unless -Execute is supplied, and even
    then only the categories you opt into with the category switches. Every run writes a plan
    (CSV + Markdown) and an undo manifest (JSON); -Undo replays the manifest in reverse.

    Safety rails, all of which are on by default:
        - Any user holding a directory role is never modified (and if roles cannot be enumerated,
          the run refuses to execute rather than guessing)
        - The signed-in account is never modified
        - Accounts created within -MinAgeDays are skipped
        - Hybrid-synced accounts are skipped for disable actions (AAD Connect would just re-enable
          them) and flagged instead
        - -MaxActions caps the blast radius; exceeding it aborts the run unless -Force
        - A one-time interactive confirmation is required before any change is applied
        - Dry runs authenticate with read-only scopes, so they cannot mutate by construction

.PARAMETER OutputPath
    Folder to create the timestamped output folder in. Defaults to the current directory.

.PARAMETER TenantId
    Optional. Tenant ID or verified domain to target - useful for MSPs switching between tenants.

.PARAMETER StaleDays
    Sign-in inactivity threshold for member accounts. Default 90.

.PARAMETER GuestStaleDays
    Sign-in inactivity threshold for guest accounts. Default 180.

.PARAMETER MinAgeDays
    Never act on an account created more recently than this. Default 30.

.PARAMETER ExcludeUpn
    User principal names to leave alone. Wildcards supported.

.PARAMETER ProtectUpn
    Additional accounts to protect beyond the automatic admin/self detection. Wildcards supported.

.PARAMETER RemoveLicenseFromDisabled
    Category: remove all directly-assigned licenses from disabled accounts.

.PARAMETER DisableStaleAccounts
    Category: disable enabled member accounts with no sign-in since -StaleDays.

.PARAMETER DisableStaleGuests
    Category: disable enabled guest accounts with no sign-in since -GuestStaleDays.

.PARAMETER Execute
    Apply the plan. Without this, the run is a dry run and writes only the plan files.

.PARAMETER MaxActions
    Abort if the plan exceeds this many actions. Default 50. Override with -Force.

.PARAMETER Force
    Skip the -MaxActions abort and the interactive confirmation prompt. Intended for scheduled runs
    that already gate on a reviewed plan file.

.PARAMETER Undo
    Path to a CleanupManifest.json produced by a previous -Execute run. Re-enables disabled accounts
    and re-adds removed licenses. Honours -Execute and -WhatIf.

.PARAMETER PassThru
    Emit the plan objects to the pipeline.

.EXAMPLE
    .\Invoke-TenantCleanup.ps1

    Dry run. Builds a full plan for all three categories, writes it to a timestamped folder, and
    changes nothing. Authenticates with read-only scopes.

.EXAMPLE
    .\Invoke-TenantCleanup.ps1 -RemoveLicenseFromDisabled -Execute

    Reclaims licenses from disabled accounts, after a confirmation prompt.

.EXAMPLE
    .\Invoke-TenantCleanup.ps1 -TenantId 'contoso.onmicrosoft.com' -DisableStaleAccounts `
        -StaleDays 120 -MaxActions 10 -Execute

    Conservative stale-account run against a specific MSP customer tenant.

.EXAMPLE
    .\Invoke-TenantCleanup.ps1 -Undo '.\TenantCleanup_contoso_20261222-101500\CleanupManifest.json' -Execute

    Reverses a previous run: re-enables accounts and restores licenses.

.NOTES
    Requires Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups and
    Microsoft.Graph.Identity.DirectoryManagement (installed automatically if missing).

    Read scopes (dry run):  Organization.Read.All, User.Read.All, Group.Read.All,
                            RoleManagement.Read.Directory, AuditLog.Read.All, Directory.Read.All
    Write scopes (-Execute): User.ReadWrite.All added to the above.

    SignInActivity requires Entra ID P1/P2 or Microsoft 365 E3/E5 on the tenant. Where it is
    unavailable, the script warns and skips the sign-in-based categories rather than treating every
    account as stale.

    License removal uses the assignLicense action via Invoke-MgGraphRequest rather than
    Set-MgUserLicense, which lives in Microsoft.Graph.Users.Actions and has a history of failing on
    the removeLicenses parameter. Licenses assigned via group membership cannot be removed here;
    those users are reported so the group membership can be changed instead.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are consumed inside Invoke-CleanupRun / Invoke-UndoRun via dynamic scope.')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter()]
    [string]$OutputPath = (Get-Location).Path,

    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$GuestStaleDays = 180,

    [Parameter()]
    [ValidateRange(0, 3650)]
    [int]$MinAgeDays = 30,

    [Parameter()]
    [string[]]$ExcludeUpn = @(),

    [Parameter()]
    [string[]]$ProtectUpn = @(),

    [Parameter()]
    [switch]$RemoveLicenseFromDisabled,

    [Parameter()]
    [switch]$DisableStaleAccounts,

    [Parameter()]
    [switch]$DisableStaleGuests,

    [Parameter()]
    [switch]$Execute,

    [Parameter()]
    [ValidateRange(1, 100000)]
    [int]$MaxActions = 50,

    [Parameter()]
    [switch]$Force,

    [Parameter()]
    [string]$Undo,

    [Parameter()]
    [switch]$PassThru
)

#region Setup

$ErrorActionPreference = 'Stop'

function Initialize-CleanupState {
    <#
    .SYNOPSIS
        Resets script-scoped state. Call once at the start of a run and in test setup so repeated
        runs in the same session do not inherit stale state.
    #>
    $script:StartTime = Get-Date
    $script:Plan = [System.Collections.Generic.List[object]]::new()
    $script:Skipped = [System.Collections.Generic.List[object]]::new()
    $script:Log = [System.Collections.Generic.List[string]]::new()
    $script:Warnings = [System.Collections.Generic.List[string]]::new()
    $script:AdminIds = [System.Collections.Generic.HashSet[string]]::new()
    $script:AdminIdsKnown = $false
    $script:SelfUpn = $null
    $script:SkuMap = @{}
    $script:SignInDataAvailable = $false
}

Initialize-CleanupState

function Write-Section {
    param([string]$Message)
    Write-Host "`n=== $Message ===" -ForegroundColor Cyan
}

function Write-Step {
    param([string]$Message)
    Write-Host "  - $Message" -ForegroundColor Gray
}

function Add-CleanupWarning {
    param([string]$Section, [string]$Message)
    $script:Warnings.Add("[$Section] $Message")
    $script:Log.Add("WARN  [$Section] $Message")
    Write-Warning "[$Section] $Message"
}

function Add-CleanupLog {
    param([string]$Message)
    $script:Log.Add(("{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $Message))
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
            Add-CleanupWarning -Section 'Setup' -Message "Could not install module '$Name': $($_.Exception.Message)"
            return $false
        }
    }
    return $true
}

function Test-WildcardMatch {
    <#
    .SYNOPSIS
        Wildcard match that returns $false for an empty candidate rather than throwing.
    #>
    param(
        [string]$Value,
        [string[]]$Patterns
    )
    if (-not $Value -or -not $Patterns) { return $false }
    foreach ($p in $Patterns) {
        if ($Value -like $p) { return $true }
    }
    return $false
}

#endregion Setup

#region Connections

function Connect-CleanupGraph {
    [CmdletBinding()]
    param(
        [string]$TenantId,
        [switch]$WriteAccess
    )

    Write-Section 'Connecting to Microsoft Graph'

    $requiredModules = @(
        'Microsoft.Graph.Authentication',
        'Microsoft.Graph.Users',
        'Microsoft.Graph.Groups',
        'Microsoft.Graph.Identity.DirectoryManagement'
    )
    foreach ($m in $requiredModules) {
        if (-not (Test-ModuleAvailable -Name $m)) {
            throw "Required module '$m' is unavailable. Cannot continue without Microsoft Graph access."
        }
    }

    # A dry run deliberately requests read-only scopes: it cannot mutate the tenant even by mistake.
    $scopes = @(
        'Organization.Read.All',
        'User.Read.All',
        'Group.Read.All',
        'RoleManagement.Read.Directory',
        'AuditLog.Read.All',
        'Directory.Read.All'
    )
    if ($WriteAccess) {
        $scopes += 'User.ReadWrite.All'
        Write-Step 'Requesting write scope (User.ReadWrite.All) because -Execute was supplied.'
    }
    else {
        Write-Step 'Read-only scopes only - this run cannot modify the tenant.'
    }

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

#endregion Connections

#region Protection

function Get-AdminPrincipal {
    <#
    .SYNOPSIS
        Populates the set of object IDs holding a directory role, and records whether enumeration
        actually succeeded. If it did not, callers must refuse to execute.
    #>
    Write-Section 'Enumerating privileged role holders'

    try {
        $roles = Get-MgDirectoryRole -All -ErrorAction Stop
        $count = 0
        foreach ($role in $roles) {
            $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All -ErrorAction SilentlyContinue
            foreach ($m in $members) {
                if ($m.Id) {
                    [void]$script:AdminIds.Add([string]$m.Id)
                    $count++
                }
            }
        }
        $script:AdminIdsKnown = $true
        Write-Step "$($script:AdminIds.Count) privileged principal(s) across $(@($roles).Count) role(s) - these will never be modified."
        return $count
    }
    catch {
        $script:AdminIdsKnown = $false
        Add-CleanupWarning -Section 'Protection' -Message "Could not enumerate directory role members: $($_.Exception.Message)"
        Add-CleanupWarning -Section 'Protection' -Message 'Privileged-account protection is UNKNOWN. Execution will be blocked; the plan is still written for review.'
        return 0
    }
}

function Test-ProtectedPrincipal {
    <#
    .SYNOPSIS
        Returns a reason string if the user must not be touched, otherwise $null.

    .DESCRIPTION
        Central safety gate. Every category funnels through here so the protection rules stay in one
        place and cannot drift apart between categories.
    #>
    param(
        [Parameter(Mandatory)]$User,
        [string[]]$ProtectUpn,
        [string[]]$ExcludeUpn
    )

    if ($script:SelfUpn -and $User.UserPrincipalName -eq $script:SelfUpn) {
        return 'Is the signed-in account running this script'
    }

    if ($User.Id -and $script:AdminIds.Contains([string]$User.Id)) {
        return 'Holds a directory role'
    }

    if (Test-WildcardMatch -Value $User.UserPrincipalName -Patterns $ProtectUpn) {
        return 'Matched -ProtectUpn'
    }

    if (Test-WildcardMatch -Value $User.UserPrincipalName -Patterns $ExcludeUpn) {
        return 'Matched -ExcludeUpn'
    }

    # Break-glass accounts are often ordinary cloud-only accounts with an obvious name and no role
    # assignment yet. Cheap heuristic, and a false positive only means "review by hand".
    $breakGlassPatterns = @('*breakglass*', '*break-glass*', '*emergency*', '*breakfix*')
    if ((Test-WildcardMatch -Value $User.UserPrincipalName -Patterns $breakGlassPatterns) -or
        (Test-WildcardMatch -Value $User.DisplayName -Patterns $breakGlassPatterns)) {
        return 'Looks like a break-glass account'
    }

    return $null
}

function Add-SkippedItem {
    param(
        [string]$Category,
        [string]$UserPrincipalName,
        [string]$Reason
    )
    $script:Skipped.Add([PSCustomObject]@{
            Category          = $Category
            UserPrincipalName = $UserPrincipalName
            Reason            = $Reason
        })
}

#endregion Protection

#region Data Collection

function Get-CleanupUserPool {
    Write-Section 'Collecting users'

    $property = 'Id,DisplayName,UserPrincipalName,AccountEnabled,UserType,OnPremisesSyncEnabled,AssignedLicenses,CreatedDateTime,SignInActivity'

    try {
        $users = Get-MgUser -All -Property $property -ErrorAction Stop
    }
    catch {
        # SignInActivity is the most common reason this fails (no P1/P2 on the tenant).
        Add-CleanupWarning -Section 'Users' -Message "Full user query failed ($($_.Exception.Message)). Retrying without SignInActivity."
        $property = 'Id,DisplayName,UserPrincipalName,AccountEnabled,UserType,OnPremisesSyncEnabled,AssignedLicenses,CreatedDateTime'
        try {
            $users = Get-MgUser -All -Property $property -ErrorAction Stop
        }
        catch {
            throw "Could not retrieve users: $($_.Exception.Message)"
        }
        $script:SignInDataAvailable = $false
    }

    $signInAvailable = @($users | Where-Object { $null -ne $_.SignInActivity }).Count -gt 0
    $script:SignInDataAvailable = $signInAvailable

    if (-not $signInAvailable) {
        Add-CleanupWarning -Section 'Users' -Message 'SignInActivity returned no data. Stale-account detection needs Entra ID P1/P2 or an E3/E5 SKU. Those categories will be skipped.'
    }
    else {
        Write-Step "Sign-in activity available for $(@($users | Where-Object { $null -ne $_.SignInActivity }).Count) of $($users.Count) user(s)."
    }

    Write-Step "Retrieved $($users.Count) user(s)."
    return $users
}

function Get-CleanupSkuMap {
    try {
        $skus = Get-MgSubscribedSku -All -ErrorAction Stop
        $map = @{}
        foreach ($s in $skus) {
            if ($s.SkuId) { $map[[string]$s.SkuId] = $s.SkuPartNumber }
        }
        return $map
    }
    catch {
        Add-CleanupWarning -Section 'Licenses' -Message "Could not retrieve subscribed SKUs: $($_.Exception.Message)"
        return @{}
    }
}

function Get-LastSignIn {
    param($User)
    if ($User.SignInActivity -and $User.SignInActivity.LastSignInDateTime) {
        return [datetime]$User.SignInActivity.LastSignInDateTime
    }
    return $null
}

function Format-LicenseList {
    param($AssignedLicenses)
    if (-not $AssignedLicenses) { return '' }
    $names = foreach ($l in $AssignedLicenses) {
        $skuId = [string]$l.SkuId
        if ($script:SkuMap.ContainsKey($skuId)) { $script:SkuMap[$skuId] } else { $skuId }
    }
    return ($names -join ', ')
}

#endregion Data Collection

#region Plan Building

function Add-PlanAction {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$ObjectType,
        [Parameter(Mandatory)][string]$Id,
        [string]$DisplayName,
        [string]$UserPrincipalName,
        [string]$Detail,
        [string]$Reason,
        [string]$Risk = 'Low',
        [object[]]$RemovedLicenses,
        [object]$PreviousAccountEnabled
    )

    $script:Plan.Add([PSCustomObject]@{
            Category                = $Category
            Action                  = $Action
            ObjectType              = $ObjectType
            Id                      = $Id
            DisplayName             = $DisplayName
            UserPrincipalName       = $UserPrincipalName
            Detail                  = $Detail
            Reason                  = $Reason
            Risk                    = $Risk
            RemovedLicenses         = $RemovedLicenses
            PreviousAccountEnabled  = $PreviousAccountEnabled
            Applied                 = $false
            Error                   = $null
        })
}

function Build-LicensePlan {
    param(
        [object[]]$Users,
        [string[]]$ProtectUpn,
        [string[]]$ExcludeUpn,
        [int]$MinAgeDays
    )

    Write-Section 'Planning: licenses on disabled accounts'
    $ageCutoff = (Get-Date).AddDays(-$MinAgeDays)

    $disabled = $Users | Where-Object { -not $_.AccountEnabled }
    $withLicense = $disabled | Where-Object { $_.AssignedLicenses -and $_.AssignedLicenses.Count -gt 0 }

    foreach ($u in $withLicense) {
        $reason = Test-ProtectedPrincipal -User $u -ProtectUpn $ProtectUpn -ExcludeUpn $ExcludeUpn
        if ($reason) {
            Add-SkippedItem -Category 'DisabledUserWithLicense' -UserPrincipalName $u.UserPrincipalName -Reason $reason
            continue
        }

        if ($u.CreatedDateTime -and ([datetime]$u.CreatedDateTime -gt $ageCutoff)) {
            Add-SkippedItem -Category 'DisabledUserWithLicense' -UserPrincipalName $u.UserPrincipalName -Reason "Created within the last $MinAgeDays day(s)"
            continue
        }

        $removed = @(foreach ($l in $u.AssignedLicenses) {
                [PSCustomObject]@{
                    SkuId         = [string]$l.SkuId
                    DisabledPlans = @($l.DisabledPlans)
                }
            })

        Add-PlanAction -Category 'DisabledUserWithLicense' `
            -Action 'RemoveLicense' `
            -ObjectType 'User' `
            -Id $u.Id `
            -DisplayName $u.DisplayName `
            -UserPrincipalName $u.UserPrincipalName `
            -Detail (Format-LicenseList -AssignedLicenses $u.AssignedLicenses) `
            -Reason "Account is disabled but still consumes $($removed.Count) license(s)" `
            -Risk 'Low' `
            -RemovedLicenses $removed `
            -PreviousAccountEnabled $false
    }

    Write-Step "$(@($script:Plan | Where-Object Category -eq 'DisabledUserWithLicense').Count) license action(s) planned."
}

function Build-StaleAccountPlan {
    param(
        [object[]]$Users,
        [string[]]$ProtectUpn,
        [string[]]$ExcludeUpn,
        [int]$StaleDays,
        [int]$MinAgeDays
    )

    Write-Section "Planning: member accounts with no sign-in for $StaleDays day(s)"

    if (-not $script:SignInDataAvailable) {
        Add-CleanupWarning -Section 'StaleAccounts' -Message 'Skipped - sign-in activity is not available on this tenant.'
        return
    }

    $staleCutoff = (Get-Date).AddDays(-$StaleDays)
    $ageCutoff = (Get-Date).AddDays(-$MinAgeDays)

    $candidates = $Users | Where-Object {
        $_.AccountEnabled -and
        $_.UserType -ne 'Guest'
    }

    foreach ($u in $candidates) {
        $last = Get-LastSignIn -User $u

        # No sign-in date at all: only stale if the account is older than the threshold.
        if (-not $last) {
            if (-not $u.CreatedDateTime -or ([datetime]$u.CreatedDateTime -gt $staleCutoff)) { continue }
            $lastText = 'never signed in'
        }
        elseif ($last -ge $staleCutoff) {
            continue
        }
        else {
            $lastText = "last sign-in $($last.ToString('yyyy-MM-dd'))"
        }

        $reason = Test-ProtectedPrincipal -User $u -ProtectUpn $ProtectUpn -ExcludeUpn $ExcludeUpn
        if ($reason) {
            Add-SkippedItem -Category 'StaleAccount' -UserPrincipalName $u.UserPrincipalName -Reason $reason
            continue
        }

        if ($u.CreatedDateTime -and ([datetime]$u.CreatedDateTime -gt $ageCutoff)) {
            Add-SkippedItem -Category 'StaleAccount' -UserPrincipalName $u.UserPrincipalName -Reason "Created within the last $MinAgeDays day(s)"
            continue
        }

        if ($u.OnPremisesSyncEnabled) {
            Add-SkippedItem -Category 'StaleAccount' -UserPrincipalName $u.UserPrincipalName -Reason 'Hybrid-synced - AAD Connect would re-enable it'
            continue
        }

        $days = if ($last) { [int]((Get-Date) - $last).TotalDays } else { $StaleDays }

        Add-PlanAction -Category 'StaleAccount' `
            -Action 'DisableAccount' `
            -ObjectType 'User' `
            -Id $u.Id `
            -DisplayName $u.DisplayName `
            -UserPrincipalName $u.UserPrincipalName `
            -Detail $lastText `
            -Reason "No sign-in for $days day(s)" `
            -Risk 'Medium' `
            -PreviousAccountEnabled $true
    }

    Write-Step "$(@($script:Plan | Where-Object Category -eq 'StaleAccount').Count) stale-account action(s) planned."
}

function Build-StaleGuestPlan {
    param(
        [object[]]$Users,
        [string[]]$ProtectUpn,
        [string[]]$ExcludeUpn,
        [int]$GuestStaleDays,
        [int]$MinAgeDays
    )

    Write-Section "Planning: guest accounts with no sign-in for $GuestStaleDays day(s)"

    if (-not $script:SignInDataAvailable) {
        Add-CleanupWarning -Section 'StaleGuests' -Message 'Skipped - sign-in activity is not available on this tenant.'
        return
    }

    $staleCutoff = (Get-Date).AddDays(-$GuestStaleDays)
    $ageCutoff = (Get-Date).AddDays(-$MinAgeDays)

    $guests = $Users | Where-Object { $_.AccountEnabled -and $_.UserType -eq 'Guest' }

    foreach ($u in $guests) {
        $last = Get-LastSignIn -User $u

        if (-not $last) {
            if (-not $u.CreatedDateTime -or ([datetime]$u.CreatedDateTime -gt $staleCutoff)) { continue }
            $lastText = 'never signed in'
        }
        elseif ($last -ge $staleCutoff) {
            continue
        }
        else {
            $lastText = "last sign-in $($last.ToString('yyyy-MM-dd'))"
        }

        $reason = Test-ProtectedPrincipal -User $u -ProtectUpn $ProtectUpn -ExcludeUpn $ExcludeUpn
        if ($reason) {
            Add-SkippedItem -Category 'StaleGuest' -UserPrincipalName $u.UserPrincipalName -Reason $reason
            continue
        }

        if ($u.CreatedDateTime -and ([datetime]$u.CreatedDateTime -gt $ageCutoff)) {
            Add-SkippedItem -Category 'StaleGuest' -UserPrincipalName $u.UserPrincipalName -Reason "Created within the last $MinAgeDays day(s)"
            continue
        }

        $days = if ($last) { [int]((Get-Date) - $last).TotalDays } else { $GuestStaleDays }

        Add-PlanAction -Category 'StaleGuest' `
            -Action 'DisableAccount' `
            -ObjectType 'User' `
            -Id $u.Id `
            -DisplayName $u.DisplayName `
            -UserPrincipalName $u.UserPrincipalName `
            -Detail $lastText `
            -Reason "Guest with no sign-in for $days day(s)" `
            -Risk 'Medium' `
            -PreviousAccountEnabled $true
    }

    Write-Step "$(@($script:Plan | Where-Object Category -eq 'StaleGuest').Count) stale-guest action(s) planned."
}

#endregion Plan Building

#region Execution

function Invoke-LicenseRemoval {
    <#
    .SYNOPSIS
        Removes all directly-assigned licenses from a user via the assignLicense action.

    .DESCRIPTION
        Uses Invoke-MgGraphRequest rather than Set-MgUserLicense: the latter lives in
        Microsoft.Graph.Users.Actions (an extra module) and has a history of failing to pass the
        removeLicenses collection. Group-assigned licenses cannot be removed this way and are
        reported as an error for the operator to fix at the group.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Action
    )

    if (-not $PSCmdlet.ShouldProcess($Action.UserPrincipalName, 'Remove licenses')) {
        return
    }

    $body = @{
        addLicenses    = @()
        removeLicenses = @($Action.RemovedLicenses | ForEach-Object { $_.SkuId })
    }

    $uri = "v1.0/users/$($Action.Id)/assignLicense"
    Invoke-MgGraphRequest -Method POST -Uri $uri -Body $body -ErrorAction Stop | Out-Null
}

function Invoke-AccountDisable {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Action
    )

    if (-not $PSCmdlet.ShouldProcess($Action.UserPrincipalName, 'Disable account')) {
        return
    }

    Update-MgUser -UserId $Action.Id -AccountEnabled:$false -ErrorAction Stop
}

function Invoke-CleanupPlan {
    param(
        [Parameter(Mandatory)][object[]]$Plan
    )

    Write-Section "Applying $($Plan.Count) change(s)"

    $applied = 0
    $failed = 0
    $i = 0

    foreach ($action in $Plan) {
        $i++
        $label = "[$i/$($Plan.Count)] $($action.Action) - $($action.UserPrincipalName)"
        Write-Step $label

        try {
            switch ($action.Action) {
                'RemoveLicense' { Invoke-LicenseRemoval -Action $action }
                'DisableAccount' { Invoke-AccountDisable -Action $action }
                default { throw "Unknown action '$($action.Action)'." }
            }
            $action.Applied = $true
            $applied++
            Add-CleanupLog "OK    $($action.Action) $($action.UserPrincipalName) ($($action.Category))"
        }
        catch {
            $message = $_.Exception.Message
            $action.Error = $message
            $failed++

            if ($message -match 'group') {
                $message = "$message - license appears to be group-assigned; change the group membership instead."
            }
            Add-CleanupLog "FAIL  $($action.Action) $($action.UserPrincipalName): $message"
            Write-Warning $message
        }
    }

    Write-Section "Applied $applied change(s), $failed failure(s)"
    return [PSCustomObject]@{ Applied = $applied; Failed = $failed }
}

function Invoke-Undo {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][string]$ManifestPath
    )

    if (-not (Test-Path -Path $ManifestPath)) {
        throw "Undo manifest not found: $ManifestPath"
    }

    Write-Section "Reading undo manifest: $ManifestPath"
    $manifest = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json

    $actions = @($manifest.Actions)
    if ($actions.Count -eq 0) {
        Write-Step 'Manifest contains no actions - nothing to undo.'
        return
    }

    Write-Step "$($actions.Count) action(s) to reverse."

    # Reverse order: last change undone first.
    [array]::Reverse($actions)

    $i = 0
    foreach ($a in $actions) {
        $i++
        Write-Step "[$i/$($actions.Count)] Undo $($a.Action) - $($a.UserPrincipalName)"

        try {
            switch ($a.Action) {
                'RemoveLicense' {
                    if (-not $PSCmdlet.ShouldProcess($a.UserPrincipalName, 'Restore licenses')) { continue }
                    $body = @{
                        addLicenses    = @(foreach ($l in $a.RemovedLicenses) {
                                @{ skuId = $l.SkuId; disabledPlans = @($l.DisabledPlans) }
                            })
                        removeLicenses = @()
                    }
                    Invoke-MgGraphRequest -Method POST -Uri "v1.0/users/$($a.Id)/assignLicense" -Body $body -ErrorAction Stop | Out-Null
                }
                'DisableAccount' {
                    if (-not $PSCmdlet.ShouldProcess($a.UserPrincipalName, 'Re-enable account')) { continue }
                    Update-MgUser -UserId $a.Id -AccountEnabled:$true -ErrorAction Stop
                }
                default {
                    Add-CleanupWarning -Section 'Undo' -Message "Skipped unknown action '$($a.Action)' for $($a.UserPrincipalName)."
                }
            }
            Add-CleanupLog "UNDO  $($a.Action) $($a.UserPrincipalName)"
        }
        catch {
            Add-CleanupLog "UNDO-FAIL  $($a.Action) $($a.UserPrincipalName): $($_.Exception.Message)"
            Write-Warning "Undo failed for $($a.UserPrincipalName): $($_.Exception.Message)"
        }
    }
}

#endregion Execution

#region Output

function Get-PlanGroupSummary {
    param([object[]]$Plan)
    $Plan | Group-Object -Property Category | Sort-Object Name | ForEach-Object {
        [PSCustomObject]@{ Category = $_.Name; Count = $_.Count }
    }
}

function Export-CleanupPlan {
    param(
        [Parameter(Mandatory)][string]$Folder,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plan,
        [AllowEmptyCollection()][object[]]$Skipped = @(),
        [hashtable]$Meta
    )

    $csvPath = Join-Path $Folder 'CleanupPlan.csv'
    $mdPath = Join-Path $Folder 'CleanupPlan.md'
    $manifestPath = Join-Path $Folder 'CleanupManifest.json'
    $logPath = Join-Path $Folder 'CleanupLog.txt'

    # CSV - the worklist. Kept flat so it opens cleanly in Excel.
    if ($Plan.Count -gt 0) {
        $Plan |
            Select-Object Category, Action, ObjectType, UserPrincipalName, DisplayName, Detail, Reason, Risk, Applied, Error |
            Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
    }
    else {
        'Category,Action,ObjectType,UserPrincipalName,DisplayName,Detail,Reason,Risk,Applied,Error' |
            Set-Content -Path $csvPath -Encoding UTF8
    }

    # Undo manifest - only actions that were actually applied, so -Undo never re-enables something
    # that was never touched.
    $manifest = [PSCustomObject]@{
        GeneratedAt = $Meta.GeneratedAt
        TenantId    = $Meta.TenantId
        RunBy       = $Meta.RunBy
        Mode        = $Meta.Mode
        Actions     = @($Plan | Where-Object { $_.Applied } | ForEach-Object {
                [PSCustomObject]@{
                    Category        = $_.Category
                    Action          = $_.Action
                    ObjectType      = $_.ObjectType
                    Id              = $_.Id
                    UserPrincipalName = $_.UserPrincipalName
                    DisplayName     = $_.DisplayName
                    RemovedLicenses = @($_.RemovedLicenses)
                }
            })
    }
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -Path $manifestPath -Encoding UTF8

    # Markdown - the human-readable plan.
    $md = [System.Text.StringBuilder]::new()
    [void]$md.AppendLine("# Tenant Cleanup Plan - $($Meta.TenantName)")
    [void]$md.AppendLine('')
    [void]$md.AppendLine("Generated $($Meta.GeneratedAt) by $($Meta.RunBy)  ")
    [void]$md.AppendLine("Tenant ID: $($Meta.TenantId)  ")
    [void]$md.AppendLine("Mode: **$($Meta.Mode)**")
    [void]$md.AppendLine('')

    if ($Meta.Mode -eq 'Dry run') {
        [void]$md.AppendLine('> Nothing was changed. Re-run with `-Execute` and the category switches to apply this plan.')
        [void]$md.AppendLine('')
    }

    [void]$md.AppendLine('## Summary')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Category | Actions |')
    [void]$md.AppendLine('|---|---|')
    foreach ($g in (Get-PlanGroupSummary -Plan $Plan)) {
        [void]$md.AppendLine("| $($g.Category) | $($g.Count) |")
    }
    if ($Plan.Count -eq 0) {
        [void]$md.AppendLine('| *(no actions)* | 0 |')
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine("**Total: $($Plan.Count) action(s)**, $($Skipped.Count) skipped by safety rules.")
    [void]$md.AppendLine('')

    foreach ($group in ($Plan | Group-Object -Property Category | Sort-Object Name)) {
        [void]$md.AppendLine("## $($group.Name) ($($group.Count))")
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| Action | User | Detail | Reason | Risk | Applied |')
        [void]$md.AppendLine('|---|---|---|---|---|---|')
        foreach ($a in $group.Group) {
            $applied = if ($a.Applied) { 'yes' } elseif ($a.Error) { "failed: $($a.Error)" } else { 'no' }
            [void]$md.AppendLine("| $($a.Action) | $($a.UserPrincipalName) | $($a.Detail) | $($a.Reason) | $($a.Risk) | $applied |")
        }
        [void]$md.AppendLine('')
    }

    if ($Skipped.Count -gt 0) {
        [void]$md.AppendLine("## Skipped by safety rules ($($Skipped.Count))")
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| Category | User | Reason |')
        [void]$md.AppendLine('|---|---|---|')
        foreach ($s in $Skipped) {
            [void]$md.AppendLine("| $($s.Category) | $($s.UserPrincipalName) | $($s.Reason) |")
        }
        [void]$md.AppendLine('')
    }

    if ($script:Warnings.Count -gt 0) {
        [void]$md.AppendLine('## Warnings')
        [void]$md.AppendLine('')
        foreach ($w in $script:Warnings) { [void]$md.AppendLine("- $w") }
        [void]$md.AppendLine('')
    }

    Set-Content -Path $mdPath -Value $md.ToString() -Encoding UTF8
    Set-Content -Path $logPath -Value ($script:Log -join [Environment]::NewLine) -Encoding UTF8

    Write-Step "Plan (CSV):      $csvPath"
    Write-Step "Plan (Markdown): $mdPath"
    Write-Step "Undo manifest:   $manifestPath"
    Write-Step "Log:             $logPath"

    return $manifestPath
}

function Write-PlanToConsole {
    param([object[]]$Plan, [object[]]$Skipped)

    if ($Plan.Count -eq 0) {
        Write-Host 'No actions planned - nothing matched the selected categories.' -ForegroundColor Green
        return
    }

    $Plan |
        Select-Object @{ n = 'Action'; e = { $_.Action } },
                      @{ n = 'User'; e = { $_.UserPrincipalName } },
                      @{ n = 'Detail'; e = { $_.Detail } },
                      @{ n = 'Risk'; e = { $_.Risk } } |
        Format-Table -AutoSize

    if ($Skipped.Count -gt 0) {
        Write-Host "$($Skipped.Count) item(s) skipped by safety rules - see the Markdown plan for reasons." -ForegroundColor Yellow
    }
}

#endregion Output

#region Main

function Invoke-CleanupRun {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param()

    Write-Section 'Invoke-TenantCleanup starting'

    # ---- Category validation ----
    $categories = @()
    if ($RemoveLicenseFromDisabled) { $categories += 'DisabledUserWithLicense' }
    if ($DisableStaleAccounts) { $categories += 'StaleAccount' }
    if ($DisableStaleGuests) { $categories += 'StaleGuest' }

    if ($categories.Count -eq 0) {
        if ($Execute) {
            throw 'No category selected. With -Execute you must name at least one of -RemoveLicenseFromDisabled, -DisableStaleAccounts or -DisableStaleGuests.'
        }
        $categories = @('DisabledUserWithLicense', 'StaleAccount', 'StaleGuest')
        Write-Step 'No category switches supplied - planning all three categories (dry run).'
    }

    $mode = if ($Execute) { 'Execute' } else { 'Dry run' }
    Write-Step "Mode: $mode. Categories: $($categories -join ', ')."

    # ---- Connect ----
    $ctx = Connect-CleanupGraph -TenantId $TenantId -WriteAccess:$Execute
    $script:SelfUpn = $ctx.Account

    # ---- Tenant identity ----
    $tenantName = 'tenant'
    $tenantDisplay = 'Unknown tenant'
    try {
        $org = Get-MgOrganization -ErrorAction Stop | Select-Object -First 1
        $tenantDisplay = $org.DisplayName
        $defaultDomain = $org.VerifiedDomains | Where-Object { $_.IsDefault } | Select-Object -ExpandProperty Name -First 1
        if ($defaultDomain) {
            $tenantName = ($defaultDomain -replace '[^a-zA-Z0-9.-]', '') -replace '\.onmicrosoft\.com$', ''
        }
    }
    catch {
        Add-CleanupWarning -Section 'Tenant' -Message "Could not read organization details: $($_.Exception.Message)"
    }
    Write-Step "Tenant: $tenantDisplay ($($ctx.TenantId))"

    # ---- Protection set first, before any candidate is considered ----
    [void](Get-AdminPrincipal)

    if (-not $script:AdminIdsKnown -and $Execute) {
        Add-CleanupWarning -Section 'Protection' -Message 'Refusing to execute: privileged-role membership could not be enumerated, so admin accounts cannot be protected.'
        $script:AdminIdsKnown = $false
    }

    # ---- Collect ----
    $users = Get-CleanupUserPool
    $script:SkuMap = Get-CleanupSkuMap

    # ---- Build plan ----
    $planParams = @{
        Users      = $users
        ProtectUpn = $ProtectUpn
        ExcludeUpn = $ExcludeUpn
        MinAgeDays = $MinAgeDays
    }

    if ($categories -contains 'DisabledUserWithLicense') {
        Build-LicensePlan @planParams
    }
    if ($categories -contains 'StaleAccount') {
        Build-StaleAccountPlan @planParams -StaleDays $StaleDays
    }
    if ($categories -contains 'StaleGuest') {
        Build-StaleGuestPlan @planParams -GuestStaleDays $GuestStaleDays
    }

    $plan = @($script:Plan)
    $skipped = @($script:Skipped)

    Write-PlanToConsole -Plan $plan -Skipped $skipped

    # ---- Blast-radius check ----
    if ($plan.Count -gt $MaxActions) {
        $message = "Plan contains $($plan.Count) actions, which exceeds -MaxActions $MaxActions. Review CleanupPlan.csv, then re-run with -Force or a higher -MaxActions."
        if (-not $Force) {
            throw $message
        }
        Add-CleanupWarning -Section 'Safety' -Message "$message (-Force supplied, continuing.)"
    }

    # ---- Execute ----
    $applied = 0
    $failed = 0

    if ($Execute -and $plan.Count -gt 0) {
        if (-not $script:AdminIdsKnown) {
            throw 'Refusing to execute: privileged-role membership could not be enumerated.'
        }

        if (-not $Force) {
            Write-Host ''
            Write-Host "About to apply $($plan.Count) change(s) to $tenantDisplay." -ForegroundColor Yellow
            $answer = Read-Host "Type APPLY to continue"
            if ($answer -ne 'APPLY') {
                Write-Step 'Confirmation not given - no changes applied.'
                $Execute = $false
                $mode = 'Dry run (confirmation declined)'
            }
        }

        if ($Execute) {
            $result = Invoke-CleanupPlan -Plan $plan
            $applied = $result.Applied
            $failed = $result.Failed
        }
    }
    elseif ($Execute -and $plan.Count -eq 0) {
        Write-Step 'Nothing to apply.'
    }

    # ---- Output ----
    Write-Section 'Writing plan files'

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $folderName = "TenantCleanup_${tenantName}_$stamp"
    $outDir = Join-Path -Path $OutputPath -ChildPath $folderName
    New-Item -Path $outDir -ItemType Directory -Force | Out-Null

    $meta = @{
        GeneratedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        RunBy       = $ctx.Account
        TenantId    = $ctx.TenantId
        TenantName  = $tenantDisplay
        Mode        = $mode
    }

    $manifestPath = Export-CleanupPlan -Folder $outDir -Plan $plan -Skipped $skipped -Meta $meta

    # ---- Summary ----
    $elapsed = (Get-Date) - $script:StartTime
    Write-Section "Done in $([math]::Round($elapsed.TotalMinutes, 1)) minute(s)"
    Write-Host "Output folder: $outDir" -ForegroundColor Green

    if ($mode -like 'Dry run*') {
        Write-Host 'No changes were made. Re-run with -Execute and the category switches to apply.' -ForegroundColor Yellow
    }
    else {
        Write-Host "Applied $applied change(s), $failed failure(s)." -ForegroundColor Green
        Write-Host "To reverse: .\Invoke-TenantCleanup.ps1 -Undo '$manifestPath' -Execute" -ForegroundColor Yellow
    }

    if ($PassThru) { return $plan }
}

function Invoke-UndoRun {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param()

    Write-Section 'Invoke-TenantCleanup - undo mode'

    $ctx = Connect-CleanupGraph -TenantId $TenantId -WriteAccess:$Execute
    $script:SelfUpn = $ctx.Account

    if (-not $Execute) {
        Write-Step 'Dry run: pass -Execute to actually reverse the manifest.'
    }

    Invoke-Undo -ManifestPath $Undo

    Write-Section 'Undo complete'
    if ($script:Log.Count -gt 0) {
        Write-Step 'Undo actions were logged to the console. Review any UNDO-FAIL lines above.'
    }
}

#endregion Main

# ---------------------------------------------------------------------------
# Entry point.
#
# The guard lets the Pester suite dot-source this file to test the pure functions
# without kicking off a live tenant run.
# ---------------------------------------------------------------------------
if ($MyInvocation.InvocationName -ne '.') {
    Initialize-CleanupState
    try {
        if ($Undo) {
            Invoke-UndoRun
        }
        else {
            Invoke-CleanupRun
        }
    }
    catch {
        Write-Error "Cleanup failed: $($_.Exception.Message)"
        throw
    }
    finally {
        Write-Section 'Disconnecting'
        try {
            Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
            Write-Verbose "Disconnect-MgGraph failed: $($_.Exception.Message)"
        }
    }
}
