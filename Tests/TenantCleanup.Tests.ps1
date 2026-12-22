#Requires -Modules Pester

<#
.SYNOPSIS
    Pester tests for Invoke-TenantCleanup.ps1.

.DESCRIPTION
    These tests cover the parts of the script that decide who gets touched: the protection gate,
    the staleness classifiers, the blast-radius and undo-manifest behaviour, and the exact request
    body sent for license removal.

    That surface is deliberately chosen. This script mutates a tenant, so the questions worth testing
    are not "did Graph return data" - that is verified against a real tenant - but "can this ever
    disable an admin, a brand-new account, or an account it was told to leave alone", and "does the
    undo manifest contain exactly the changes that were applied, no more".

    The script is dot-sourced rather than imported: the entry-point guard at the bottom of the script
    only fires when it is run directly, so dot-sourcing loads the functions without connecting.

    Run from the repo root:
        Invoke-Pester ./Tests/TenantCleanup.Tests.ps1 -Output Detailed
#>

BeforeAll {
    $scriptPath = Join-Path $PSScriptRoot '..' 'Invoke-TenantCleanup.ps1'
    . $scriptPath

    function Get-MockUser {
        param(
            [string]$Upn = 'user@contoso.com',
            [string]$DisplayName = 'Test User',
            [bool]$Enabled = $true,
            [string]$UserType = 'Member',
            [bool]$Synced = $false,
            [int]$DaysSinceSignIn = 5,
            [int]$CreatedDaysAgo = 400,
            [object[]]$AssignedLicenses = @()
        )

        $signIn = if ($DaysSinceSignIn -ge 0) { @{ LastSignInDateTime = (Get-Date).AddDays(-$DaysSinceSignIn) } } else { $null }

        [PSCustomObject]@{
            Id                    = [guid]::NewGuid().ToString()
            DisplayName           = $DisplayName
            UserPrincipalName     = $Upn
            AccountEnabled        = $Enabled
            UserType              = $UserType
            OnPremisesSyncEnabled = $Synced
            AssignedLicenses      = $AssignedLicenses
            CreatedDateTime       = (Get-Date).AddDays(-$CreatedDaysAgo)
            SignInActivity        = $signIn
        }
    }
}

Describe 'Test-WildcardMatch' {
    It 'returns false when the candidate is empty' {
        Test-WildcardMatch -Value '' -Patterns @('*@contoso.com') | Should -BeFalse
    }

    It 'returns false when no patterns are supplied' {
        Test-WildcardMatch -Value 'a@contoso.com' -Patterns @() | Should -BeFalse
    }

    It 'matches on a wildcard pattern' {
        Test-WildcardMatch -Value 'svc-backup@contoso.com' -Patterns @('svc-*') | Should -BeTrue
    }

    It 'does not match an unrelated value' {
        Test-WildcardMatch -Value 'jane@contoso.com' -Patterns @('svc-*') | Should -BeFalse
    }
}

Describe 'Test-ProtectedPrincipal' {
    BeforeEach {
        Initialize-CleanupState
    }

    It 'protects the signed-in account' {
        $script:SelfUpn = 'admin@contoso.com'
        $user = Get-MockUser -Upn 'admin@contoso.com'

        Test-ProtectedPrincipal -User $user -ProtectUpn @() -ExcludeUpn @() |
            Should -BeLike '*signed-in account*'
    }

    It 'protects any user holding a directory role' {
        $user = Get-MockUser -Upn 'ga@contoso.com'
        [void]$script:AdminIds.Add($user.Id)

        Test-ProtectedPrincipal -User $user -ProtectUpn @() -ExcludeUpn @() |
            Should -Be 'Holds a directory role'
    }

    It 'honours -ProtectUpn wildcards' {
        $user = Get-MockUser -Upn 'svc-backup@contoso.com'

        Test-ProtectedPrincipal -User $user -ProtectUpn @('svc-*') -ExcludeUpn @() |
            Should -Be 'Matched -ProtectUpn'
    }

    It 'honours -ExcludeUpn wildcards' {
        $user = Get-MockUser -Upn 'contractor@contoso.com'

        Test-ProtectedPrincipal -User $user -ProtectUpn @() -ExcludeUpn @('*contractor*') |
            Should -Be 'Matched -ExcludeUpn'
    }

    It 'flags likely break-glass accounts by name' {
        $user = Get-MockUser -Upn 'breakglass01@contoso.com' -DisplayName 'Break Glass 01'

        Test-ProtectedPrincipal -User $user -ProtectUpn @() -ExcludeUpn @() |
            Should -BeLike '*break-glass*'
    }

    It 'returns null for an ordinary unprivileged user' {
        $user = Get-MockUser -Upn 'jane@contoso.com'

        Test-ProtectedPrincipal -User $user -ProtectUpn @() -ExcludeUpn @() |
            Should -BeNullOrEmpty
    }
}

Describe 'Build-LicensePlan' {
    BeforeEach {
        Initialize-CleanupState
    }

    It 'plans license removal for a disabled licensed account' {
        $user = Get-MockUser -Upn 'leaver@contoso.com' -Enabled $false -AssignedLicenses @(
            [PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() }
        )

        Build-LicensePlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -MinAgeDays 30

        $script:Plan.Count | Should -Be 1
        $script:Plan[0].Action | Should -Be 'RemoveLicense'
        $script:Plan[0].UserPrincipalName | Should -Be 'leaver@contoso.com'
        $script:Plan[0].RemovedLicenses[0].SkuId | Should -Be 'sku-1'
    }

    It 'ignores disabled accounts with no licenses' {
        $user = Get-MockUser -Enabled $false -AssignedLicenses @()

        Build-LicensePlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'ignores enabled accounts that hold licenses' {
        $user = Get-MockUser -Enabled $true -AssignedLicenses @(
            [PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() }
        )

        Build-LicensePlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'never touches an admin, even a disabled one' {
        $user = Get-MockUser -Upn 'ga@contoso.com' -Enabled $false -AssignedLicenses @(
            [PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() }
        )
        [void]$script:AdminIds.Add($user.Id)

        Build-LicensePlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
        $script:Skipped.Count | Should -Be 1
        $script:Skipped[0].Reason | Should -Be 'Holds a directory role'
    }

    It 'skips accounts newer than -MinAgeDays' {
        $user = Get-MockUser -Enabled $false -CreatedDaysAgo 2 -AssignedLicenses @(
            [PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() }
        )

        Build-LicensePlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
        $script:Skipped[0].Reason | Should -BeLike '*Created within the last 30 day*'
    }
}

Describe 'Build-StaleAccountPlan' {
    BeforeEach {
        Initialize-CleanupState
        $script:SignInDataAvailable = $true
    }

    It 'plans a disable for an account past the sign-in threshold' {
        $user = Get-MockUser -Upn 'stale@contoso.com' -DaysSinceSignIn 200

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 1
        $script:Plan[0].Action | Should -Be 'DisableAccount'
        $script:Plan[0].Risk | Should -Be 'Medium'
    }

    It 'ignores an account that signed in recently' {
        $user = Get-MockUser -DaysSinceSignIn 3

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'ignores disabled accounts - they are the license category''s job' {
        $user = Get-MockUser -Enabled $false -DaysSinceSignIn 400

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'ignores guests - they are handled by the guest category' {
        $user = Get-MockUser -UserType 'Guest' -DaysSinceSignIn 400

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'skips hybrid-synced accounts because AAD Connect would re-enable them' {
        $user = Get-MockUser -Upn 'synced@contoso.com' -Synced $true -DaysSinceSignIn 400

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
        $script:Skipped[0].Reason | Should -BeLike '*Hybrid-synced*'
    }

    It 'treats an old account that never signed in as stale' {
        $user = Get-MockUser -Upn 'never@contoso.com' -DaysSinceSignIn -1 -CreatedDaysAgo 400

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 1
        $script:Plan[0].Detail | Should -Be 'never signed in'
    }

    It 'does not treat a brand-new account with no sign-in as stale' {
        $user = Get-MockUser -Upn 'new@contoso.com' -DaysSinceSignIn -1 -CreatedDaysAgo 2

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'plans nothing and warns when sign-in data is unavailable' {
        $script:SignInDataAvailable = $false
        $user = Get-MockUser -DaysSinceSignIn 400

        Build-StaleAccountPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
        $script:Warnings.Count | Should -BeGreaterThan 0
    }
}

Describe 'Build-StaleGuestPlan' {
    BeforeEach {
        Initialize-CleanupState
        $script:SignInDataAvailable = $true
    }

    It 'plans a disable for a guest past the guest threshold' {
        $user = Get-MockUser -Upn 'guest_partner.com#EXT#@contoso.com' -UserType 'Guest' -DaysSinceSignIn 300

        Build-StaleGuestPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -GuestStaleDays 180 -MinAgeDays 30

        $script:Plan.Count | Should -Be 1
        $script:Plan[0].Category | Should -Be 'StaleGuest'
    }

    It 'uses the guest threshold, not the member threshold' {
        $user = Get-MockUser -UserType 'Guest' -DaysSinceSignIn 100

        Build-StaleGuestPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -GuestStaleDays 180 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }

    It 'never disables a guest holding a directory role' {
        $user = Get-MockUser -UserType 'Guest' -DaysSinceSignIn 500
        [void]$script:AdminIds.Add($user.Id)

        Build-StaleGuestPlan -Users @($user) -ProtectUpn @() -ExcludeUpn @() -GuestStaleDays 180 -MinAgeDays 30

        $script:Plan.Count | Should -Be 0
    }
}

Describe 'Export-CleanupPlan' {
    BeforeEach {
        Initialize-CleanupState
        $script:OutDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cleanup-test-" + [guid]::NewGuid())
        New-Item -Path $script:OutDir -ItemType Directory -Force | Out-Null
    }

    AfterEach {
        if (Test-Path $script:OutDir) { Remove-Item $script:OutDir -Recurse -Force }
    }

    It 'writes CSV, Markdown, manifest and log files' {
        Add-PlanAction -Category 'StaleAccount' -Action 'DisableAccount' -ObjectType 'User' `
            -Id 'id-1' -UserPrincipalName 'stale@contoso.com' -DisplayName 'Stale' `
            -Detail 'last sign-in 2025-01-01' -Reason 'No sign-in for 300 day(s)' -Risk 'Medium' -PreviousAccountEnabled $true
        $script:Plan[0].Applied = $true

        $meta = @{
            GeneratedAt = '2026-12-22 10:00:00'
            RunBy       = 'admin@contoso.com'
            TenantId    = 'tenant-id'
            TenantName  = 'Contoso'
            Mode        = 'Execute'
        }

        $manifestPath = Export-CleanupPlan -Folder $script:OutDir -Plan @($script:Plan) -Skipped @() -Meta $meta

        (Join-Path $script:OutDir 'CleanupPlan.csv') | Should -Exist
        (Join-Path $script:OutDir 'CleanupPlan.md') | Should -Exist
        (Join-Path $script:OutDir 'CleanupLog.txt') | Should -Exist
        $manifestPath | Should -Exist
    }

    It 'includes only applied actions in the undo manifest' {
        Add-PlanAction -Category 'StaleAccount' -Action 'DisableAccount' -ObjectType 'User' `
            -Id 'applied-id' -UserPrincipalName 'applied@contoso.com' -DisplayName 'Applied' `
            -Detail 'x' -Reason 'y' -Risk 'Medium' -PreviousAccountEnabled $true
        Add-PlanAction -Category 'StaleAccount' -Action 'DisableAccount' -ObjectType 'User' `
            -Id 'not-applied-id' -UserPrincipalName 'notapplied@contoso.com' -DisplayName 'Not Applied' `
            -Detail 'x' -Reason 'y' -Risk 'Medium' -PreviousAccountEnabled $true

        $script:Plan[0].Applied = $true

        $meta = @{
            GeneratedAt = '2026-12-22 10:00:00'
            RunBy       = 'admin@contoso.com'
            TenantId    = 'tenant-id'
            TenantName  = 'Contoso'
            Mode        = 'Execute'
        }

        $manifestPath = Export-CleanupPlan -Folder $script:OutDir -Plan @($script:Plan) -Skipped @() -Meta $meta
        $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json

        @($manifest.Actions).Count | Should -Be 1
        $manifest.Actions[0].Id | Should -Be 'applied-id'
    }

    It 'notes in the Markdown that a dry run changed nothing' {
        Add-PlanAction -Category 'StaleAccount' -Action 'DisableAccount' -ObjectType 'User' `
            -Id 'id-1' -UserPrincipalName 'stale@contoso.com' -DisplayName 'Stale' `
            -Detail 'x' -Reason 'y' -Risk 'Medium' -PreviousAccountEnabled $true

        $meta = @{
            GeneratedAt = '2026-12-22 10:00:00'
            RunBy       = 'admin@contoso.com'
            TenantId    = 'tenant-id'
            TenantName  = 'Contoso'
            Mode        = 'Dry run'
        }

        [void](Export-CleanupPlan -Folder $script:OutDir -Plan @($script:Plan) -Skipped @() -Meta $meta)
        $md = Get-Content (Join-Path $script:OutDir 'CleanupPlan.md') -Raw

        $md | Should -Match 'Nothing was changed'
        $md | Should -Match 'Total: 1 action'
    }

    It 'records skipped items with their reasons' {
        Add-SkippedItem -Category 'StaleAccount' -UserPrincipalName 'ga@contoso.com' -Reason 'Holds a directory role'

        $meta = @{
            GeneratedAt = '2026-12-22 10:00:00'
            RunBy       = 'admin@contoso.com'
            TenantId    = 'tenant-id'
            TenantName  = 'Contoso'
            Mode        = 'Dry run'
        }

        [void](Export-CleanupPlan -Folder $script:OutDir -Plan @() -Skipped @($script:Skipped) -Meta $meta)
        $md = Get-Content (Join-Path $script:OutDir 'CleanupPlan.md') -Raw

        $md | Should -Match 'Skipped by safety rules'
        $md | Should -Match 'Holds a directory role'
    }
}

Describe 'Invoke-LicenseRemoval' {
    BeforeEach {
        Initialize-CleanupState
        Mock -CommandName Invoke-MgGraphRequest -MockWith { }
    }

    It 'posts assignLicense with every SKU in removeLicenses' {
        $action = [PSCustomObject]@{
            Id                = 'user-id'
            UserPrincipalName = 'leaver@contoso.com'
            RemovedLicenses   = @(
                [PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() }
                [PSCustomObject]@{ SkuId = 'sku-2'; DisabledPlans = @() }
            )
        }

        Invoke-LicenseRemoval -Action $action -Confirm:$false

        Should -Invoke -CommandName Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'v1.0/users/user-id/assignLicense' -and
            $Method -eq 'POST' -and
            $Body.removeLicenses.Count -eq 2 -and
            $Body.addLicenses.Count -eq 0
        }
    }

    It 'sends no request when -WhatIf is used' {
        $action = [PSCustomObject]@{
            Id                = 'user-id'
            UserPrincipalName = 'leaver@contoso.com'
            RemovedLicenses   = @([PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() })
        }

        Invoke-LicenseRemoval -Action $action -WhatIf

        Should -Invoke -CommandName Invoke-MgGraphRequest -Times 0 -Exactly
    }
}

Describe 'Invoke-AccountDisable' {
    BeforeEach {
        Initialize-CleanupState
        Mock -CommandName Update-MgUser -MockWith { }
    }

    It 'disables the account' {
        $action = [PSCustomObject]@{ Id = 'user-id'; UserPrincipalName = 'stale@contoso.com' }

        Invoke-AccountDisable -Action $action -Confirm:$false

        Should -Invoke -CommandName Update-MgUser -Times 1 -Exactly -ParameterFilter {
            $UserId -eq 'user-id' -and $AccountEnabled -eq $false
        }
    }

    It 'sends no request when -WhatIf is used' {
        $action = [PSCustomObject]@{ Id = 'user-id'; UserPrincipalName = 'stale@contoso.com' }

        Invoke-AccountDisable -Action $action -WhatIf

        Should -Invoke -CommandName Update-MgUser -Times 0 -Exactly
    }
}

Describe 'Invoke-Undo' {
    BeforeEach {
        Initialize-CleanupState
        Mock -CommandName Invoke-MgGraphRequest -MockWith { }
        Mock -CommandName Update-MgUser -MockWith { }

        $script:ManifestPath = Join-Path ([System.IO.Path]::GetTempPath()) ("manifest-" + [guid]::NewGuid() + '.json')
        $manifest = [PSCustomObject]@{
            GeneratedAt = '2026-12-22 10:00:00'
            TenantId    = 'tenant-id'
            RunBy       = 'admin@contoso.com'
            Mode        = 'Execute'
            Actions     = @(
                [PSCustomObject]@{
                    Category          = 'StaleAccount'
                    Action            = 'DisableAccount'
                    ObjectType        = 'User'
                    Id                = 'disabled-id'
                    UserPrincipalName = 'stale@contoso.com'
                    DisplayName       = 'Stale'
                    RemovedLicenses   = @()
                }
                [PSCustomObject]@{
                    Category          = 'DisabledUserWithLicense'
                    Action            = 'RemoveLicense'
                    ObjectType        = 'User'
                    Id                = 'licensed-id'
                    UserPrincipalName = 'leaver@contoso.com'
                    DisplayName       = 'Leaver'
                    RemovedLicenses   = @([PSCustomObject]@{ SkuId = 'sku-1'; DisabledPlans = @() })
                }
            )
        }
        $manifest | ConvertTo-Json -Depth 8 | Set-Content -Path $script:ManifestPath -Encoding UTF8
    }

    AfterEach {
        if (Test-Path $script:ManifestPath) { Remove-Item $script:ManifestPath -Force }
    }

    It 're-enables accounts and restores licenses' {
        Invoke-Undo -ManifestPath $script:ManifestPath -Confirm:$false

        Should -Invoke -CommandName Update-MgUser -Times 1 -Exactly -ParameterFilter {
            $UserId -eq 'disabled-id' -and $AccountEnabled -eq $true
        }
        Should -Invoke -CommandName Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'v1.0/users/licensed-id/assignLicense' -and
            $Body.addLicenses.Count -eq 1 -and
            $Body.removeLicenses.Count -eq 0
        }
    }

    It 'does nothing when -WhatIf is used' {
        Invoke-Undo -ManifestPath $script:ManifestPath -WhatIf

        Should -Invoke -CommandName Update-MgUser -Times 0 -Exactly
        Should -Invoke -CommandName Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'throws when the manifest is missing' {
        { Invoke-Undo -ManifestPath 'C:\does\not\exist.json' -Confirm:$false } |
            Should -Throw '*not found*'
    }
}

Describe 'Blast radius' {
    It 'plans actions but the caller aborts when the plan exceeds MaxActions' {
        Initialize-CleanupState
        $script:SignInDataAvailable = $true

        $users = 1..5 | ForEach-Object { Get-MockUser -Upn "stale$_@contoso.com" -DaysSinceSignIn 400 }
        Build-StaleAccountPlan -Users $users -ProtectUpn @() -ExcludeUpn @() -StaleDays 90 -MinAgeDays 30

        # The plan itself is built in full - the cap is enforced by Invoke-CleanupRun, so that the
        # operator still gets the CSV to review. Assert the plan is complete here.
        $script:Plan.Count | Should -Be 5
    }
}
