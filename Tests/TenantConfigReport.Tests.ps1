#Requires -Modules Pester

<#
.SYNOPSIS
    Pester tests for TenantConfigReport.psm1.

.DESCRIPTION
    These tests cover the module's pure, testable surface: report rendering (HTML/Markdown), the
    narrative summary generator, drift-comparison logic, the shared redaction-hash helper, and (via
    Pester mocks of the Graph cmdlets) Get-TenantInfoData's -Redact behavior specifically, since
    redaction correctness is security-relevant and worth testing directly rather than only by hand.
    They do NOT cover the rest of the Connect-* or Get-*Data functions' live data-shape logic, since
    exercising those fully requires a real Graph/Exchange/SharePoint connection and tenant data - that
    broader surface is verified manually against a test tenant instead.

    Run from the repo root:
        Invoke-Pester ./Tests/TenantConfigReport.Tests.ps1 -Output Detailed
#>

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..' 'TenantConfigReport.psm1'
    Import-Module $modulePath -Force
    Initialize-TenantReportState

    # Graph/Exchange cmdlets are unavailable on a bare CI runner (and Get-InboxRule / Get-AcceptedDomain
    # only exist after Connect-ExchangeOnline, Resolve-DnsName only on Windows), so define stubs for
    # Pester to mock when the suite runs without those modules/connections.
    foreach ($cmd in @(
            'Get-MgOrganization', 'Get-MgApplication', 'Get-MgUser', 'Get-MgDirectoryRole', 'Invoke-MgGraphRequest',
            'Get-MgPolicyAuthorizationPolicy', 'Get-MgGroupSetting', 'Get-MgSubscribedSku',
            'Get-MgSecuritySecureScore', 'Get-MgSecuritySecureScoreControlProfile',
            'Get-EXOMailbox', 'Get-InboxRule', 'Get-AcceptedDomain', 'Resolve-DnsName',
            'Get-AdminAuditLogConfig', 'Get-AntiPhishPolicy', 'Get-HostedContentFilterPolicy',
            'Get-MalwareFilterPolicy', 'Get-SafeLinksPolicy', 'Get-SafeAttachmentPolicy',
            'Get-DkimSigningConfig', 'Get-SharingPolicy', 'Get-HostedOutboundSpamFilterPolicy',
            'Get-CsTenantFederationConfiguration', 'Get-CsTeamsGuestMessagingConfiguration',
            'Get-CsTeamsGuestMeetingConfiguration', 'Get-CsTeamsGuestCallingConfiguration',
            'Get-CsTeamsMeetingPolicy', 'Get-CsTeamsAppPermissionPolicy',
            'Get-PnPTenant', 'Get-PnPTenantSite', 'Get-PnPTenantSyncClientRestriction', 'Get-PnPSiteCollectionAdmin',
            'Get-AzDiagnosticSetting')) {
        if (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
            Set-Item -Path "function:global:$cmd" -Value { param() }
        }
    }

    # A minimal but structurally complete mock report, reused across tests and tweaked per-test as needed.
    function New-MockReportData {
        [ordered]@{
            Meta = [PSCustomObject]@{
                GeneratedAt = '2026-09-15 12:00:00'
                RunBy       = 'admin@contoso.onmicrosoft.com'
                TenantId    = '11111111-2222-3333-4444-555555555555'
                Warnings    = @()
            }
            TenantInfo = [PSCustomObject]@{
                DisplayName = 'Contoso Ltd'
                TenantId    = '11111111-2222-3333-4444-555555555555'
                DefaultDomain = 'contoso.com'
                VerifiedDomains = @(
                    [PSCustomObject]@{ Name = 'contoso.com'; IsDefault = $true; IsInitial = $false; Type = 'Managed' }
                )
                City = 'London'; Country = 'GB'; TechNotifyEmails = 'admin@contoso.com'
                CreatedDateTime = (Get-Date); OnPremisesSyncOn = $false
            }
            DomainAuth = [PSCustomObject]@{
                DomainsChecked = 1; SpfStrict = 1; SpfPermissive = 0; SpfMissing = 0
                DmarcEnforced = 1; DmarcNone = 0; DmarcMissing = 0; DkimMissing = 0; DkimPartial = 0
                DomainsWithIssues = 0
                Detail = @([PSCustomObject]@{
                    Domain = 'contoso.com'
                    SpfRecord = 'v=spf1 include:spf.protection.outlook.com -all'; SpfStatus = 'HardFail'
                    DmarcRecord = 'v=DMARC1; p=reject; rua=mailto:dmarc@contoso.com'; DmarcPolicy = 'Reject'
                    DkimSelector1 = $true; DkimSelector2 = $true; Healthy = $true
                })
            }
            Users = [PSCustomObject]@{
                Total = 150; Enabled = 140; Disabled = 10; Guests = 5; Members = 145
                CloudOnly = 100; HybridSynced = 50; Licensed = 130; Unlicensed = 20
                StaleOver90Days = 12
                Detail = @([PSCustomObject]@{ DisplayName = 'Jane Doe'; UserPrincipalName = 'jane@contoso.com'; Enabled = $true; Type = 'Member'; Synced = $false; Licensed = $true; LastSignIn = (Get-Date); Created = (Get-Date) })
            }
            Groups = [PSCustomObject]@{
                Total = 40; Microsoft365Groups = 15; DynamicGroups = 2; SecurityGroups = 15
                MailEnabledSecurity = 3; DistributionGroups = 5; OwnerlessGroups = 4
                Detail = @([PSCustomObject]@{ DisplayName = 'All Staff'; Type = 'Microsoft 365'; Dynamic = $false; OwnerCount = 1 })
            }
            Licenses = [PSCustomObject]@{
                Detail = @([PSCustomObject]@{ SkuPartNumber = 'ENTERPRISEPACK'; Enabled = 150; Consumed = 130; Available = 20; PercentUsed = 86.7; NearLimit = $false })
            }
            LicenseIntelligence = [PSCustomObject]@{
                SkuDataAvailable = $true
                Capabilities = @(
                    [PSCustomObject]@{ Capability = 'Microsoft Entra ID P1'; Detected = $true; Seats = 150; Skus = @('ENTERPRISEPACK') }
                    [PSCustomObject]@{ Capability = 'Microsoft Entra ID P2'; Detected = $true; Seats = 50; Skus = @('SPE_E5') }
                    [PSCustomObject]@{ Capability = 'Defender for Office 365 P1'; Detected = $true; Seats = 50; Skus = @('ENTERPRISESECURITY') }
                    [PSCustomObject]@{ Capability = 'Defender for Office 365 P2'; Detected = $false; Seats = 0; Skus = @() }
                    [PSCustomObject]@{ Capability = 'Microsoft Intune'; Detected = $true; Seats = 150; Skus = @('INTUNE_A') }
                )
                HasEntraIdP1 = $true; HasEntraIdP2 = $true; HasDefenderForOfficeP1 = $true; HasDefenderForOfficeP2 = $false; HasIntune = $true
                GroupLicenseErrorsAvailable = $true; GroupLicenseErrorCount = 0; GroupLicenseErrors = @()
                SubscriptionDataAvailable = $true; SubscriptionCount = 2; TrialCount = 0; ExpiringWithin90Days = 0
                Subscriptions = @(
                    [PSCustomObject]@{ SkuPartNumber = 'ENTERPRISEPACK'; Status = 'Enabled'; TotalLicenses = 150; IsTrial = $false; NextLifecycleDateTime = '2027-12-31'; DaysUntilLifecycle = 300; ExpiringSoon = $false }
                )
            }
            AdminRoles = [PSCustomObject]@{
                GlobalAdminCount = 3; RolesInUse = 2
                Detail = @([PSCustomObject]@{ RoleName = 'Global Administrator'; MemberCount = 3; Members = 'Jane Doe, John Smith, Admin User' })
            }
            PrivilegedAccess = [PSCustomObject]@{
                PimAvailable = $true; EligibleDataAvailable = $true
                TotalActive = 3; PermanentCount = 0; TimeBoundCount = 1; ActivatedCount = 2; EligibleCount = 4; PermanentGlobalAdmins = 0
                Detail = @([PSCustomObject]@{
                    RoleName = 'Global Administrator'; PrincipalName = 'Jane Doe'; PrincipalType = 'User'
                    AssignmentType = 'Activated'; StartDateTime = '2026-09-01T09:00:00Z'; EndDateTime = '2026-09-01T17:00:00Z'; Scope = 'Directory'
                })
            }
            ConditionalAccess = [PSCustomObject]@{
                Total = 3; Enabled = 2; ReportOnly = 1; Disabled = 0
                Detail = @([PSCustomObject]@{ DisplayName = 'Require MFA'; State = 'enabled'; GrantControls = 'mfa'; Users = 'All users'; Apps = 'All apps' })
            }
            Mfa = [PSCustomObject]@{
                TotalUsersReported = 150; MfaCapable = 120; MfaRegistered = 115; PercentMfaCapable = 80.0
                AdminsWithoutMfa = 1; AdminsWithoutMfaDetail = 'admin2@contoso.com'; SecurityDefaultsEnabled = $false
            }
            AuthMethods = [PSCustomObject]@{
                PolicyAvailable = $true
                Methods = @(
                    [PSCustomObject]@{ Method = 'Microsoft Authenticator'; Id = 'microsoftAuthenticator'; State = 'enabled'; Enabled = $true; IncludeTargetCount = 1; ExcludeTargetCount = 0; TargetSummary = 'All users' }
                )
                EnabledMethodCount = 1
                RegistrationAvailable = $true
                TotalUsers = 150; MfaRegistered = 143; MfaCapable = 145; MfaRegisteredPercent = 95.3
                PasswordlessCapable = 40; PasswordlessCapablePercent = 26.7
                SsprRegistered = 120; SsprEnabled = 140; SsprCapable = 130; SsprRegisteredPercent = 80.0
                AdminsWithoutMfa = 0; MethodUsage = @([PSCustomObject]@{ Method = 'Microsoft Authenticator'; RawMethod = 'microsoftAuthenticatorPush'; UserCount = 140 })
                SsprScopeNote = 'SSPR scope note.'
                PasswordProtectionAvailable = $true; BannedPasswordCheckEnabled = $true
                LockoutThreshold = 10; LockoutDurationSeconds = 60; CustomBannedPasswordCount = 5
                OnPremBannedPasswordCheckEnabled = $false; OnPremBannedPasswordCheckMode = 'Audit'
            }
            RiskyUsers = [PSCustomObject]@{
                Total = 0; OpenCount = 0; AtRisk = 0; ConfirmedCompromised = 0; HighRisk = 0; RemediatedCount = 0
                Users = @()
                RiskySignInsAvailable = $true; RiskySignInsCount = 0; RiskySignIns = @()
            }
            Applications = [PSCustomObject]@{
                Total = 25
                Detail = @([PSCustomObject]@{ DisplayName = 'HR App'; Created = (Get-Date); ResourceApiCount = 2; PermissionCount = 6 })
                Note = 'Top 50 shown.'
            }
            AppCredentials = [PSCustomObject]@{
                TotalApps = 25; TotalCredentials = 30
                Expired = 0; Within30 = 0; Within60 = 0; Within90 = 0; NoExpiry = 0; Healthy = 30; ActionRequired = 0
                Detail = @()
            }
            ExchangeOnline = [PSCustomObject]@{
                TotalMailboxes = 140
                MailboxesByType = @([PSCustomObject]@{ Type = 'UserMailbox'; Count = 130 })
                TransportRuleCount = 4; TransportRules = @(); InboundConnectorCount = 1; OutboundConnectorCount = 1
            }
            MailboxForwarding = [PSCustomObject]@{
                MailboxCount = 140; ExternalForwardingCount = 0; InternalForwardingCount = 0
                ExternalForwards = @(); InternalForwards = @()
                InboxRuleMailboxesScanned = 140; InboxRuleScanTruncated = $false
                InboxRuleSuspiciousCount = 0; InboxRuleDetail = @()
            }
            ExchangeSecurity = [PSCustomObject]@{
                AuditLogAvailable = $true; UnifiedAuditLogEnabled = $true; AuditLogAgeLimitDays = 90
                AntiPhishAvailable = $true; AntiPhishEnabledCount = 1
                AntiPhishPolicies = @([PSCustomObject]@{ Name = 'Default'; Enabled = $true; PhishThresholdLevel = 2; MailboxIntelligenceProtectionAction = 'Quarantine'; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine' })
                AntiSpamAvailable = $true
                AntiSpamPolicies = @([PSCustomObject]@{ Name = 'Default'; IsDefault = $true; SpamAction = 'MoveToJmf'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; BulkSpamAction = 'MoveToJmf' })
                MalwareAvailable = $true
                MalwarePolicies = @([PSCustomObject]@{ Name = 'Default'; IsDefault = $true; EnableFileFilter = $true; FileTypeAction = 'Reject'; Action = 'DeleteMessage' })
                SafeLinksAvailable = $true; SafeLinksEnabledCount = 1
                SafeLinksPolicies = @([PSCustomObject]@{ Name = 'Default'; Enabled = $true; Email = $true; Teams = $false; Office = $true; AllowClickThrough = $false; TrackClicks = $true; EnableForInternalSenders = $false })
                SafeAttachmentsAvailable = $true; SafeAttachmentsEnabledCount = 1
                SafeAttachmentsPolicies = @([PSCustomObject]@{ Name = 'Default'; Enabled = $true; Action = 'Block'; QuarantineTag = 'AdminOnlyAccessPolicy' })
                DkimAvailable = $true; DkimEnabledCount = 1; DkimDisabledCount = 0
                DkimConfigs = @([PSCustomObject]@{ Domain = 'contoso.com'; Enabled = $true; Status = 'Valid' })
                SharingPoliciesAvailable = $true
                SharingPolicies = @([PSCustomObject]@{ Name = 'Default'; Enabled = $true; Default = $true; Domains = 'Anonymous: CalendarSharingFreeBusySimple' })
                OutboundSpamAvailable = $true
                OutboundSpamPolicies = @([PSCustomObject]@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Automatic'; BccSuspiciousOutboundMail = $true; NotifyOutboundSpam = $true })
            }
            SharePoint = [PSCustomObject]@{
                SiteCount = 60; TotalStorageUsedGb = 245.6
                SharingCapability = 'ExternalUserSharingOnly'; OneDriveSharingCapability = 'ExternalUserSharingOnly'
                DefaultLinkPermission = 'View'; LegacyAuthProtocolsEnabled = $true
                SiteOverrideCount = 1
                SiteOverrides = @([PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/hr'; Title = 'HR Site'; Owner = 'jane@contoso.com'; SharingCapability = 'ExternalUserAndGuestSharing'; StorageUsedGb = 12.4 })
                AnonymousSharingEnabled = $false; AnonymousSiteCount = 0
                AnyoneLinkMaxExpirationDays = 30; OrganizationLinkMaxExpirationDays = 60
                ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 90
                DefaultSharingLinkType = 'Internal'; SharingDomainRestrictionMode = 'None'
                SharingAllowedDomainList = ''; SharingBlockedDomainList = ''
                UnmanagedSyncRestricted = $true; BlockMacSync = $false
                SyncAllowedDomainList = ''; SyncExcludedFileExtensions = ''
                ConditionalAccessPolicy = 'AllowFullAccess'
                BlockAccessOnUnmanagedDevices = $false; AllowLimitedAccessOnUnmanagedDevices = $true; BlockDownloadOnUnmanagedDevices = $false
                SiteOwnerDataAvailable = $true; OwnerlessSiteCount = 0; OwnerlessSites = @()
            }
            Teams = [PSCustomObject]@{
                TotalTeams = 5; PublicTeams = 2; PrivateTeams = 3
                TeamsPowerShellAvailable = $true
                FederationAvailable = $true; AllowFederatedUsers = $false; AllowTeamsConsumer = $false
                FederationAllowedDomains = @(); FederationBlockedDomains = @()
                GuestAccessAvailable = $true; GuestMessagingAllowGuestUser = $true
                GuestMeetingAllowIPVideo = $true; GuestMeetingScreenSharingMode = 'EntireScreen'
                GuestMeetingAllowMeetNow = $true; GuestCallingAllowPrivateCalling = $false
                MeetingPoliciesAvailable = $true
                MeetingPolicies = @([PSCustomObject]@{ Name = 'Global'; AllowAnonymousUsersToJoinMeeting = $false; AllowAnonymousUsersToStartMeeting = $false; AllowCloudRecording = $true; AllowTranscription = $false; AutoAdmittedUsers = 'EveryoneInCompany'; AllowMeetNow = $true; ScreenSharingMode = 'EntireScreen' })
                AnonymousMeetingPolicyCount = 0
                AppPermissionPoliciesAvailable = $true
                AppPermissionPolicies = @([PSCustomObject]@{ Name = 'Global'; DefaultCatalogAppsType = 'AllowedAppList'; DefaultCatalogApps = ''; GlobalCatalogAppsType = 'AllowedAppList'; GlobalCatalogApps = ''; PrivateCatalogAppsType = 'AllowedAppList'; PrivateCatalogApps = '' })
            }
            ExternalCollaboration = [PSCustomObject]@{
                AuthorizationPolicyAvailable = $true
                GuestInviteSetting = 'adminsAndGuestInviters'
                GuestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b'
                GuestUserRoleDisplay = 'Restricted guest access (most restrictive)'
                AllowEmailVerifiedUsersToJoin = $false; BlockMsolPowerShell = $true
                CrossTenantPolicyAvailable = $true; AllowedCloudEndpoints = @('microsoftonline.com')
                DefaultPolicyAvailable = $true
                DefaultInboundAccessType = 'allowed'; DefaultOutboundAccessType = 'allowed'
                DefaultInboundTargetCount = 0; DefaultOutboundTargetCount = 0
                B2BDirectConnectInboundAccessType = 'blocked'; B2BDirectConnectOutboundAccessType = 'blocked'
                InboundTrustMfaAccepted = $true; InboundTrustCompliantDeviceAccepted = $true; InboundTrustHybridJoinedDeviceAccepted = $false
                PartnersAvailable = $true; PartnerCount = 0; Partners = @()
            }
            Devices = [PSCustomObject]@{
                DevicesAvailable = $true; DevicesTotal = 20; DevicesEnabled = 20
                EntraCompliantCount = 18; EntraManagedCount = 20; UnmanagedCount = 0
                RegisteredCount = 5; JoinedCount = 10; HybridJoinedCount = 5; OtherTrustCount = 0
                StaleDeviceCount = 0; PlatformCount = 2
                PlatformBreakdown = @([PSCustomObject]@{ Platform = 'Windows'; Count = 15 }, [PSCustomObject]@{ Platform = 'iOS'; Count = 5 })
                IntuneAvailable = $true; IntuneManagedTotal = 20; IntuneCompliant = 20; IntuneNonCompliant = 0; IntuneOtherState = 0
                IntuneCompliancePercent = 100.0
                OwnershipBreakdown = @([PSCustomObject]@{ Ownership = 'corporate'; Count = 20 })
                NonCompliantDeviceCount = 0; NonCompliantDevices = @()
            }
            AuditGovernance = [PSCustomObject]@{
                AuditLogConfigAvailable = $true; UnifiedAuditLogEnabled = $true; AuditLogAgeLimitDays = 90; AuditLogNote = $null
                DiagnosticSettingsAvailable = $true; DiagnosticSettingsNote = $null
                DiagnosticSettingCount = 1
                DiagnosticSettings = @([PSCustomObject]@{ Name = 'export'; WorkspaceId = '/subscriptions/x/workspaces/law'; EventHubName = ''; StorageAccountId = ''; EnabledLogs = 'SignInLogs, AuditLogs' })
                AccessReviewsAvailable = $true; AccessReviewCount = 1; InProgressAccessReviewCount = 1
                AccessReviews = @([PSCustomObject]@{ DisplayName = 'Quarterly admin review'; Status = 'InProgress'; Scope = 'roles'; ReviewerCount = 2; DurationDays = 14 })
                AccessPackagesAvailable = $true; AccessPackageCount = 1
                AccessPackages = @([PSCustomObject]@{ DisplayName = 'Standard Access'; Catalog = 'General'; IsHidden = $false; CreatedDateTime = '2026-01-01T00:00:00Z' })
                GroupUnifiedSettingFound = $true; GroupLifetimeInDays = 180; GroupExpirationEnabled = $true
                GroupCreationRestricted = $true; AllowGuestsToAccessGroups = $true; AllowGuestsToBeGroupOwner = $false
            }
            SecureScore = [PSCustomObject]@{
                OverallCurrentScore = 210.5; OverallMaxScore = 300; OverallPercent = 70.2
                Categories = @(
                    [PSCustomObject]@{
                        Name = 'Identity'; Percent = 74.0; ControlCount = 20
                        TopOpportunities = @([PSCustomObject]@{ ControlName = 'MFARegistrationV2'; Description = 'Ensure MFA registration'; Score = 2.0; MaxScore = 10; Gap = 8.0 })
                        AllControls = @()
                    }
                    [PSCustomObject]@{
                        Name = 'Device'; Percent = 55.5; ControlCount = 10
                        TopOpportunities = @([PSCustomObject]@{ ControlName = 'DeviceComplianceV2'; Description = 'Ensure device compliance'; Score = 1.0; MaxScore = 8; Gap = 7.0 })
                        AllControls = @()
                    }
                    [PSCustomObject]@{
                        Name = 'Apps'; Percent = 62.0; ControlCount = 5
                        TopOpportunities = @([PSCustomObject]@{ ControlName = 'AppConsentPolicy'; Description = 'Restrict user consent'; Score = 1.0; MaxScore = 5; Gap = 4.0 })
                        AllControls = @()
                    }
                )
                OverallTopOpportunities = @(
                    [PSCustomObject]@{ Category = 'Identity'; ControlName = 'MFARegistrationV2'; Description = 'Ensure MFA registration'; Score = 2.0; MaxScore = 10; Gap = 8.0 }
                    [PSCustomObject]@{ Category = 'Device'; ControlName = 'DeviceComplianceV2'; Description = 'Ensure device compliance'; Score = 1.0; MaxScore = 8; Gap = 7.0 }
                    [PSCustomObject]@{ Category = 'Apps'; ControlName = 'AppConsentPolicy'; Description = 'Restrict user consent'; Score = 1.0; MaxScore = 5; Gap = 4.0 }
                )
                IdentityPercent = 74.0; IdentityControlCount = 20
                TopOpportunities = @([PSCustomObject]@{ ControlName = 'MFARegistrationV2'; Description = 'Ensure MFA registration'; Score = 2.0; MaxScore = 10; Gap = 8.0 })
                AllIdentityControls = @()
                DevicePercent = 55.5; DeviceControlCount = 10
                DeviceTopOpportunities = @([PSCustomObject]@{ ControlName = 'DeviceComplianceV2'; Description = 'Ensure device compliance'; Score = 1.0; MaxScore = 8; Gap = 7.0 })
                AllDeviceControls = @()
                CreatedDateTime = (Get-Date)
            }
            UserSettings = [PSCustomObject]@{
                UsersCanRegisterApps = $true; UsersCanCreateSecurityGroups = $true; UsersCanCreateM365Groups = $true
                UsersCanCreateTenants = $false; UsersCanReadOtherUsers = $true; AdminsCanUseSspr = $true
                GuestInviteSetting = 'everyone'; EmailVerifiedUsersCanJoin = $false; LegacyMsolPowerShellBlocked = $false
            }
            Drift = $null
        }
    }
}

Describe 'New-HtmlReport' {
    BeforeAll {
        $script:data = New-MockReportData
        $script:html = New-HtmlReport -Data $script:data
    }

    It 'produces non-empty HTML' {
        $script:html | Should -Not -BeNullOrEmpty
    }

    It 'includes the tenant display name' {
        $script:html | Should -Match 'Contoso Ltd'
    }

    It 'includes all navigation anchors' {
        foreach ($anchor in @('dashboard','findings','tenant','domainauth','users','groups','licenses','licenseintelligence','roles','pim','ca','mfa','authmethods','riskyusers','apps','appcreds','exo','exosecurity','mailforwarding','spo','teams','externalcollab','devices','auditgovernance','securescore','usersettings','drift')) {
            $script:html | Should -Match "id=`"$anchor`""
        }
    }

    It 'renders Findings & Remediation with statuses and guidance' {
        $script:html | Should -Match '<h2 id="findings">Findings &amp; Remediation</h2>'
        $script:html | Should -Match '<a href="#findings">Findings</a>'
        $script:html | Should -Match 'Admins without MFA'
        $script:html | Should -Match 'Require phishing-resistant MFA'
        $script:html | Should -Match 'Assign at least two owners to every Microsoft 365 group'
        $script:html | Should -Match 'pill-bad'
    }

    It 'includes the table search toolbar and client-side search/sort script' {
        $script:html | Should -Match 'id="tableSearch"'
        $script:html | Should -Match 'id="clearSearch"'
        $script:html | Should -Match 'id="searchSummary"'
        $script:html | Should -Match '<script>'
        $script:html | Should -Match 'sortable-header'
        $script:html | Should -Match 'aria-sort'
        $script:html | Should -Match "addEventListener\('click', sortByColumn\)"
        $script:html | Should -Match "querySelectorAll\('table'\)"
    }

    It 'uses custom thresholds from Meta.Thresholds in cards, tables and findings' {
        $data = New-MockReportData
        $data.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue ([PSCustomObject]@{
            StaleAccountDays = 30; StaleDeviceDays = 45; LicenseNearLimitPercent = 80
            AppCredentialWarnDays = 45; AppCredentialCriticalDays = 10; SubscriptionExpiryWarnDays = 30
            MfaGoodPercent = 75; MfaWarnPercent = 50; SecureScoreGoodPercent = 80; SecureScoreWarnPercent = 60
        }) -Force
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Stale Accounts \(30d\+\)'
        $html | Should -Match 'App Credentials &le;45d'
        $html | Should -Match 'Expiring within 10 days'
        $html | Should -Match 'No sign-in in 30\+ days'
        $html | Should -Match 'No sign-in in 45\+ days or never'
        $html | Should -Match 'due for lifecycle action within 30 days'
        $html | Should -Match 'target at least 75%'
        $html | Should -Match 'target at least 80%'
    }

    It 'renders every nav link to a matching section id' {
        $nav = [regex]::Matches($script:html, '<a href="#([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        $ids = [regex]::Matches($script:html, '<h2 id="([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        foreach ($anchor in $nav) { $ids | Should -Contain $anchor }
    }

    It 'renders the new coverage sections' {
        foreach ($heading in @(
                'Licensing Intelligence', 'Authentication Methods, Passwordless', 'Identity Protection - Risky Users',
                'Exchange Online Security Baseline', 'Microsoft Teams', 'Cross-Tenant &amp; External Collaboration',
                'Devices &amp; Intune Compliance', 'Audit Logging &amp; Governance')) {
            $script:html | Should -Match ([regex]::Escape($heading))
        }
        $script:html | Should -Match 'Secure Score - All Categories'
    }

    It 'renders a skipped notice for each new section when it is null' {
        $data = New-MockReportData
        $data.LicenseIntelligence = $null
        $data.AuthMethods = $null
        $data.RiskyUsers = $null
        $data.ExchangeSecurity = $null
        $data.Teams = $null
        $data.ExternalCollaboration = $null
        $data.Devices = $null
        $data.AuditGovernance = $null
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Licensing intelligence unavailable'
        $html | Should -Match 'Authentication methods data unavailable'
        $html | Should -Match 'Risky users data unavailable'
        $html | Should -Match 'Exchange Online security baseline unavailable'
        $html | Should -Match 'Teams data unavailable'
        $html | Should -Match 'Cross-tenant / external collaboration data unavailable'
        $html | Should -Match 'Device / Intune data unavailable'
        $html | Should -Match 'Audit logging &amp; governance data unavailable'
    }

    It 'renders risky users and risky sign-ins with risk pills' {
        $data = New-MockReportData
        $data.RiskyUsers.OpenCount = 1; $data.RiskyUsers.AtRisk = 0; $data.RiskyUsers.ConfirmedCompromised = 1; $data.RiskyUsers.HighRisk = 1
        $data.RiskyUsers.Users = @([PSCustomObject]@{
            Id = 'u1'; DisplayName = 'Priya Nair'; UserPrincipalName = 'priya@contoso.com'
            RiskLevel = 'high'; RiskState = 'confirmedCompromised'; RiskDetail = 'AI confirmed sign-in compromise'; LastUpdated = '2026-09-01T00:00:00Z'
        })
        $data.RiskyUsers.RiskySignInsCount = 1
        $data.RiskyUsers.RiskySignIns = @([PSCustomObject]@{
            CreatedDateTime = '2026-09-01T00:00:00Z'; UserPrincipalName = 'priya@contoso.com'; AppDisplayName = 'Exchange Online'
            IpAddress = '203.0.113.24'; Location = 'Lagos, NG'; RiskLevelDuringSignIn = 'high'; RiskState = 'atRisk'; Status = 'Success'
        })
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Priya Nair'
        $html | Should -Match 'Risky sign-ins: 1'
        $html | Should -Match 'confirmedCompromised'
        $html | Should -Match '203\.0\.113\.24'
    }

    It 'renders authentication methods, password protection and SSPR note' {
        $html = $script:html
        $html | Should -Match 'Microsoft Authenticator'
        $html | Should -Match 'All users'
        $html | Should -Match 'Smart lockout threshold'
        $html | Should -Match 'SSPR scope note\.'
        $html | Should -Match '95\.3%'
    }

    It 'renders Exchange security policy tables' {
        $data = New-MockReportData
        $data.ExchangeSecurity.DkimDisabledCount = 1
        $data.ExchangeSecurity.DkimConfigs = @([PSCustomObject]@{ Domain = 'contoso-uk.com'; Enabled = $false; Status = 'CnameMissing' })
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Office365|Default'
        $html | Should -Match 'Safe Links policies'
        $html | Should -Match 'contoso-uk\.com'
        $html | Should -Match 'CnameMissing'
    }

    It 'renders Teams federation, guest, meeting and app permission data' {
        $data = New-MockReportData
        $data.Teams.AllowFederatedUsers = $true
        $data.Teams.FederationBlockedDomains = @('blocked.example')
        $data.Teams.MeetingPolicies[0].AllowAnonymousUsersToJoinMeeting = $true
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'blocked\.example'
        $html | Should -Match 'Allow federated users'
        $html | Should -Match 'Meeting policies'
        $html | Should -Match 'App permission policies'
    }

    It 'explains when MicrosoftTeams PowerShell was not available' {
        $data = New-MockReportData
        $data.Teams.TeamsPowerShellAvailable = $false
        $data.Teams.FederationAvailable = $false
        $data.Teams.GuestAccessAvailable = $false
        $data.Teams.MeetingPoliciesAvailable = $false
        $data.Teams.AppPermissionPoliciesAvailable = $false
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'MicrosoftTeams PowerShell cmdlets were not available'
    }

    It 'renders SharePoint ownerless sites, anonymous sharing and unmanaged-device settings' {
        $data = New-MockReportData
        $data.SharePoint.AnonymousSharingEnabled = $true
        $data.SharePoint.AnonymousSiteCount = 2
        $data.SharePoint.UnmanagedSyncRestricted = $false
        $data.SharePoint.ConditionalAccessPolicy = 'BlockAccess'
        $data.SharePoint.OwnerlessSiteCount = 1
        $data.SharePoint.OwnerlessSites = @([PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/orphan'; Title = 'Orphan Site'; SharingCapability = 'ExternalUserSharingOnly'; StorageUsedGb = 1.5 })
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Orphan Site'
        $html | Should -Match 'sites/orphan'
        $html | Should -Match 'BlockAccess'
        $html | Should -Match 'Unmanaged Sync Client Restricted'
    }

    It 'renders external collaboration, devices, audit/governance and licensing intelligence details' {
        $data = New-MockReportData
        $data.ExternalCollaboration.PartnerCount = 1
        $data.ExternalCollaboration.Partners = @([PSCustomObject]@{ TenantId = '22222222-3333-4444-5555-666666666666'; InboundAccess = 'allowed'; OutboundAccess = 'allowed'; MfaAccepted = $true; CompliantDeviceAccepted = $true; HybridJoinedAccepted = $false })
        $data.Devices.IntuneNonCompliant = 1
        $data.Devices.NonCompliantDeviceCount = 1
        $data.Devices.NonCompliantDevices = @([PSCustomObject]@{ DeviceName = 'LAPTOP-042'; UserPrincipalName = 'tom@contoso.com'; Platform = 'Windows'; ComplianceState = 'noncompliant'; LastSync = '2026-09-01T00:00:00Z'; ManagedBy = 'mdm' })
        $data.AuditGovernance.DiagnosticSettings[0].WorkspaceId = 'law-workspace-1'
        $data.LicenseIntelligence.GroupLicenseErrorCount = 1
        $data.LicenseIntelligence.GroupLicenseErrors = @([PSCustomObject]@{ User = 'John Smith'; UserPrincipalName = 'john@contoso.com'; Sku = 'ENTERPRISESECURITY'; AssignedByGroup = 'Sales Team'; State = 'Failed'; Error = 'MutuallyExclusiveSkuConflict' })
        $html = New-HtmlReport -Data $data
        $html | Should -Match '22222222-3333-4444-5555-666666666666'
        $html | Should -Match 'LAPTOP-042'
        $html | Should -Match 'law-workspace-1'
        $html | Should -Match 'Quarterly admin review'
        $html | Should -Match 'MutuallyExclusiveSkuConflict'
        $html | Should -Match 'Group expiration enabled'
    }

    It 'renders every Secure Score category and overall opportunities' {
        $html = $script:html
        $html | Should -Match 'Secure Score - All Categories'
        $html | Should -Match 'Identity'
        $html | Should -Match 'Device'
        $html | Should -Match 'Apps'
        $html | Should -Match 'AppConsentPolicy'
    }

    It 'renders the four new sections' {
        $script:html | Should -Match 'Domain Email Authentication'
        $script:html | Should -Match 'Privileged Access \(PIM\)'
        $script:html | Should -Match 'Application Credential Expiry'
        $script:html | Should -Match 'Mailbox Forwarding &amp; Inbox Rules'
    }

    It 'renders a skipped notice for each new section when it is null' {
        $data = New-MockReportData
        $data.DomainAuth = $null
        $data.PrivilegedAccess = $null
        $data.AppCredentials = $null
        $data.MailboxForwarding = $null
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Domain authentication data unavailable'
        $html | Should -Match 'Privileged access \(PIM\) data unavailable'
        $html | Should -Match 'Application credential data unavailable'
        $html | Should -Match 'Mailbox forwarding data unavailable'
    }

    It 'flags an expired app credential with a bad pill and renders the detail row' {
        $data = New-MockReportData
        $data.AppCredentials.Expired = 1
        $data.AppCredentials.ActionRequired = 1
        $data.AppCredentials.Detail = @([PSCustomObject]@{
            AppName = 'HR Sync'; AppId = 'app-1'; CredentialType = 'Client secret'; CredentialName = 'sync-secret'
            Expires = '2026-01-01'; DaysRemaining = -10; Bucket = 'Expired'
        })
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'HR Sync'
        $html | Should -Match 'pill-bad'
        $html | Should -Match 'day\(s\) ago'
    }

    It 'renders external mailbox forwarding and suspicious inbox rules' {
        $data = New-MockReportData
        $data.MailboxForwarding.ExternalForwardingCount = 1
        $data.MailboxForwarding.InboxRuleSuspiciousCount = 1
        $data.MailboxForwarding.ExternalForwards = @([PSCustomObject]@{ Mailbox = 'ceo@contoso.com'; ForwardingTarget = 'drop@evil.example'; IsExternal = $true; DeliverToMailboxAndForward = $true; Kind = 'ForwardingSmtpAddress' })
        $data.MailboxForwarding.InboxRuleDetail = @([PSCustomObject]@{ Mailbox = 'ceo@contoso.com'; RuleName = 'hide invoices'; Enabled = $true; ForwardTargets = 'drop@evil.example'; DeleteMessage = $true; MoveToFolder = 'RSS Feeds'; Reason = 'Forwards/redirects to external address; Deletes messages' })
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'drop@evil\.example'
        $html | Should -Match 'hide invoices'
        $html | Should -Match 'Suspicious inbox rules'
    }

    It 'shows a permanent Global Admin as a bad pill in the PIM section' {
        $data = New-MockReportData
        $data.PrivilegedAccess.PermanentCount = 1
        $data.PrivilegedAccess.PermanentGlobalAdmins = 1
        $data.PrivilegedAccess.Detail = @([PSCustomObject]@{ RoleName = 'Global Administrator'; PrincipalName = 'Admin User'; PrincipalType = 'User'; AssignmentType = 'Permanent'; StartDateTime = '2025-01-01T00:00:00Z'; EndDateTime = 'Never (permanent)'; Scope = 'Directory' })
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Never \(permanent\)'
        $html | Should -Match 'pill-bad'
    }

    It 'renders domain auth records with encoded values' {
        $data = New-MockReportData
        $data.DomainAuth.Detail[0].SpfRecord = 'v=spf1 include:<spf>&-all'
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'include:&lt;spf&gt;&amp;-all'
    }

    It 'flags a NearLimit-false license without the bad pill' {
        $script:html | Should -Match 'ENTERPRISEPACK'
    }

    It 'renders the SharePoint site-override table when overrides exist' {
        $script:html | Should -Match 'HR Site'
    }

    It 'renders a skipped notice for a null section instead of throwing' {
        $data = New-MockReportData
        $data.SharePoint = $null
        { New-HtmlReport -Data $data } | Should -Not -Throw
        (New-HtmlReport -Data $data) | Should -Match 'SharePoint section skipped or unavailable'
    }

    It 'HTML-encodes tenant display name to avoid markup injection' {
        $data = New-MockReportData
        $data.TenantInfo.DisplayName = 'Contoso <script>alert(1)</script>'
        $html = New-HtmlReport -Data $data
        $html | Should -Not -Match '<script>alert'
    }

    It 'renders per-object drift changes and still notes when only metrics changed' {
        $data = New-MockReportData
        $data.Drift = [PSCustomObject]@{
            PreviousCapturedAt = '2026-08-01 10:00:00'
            Changes            = @('Global Admins: 3 -> 4')
            ObjectChanges      = @(
                [PSCustomObject]@{ Area = 'Global Administrator member'; ChangeType = 'Added'; Object = 'New Admin' }
                [PSCustomObject]@{ Area = 'Risky user'; ChangeType = 'Removed'; Object = 'Old Risky' }
            )
        }
        $html = New-HtmlReport -Data $data
        $html | Should -Match 'Per-object changes compared against the run captured 2026-08-01 10:00:00'
        $html | Should -Match 'New Admin'
        $html | Should -Match 'Old Risky'
        $html | Should -Match 'Global Administrator member'

        $data2 = New-MockReportData
        $data2.Drift = [PSCustomObject]@{ PreviousCapturedAt = '2026-08-01 10:00:00'; Changes = @(); ObjectChanges = @() }
        $html2 = New-HtmlReport -Data $data2
        $html2 | Should -Match 'No change in tracked metrics or objects since the run captured 2026-08-01 10:00:00'
    }
}

Describe 'New-MarkdownReport' {
    BeforeAll {
        $script:data = New-MockReportData
        $script:md = New-MarkdownReport -Data $script:data
    }

    It 'produces non-empty Markdown' {
        $script:md | Should -Not -BeNullOrEmpty
    }

    It 'includes the executive summary blockquote' {
        $script:md | Should -Match '> \*\*Executive Summary:\*\*'
    }

    It 'includes the full per-user table (unlike the HTML summary-only view)' {
        $script:md | Should -Match 'jane@contoso.com'
    }

    It 'renders the new coverage sections' {
        foreach ($heading in @(
                '## Licensing Intelligence', '## Authentication Methods, Passwordless & Password Protection',
                '## Identity Protection - Risky Users & Sign-ins', '## Exchange Online Security Baseline',
                '## Microsoft Teams', '## Cross-Tenant & External Collaboration', '## Devices & Intune Compliance',
                '## Audit Logging & Governance', '## Secure Score - All Categories')) {
            $script:md | Should -Match ([regex]::Escape($heading))
        }
    }

    It 'renders risky-user, SharePoint owner and Secure Score category detail' {
        $data = New-MockReportData
        $data.RiskyUsers.Users = @([PSCustomObject]@{
            Id = 'u1'; DisplayName = 'Priya Nair'; UserPrincipalName = 'priya@contoso.com'
            RiskLevel = 'high'; RiskState = 'atRisk'; RiskDetail = 'Unfamiliar sign-in properties'; LastUpdated = '2026-09-01T00:00:00Z'
        })
        $data.SharePoint.SiteOverrides[0].Owner = 'alice@contoso.com'
        $md = New-MarkdownReport -Data $data
        $md | Should -Match 'Priya Nair'
        $md | Should -Match 'alice@contoso\.com'
        $md | Should -Match 'AppConsentPolicy'
    }

    It 'renders Findings & Remediation as a Markdown table' {
        $script:md | Should -Match '## Findings & Remediation'
        $script:md | Should -Match '\| Status \| Section \| Check \| Detail \| Remediation \|'
        $script:md | Should -Match 'Admins without MFA'
        $script:md | Should -Match 'Require phishing-resistant MFA'
        $script:md | Should -Match 'Assign at least two owners to every Microsoft 365 group'
    }

    It 'uses custom thresholds in Markdown labels' {
        $data = New-MockReportData
        $data.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue ([PSCustomObject]@{
            StaleAccountDays = 30; StaleDeviceDays = 45; LicenseNearLimitPercent = 80
            AppCredentialWarnDays = 45; AppCredentialCriticalDays = 10; SubscriptionExpiryWarnDays = 30
            MfaGoodPercent = 75; MfaWarnPercent = 50; SecureScoreGoodPercent = 80; SecureScoreWarnPercent = 60
        }) -Force
        $md = New-MarkdownReport -Data $data
        $md | Should -Match 'Stale 30d\+'
        $md | Should -Match 'Expiring within 10 days'
        $md | Should -Match 'Healthy \(>45 days\)'
        $md | Should -Match 'No sign-in in 45\+ days or never'
        $md | Should -Match 'due for lifecycle action within 30 days'
        $md | Should -Match 'target at least 75%'
    }

    It 'renders per-object drift changes when present' {
        $data = New-MockReportData
        $data.Drift = [PSCustomObject]@{
            PreviousCapturedAt = '2026-08-01 10:00:00'
            Changes            = @('Global Admins: 3 -> 4')
            ObjectChanges      = @(
                [PSCustomObject]@{ Area = 'Global Administrator member'; ChangeType = 'Added'; Object = 'New Admin' }
                [PSCustomObject]@{ Area = 'Risky user'; ChangeType = 'Removed'; Object = 'Old Risky' }
            )
        }
        $md = New-MarkdownReport -Data $data
        $md | Should -Match 'Per-object changes compared against the run captured 2026-08-01 10:00:00'
        $md | Should -Match '\| Global Administrator member \| Added \| New Admin \|'
        $md | Should -Match '\| Risky user \| Removed \| Old Risky \|'
    }
}

Describe 'New-NarrativeSummary' {
    It 'reports no concerns when metrics are healthy' {
        $data = New-MockReportData
        $data.AdminRoles.GlobalAdminCount = 3
        $data.Mfa.AdminsWithoutMfa = 0
        $data.ConditionalAccess.Total = 3
        $data.UserSettings.UsersCanRegisterApps = $false
        $data.UserSettings.UsersCanCreateSecurityGroups = $false
        $data.UserSettings.UsersCanCreateTenants = $false
        $data.SecureScore.OverallPercent = 85
        $data.Licenses.Detail[0].NearLimit = $false
        $data.Users.StaleOver90Days = 0

        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match 'No significant configuration concerns'
    }

    It 'flags a low Global Admin count' {
        $data = New-MockReportData
        $data.AdminRoles.GlobalAdminCount = 1
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match 'below the recommended minimum of 2'
    }

    It 'flags admins without MFA' {
        $data = New-MockReportData
        $data.Mfa.AdminsWithoutMfa = 2
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '2 admin account\(s\) without MFA registered'
    }

    It 'does not count the informational user-count line as a concern' {
        $data = New-MockReportData
        $data.AdminRoles.GlobalAdminCount = 3
        $data.Mfa.AdminsWithoutMfa = 0
        $data.ConditionalAccess.Total = 3
        $data.UserSettings.UsersCanRegisterApps = $false
        $data.UserSettings.UsersCanCreateSecurityGroups = $false
        $data.UserSettings.UsersCanCreateTenants = $false
        $data.SecureScore.OverallPercent = 85
        $data.Licenses.Detail[0].NearLimit = $false
        $data.Users.StaleOver90Days = 0

        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Not -Match '\d+ item\(s\) worth a closer look'
    }

    It 'flags expired or soon-expiring app credentials' {
        $data = New-MockReportData
        $data.AppCredentials.Expired = 1
        $data.AppCredentials.Within30 = 2
        $data.AppCredentials.ActionRequired = 3
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '3 app credential\(s\) expired or expiring within 30 days'
    }

    It 'flags external mailbox forwarding and suspicious inbox rules' {
        $data = New-MockReportData
        $data.MailboxForwarding.ExternalForwardingCount = 1
        $data.MailboxForwarding.InboxRuleSuspiciousCount = 2
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '1 mailbox\(es\) forwarding mail to external domains'
        $narrative | Should -Match '2 suspicious inbox rule\(s\)'
    }

    It 'flags permanent Global Admin assignments' {
        $data = New-MockReportData
        $data.PrivilegedAccess.PermanentCount = 1
        $data.PrivilegedAccess.PermanentGlobalAdmins = 1
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '1 permanent Global Admin assignment\(s\)'
    }

    It 'flags domains without DMARC enforcement or with weak SPF' {
        $data = New-MockReportData
        $data.DomainAuth.DmarcMissing = 1
        $data.DomainAuth.DmarcNone = 1
        $data.DomainAuth.SpfPermissive = 1
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '2 domain\(s\) without DMARC enforcement'
        $narrative | Should -Match '1 domain\(s\) with missing or permissive SPF'
    }

    It 'does not flag new sections that are at healthy defaults' {
        $data = New-MockReportData
        $data.AdminRoles.GlobalAdminCount = 3
        $data.Mfa.AdminsWithoutMfa = 0
        $data.ConditionalAccess.Total = 3
        $data.UserSettings.UsersCanRegisterApps = $false
        $data.UserSettings.UsersCanCreateSecurityGroups = $false
        $data.UserSettings.UsersCanCreateTenants = $false
        $data.SecureScore.OverallPercent = 85
        $data.Licenses.Detail[0].NearLimit = $false
        $data.Users.StaleOver90Days = 0
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match 'No significant configuration concerns'
    }

    It 'flags risky users, low MFA registration and disabled banned-password checks' {
        $data = New-MockReportData
        $data.RiskyUsers.AtRisk = 2; $data.RiskyUsers.ConfirmedCompromised = 1
        $data.Mfa.AdminsWithoutMfa = 0
        $data.AuthMethods.MfaRegisteredPercent = 72.5
        $data.AuthMethods.AdminsWithoutMfa = 2
        $data.AuthMethods.BannedPasswordCheckEnabled = $false
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '1 confirmed-compromised user\(s\)'
        $narrative | Should -Match 'only 72\.5% of users are registered for MFA'
        $narrative | Should -Match '2 admin account\(s\) without MFA in the authentication methods registration report'
        $narrative | Should -Match 'custom banned password check is disabled'
    }

    It 'flags Exchange security baseline gaps' {
        $data = New-MockReportData
        $data.ExchangeSecurity.UnifiedAuditLogEnabled = $false
        $data.ExchangeSecurity.AntiPhishEnabledCount = 0
        $data.ExchangeSecurity.SafeLinksEnabledCount = 0
        $data.ExchangeSecurity.SafeAttachmentsEnabledCount = 0
        $data.ExchangeSecurity.DkimDisabledCount = 2
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match 'unified audit log ingestion is disabled'
        $narrative | Should -Match 'no enabled Exchange anti-phish policies'
        $narrative | Should -Match 'no enabled Safe Links policies'
        $narrative | Should -Match 'no enabled Safe Attachments policies'
        $narrative | Should -Match '2 domain\(s\) with DKIM signing disabled'
    }

    It 'flags SharePoint anonymous sharing, ownerless sites and expiration gaps' {
        $data = New-MockReportData
        $data.SharePoint.AnonymousSharingEnabled = $true
        $data.SharePoint.OwnerlessSiteCount = 3
        $data.SharePoint.ExternalUserExpirationRequired = $false
        $data.SharePoint.UnmanagedSyncRestricted = $false
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match 'SharePoint anonymous \("Anyone"\) sharing is enabled'
        $narrative | Should -Match '3 SharePoint site\(s\) have no primary owner'
        $narrative | Should -Match 'SharePoint external user expiration is not required'
        $narrative | Should -Match 'SharePoint unmanaged sync clients are not restricted'
    }

    It 'flags open Teams federation, anonymous meeting join and permissive external collaboration' {
        $data = New-MockReportData
        $data.Teams.AllowFederatedUsers = $true
        $data.Teams.FederationAllowedDomains = @()
        $data.Teams.AnonymousMeetingPolicyCount = 2
        $data.ExternalCollaboration.GuestInviteSetting = 'everyone'
        $data.ExternalCollaboration.GuestUserRoleDisplay = 'Guest has same access as members (most permissive)'
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match 'Teams external access is open to all federated domains'
        $narrative | Should -Match '2 Teams meeting policy\(ies\) allow anonymous users to join'
        $narrative | Should -Match 'guest invitations are open to everyone'
        $narrative | Should -Match 'same directory access as members'
    }

    It 'flags non-compliant/unmanaged devices, audit governance gaps and licensing issues' {
        $data = New-MockReportData
        $data.Devices.IntuneNonCompliant = 2
        $data.Devices.UnmanagedCount = 4
        $data.AuditGovernance.DiagnosticSettingCount = 0
        $data.AuditGovernance.GroupExpirationEnabled = $false
        $data.LicenseIntelligence.GroupLicenseErrorCount = 3
        $data.LicenseIntelligence.ExpiringWithin90Days = 1
        $narrative = New-NarrativeSummary -Data $data
        $narrative | Should -Match '2 non-compliant Intune managed device\(s\)'
        $narrative | Should -Match '4 Entra device\(s\) are not marked as managed'
        $narrative | Should -Match 'no Entra diagnostic settings export sign-in/audit logs'
        $narrative | Should -Match 'Microsoft 365 group expiration is not configured'
        $narrative | Should -Match '3 group-based licensing assignment error\(s\)'
        $narrative | Should -Match '1 subscription\(s\) due for lifecycle action within 90 days'
    }

    It 'does not repeat the unified audit log concern when both Exchange sections report it' {
        $data = New-MockReportData
        $data.ExchangeSecurity.UnifiedAuditLogEnabled = $false
        $data.AuditGovernance.UnifiedAuditLogEnabled = $false
        $narrative = New-NarrativeSummary -Data $data
        ([regex]::Matches($narrative, 'unified audit log ingestion is disabled')).Count | Should -Be 1
    }
}

Describe 'Get-DriftComparison' {
    It 'reports no changes when metrics are identical' {
        $prev = [PSCustomObject]@{ CapturedAt = '2026-08-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 3; SecureScorePercent = 70; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 80 }
        $cur  = [PSCustomObject]@{ CapturedAt = '2026-09-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 3; SecureScorePercent = 70; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 80 }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.Changes.Count | Should -Be 0
    }

    It 'detects a change in Global Admin count' {
        $prev = [PSCustomObject]@{ CapturedAt = '2026-08-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 3; SecureScorePercent = 70; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 80 }
        $cur  = [PSCustomObject]@{ CapturedAt = '2026-09-01'; GlobalAdminCount = 5; ConditionalAccessTotal = 3; SecureScorePercent = 70; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 80 }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.Changes | Should -Contain 'Global Admins: 3 -> 5'
    }

    It 'detects multiple simultaneous changes' {
        $prev = [PSCustomObject]@{ CapturedAt = '2026-08-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 3; SecureScorePercent = 65; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 70 }
        $cur  = [PSCustomObject]@{ CapturedAt = '2026-09-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 4; SecureScorePercent = 72; LicensesNearLimit = 1; UserTotal = 155; MfaPercent = 82 }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.Changes.Count | Should -Be 5
    }

    It 'detects changes in the new coverage metrics' {
        $prev = [PSCustomObject]@{
            CapturedAt = '2026-08-01'; RiskyUsersAtRisk = 0; RiskyUsersConfirmedCompromised = 0
            AuthMethodsMfaRegisteredPercent = 95.0; ExchangeAuditLogEnabled = $true; ExchangeSafeLinksEnabledCount = 1
            TeamsTotal = 5; DevicesTotal = 20; NonCompliantDevices = 0
            AccessReviewCount = 1; ActiveAccessReviews = 1; AccessPackageCount = 1
            GroupLicenseErrorCount = 0; SubscriptionsExpiringSoon = 0
            AnonymousSharingSites = 0; OwnerlessSites = 0
        }
        $cur = [PSCustomObject]@{
            CapturedAt = '2026-09-01'; RiskyUsersAtRisk = 2; RiskyUsersConfirmedCompromised = 1
            AuthMethodsMfaRegisteredPercent = 88.0; ExchangeAuditLogEnabled = $false; ExchangeSafeLinksEnabledCount = 0
            TeamsTotal = 6; DevicesTotal = 25; NonCompliantDevices = 3
            AccessReviewCount = 2; ActiveAccessReviews = 0; AccessPackageCount = 2
            GroupLicenseErrorCount = 4; SubscriptionsExpiringSoon = 1
            AnonymousSharingSites = 2; OwnerlessSites = 3
        }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.Changes | Should -Contain 'Risky users (at risk): 0 -> 2'
        $drift.Changes | Should -Contain 'Risky users (confirmed compromised): 0 -> 1'
        $drift.Changes | Should -Contain 'MFA registered (registration report): 95% -> 88%'
        $drift.Changes | Should -Contain 'Exchange unified audit log enabled: True -> False'
        $drift.Changes | Should -Contain 'Enabled Safe Links policies: 1 -> 0'
        $drift.Changes | Should -Contain 'Teams: 5 -> 6'
        $drift.Changes | Should -Contain 'Devices: 20 -> 25'
        $drift.Changes | Should -Contain 'Non-compliant Intune devices: 0 -> 3'
        $drift.Changes | Should -Contain 'Access review definitions: 1 -> 2'
        $drift.Changes | Should -Contain 'Access reviews in progress: 1 -> 0'
        $drift.Changes | Should -Contain 'Access packages: 1 -> 2'
        $drift.Changes | Should -Contain 'Group license errors: 0 -> 4'
        $drift.Changes | Should -Contain 'Subscriptions expiring within 90 days: 0 -> 1'
        $drift.Changes | Should -Contain 'Anonymous-sharing SharePoint sites: 0 -> 2'
        $drift.Changes | Should -Contain 'Ownerless SharePoint sites: 0 -> 3'
        $drift.Changes.Count | Should -Be 15
    }

    It 'ignores new metrics absent from both snapshots (backwards compatibility)' {
        $prev = [PSCustomObject]@{ CapturedAt = '2026-08-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 3; SecureScorePercent = 70; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 80 }
        $cur  = [PSCustomObject]@{ CapturedAt = '2026-09-01'; GlobalAdminCount = 3; ConditionalAccessTotal = 3; SecureScorePercent = 72; LicensesNearLimit = 0; UserTotal = 150; MfaPercent = 80 }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.Changes | Should -Be @('Secure Score: 70% -> 72%')
        $drift.ObjectChanges.Count | Should -Be 0
    }

    It 'reports per-object additions and removals when both snapshots contain arrays' {
        $prev = [PSCustomObject]@{
            CapturedAt = '2026-08-01'
            GlobalAdminMembers = @('Alice', 'Bob')
            RiskyUserNames = @('Old Risky')
            ConditionalAccessPolicies = @('Require MFA [enabled]')
        }
        $cur = [PSCustomObject]@{
            CapturedAt = '2026-09-01'
            GlobalAdminMembers = @('Bob', 'Carol')
            RiskyUserNames = @()
            ConditionalAccessPolicies = @('Require MFA [enabled]')
        }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.ObjectChanges.Count | Should -Be 3
        $addedGa = $drift.ObjectChanges | Where-Object { $_.Area -eq 'Global Administrator member' -and $_.ChangeType -eq 'Added' }
        $removedGa = $drift.ObjectChanges | Where-Object { $_.Area -eq 'Global Administrator member' -and $_.ChangeType -eq 'Removed' }
        $addedGa.Object | Should -Be 'Carol'
        $removedGa.Object | Should -Be 'Alice'
        ($drift.ObjectChanges | Where-Object { $_.Area -eq 'Risky user' -and $_.ChangeType -eq 'Removed' }).Object | Should -Be 'Old Risky'
        ($drift.ObjectChanges | Where-Object { $_.Area -eq 'Conditional Access policy' }).Count | Should -Be 0
    }

    It 'skips per-object comparison when either snapshot lacks the array or it is null' {
        $prev = [PSCustomObject]@{ CapturedAt = '2026-08-01'; GlobalAdminCount = 3; GlobalAdminMembers = @('Alice') }
        $cur  = [PSCustomObject]@{ CapturedAt = '2026-09-01'; GlobalAdminCount = 4 }
        $drift = Get-DriftComparison -Previous $prev -Current $cur
        $drift.Changes | Should -Contain 'Global Admins: 3 -> 4'
        $drift.ObjectChanges.Count | Should -Be 0

        $prev2 = [PSCustomObject]@{ CapturedAt = '2026-08-01'; RiskyUserNames = @('Alice') }
        $cur2  = [PSCustomObject]@{ CapturedAt = '2026-09-01'; RiskyUserNames = $null }
        $drift2 = Get-DriftComparison -Previous $prev2 -Current $cur2
        $drift2.ObjectChanges.Count | Should -Be 0
    }
}

Describe 'Get-CurrentMetricsSnapshot' {
    It 'handles a fully-populated report without throwing' {
        $data = New-MockReportData
        { Get-CurrentMetricsSnapshot -Data $data } | Should -Not -Throw
    }

    It 'handles null sections gracefully (module/connection was skipped)' {
        $data = New-MockReportData
        $data.AdminRoles = $null
        $data.SecureScore = $null
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        $snapshot.GlobalAdminCount | Should -BeNullOrEmpty
        $snapshot.SecureScorePercent | Should -BeNullOrEmpty
    }

    It 'captures the new coverage metrics' {
        $data = New-MockReportData
        $data.RiskyUsers.AtRisk = 2; $data.RiskyUsers.ConfirmedCompromised = 1
        $data.AuthMethods.MfaRegisteredPercent = 88.5
        $data.ExchangeSecurity.UnifiedAuditLogEnabled = $false
        $data.ExchangeSecurity.SafeLinksEnabledCount = 3
        $data.Teams.TotalTeams = 9
        $data.Devices.DevicesTotal = 44; $data.Devices.IntuneNonCompliant = 5
        $data.AuditGovernance.AccessReviewCount = 4; $data.AuditGovernance.InProgressAccessReviewCount = 2; $data.AuditGovernance.AccessPackageCount = 3
        $data.LicenseIntelligence.GroupLicenseErrorCount = 6; $data.LicenseIntelligence.ExpiringWithin90Days = 1
        $data.SharePoint.AnonymousSiteCount = 2; $data.SharePoint.OwnerlessSiteCount = 7
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        $snapshot.RiskyUsersAtRisk | Should -Be 2
        $snapshot.RiskyUsersConfirmedCompromised | Should -Be 1
        $snapshot.AuthMethodsMfaRegisteredPercent | Should -Be 88.5
        $snapshot.ExchangeAuditLogEnabled | Should -BeFalse
        $snapshot.ExchangeSafeLinksEnabledCount | Should -Be 3
        $snapshot.TeamsTotal | Should -Be 9
        $snapshot.DevicesTotal | Should -Be 44
        $snapshot.NonCompliantDevices | Should -Be 5
        $snapshot.AccessReviewCount | Should -Be 4
        $snapshot.ActiveAccessReviews | Should -Be 2
        $snapshot.AccessPackageCount | Should -Be 3
        $snapshot.GroupLicenseErrorCount | Should -Be 6
        $snapshot.SubscriptionsExpiringSoon | Should -Be 1
        $snapshot.AnonymousSharingSites | Should -Be 2
        $snapshot.OwnerlessSites | Should -Be 7
    }

    It 'reports nulls for new metrics when their sections were skipped' {
        $data = New-MockReportData
        foreach ($key in @('RiskyUsers', 'AuthMethods', 'ExchangeSecurity', 'Teams', 'Devices', 'AuditGovernance', 'LicenseIntelligence', 'SharePoint')) {
            $data.$key = $null
        }
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        foreach ($prop in @(
                'RiskyUsersAtRisk', 'RiskyUsersConfirmedCompromised', 'AuthMethodsMfaRegisteredPercent',
                'ExchangeAuditLogEnabled', 'ExchangeSafeLinksEnabledCount', 'TeamsTotal', 'DevicesTotal',
                'NonCompliantDevices', 'AccessReviewCount', 'ActiveAccessReviews', 'AccessPackageCount',
                'GroupLicenseErrorCount', 'SubscriptionsExpiringSoon', 'AnonymousSharingSites', 'OwnerlessSites')) {
            $snapshot.$prop | Should -BeNullOrEmpty -Because "snapshot metric '$prop' should be null when its section is skipped"
        }
    }

    It 'captures per-object arrays for richer drift detail' {
        $data = New-MockReportData
        $data.RiskyUsers.Users = @([PSCustomObject]@{ DisplayName = 'Priya Nair'; UserPrincipalName = 'priya@contoso.com'; RiskState = 'atRisk' })
        $data.AppCredentials.Detail = @([PSCustomObject]@{ AppName = 'HR Sync'; AppId = 'a1'; CredentialType = 'Client secret'; CredentialName = 'sync-secret'; Expires = '2026-01-01'; DaysRemaining = -10; Bucket = 'Expired' })
        $data.MailboxForwarding.ExternalForwards = @([PSCustomObject]@{ Mailbox = 'ceo@contoso.com'; ForwardingTarget = 'drop@evil.example'; IsExternal = $true })
        $data.Devices.NonCompliantDevices = @([PSCustomObject]@{ DeviceName = 'LAPTOP-042'; UserPrincipalName = 'tom@contoso.com' })
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        $snapshot.GlobalAdminMembers | Should -Contain 'Jane Doe'
        $snapshot.GlobalAdminMembers | Should -Contain 'Admin User'
        $snapshot.AllAdminRoleMembers | Should -Contain 'Global Administrator|Jane Doe'
        $snapshot.ConditionalAccessPolicies | Should -Contain 'Require MFA [enabled]'
        $snapshot.RiskyUserNames | Should -Contain 'Priya Nair'
        $snapshot.AppCredentialKeys | Should -Contain 'HR Sync|Client secret|sync-secret|2026-01-01'
        $snapshot.ExternalForwardingKeys | Should -Contain 'ceo@contoso.com -> drop@evil.example'
        $snapshot.NonCompliantDeviceNames | Should -Contain 'LAPTOP-042'
        @($snapshot.DomainsWithoutDmarcKeys).Count | Should -Be 0
        $snapshot.AnonymousSharingSiteUrls | Should -Contain 'https://contoso.sharepoint.com/sites/hr'
        @($snapshot.OwnerlessSiteKeys).Count | Should -Be 0
    }

    It 'leaves per-object arrays null when their sections were unavailable' {
        $data = New-MockReportData
        foreach ($key in @('AdminRoles', 'ConditionalAccess', 'PrivilegedAccess', 'RiskyUsers', 'AppCredentials', 'MailboxForwarding', 'Devices', 'DomainAuth', 'SharePoint')) {
            $data.$key = $null
        }
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        foreach ($prop in @(
                'GlobalAdminMembers', 'AllAdminRoleMembers', 'ConditionalAccessPolicies', 'PermanentPrivilegedAssignmentKeys',
                'RiskyUserNames', 'AppCredentialKeys', 'ExternalForwardingKeys', 'NonCompliantDeviceNames',
                'DomainsWithoutDmarcKeys', 'AnonymousSharingSiteUrls', 'OwnerlessSiteKeys')) {
            $snapshot.$prop | Should -BeNullOrEmpty -Because "per-object snapshot array '$prop' should be null when its section is skipped"
        }
    }
}

Describe 'Get-ReportCss' {
    It 'loads the real template file when run from the repo layout' {
        $css = Get-ReportCss
        $css | Should -Match '--bg-page'
    }
}

Describe 'Get-RedactionHash' {
    It 'is deterministic for the same input' {
        (Get-RedactionHash -Value 'jane@contoso.com') | Should -Be (Get-RedactionHash -Value 'jane@contoso.com')
    }

    It 'produces different output for different input' {
        (Get-RedactionHash -Value 'jane@contoso.com') | Should -Not -Be (Get-RedactionHash -Value 'john@contoso.com')
    }

    It 'never contains a substring of the original value' {
        $value = 'a7f3c9e1-8b2d-4f6a-9c1e-7d5b3a8f2c94'
        $hash = Get-RedactionHash -Value $value
        $value | Should -Not -Match ([regex]::Escape($hash))
    }

    It 'respects the requested length' {
        (Get-RedactionHash -Value 'test' -Length 4).Length | Should -Be 4
        (Get-RedactionHash -Value 'test' -Length 12).Length | Should -Be 12
    }
}

Describe 'Get-TenantInfoData -Redact' {
    BeforeAll {
        # Mock Get-MgOrganization so the real Get-TenantInfoData function can run without a live connection.
        Mock Get-MgOrganization -ModuleName TenantConfigReport {
            [PSCustomObject]@{
                DisplayName = 'Contoso Ltd'
                Id = 'a7f3c9e1-8b2d-4f6a-9c1e-7d5b3a8f2c94'
                VerifiedDomains = @(
                    [PSCustomObject]@{ Name = 'contoso.com'; IsDefault = $true; IsInitial = $false; Type = 'Managed' }
                    [PSCustomObject]@{ Name = 'contoso.onmicrosoft.com'; IsDefault = $false; IsInitial = $true; Type = 'Managed' }
                )
                City = 'London'; CountryLetterCode = 'GB'
                TechnicalNotificationMails = @('admin@contoso.com', 'itops@contoso.com')
                CreatedDateTime = (Get-Date); OnPremisesSyncEnabled = $false
            }
        }
    }

    It 'passes through real values when -Redact is not set' {
        $result = Get-TenantInfoData
        $result.DisplayName | Should -Be 'Contoso Ltd'
        $result.DefaultDomain | Should -Be 'contoso.com'
        $result.TechNotifyEmails | Should -Match 'admin@contoso.com'
    }

    It 'masks DisplayName, TenantId, and DefaultDomain when -Redact is set' {
        $result = Get-TenantInfoData -Redact
        $result.DisplayName | Should -Not -Match 'Contoso'
        $result.TenantId | Should -Not -Match 'a7f3c9e1'
        $result.DefaultDomain | Should -Not -Match 'contoso'
    }

    It 'masks every verified domain, not just the default one' {
        $result = Get-TenantInfoData -Redact
        foreach ($d in $result.VerifiedDomains) {
            $d.Name | Should -Not -Match 'contoso'
        }
    }

    It 'gives distinct placeholders to distinct real domains (does not collapse them)' {
        $result = Get-TenantInfoData -Redact
        $result.VerifiedDomains[0].Name | Should -Not -Be $result.VerifiedDomains[1].Name
    }

    It 'masks technical notification emails and gives each a distinct placeholder' {
        $result = Get-TenantInfoData -Redact
        $result.TechNotifyEmails | Should -Not -Match 'contoso|admin@|itops@'
        $result.TechNotifyEmails | Should -Match '@redacted\.example'
        $placeholders = $result.TechNotifyEmails -split ', '
        $placeholders.Count | Should -Be 2
        $placeholders[0] | Should -Not -Be $placeholders[1]
    }

    It 'is deterministic - redacting the same tenant twice gives the same placeholders' {
        $first = Get-TenantInfoData -Redact
        $second = Get-TenantInfoData -Redact
        $first.DisplayName | Should -Be $second.DisplayName
        $first.TenantId | Should -Be $second.TenantId
        $first.DefaultDomain | Should -Be $second.DefaultDomain
        $first.TechNotifyEmails | Should -Be $second.TechNotifyEmails
    }

    It 'produces a folder-slug-safe DefaultDomain (no characters that would leak into a shared path unexpectedly)' {
        $result = Get-TenantInfoData -Redact
        $slug = ($result.DefaultDomain -replace '[^a-zA-Z0-9.-]', '') -replace '\.onmicrosoft\.com$', ''
        $slug | Should -Not -Match 'contoso'
        $slug | Should -Not -BeNullOrEmpty
    }
}

Describe 'Format-Number' {
    It 'formats a number with thousands separators' {
        Format-Number -Value 1234567 | Should -Be '1,234,567'
    }

    It 'returns N/A for null' {
        Format-Number -Value $null | Should -Be 'N/A'
    }
}

Describe 'Get-SampleReportData' {
    BeforeAll {
        $script:sample = Get-SampleReportData
    }

    It 'populates every report section and marks the data as sample' {
        foreach ($key in @(
                'Meta', 'TenantInfo', 'DomainAuth', 'Users', 'Groups', 'Licenses', 'LicenseIntelligence', 'AdminRoles',
                'PrivilegedAccess', 'ConditionalAccess', 'Mfa', 'AuthMethods', 'RiskyUsers', 'Applications', 'AppCredentials',
                'ExchangeOnline', 'ExchangeSecurity', 'MailboxForwarding', 'SharePoint', 'Teams', 'ExternalCollaboration',
                'Devices', 'AuditGovernance', 'SecureScore', 'UserSettings')) {
            $script:sample.$key | Should -Not -BeNullOrEmpty -Because "sample section '$key' should be populated"
        }
        $script:sample.Meta.IsSample | Should -BeTrue
        $script:sample.Drift | Should -BeNullOrEmpty
    }

    It 'renders HTML with a sample banner, planted findings and disabled drift notice' {
        $html = New-HtmlReport -Data $script:sample
        $html | Should -Match 'SAMPLE REPORT'
        $html | Should -Match 'Sample report - drift comparison is disabled'
        $html | Should -Match 'contoso-uk\.com'
        $html | Should -Match 'Payroll Connector'
        $html | Should -Match 'Exfil invoices'
        $html | Should -Match 'Never \(permanent\)'
        $html | Should -Match 'Priya Nair'
        $html | Should -Match 'MutuallyExclusiveSkuConflict'
        $html | Should -Match 'Legacy Project'
        $html | Should -Match 'LAPTOP-042'
        $html | Should -Match 'Quarterly Global Admin review'
        $html | Should -Match 'AppConsentPolicy'
    }

    It 'renders Markdown with a sample note and disabled drift notice' {
        $md = New-MarkdownReport -Data $script:sample
        $md | Should -Match 'Sample report:'
        $md | Should -Match 'drift comparison is disabled'
        $md | Should -Match '## Domain Email Authentication'
        $md | Should -Match '## Privileged Access \(PIM\)'
        $md | Should -Match '## Application Credential Expiry'
        $md | Should -Match '## Mailbox Forwarding & Inbox Rules'
        $md | Should -Match '## Licensing Intelligence'
        $md | Should -Match '## Microsoft Teams'
        $md | Should -Match '## Devices & Intune Compliance'
    }

    It 'flags the deliberately planted sample issues in the narrative summary' {
        $narrative = New-NarrativeSummary -Data $script:sample
        $narrative | Should -Match 'permanent Global Admin assignment'
        $narrative | Should -Match 'app credential\(s\) expired or expiring within 30 days'
        $narrative | Should -Match 'forwarding mail to external domains'
        $narrative | Should -Match 'without DMARC enforcement'
        $narrative | Should -Match 'confirmed-compromised user'
        $narrative | Should -Match 'registered for MFA'
        $narrative | Should -Match 'DKIM signing disabled'
        $narrative | Should -Match 'anonymous sharing'
        $narrative | Should -Match 'no primary owner'
        $narrative | Should -Match 'Teams external access is open to all federated domains'
        $narrative | Should -Match 'guest invitations are open to everyone'
        $narrative | Should -Match 'non-compliant Intune managed device'
        $narrative | Should -Match 'group-based licensing assignment error'
        $narrative | Should -Match 'subscription\(s\) due for lifecycle action within 90 days'
    }
}

Describe 'Invoke-TenantConfigReport -Sample' {
    BeforeAll {
        Mock Connect-TenantGraph -ModuleName TenantConfigReport -MockWith { throw 'Connection should not be attempted in -Sample mode' }
        Mock Connect-TenantExchange -ModuleName TenantConfigReport -MockWith { throw 'Connection should not be attempted in -Sample mode' }
        Mock Connect-TenantSharePoint -ModuleName TenantConfigReport -MockWith { throw 'Connection should not be attempted in -Sample mode' }
    }

    It 'writes HTML and Markdown sample reports without connecting or writing drift history' {
        $out = Join-Path $TestDrive 'sample-run'
        $result = Invoke-TenantConfigReport -Sample -SkipPdf -OutputPath $out

        $result.IsSample | Should -BeTrue
        $result.WarningCount | Should -Be 0
        $result.Report.Meta.IsSample | Should -BeTrue
        Test-Path -Path $result.HtmlPath | Should -BeTrue
        Test-Path -Path $result.MarkdownPath | Should -BeTrue
        $result.PdfPath | Should -BeNullOrEmpty
        (Get-Content -Path $result.HtmlPath -Raw) | Should -Match 'SAMPLE REPORT'
        (Get-Content -Path $result.MarkdownPath -Raw) | Should -Match 'Sample report:'
        Test-Path -Path (Join-Path $out '.trc-history') | Should -BeFalse
        $result.CsvPath | Should -BeNullOrEmpty
        $result.JsonPath | Should -BeNullOrEmpty
    }

    It 'writes CSV and JSON exports when requested and records effective thresholds' {
        $out = Join-Path $TestDrive 'sample-exports'
        $result = Invoke-TenantConfigReport -Sample -SkipPdf -OutputPath $out -ExportCsv -ExportJson -MfaGoodPercent 95 -StaleAccountDays 30

        $result.Report.Meta.Thresholds.MfaGoodPercent | Should -Be 95
        $result.Report.Meta.Thresholds.StaleAccountDays | Should -Be 30
        $result.Report.Findings.Count | Should -BeGreaterThan 0

        $result.CsvPath | Should -Not -BeNullOrEmpty
        $result.JsonPath | Should -Not -BeNullOrEmpty
        Test-Path -Path $result.CsvPath | Should -BeTrue
        Test-Path -Path $result.JsonPath | Should -BeTrue

        $csv = Get-Content -Path $result.CsvPath -Raw
        $csv | Should -Match '"Status","Section","Check","Detail","Remediation"'
        $csv | Should -Match 'Critical'
        $csv | Should -Match 'Remediation'
        $csv | Should -Match 'conditional access|Conditional Access'

        $json = Get-Content -Path $result.JsonPath -Raw | ConvertFrom-Json
        $json.Findings.Count | Should -BeGreaterThan 0
        $json.Findings[0].PSObject.Properties.Name | Should -Contain 'Remediation'
        $json.Meta.Thresholds.MfaGoodPercent | Should -Be 95
        $json.Meta.Thresholds.StaleAccountDays | Should -Be 30
        $json.TenantInfo.DisplayName | Should -Match 'Contoso'

        $html = Get-Content -Path $result.HtmlPath -Raw
        $html | Should -Match 'Stale Accounts \(30d\+\)'
        $html | Should -Match 'id="findings"'
    }

    It 'rejects inconsistent threshold pairs before generating a report' {
        { Invoke-TenantConfigReport -Sample -SkipPdf -AppCredentialWarnDays 30 -AppCredentialCriticalDays 30 } | Should -Throw
        { Invoke-TenantConfigReport -Sample -SkipPdf -MfaGoodPercent 50 -MfaWarnPercent 60 } | Should -Throw
        { Invoke-TenantConfigReport -Sample -SkipPdf -SecureScoreGoodPercent 40 -SecureScoreWarnPercent 40 } | Should -Throw
    }
}

Describe 'Get-SpfStatus' {
    It 'returns Missing when there is no v=spf1 record' {
        Get-SpfStatus -Records @('google-site-verification=abc') | Should -Be 'Missing'
    }

    It 'returns Multiple when more than one v=spf1 record exists' {
        Get-SpfStatus -Records @('v=spf1 include:a -all', 'v=spf1 include:b ~all') | Should -Be 'Multiple'
    }

    It 'returns HardFail for a single record ending in -all' {
        Get-SpfStatus -Records @('v=spf1 include:spf.protection.outlook.com -all') | Should -Be 'HardFail'
    }

    It 'returns SoftFail for ~all' {
        Get-SpfStatus -Records @('v=spf1 include:spf.protection.outlook.com ~all') | Should -Be 'SoftFail'
    }

    It 'returns Neutral for ?all' {
        Get-SpfStatus -Records @('v=spf1 ?all') | Should -Be 'Neutral'
    }

    It 'returns NoAll when no all mechanism is present' {
        Get-SpfStatus -Records @('v=spf1 include:spf.protection.outlook.com') | Should -Be 'NoAll'
    }
}

Describe 'Get-DmarcPolicy' {
    It 'returns Missing when there is no DMARC record' {
        Get-DmarcPolicy -Records @() | Should -Be 'Missing'
    }

    It 'returns None for p=none' {
        Get-DmarcPolicy -Records @('v=DMARC1; p=none; rua=mailto:dmarc@contoso.com') | Should -Be 'None'
    }

    It 'returns Quarantine for p=quarantine' {
        Get-DmarcPolicy -Records @('v=DMARC1; p=quarantine; pct=100') | Should -Be 'Quarantine'
    }

    It 'returns Reject for p=reject regardless of tag order' {
        Get-DmarcPolicy -Records @('v=DMARC1; rua=mailto:dmarc@contoso.com; p=reject; sp=none') | Should -Be 'Reject'
    }
}

Describe 'Test-ExternalAddress' {
    It 'returns false for an address in an accepted domain' {
        Test-ExternalAddress -Address 'smtp:staff@contoso.com' -AcceptedDomains @('contoso.com') | Should -BeFalse
    }

    It 'returns true for an address outside the accepted domains' {
        Test-ExternalAddress -Address 'smtp:drop@evil.example' -AcceptedDomains @('contoso.com') | Should -BeTrue
    }

    It 'is case-insensitive on the domain' {
        Test-ExternalAddress -Address 'Staff@CONTOSO.COM' -AcceptedDomains @('contoso.com') | Should -BeFalse
    }

    It 'returns false for values without an @ (unresolved entries)' {
        Test-ExternalAddress -Address 'NotAnAddress' -AcceptedDomains @('contoso.com') | Should -BeFalse
    }
}

Describe 'Get-AppCredentialsData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-MgApplication -ModuleName TenantConfigReport -MockWith {
            $now = Get-Date
            [PSCustomObject]@{
                Id = 'app-object-1'; AppId = '11111111-1111-1111-1111-111111111111'; DisplayName = 'Line of Business'
                PasswordCredentials = @(
                    [PSCustomObject]@{ DisplayName = 'expired'; KeyId = 'c1'; StartDateTime = $now.AddDays(-400); EndDateTime = $now.AddDays(-5) }
                    [PSCustomObject]@{ DisplayName = 'soon'; KeyId = 'c2'; StartDateTime = $now.AddDays(-1); EndDateTime = $now.AddDays(10) }
                    [PSCustomObject]@{ DisplayName = 'sixty'; KeyId = 'c3'; StartDateTime = $now.AddDays(-1); EndDateTime = $now.AddDays(45) }
                    [PSCustomObject]@{ DisplayName = 'ninety'; KeyId = 'c4'; StartDateTime = $now.AddDays(-1); EndDateTime = $now.AddDays(80) }
                    [PSCustomObject]@{ DisplayName = 'healthy'; KeyId = 'c5'; StartDateTime = $now.AddDays(-1); EndDateTime = $now.AddDays(120) }
                    [PSCustomObject]@{ DisplayName = 'noexpiry'; KeyId = 'c6'; StartDateTime = $now.AddDays(-1); EndDateTime = $null }
                )
                KeyCredentials = @(
                    [PSCustomObject]@{ DisplayName = 'cert-soon'; KeyId = 'k1'; StartDateTime = $now.AddDays(-1); EndDateTime = $now.AddDays(20) }
                )
            }
        }
    }

    It 'sorts credentials into the 0-30/31-60/61-90/expired/no-expiry buckets' {
        $result = Get-AppCredentialsData
        $result.TotalApps | Should -Be 1
        $result.TotalCredentials | Should -Be 7
        $result.Expired | Should -Be 1
        $result.Within30 | Should -Be 2
        $result.Within60 | Should -Be 1
        $result.Within90 | Should -Be 1
        $result.NoExpiry | Should -Be 1
        $result.Healthy | Should -Be 1
        $result.ActionRequired | Should -Be 6
        $result.Detail | Should -HaveCount 6
    }

    It 'puts the most urgent credential first and keeps the certificate type' {
        $result = Get-AppCredentialsData
        $result.Detail[0].CredentialName | Should -Be 'expired'
        $result.Detail[0].Bucket | Should -Be 'Expired'
        ($result.Detail | Where-Object { $_.CredentialName -eq 'cert-soon' }).CredentialType | Should -Be 'Certificate'
        ($result.Detail | Where-Object { $_.CredentialName -eq 'noexpiry' }).Expires | Should -Be 'No expiry date'
    }

    It 'applies custom -WarnDays and -CriticalDays to the bucket boundaries' {
        $result = Get-AppCredentialsData -WarnDays 50 -CriticalDays 10
        $result.WarnDays | Should -Be 50
        $result.CriticalDays | Should -Be 10
        $result.MidDays | Should -Be 30
        $result.Expired | Should -Be 1
        $result.Within30 | Should -Be 1
        $result.Within60 | Should -Be 1
        $result.Within90 | Should -Be 1
        $result.NoExpiry | Should -Be 1
        $result.Healthy | Should -Be 2
        $result.ActionRequired | Should -Be 5
    }

    It 'returns null when Graph fails instead of throwing' {
        Mock Get-MgApplication -ModuleName TenantConfigReport -MockWith { throw 'Graph unavailable' }
        $result = Get-AppCredentialsData
        $result | Should -BeNullOrEmpty
    }
}

Describe 'Get-PrincipalDisplayName' {
    It 'resolves a display name from the lookup when not redacting' {
        $lookup = @{ 'p1' = 'Alice Admin' }
        Get-PrincipalDisplayName -PrincipalId 'p1' -MemberType 'User' -UserLookup $lookup | Should -Be 'Alice Admin'
    }

    It 'falls back to member type plus ID when the principal is not in the lookup' {
        Get-PrincipalDisplayName -PrincipalId 'p9' -MemberType 'ServicePrincipal' -UserLookup @{} | Should -Be 'ServicePrincipal p9'
    }

    It 'hashes the principal ID under -Redact' {
        $name = Get-PrincipalDisplayName -PrincipalId 'a7f3c9e1-8b2d-4f6a-9c1e-7d5b3a8f2c94' -MemberType 'User' -UserLookup @{ 'a7f3c9e1-8b2d-4f6a-9c1e-7d5b3a8f2c94' = 'Alice Admin' } -Redact
        $name | Should -Not -Match 'Alice|a7f3c9e1'
        $name | Should -Match '^User-[0-9a-f]{6}$'
    }
}

Describe 'Get-GraphPagedCollection' {
    It 'follows @odata.nextLink until every page is collected' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -eq 'v1.0/demo') {
                [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 1 }); '@odata.nextLink' = 'v1.0/demo?page=2' }
            }
            else {
                [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 2 }) }
            }
        }
        $items = Get-GraphPagedCollection -Uri 'v1.0/demo'
        $items | Should -HaveCount 2
        $items.id | Should -Be @(1, 2)
    }
}

Describe 'Get-PrivilegedAccessData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-MgDirectoryRole -ModuleName TenantConfigReport -MockWith { @() }
        Mock Get-MgUser -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{ Id = 'p1'; DisplayName = 'Alice Admin'; UserPrincipalName = 'alice@contoso.com' }
                [PSCustomObject]@{ Id = 'p2'; DisplayName = 'Bob Operator'; UserPrincipalName = 'bob@contoso.com' }
                [PSCustomObject]@{ Id = 'p3'; DisplayName = 'Cara Eligible'; UserPrincipalName = 'cara@contoso.com' }
            )
        }
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            switch -Wildcard ($Uri) {
                '*/roleAssignmentScheduleInstances*' {
                    [PSCustomObject]@{
                        value = @(
                            [PSCustomObject]@{
                                roleDefinitionId = 'ga'; principalId = 'p1'; memberType = 'User'; assignmentType = 'Assigned'
                                startDateTime = '2025-01-01T00:00:00Z'; directoryScopeId = '/'
                                scheduleInfo = [PSCustomObject]@{ expiration = [PSCustomObject]@{ type = 'noExpiration'; endDateTime = $null } }
                            }
                            [PSCustomObject]@{
                                roleDefinitionId = 'ua'; principalId = 'p1'; memberType = 'User'; assignmentType = 'Assigned'
                                startDateTime = '2026-01-01T00:00:00Z'; endDateTime = '2027-01-01T00:00:00Z'
                                directoryScopeId = '/'; scheduleInfo = $null
                            }
                            [PSCustomObject]@{
                                roleDefinitionId = 'ga'; principalId = 'p2'; memberType = 'User'; assignmentType = 'Activated'
                                startDateTime = '2026-09-01T09:00:00Z'; endDateTime = '2026-09-01T17:00:00Z'
                                directoryScopeId = '/'; scheduleInfo = $null
                            }
                        )
                    }
                }
                '*/roleEligibilityScheduleInstances*' {
                    [PSCustomObject]@{
                        value = @(
                            [PSCustomObject]@{
                                roleDefinitionId = 'ga'; principalId = 'p3'; memberType = 'User'; directoryScopeId = '/'
                                scheduleInfo = [PSCustomObject]@{ expiration = [PSCustomObject]@{ type = 'afterDateTime'; endDateTime = '2026-12-31T00:00:00Z' } }
                            }
                            # Already activated above - should not be double-counted as eligible.
                            [PSCustomObject]@{ roleDefinitionId = 'ga'; principalId = 'p2'; memberType = 'User'; directoryScopeId = '/'; scheduleInfo = $null }
                        )
                    }
                }
                '*/roleDefinitions*' {
                    [PSCustomObject]@{
                        value = @(
                            [PSCustomObject]@{ id = 'ga'; displayName = 'Global Administrator' }
                            [PSCustomObject]@{ id = 'ua'; displayName = 'User Administrator' }
                        )
                    }
                }
                default { throw "Unexpected Graph URI: $Uri" }
            }
        }
    }

    It 'separates permanent, time-bound, activated, and eligible assignments' {
        $result = Get-PrivilegedAccessData
        $result.TotalActive | Should -Be 3
        $result.PermanentCount | Should -Be 1
        $result.TimeBoundCount | Should -Be 1
        $result.ActivatedCount | Should -Be 1
        $result.EligibleCount | Should -Be 1
        $result.PermanentGlobalAdmins | Should -Be 1
        $result.Detail | Should -HaveCount 4
    }

    It 'resolves role names and principal names' {
        $result = Get-PrivilegedAccessData
        $permanent = $result.Detail | Where-Object { $_.AssignmentType -eq 'Permanent' }
        $permanent.RoleName | Should -Be 'Global Administrator'
        $permanent.PrincipalName | Should -Be 'Alice Admin'
        $permanent.EndDateTime | Should -Be 'Never (permanent)'
        ($result.Detail | Where-Object { $_.AssignmentType -eq 'Eligible' }).PrincipalName | Should -Be 'Cara Eligible'
        ($result.Detail | Where-Object { $_.AssignmentType -eq 'TimeBound' }).RoleName | Should -Be 'User Administrator'
    }

    It 'hashes principal names when -Redact is set' {
        $result = Get-PrivilegedAccessData -Redact
        ($result.Detail.PrincipalName -join ' ') | Should -Not -Match 'Alice|Bob|Cara'
        foreach ($row in $result.Detail) {
            $row.PrincipalName | Should -Match '^User-[0-9a-f]{6}$'
        }
    }

    It 'warns and still reports active assignments when eligible assignments cannot be read' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            switch -Wildcard ($Uri) {
                '*/roleAssignmentScheduleInstances*' {
                    [PSCustomObject]@{
                        value = @(
                            [PSCustomObject]@{
                                roleDefinitionId = 'ga'; principalId = 'p1'; memberType = 'User'; assignmentType = 'Assigned'
                                startDateTime = '2025-01-01T00:00:00Z'; directoryScopeId = '/'
                                scheduleInfo = [PSCustomObject]@{ expiration = [PSCustomObject]@{ type = 'noExpiration'; endDateTime = $null } }
                            }
                        )
                    }
                }
                '*/roleEligibilityScheduleInstances*' { throw 'P2 required' }
                '*/roleDefinitions*' { [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'ga'; displayName = 'Global Administrator' }) } }
                default { throw "Unexpected Graph URI: $Uri" }
            }
        }
        $result = Get-PrivilegedAccessData
        $result | Should -Not -BeNullOrEmpty
        $result.EligibleDataAvailable | Should -BeFalse
        $result.EligibleCount | Should -Be 0
        $result.PermanentCount | Should -Be 1
    }
}

Describe 'Get-DomainAuthData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Resolve-DnsName -ModuleName TenantConfigReport -MockWith {
            param($Name, $Type)
            if ($Type -eq 'TXT') {
                switch ($Name) {
                    'contoso.com' {
                        return @(
                            [PSCustomObject]@{ Strings = @('v=spf1 include:spf.protection.outlook.com -all') }
                            [PSCustomObject]@{ Strings = @('google-site-verification=abc') }
                        )
                    }
                    '_dmarc.contoso.com' { return @([PSCustomObject]@{ Strings = @('v=DMARC1; p=reject; rua=mailto:dmarc@contoso.com') }) }
                    default { throw 'DNS name does not exist' }
                }
            }
            if ($Type -eq 'CNAME') {
                if ($Name -like 'selector*._domainkey.contoso.com') { return [PSCustomObject]@{ NameHost = 'selector.onmicrosoft.com' } }
                throw 'DNS name does not exist'
            }
        }
    }

    It 'classifies SPF, DMARC and DKIM for each customer domain and skips onmicrosoft.com' {
        $result = Get-DomainAuthData -Domains @('contoso.com', 'missing.example', 'contoso.onmicrosoft.com')
        $result.DomainsChecked | Should -Be 2
        $result.SpfStrict | Should -Be 1
        $result.SpfMissing | Should -Be 1
        $result.DmarcEnforced | Should -Be 1
        $result.DmarcMissing | Should -Be 1
        $result.DkimMissing | Should -Be 1
        $result.DomainsWithIssues | Should -Be 1

        $good = $result.Detail | Where-Object { $_.Domain -eq 'contoso.com' }
        $good.SpfStatus | Should -Be 'HardFail'
        $good.DmarcPolicy | Should -Be 'Reject'
        $good.DkimSelector1 | Should -BeTrue
        $good.Healthy | Should -BeTrue

        $bad = $result.Detail | Where-Object { $_.Domain -eq 'missing.example' }
        $bad.SpfStatus | Should -Be 'Missing'
        $bad.DmarcPolicy | Should -Be 'Missing'
        $bad.Healthy | Should -BeFalse
    }

    It 'hashes domain names when -Redact is set' {
        $result = Get-DomainAuthData -Domains @('contoso.com') -Redact
        $result.Detail[0].Domain | Should -Not -Match 'contoso'
        $result.Detail[0].Domain | Should -Match '^domain-[0-9a-f]{6}\.example$'
    }
}

Describe 'Get-MailboxForwardingData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-EXOMailbox -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{
                    DisplayName = 'CEO'; PrimarySmtpAddress = 'ceo@contoso.com'; UserPrincipalName = 'ceo@contoso.com'
                    ForwardingSmtpAddress = 'smtp:drop@evil.example'; ForwardingAddress = $null
                    DeliverToMailboxAndForward = $true; RecipientTypeDetails = 'UserMailbox'
                }
                [PSCustomObject]@{
                    DisplayName = 'Staff'; PrimarySmtpAddress = 'staff@contoso.com'; UserPrincipalName = 'staff@contoso.com'
                    ForwardingSmtpAddress = $null; ForwardingAddress = 'shared@contoso.com'
                    DeliverToMailboxAndForward = $false; RecipientTypeDetails = 'UserMailbox'
                }
                [PSCustomObject]@{
                    DisplayName = 'Finance'; PrimarySmtpAddress = 'finance@contoso.com'; UserPrincipalName = 'finance@contoso.com'
                    ForwardingSmtpAddress = $null; ForwardingAddress = $null
                    DeliverToMailboxAndForward = $false; RecipientTypeDetails = 'UserMailbox'
                }
            )
        }
        Mock Get-AcceptedDomain -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ DomainName = 'contoso.com' })
        }
        Mock Get-InboxRule -ModuleName TenantConfigReport -MockWith { @() }
    }

    It 'flags external mailbox forwarding and separates internal forwarding' {
        $result = Get-MailboxForwardingData
        $result.MailboxCount | Should -Be 3
        $result.ExternalForwardingCount | Should -Be 1
        $result.InternalForwardingCount | Should -Be 1
        $result.ExternalForwards[0].Mailbox | Should -Be 'ceo@contoso.com'
        $result.ExternalForwards[0].ForwardingTarget | Should -Be 'drop@evil.example'
        $result.ExternalForwards[0].IsExternal | Should -BeTrue
        $result.InternalForwards[0].ForwardingTarget | Should -Be 'shared@contoso.com'
        $result.InboxRuleSuspiciousCount | Should -Be 0
    }

    It 'flags inbox rules that forward externally, delete, or move to hidden folders' {
        Mock Get-InboxRule -ModuleName TenantConfigReport -MockWith {
            param($Mailbox)
            if ($Mailbox -eq 'ceo@contoso.com') {
                @(
                    [PSCustomObject]@{ Name = 'Exfil invoices'; Enabled = $true; ForwardTo = @('drop@evil.example'); ForwardAsAttachmentTo = @(); RedirectTo = @(); MoveToFolder = 'RSS Feeds'; DeleteMessage = $true }
                    [PSCustomObject]@{ Name = 'Hide only'; Enabled = $true; ForwardTo = @(); ForwardAsAttachmentTo = @(); RedirectTo = @(); MoveToFolder = 'Deleted Items'; DeleteMessage = $false }
                    [PSCustomObject]@{ Name = 'Benign internal'; Enabled = $true; ForwardTo = @('assistant@contoso.com'); ForwardAsAttachmentTo = @(); RedirectTo = @(); MoveToFolder = $null; DeleteMessage = $false }
                )
            }
        }
        $result = Get-MailboxForwardingData
        $result.InboxRuleSuspiciousCount | Should -Be 2
        $exfil = $result.InboxRuleDetail | Where-Object { $_.RuleName -eq 'Exfil invoices' }
        $exfil.Reason | Should -Match 'Forwards/redirects to external address'
        $exfil.Reason | Should -Match 'Deletes messages'
        $exfil.Reason | Should -Match 'Moves to hidden folder'
        ($result.InboxRuleDetail | Where-Object { $_.RuleName -eq 'Benign internal' }) | Should -BeNullOrEmpty
    }

    It 'caps the inbox rule scan and records truncation' {
        $result = Get-MailboxForwardingData -MaxInboxRuleScan 1
        $result.InboxRuleMailboxesScanned | Should -Be 1
        $result.InboxRuleScanTruncated | Should -BeTrue
    }

    It 'hashes mailboxes and forwarding targets under -Redact' {
        $result = Get-MailboxForwardingData -Redact
        ($result.ExternalForwards | ConvertTo-Json -Compress) | Should -Not -Match 'ceo@contoso|drop@evil'
        $result.ExternalForwards[0].Mailbox | Should -Match '^addr-[0-9a-f]{6}@redacted\.example$'
        $result.InternalForwards[0].ForwardingTarget | Should -Match '^addr-[0-9a-f]{6}@redacted\.example$'
    }
}

Describe 'Get-CurrentMetricsSnapshot - new metrics' {
    It 'captures the four gap metrics' {
        $data = New-MockReportData
        $data.AppCredentials.ActionRequired = 6
        $data.MailboxForwarding.ExternalForwardingCount = 2
        $data.PrivilegedAccess.PermanentCount = 3
        $data.DomainAuth.DmarcMissing = 1
        $data.DomainAuth.DmarcNone = 2
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        $snapshot.AppCredsActionRequired | Should -Be 6
        $snapshot.ExternalMailForwarding | Should -Be 2
        $snapshot.PermanentPrivilegedAssignments | Should -Be 3
        $snapshot.DomainsWithoutDmarcEnforcement | Should -Be 3
    }

    It 'reports nulls when the new sections were skipped' {
        $data = New-MockReportData
        $data.AppCredentials = $null
        $data.MailboxForwarding = $null
        $data.PrivilegedAccess = $null
        $data.DomainAuth = $null
        $snapshot = Get-CurrentMetricsSnapshot -Data $data
        $snapshot.AppCredsActionRequired | Should -BeNullOrEmpty
        $snapshot.ExternalMailForwarding | Should -BeNullOrEmpty
        $snapshot.PermanentPrivilegedAssignments | Should -BeNullOrEmpty
        $snapshot.DomainsWithoutDmarcEnforcement | Should -BeNullOrEmpty
    }
}

Describe 'Report data helpers' {
    It 'Get-ObjectProperty reads a case-insensitive property and falls back when missing or null' {
        $obj = [PSCustomObject]@{ Enabled = $true; MissingValue = $null }
        Get-ObjectProperty -InputObject $obj -Name 'enabled' -Default 'x' | Should -BeTrue
        Get-ObjectProperty -InputObject $obj -Name 'MissingValue' -Default 'x' | Should -Be 'x'
        Get-ObjectProperty -InputObject $obj -Name 'NoSuchThing' -Default 'x' | Should -Be 'x'
        Get-ObjectProperty -InputObject $null -Name 'Anything' -Default 'x' | Should -Be 'x'
    }

    It 'Get-FirstObjectProperty returns the first non-null candidate' {
        $obj = [PSCustomObject]@{ First = $null; Second = 'hit'; Third = 'later' }
        Get-FirstObjectProperty -InputObject $obj -Names @('First', 'Second', 'Third') -Default 'none' | Should -Be 'hit'
        Get-FirstObjectProperty -InputObject $obj -Names @('Missing') -Default 'none' | Should -Be 'none'
    }

    It 'ConvertTo-ReportBoolean normalises common true/false representations and preserves unknown as null' {
        ConvertTo-ReportBoolean -Value $true | Should -BeTrue
        ConvertTo-ReportBoolean -Value 'True' | Should -BeTrue
        ConvertTo-ReportBoolean -Value '1' | Should -BeTrue
        ConvertTo-ReportBoolean -Value 'false' | Should -BeFalse
        ConvertTo-ReportBoolean -Value '0' | Should -BeFalse
        ConvertTo-ReportBoolean -Value 'Enabled' | Should -BeTrue
        ConvertTo-ReportBoolean -Value 'Disabled' | Should -BeFalse
        ConvertTo-ReportBoolean -Value 'maybe' | Should -BeNullOrEmpty
        ConvertTo-ReportBoolean -Value $null | Should -BeNullOrEmpty
    }

    It 'Get-AuthMethodDisplayName maps known ids and passes through unknown labels' {
        Get-AuthMethodDisplayName -Method 'microsoftAuthenticator' | Should -Be 'Microsoft Authenticator'
        Get-AuthMethodDisplayName -Method 'fido2' | Should -Be 'FIDO2 security key'
        Get-AuthMethodDisplayName -Method 'SomeFutureMethod' | Should -Be 'SomeFutureMethod'
        Get-AuthMethodDisplayName -Method '' | Should -Be 'Unknown'
    }
}

Describe 'Get-RiskyUsersData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*identityProtection/riskyUsers*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{
                            id = 'u1'; userDisplayName = 'Priya Nair'; userPrincipalName = 'priya@contoso.com'
                            riskLevel = 'high'; riskState = 'atRisk'; riskDetail = 'Unfamiliar sign-in properties'; riskLastUpdatedDateTime = '2026-09-01T10:00:00Z'
                        }
                        [PSCustomObject]@{
                            id = 'u2'; userDisplayName = 'Tom Becker'; userPrincipalName = 'tom@contoso.com'
                            riskLevel = 'medium'; riskState = 'confirmedCompromised'; riskDetail = 'Malicious IP address'; riskLastUpdatedDateTime = '2026-09-01T09:00:00Z'
                        }
                        [PSCustomObject]@{
                            id = 'u3'; userDisplayName = 'Old Case'; userPrincipalName = 'old@contoso.com'
                            riskLevel = 'high'; riskState = 'remediated'; riskDetail = 'User passed MFA'; riskLastUpdatedDateTime = '2026-08-01T09:00:00Z'
                        }
                    )
                }
            }
            if ($Uri -like '*auditLogs/signIns*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{
                            createdDateTime = '2026-09-01T10:00:00Z'; userPrincipalName = 'priya@contoso.com'; appDisplayName = 'Office 365 Exchange Online'
                            ipAddress = '203.0.113.24'; location = [PSCustomObject]@{ city = 'Lagos'; countryOrRegion = 'NG' }
                            riskLevelDuringSignIn = 'high'; riskState = 'atRisk'; status = [PSCustomObject]@{ errorCode = 0 }
                        }
                        [PSCustomObject]@{
                            createdDateTime = '2026-09-01T09:00:00Z'; userPrincipalName = 'tom@contoso.com'; appDisplayName = 'Microsoft Teams'
                            ipAddress = '198.51.100.9'; location = [PSCustomObject]@{ city = 'Kyiv'; countryOrRegion = 'UA' }
                            riskLevelDuringSignIn = 'medium'; riskState = 'atRisk'; status = [PSCustomObject]@{ errorCode = 50057 }
                        }
                    )
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }
    }

    It 'counts open risky users by state/level and collects risky sign-ins' {
        $result = Get-RiskyUsersData
        $result.Total | Should -Be 3
        $result.OpenCount | Should -Be 2
        $result.AtRisk | Should -Be 1
        $result.ConfirmedCompromised | Should -Be 1
        $result.HighRisk | Should -Be 1
        $result.RemediatedCount | Should -Be 1
        $result.Users | Should -HaveCount 2
        $result.Users[0].DisplayName | Should -Be 'Priya Nair'
        $result.RiskySignInsAvailable | Should -BeTrue
        $result.RiskySignInsCount | Should -Be 2
        $result.RiskySignIns[0].Location | Should -Be 'Lagos, NG'
        $result.RiskySignIns[0].Status | Should -Be 'Success'
        $result.RiskySignIns[1].Status | Should -Be 'Error 50057'
    }

    It 'redacts names, UPNs and IP addresses when -Redact is set' {
        $result = Get-RiskyUsersData -Redact
        $json = $result | ConvertTo-Json -Depth 6 -Compress
        $json | Should -Not -Match 'Priya|Tom Becker|priya@contoso|tom@contoso|203\.0\.113\.24|198\.51\.100\.9'
        $result.Users[0].DisplayName | Should -Match '^User-[0-9a-f]{6}$'
        $result.Users[0].UserPrincipalName | Should -Match '^addr-[0-9a-f]{6}@redacted\.example$'
        $result.RiskySignIns[0].IpAddress | Should -Match '^ip-[0-9a-f]{6}$'
    }

    It 'still reports risky users when risky sign-ins fail, recording a warning' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*identityProtection/riskyUsers*') {
                return [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'u1'; userDisplayName = 'Priya Nair'; userPrincipalName = 'priya@contoso.com'; riskLevel = 'high'; riskState = 'atRisk' }) }
            }
            throw 'P2 required for sign-in logs'
        }
        $result = Get-RiskyUsersData
        $result.OpenCount | Should -Be 1
        $result.RiskySignInsAvailable | Should -BeFalse
        $result.RiskySignInsCount | Should -Be 0
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'auditLogs/signIns'
    }
}

Describe 'Get-AuthMethodsData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*authenticationMethodConfigurations*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{
                            id = 'microsoftAuthenticator'; state = 'enabled'
                            includeTargets = @([PSCustomObject]@{ id = 'all_users'; targetType = 'group' })
                            excludeTargets = @()
                        }
                        [PSCustomObject]@{
                            id = 'sms'; state = 'disabled'
                            includeTargets = @(); excludeTargets = @()
                        }
                    )
                }
            }
            if ($Uri -like '*userRegistrationDetails*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{ id = 'u1'; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $true; isSsprRegistered = $true; isSsprEnabled = $true; isSsprCapable = $true; isAdmin = $true; methodsRegistered = @('microsoftAuthenticatorPush', 'passkey') }
                        [PSCustomObject]@{ id = 'u2'; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false; isSsprRegistered = $false; isSsprEnabled = $true; isSsprCapable = $true; isAdmin = $false; methodsRegistered = @('microsoftAuthenticatorPush') }
                        [PSCustomObject]@{ id = 'u3'; isMfaRegistered = $false; isMfaCapable = $false; isPasswordlessCapable = $false; isSsprRegistered = $false; isSsprEnabled = $false; isSsprCapable = $true; isAdmin = $false; methodsRegistered = @() }
                        [PSCustomObject]@{ id = 'u4'; isMfaRegistered = $false; isMfaCapable = $false; isPasswordlessCapable = $false; isSsprRegistered = $false; isSsprEnabled = $false; isSsprCapable = $false; isAdmin = $true; methodsRegistered = @() }
                    )
                }
            }
            if ($Uri -like '*/settings') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{
                            templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; displayName = 'Password Rule Settings'
                            Values = @(
                                [PSCustomObject]@{ Name = 'EnableBannedPasswordCheck'; Value = 'True' }
                                [PSCustomObject]@{ Name = 'LockoutThreshold'; Value = '5' }
                                [PSCustomObject]@{ Name = 'LockoutDurationInSeconds'; Value = '30' }
                                [PSCustomObject]@{ Name = 'EnableBannedPasswordCheckOnPremises'; Value = 'True' }
                                [PSCustomObject]@{ Name = 'BannedPasswordCheckOnPremisesMode'; Value = 'Enforce' }
                                [PSCustomObject]@{ Name = 'BannedPasswordList'; Value = "contoso`npassword123`nwinter2026" }
                            )
                        }
                    )
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }
    }

    It 'summarises authentication method policy state and enabled/included targets' {
        $result = Get-AuthMethodsData
        $result.PolicyAvailable | Should -BeTrue
        $result.Methods | Should -HaveCount 2
        $result.EnabledMethodCount | Should -Be 1
        $authApp = $result.Methods | Where-Object { $_.Id -eq 'microsoftAuthenticator' }
        $authApp.Method | Should -Be 'Microsoft Authenticator'
        $authApp.Enabled | Should -BeTrue
        $authApp.TargetSummary | Should -Be 'All users'
        $authApp.IncludeTargetCount | Should -Be 1
        ($result.Methods | Where-Object { $_.Id -eq 'sms' }).Enabled | Should -BeFalse
    }

    It 'computes MFA, passwordless and SSPR registration counts and percentages' {
        $result = Get-AuthMethodsData
        $result.RegistrationAvailable | Should -BeTrue
        $result.TotalUsers | Should -Be 4
        $result.MfaRegistered | Should -Be 2
        $result.MfaCapable | Should -Be 2
        $result.MfaRegisteredPercent | Should -Be 50.0
        $result.PasswordlessCapable | Should -Be 1
        $result.PasswordlessCapablePercent | Should -Be 25.0
        $result.SsprRegistered | Should -Be 1
        $result.SsprEnabled | Should -Be 2
        $result.SsprCapable | Should -Be 3
        $result.SsprRegisteredPercent | Should -Be 25.0
        $result.AdminsWithoutMfa | Should -Be 1
        $result.MethodUsage | Should -HaveCount 2
        ($result.MethodUsage | Where-Object { $_.RawMethod -eq 'microsoftAuthenticatorPush' }).UserCount | Should -Be 2
        $result.SsprScopeNote | Should -Match 'not exposed by a supported Microsoft Graph API'
    }

    It 'reads password protection settings without echoing the custom banned password list' {
        $result = Get-AuthMethodsData
        $result.PasswordProtectionAvailable | Should -BeTrue
        $result.BannedPasswordCheckEnabled | Should -BeTrue
        $result.LockoutThreshold | Should -Be 5
        $result.LockoutDurationSeconds | Should -Be 30
        $result.CustomBannedPasswordCount | Should -Be 3
        $result.OnPremBannedPasswordCheckEnabled | Should -BeTrue
        $result.OnPremBannedPasswordCheckMode | Should -Be 'Enforce'
        ($result | ConvertTo-Json -Depth 6) | Should -Not -Match 'password123|winter2026'
    }

    It 'reports registration data even when Password Rule Settings cannot be read' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*authenticationMethodConfigurations*') { return [PSCustomObject]@{ value = @() } }
            if ($Uri -like '*userRegistrationDetails*') {
                return [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'u1'; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false; isSsprRegistered = $false; isSsprEnabled = $false; isSsprCapable = $false; isAdmin = $false; methodsRegistered = @() }) }
            }
            if ($Uri -like '*/settings') { throw 'Settings denied' }
            throw "Unexpected Graph URI: $Uri"
        }
        $result = Get-AuthMethodsData
        $result.RegistrationAvailable | Should -BeTrue
        $result.MfaRegistered | Should -Be 1
        $result.PasswordProtectionAvailable | Should -BeFalse
        $result.BannedPasswordCheckEnabled | Should -BeNullOrEmpty
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'Password Rule Settings'
    }
}

Describe 'Get-ExchangeSecurityData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-AdminAuditLogConfig -ModuleName TenantConfigReport -MockWith {
            [PSCustomObject]@{ UnifiedAuditLogIngestionEnabled = $true; AdminAuditLogAgeLimit = [timespan]::FromDays(90) }
        }
        Mock Get-AntiPhishPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{
                    Name = 'Office365 AntiPhish Default'; Enabled = $true; PhishThresholdLevel = 2
                    MailboxIntelligenceProtectionAction = 'Quarantine'; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine'
                })
        }
        Mock Get-HostedContentFilterPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Name = 'Default'; IsDefault = $true; SpamAction = 'MoveToJmf'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; BulkSpamAction = 'MoveToJmf' })
        }
        Mock Get-MalwareFilterPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Name = 'Default'; IsDefault = $true; EnableFileFilter = $true; FileTypeAction = 'Reject'; Action = 'DeleteMessage' })
        }
        Mock Get-SafeLinksPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Name = 'Default'; IsEnabled = $true; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; AllowClickThrough = $false; TrackClicks = $true; EnableForInternalSenders = $false })
        }
        Mock Get-SafeAttachmentPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Name = 'Default'; IsEnabled = $true; Action = 'Block'; QuarantineTag = 'AdminOnlyAccessPolicy' })
        }
        Mock Get-DkimSigningConfig -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{ Domain = 'contoso.com'; Enabled = $true; Status = 'Valid' }
                [PSCustomObject]@{ Domain = 'contoso-uk.com'; Enabled = $false; Status = 'CnameMissing' }
            )
        }
        Mock Get-SharingPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Name = 'Default Sharing Policy'; Enabled = $true; Default = $true; Domains = @([PSCustomObject]@{ Domain = 'Anonymous'; SharingPolicyScope = 'CalendarSharingFreeBusySimple' }) })
        }
        Mock Get-HostedOutboundSpamFilterPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Automatic'; BccSuspiciousOutboundMail = $true; NotifyOutboundSpam = $true })
        }
    }

    It 'collects audit log, anti-phish/spam/malware, Safe Links/Attachments, DKIM, sharing and outbound spam policies' {
        $result = Get-ExchangeSecurityData
        $result.AuditLogAvailable | Should -BeTrue
        $result.UnifiedAuditLogEnabled | Should -BeTrue
        $result.AuditLogAgeLimitDays | Should -Be 90
        $result.AntiPhishAvailable | Should -BeTrue
        $result.AntiPhishPolicies | Should -HaveCount 1
        $result.AntiPhishEnabledCount | Should -Be 1
        $result.AntiPhishPolicies[0].Name | Should -Be 'Office365 AntiPhish Default'
        $result.AntiSpamAvailable | Should -BeTrue
        $result.AntiSpamPolicies[0].HighConfidenceSpamAction | Should -Be 'Quarantine'
        $result.MalwareAvailable | Should -BeTrue
        $result.MalwarePolicies[0].EnableFileFilter | Should -BeTrue
        $result.SafeLinksAvailable | Should -BeTrue
        $result.SafeLinksPolicies | Should -HaveCount 1
        $result.SafeLinksPolicies[0].Enabled | Should -BeTrue
        $result.SafeLinksPolicies[0].Teams | Should -BeTrue
        $result.SafeLinksEnabledCount | Should -Be 1
        $result.SafeAttachmentsAvailable | Should -BeTrue
        $result.SafeAttachmentsEnabledCount | Should -Be 1
        $result.SafeAttachmentsPolicies[0].Action | Should -Be 'Block'
        $result.DkimAvailable | Should -BeTrue
        $result.DkimEnabledCount | Should -Be 1
        $result.DkimDisabledCount | Should -Be 1
        $result.DkimConfigs[0].Domain | Should -Be 'contoso-uk.com'
        $result.SharingPoliciesAvailable | Should -BeTrue
        $result.SharingPolicies[0].Domains | Should -Be 'Anonymous (CalendarSharingFreeBusySimple)'
        $result.OutboundSpamAvailable | Should -BeTrue
        $result.OutboundSpamPolicies[0].AutoForwardingMode | Should -Be 'Automatic'
    }

    It 'continues collecting other policies when one Exchange cmdlet fails' {
        Mock Get-SafeLinksPolicy -ModuleName TenantConfigReport -MockWith { throw 'Access denied' }
        $result = Get-ExchangeSecurityData
        $result | Should -Not -BeNullOrEmpty
        $result.SafeLinksAvailable | Should -BeFalse
        $result.SafeLinksPolicies | Should -BeNullOrEmpty
        $result.SafeLinksEnabledCount | Should -Be 0
        $result.AntiPhishAvailable | Should -BeTrue
        $result.SafeAttachmentsAvailable | Should -BeTrue
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'Get-SafeLinksPolicy'
    }
}

Describe 'Get-TeamsData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*/teams*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{ id = 't1'; displayName = 'General Team'; visibility = 'Public' }
                        [PSCustomObject]@{ id = 't2'; displayName = 'Exec Team'; visibility = 'Private' }
                    )
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }
        Mock Get-CsTenantFederationConfiguration -ModuleName TenantConfigReport -MockWith {
            [PSCustomObject]@{
                AllowFederatedUsers = $true; AllowTeamsConsumer = $false
                AllowedDomains = @([PSCustomObject]@{ Domain = 'partner.example' })
                BlockedDomains = @([PSCustomObject]@{ Domain = 'blocked.example' })
            }
        }
        Mock Get-CsTeamsGuestMessagingConfiguration -ModuleName TenantConfigReport -MockWith { [PSCustomObject]@{ AllowGuestUser = $true } }
        Mock Get-CsTeamsGuestMeetingConfiguration -ModuleName TenantConfigReport -MockWith { [PSCustomObject]@{ AllowIPVideo = $true; ScreenSharingMode = 'EntireScreen'; AllowMeetNow = $true } }
        Mock Get-CsTeamsGuestCallingConfiguration -ModuleName TenantConfigReport -MockWith { [PSCustomObject]@{ AllowPrivateCalling = $false } }
        Mock Get-CsTeamsMeetingPolicy -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{ Identity = 'Global'; AllowAnonymousUsersToJoinMeeting = $true; AllowAnonymousUsersToStartMeeting = $false; AllowCloudRecording = $true; AllowTranscription = $true; AutoAdmittedUsers = 'EveryoneInCompany'; AllowMeetNow = $true; ScreenSharingMode = 'EntireScreen' }
                [PSCustomObject]@{ Identity = 'Restricted'; AllowAnonymousUsersToJoinMeeting = $false; AllowAnonymousUsersToStartMeeting = $false; AllowCloudRecording = $false; AllowTranscription = $false; AutoAdmittedUsers = 'EveryoneInCompany'; AllowMeetNow = $false; ScreenSharingMode = 'SingleApplication' }
            )
        }
        Mock Get-CsTeamsAppPermissionPolicy -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Identity = 'Global'; DefaultCatalogAppsType = 'AllowedAppList'; DefaultCatalogApps = @('app-1'); GlobalCatalogAppsType = 'AllowedAppList'; GlobalCatalogApps = @('app-1'); PrivateCatalogAppsType = 'AllowedAppList'; PrivateCatalogApps = @() })
        }
    }

    It 'collects team inventory, federation, guest access, meeting and app permission policies' {
        $result = Get-TeamsData
        $result.TotalTeams | Should -Be 2
        $result.PublicTeams | Should -Be 1
        $result.PrivateTeams | Should -Be 1
        $result.TeamsPowerShellAvailable | Should -BeTrue
        $result.FederationAvailable | Should -BeTrue
        $result.AllowFederatedUsers | Should -BeTrue
        $result.AllowTeamsConsumer | Should -BeFalse
        $result.FederationAllowedDomains | Should -Contain 'partner.example'
        $result.FederationBlockedDomains | Should -Contain 'blocked.example'
        $result.GuestAccessAvailable | Should -BeTrue
        $result.GuestMessagingAllowGuestUser | Should -BeTrue
        $result.GuestMeetingAllowIPVideo | Should -BeTrue
        $result.GuestMeetingScreenSharingMode | Should -Be 'EntireScreen'
        $result.GuestMeetingAllowMeetNow | Should -BeTrue
        $result.GuestCallingAllowPrivateCalling | Should -BeFalse
        $result.MeetingPoliciesAvailable | Should -BeTrue
        $result.MeetingPolicies | Should -HaveCount 2
        $result.AnonymousMeetingPolicyCount | Should -Be 1
        $result.MeetingPolicies[0].Name | Should -Be 'Global'
        $result.AppPermissionPoliciesAvailable | Should -BeTrue
        $result.AppPermissionPolicies[0].Name | Should -Be 'Global'
        $result.AppPermissionPolicies[0].DefaultCatalogApps | Should -Be 'app-1'
    }

    It 'reports Graph team counts and warns when MicrosoftTeams PowerShell cmdlets are unavailable' {
        Mock Get-Command -ModuleName TenantConfigReport -ParameterFilter { $Name -eq 'Get-CsTenantFederationConfiguration' } -MockWith { $null }
        $result = Get-TeamsData
        $result.TotalTeams | Should -Be 2
        $result.TeamsPowerShellAvailable | Should -BeFalse
        $result.FederationAvailable | Should -BeFalse
        $result.MeetingPoliciesAvailable | Should -BeFalse
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'MicrosoftTeams PowerShell cmdlets are not available'
    }
}

Describe 'Get-SharePointData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-PnPTenant -ModuleName TenantConfigReport -MockWith {
            [PSCustomObject]@{
                SharingCapability = 'ExternalUserSharingOnly'
                OneDriveSharingCapability = 'ExternalUserSharingOnly'
                DefaultLinkPermission = 'View'
                LegacyAuthProtocolsEnabled = $false
                CoreAnyoneSharingLinkMaxExpirationInDays = 30
                CoreOrganizationSharingLinkMaxExpirationInDays = 60
                ExternalUserExpirationRequired = $true
                ExternalUserExpireInDays = 90
                DefaultSharingLinkType = 'Internal'
                SharingDomainRestrictionMode = 'None'
                SharingAllowedDomainList = ''
                SharingBlockedDomainList = ''
                IsUnmanagedSyncClientForTenantRestricted = $true
                BlockMacSync = $false
                ConditionalAccessPolicy = 'AllowFullAccess'
                BlockAccessOnUnmanagedDevices = $false
                AllowLimitedAccessOnUnmanagedDevices = $true
                BlockDownloadOfAllFilesOnUnmanagedDevices = $false
            }
        }
        Mock Get-PnPTenantSite -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/hr'; Title = 'HR Site'; Owner = 'jane@contoso.com'; SharingCapability = 'ExternalUserAndGuestSharing'; StorageUsageCurrent = 10240 }
                [PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/orphan'; Title = 'Orphan Site'; Owner = ''; SharingCapability = 'ExternalUserSharingOnly'; StorageUsageCurrent = 512 }
                [PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/legacy'; Title = 'Legacy Site'; Owner = $null; SharingCapability = 'Disabled'; StorageUsageCurrent = 256 }
            )
        }
        Mock Get-PnPTenantSyncClientRestriction -ModuleName TenantConfigReport -MockWith { [PSCustomObject]@{} }
        Mock Get-PnPSiteCollectionAdmin -ModuleName TenantConfigReport -MockWith { @() }
    }

    It 'collects extended tenant sharing, expiration, sync and unmanaged-device settings' {
        $result = Get-SharePointData
        $result.SiteCount | Should -Be 3
        $result.TotalStorageUsedGb | Should -Be 10.8
        $result.SharingCapability | Should -Be 'ExternalUserSharingOnly'
        $result.OneDriveSharingCapability | Should -Be 'ExternalUserSharingOnly'
        $result.LegacyAuthProtocolsEnabled | Should -BeTrue
        $result.SiteOverrideCount | Should -Be 2
        $result.SiteOverrides[0].Title | Should -Be 'HR Site'
        $result.SiteOverrides[0].Owner | Should -Be 'jane@contoso.com'
        $result.SiteOverrides[1].Title | Should -Be 'Legacy Site'
        $result.AnonymousSharingEnabled | Should -BeFalse
        $result.AnonymousSiteCount | Should -Be 1
        $result.AnyoneLinkMaxExpirationDays | Should -Be 30
        $result.OrganizationLinkMaxExpirationDays | Should -Be 60
        $result.ExternalUserExpirationRequired | Should -BeTrue
        $result.ExternalUserExpireInDays | Should -Be 90
        $result.DefaultSharingLinkType | Should -Be 'Internal'
        $result.UnmanagedSyncRestricted | Should -BeTrue
        $result.BlockMacSync | Should -BeFalse
        $result.ConditionalAccessPolicy | Should -Be 'AllowFullAccess'
        $result.AllowLimitedAccessOnUnmanagedDevices | Should -BeTrue
        $result.SiteOwnerDataAvailable | Should -BeTrue
        $result.OwnerlessSiteCount | Should -Be 2
        $result.OwnerlessSites[0].Title | Should -Be 'Orphan Site'
        $result.OwnerlessSites[1].Title | Should -Be 'Legacy Site'
    }

    It 'flags anonymous sharing when enabled at tenant or OneDrive level' {
        Mock Get-PnPTenant -ModuleName TenantConfigReport -MockWith {
            [PSCustomObject]@{ SharingCapability = 'ExternalUserSharingOnly'; OneDriveSharingCapability = 'ExternalUserAndGuestSharing'; LegacyAuthProtocolsEnabled = $true }
        }
        $result = Get-SharePointData
        $result.AnonymousSharingEnabled | Should -BeTrue
    }

    It 'hashes site owner addresses when -Redact is set' {
        $result = Get-SharePointData -Redact
        ($result | ConvertTo-Json -Depth 6) | Should -Not -Match 'jane@contoso'
        $result.SiteOverrides[0].Owner | Should -Match '^addr-[0-9a-f]{6}@redacted\.example$'
    }

    It 'does not assess owner coverage when site owner data is absent' {
        Mock Get-PnPTenantSite -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ Url = 'https://contoso.sharepoint.com/sites/a'; Title = 'A'; SharingCapability = 'ExternalUserSharingOnly'; StorageUsageCurrent = 100 })
        }
        $result = Get-SharePointData
        $result.SiteOwnerDataAvailable | Should -BeFalse
        $result.OwnerlessSiteCount | Should -BeNullOrEmpty
        $result.OwnerlessSites | Should -BeNullOrEmpty
    }
}

Describe 'Get-ExternalCollaborationData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            switch ($Uri) {
                'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy' {
                    return [PSCustomObject]@{ allowedCloudEndpoints = @('microsoftonline.com') }
                }
                'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/default' {
                    return [PSCustomObject]@{
                        b2bCollaborationInbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'allowed'; targets = @() } }
                        b2bCollaborationOutbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'blocked'; targets = @([PSCustomObject]@{ target = 'AllUsers' }) } }
                        b2bDirectConnectInbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'blocked'; targets = @() } }
                        b2bDirectConnectOutbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'blocked'; targets = @() } }
                        inboundTrust = [PSCustomObject]@{ isMfaAccepted = $true; isCompliantDeviceAccepted = $true; isHybridAzureADJoinedDeviceAccepted = $false }
                    }
                }
                'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners' {
                    return [PSCustomObject]@{
                        value = @(
                            [PSCustomObject]@{
                                tenantId = '22222222-3333-4444-5555-666666666666'
                                b2bCollaborationInbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'allowed'; targets = @() } }
                                b2bCollaborationOutbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'allowed'; targets = @() } }
                                inboundTrust = [PSCustomObject]@{ isMfaAccepted = $true; isCompliantDeviceAccepted = $false; isHybridAzureADJoinedDeviceAccepted = $false }
                            }
                        )
                    }
                }
                'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' {
                    return [PSCustomObject]@{
                        allowInvitesFrom = 'everyone'
                        guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3'
                        allowEmailVerifiedUsersToJoinOrganization = $true
                        blockMsolPowerShell = $false
                    }
                }
                default { throw "Unexpected Graph URI: $Uri" }
            }
        }
    }

    It 'collects cross-tenant defaults, partners and external collaboration settings' {
        $result = Get-ExternalCollaborationData
        $result.AuthorizationPolicyAvailable | Should -BeTrue
        $result.GuestInviteSetting | Should -Be 'everyone'
        $result.GuestUserRoleDisplay | Should -Be 'Limited guest access (default)'
        $result.AllowEmailVerifiedUsersToJoin | Should -BeTrue
        $result.BlockMsolPowerShell | Should -BeFalse
        $result.CrossTenantPolicyAvailable | Should -BeTrue
        $result.AllowedCloudEndpoints | Should -Contain 'microsoftonline.com'
        $result.DefaultPolicyAvailable | Should -BeTrue
        $result.DefaultInboundAccessType | Should -Be 'allowed'
        $result.DefaultOutboundAccessType | Should -Be 'blocked'
        $result.DefaultInboundTargetCount | Should -Be 0
        $result.DefaultOutboundTargetCount | Should -Be 1
        $result.B2BDirectConnectInboundAccessType | Should -Be 'blocked'
        $result.B2BDirectConnectOutboundAccessType | Should -Be 'blocked'
        $result.InboundTrustMfaAccepted | Should -BeTrue
        $result.InboundTrustCompliantDeviceAccepted | Should -BeTrue
        $result.InboundTrustHybridJoinedDeviceAccepted | Should -BeFalse
        $result.PartnersAvailable | Should -BeTrue
        $result.PartnerCount | Should -Be 1
        $result.Partners[0].TenantId | Should -Be '22222222-3333-4444-5555-666666666666'
        $result.Partners[0].InboundAccess | Should -Be 'allowed'
        $result.Partners[0].CompliantDeviceAccepted | Should -BeFalse
    }

    It 'hashes partner tenant IDs and guest role IDs when -Redact is set' {
        $result = Get-ExternalCollaborationData -Redact
        $result.Partners[0].TenantId | Should -Match '^tenant-[0-9a-f]{6}$'
        $result.GuestUserRoleId | Should -Match '^role-[0-9a-f]{6}$'
        $result.GuestUserRoleDisplay | Should -Be 'Limited guest access (default)'
        ($result | ConvertTo-Json -Depth 6) | Should -Not -Match '22222222-3333-4444-5555-666666666666|10dae51f-b6af'
    }

    It 'reports other settings with a warning when partners cannot be read' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*/partners') { throw 'Partners denied' }
            if ($Uri -like '*/crossTenantAccessPolicy/default') {
                return [PSCustomObject]@{ b2bCollaborationInbound = [PSCustomObject]@{ usersAndGroups = [PSCustomObject]@{ accessType = 'allowed'; targets = @() } } }
            }
            if ($Uri -like '*/crossTenantAccessPolicy') { return [PSCustomObject]@{ allowedCloudEndpoints = @('microsoftonline.com') } }
            return [PSCustomObject]@{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b' }
        }
        $result = Get-ExternalCollaborationData
        $result.PartnersAvailable | Should -BeFalse
        $result.PartnerCount | Should -Be 0
        $result.DefaultInboundAccessType | Should -Be 'allowed'
        $result.GuestUserRoleDisplay | Should -Be 'Restricted guest access (most restrictive)'
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'partners'
    }
}

Describe 'Get-DevicesData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*managedDevices*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{ id = 'md1'; deviceName = 'LAPTOP-01'; userPrincipalName = 'tom@contoso.com'; operatingSystem = 'Windows'; complianceState = 'compliant'; managedDeviceOwnerType = 'corporate'; lastSyncDateTime = '2026-09-01T00:00:00Z'; managementAgent = 'mdm' }
                        [PSCustomObject]@{ id = 'md2'; deviceName = 'IPAD-1'; userPrincipalName = 'priya@contoso.com'; operatingSystem = 'iOS'; complianceState = 'noncompliant'; managedDeviceOwnerType = 'personal'; lastSyncDateTime = '2026-08-20T00:00:00Z'; managementAgent = 'mdm' }
                    )
                }
            }
            if ($Uri -like '*v1.0/devices?*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{ id = 'd1'; displayName = 'DESKTOP-1'; operatingSystem = 'Windows'; isCompliant = $true; isManaged = $true; trustType = 'AzureAD'; accountEnabled = $true; approximateLastSignInDateTime = (Get-Date).AddDays(-5).ToString('o') }
                        [PSCustomObject]@{ id = 'd2'; displayName = 'IPHONE-1'; operatingSystem = 'iOS'; isCompliant = $false; isManaged = $false; trustType = 'Workplace'; accountEnabled = $false; approximateLastSignInDateTime = (Get-Date).AddDays(-200).ToString('o') }
                        [PSCustomObject]@{ id = 'd3'; displayName = 'MAC-1'; operatingSystem = 'macOS'; isCompliant = $true; isManaged = $true; trustType = 'ServerAd'; accountEnabled = $true; approximateLastSignInDateTime = $null }
                    )
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }
    }

    It 'summarises Entra device inventory, trust types, platforms, staleness and Intune compliance' {
        $result = Get-DevicesData
        $result.DevicesAvailable | Should -BeTrue
        $result.DevicesTotal | Should -Be 3
        $result.DevicesEnabled | Should -Be 2
        $result.EntraCompliantCount | Should -Be 2
        $result.EntraManagedCount | Should -Be 2
        $result.UnmanagedCount | Should -Be 1
        $result.RegisteredCount | Should -Be 1
        $result.JoinedCount | Should -Be 1
        $result.HybridJoinedCount | Should -Be 1
        $result.StaleDeviceCount | Should -Be 2
        $result.PlatformCount | Should -Be 3
        ($result.PlatformBreakdown | Where-Object { $_.Platform -eq 'Windows' }).Count | Should -Be 1
        $result.IntuneAvailable | Should -BeTrue
        $result.IntuneManagedTotal | Should -Be 2
        $result.IntuneCompliant | Should -Be 1
        $result.IntuneNonCompliant | Should -Be 1
        $result.IntuneOtherState | Should -Be 0
        $result.IntuneCompliancePercent | Should -Be 50
        $result.NonCompliantDeviceCount | Should -Be 1
        $result.NonCompliantDevices[0].DeviceName | Should -Be 'IPAD-1'
        $result.OwnershipBreakdown | Should -HaveCount 2
    }

    It 'hashes user principal names on non-compliant devices under -Redact' {
        $result = Get-DevicesData -Redact
        $json = $result | ConvertTo-Json -Depth 6
        $json | Should -Not -Match 'priya@contoso|tom@contoso'
        $result.NonCompliantDevices[0].UserPrincipalName | Should -Match '^addr-[0-9a-f]{6}@redacted\.example$'
    }

    It 'honours -StaleDeviceDays when counting stale devices' {
        $result = Get-DevicesData -StaleDeviceDays 300
        $result.StaleThresholdDays | Should -Be 300
        $result.StaleDeviceCount | Should -Be 1
    }

    It 'still reports Entra devices when Intune data cannot be read' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*managedDevices*') { throw 'Intune permission not granted' }
            if ($Uri -like '*v1.0/devices?*') {
                return [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 'd1'; operatingSystem = 'Windows'; isCompliant = $true; isManaged = $true; trustType = 'AzureAD'; accountEnabled = $true; approximateLastSignInDateTime = (Get-Date).ToString('o') }) }
            }
            throw "Unexpected Graph URI: $Uri"
        }
        $result = Get-DevicesData
        $result.DevicesAvailable | Should -BeTrue
        $result.DevicesTotal | Should -Be 1
        $result.IntuneAvailable | Should -BeFalse
        $result.IntuneNonCompliant | Should -Be 0
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'managedDevices'
    }
}

Describe 'Get-AuditGovernanceData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-AdminAuditLogConfig -ModuleName TenantConfigReport -MockWith {
            [PSCustomObject]@{ UnifiedAuditLogIngestionEnabled = $true; AdminAuditLogAgeLimit = [timespan]::FromDays(90) }
        }
        Mock Get-AzDiagnosticSetting -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{
                    Name = 'sentinel-export'
                    WorkspaceId = '/subscriptions/0000/resourceGroups/rg-soc/providers/Microsoft.OperationalInsights/workspaces/law-soc'
                    EventHubName = ''
                    StorageAccountId = '/subscriptions/0000/resourceGroups/rg-soc/providers/Microsoft.Storage/storageAccounts/sasoc'
                    Logs = @(
                        [PSCustomObject]@{ CategoryGroup = 'SignInLogs'; enabled = $true }
                        [PSCustomObject]@{ CategoryGroup = 'AuditLogs'; enabled = $true }
                        [PSCustomObject]@{ CategoryGroup = 'ProvisioningLogs'; enabled = $false }
                    )
                })
        }
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*accessReviews/definitions*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{
                            displayName = 'Quarterly Global Admin review'; status = 'InProgress'
                            scope = [PSCustomObject]@{ query = '/roleDefinitions/ga/members' }
                            reviewers = @([PSCustomObject]@{ query = 'manager' }, [PSCustomObject]@{ query = 'group' })
                            settings = [PSCustomObject]@{ instanceDurationInDays = 14 }
                        }
                        [PSCustomObject]@{
                            displayName = 'Guest access review'; status = 'Completed'
                            scope = [PSCustomObject]@{ query = '/groups/g1/members' }
                            reviewers = @([PSCustomObject]@{ query = 'manager' })
                            settings = [PSCustomObject]@{ instanceDurationInDays = 7 }
                        }
                    )
                }
            }
            if ($Uri -like '*entitlementManagement/accessPackages*') {
                return [PSCustomObject]@{
                    value = @([PSCustomObject]@{
                            displayName = 'Sales Team Access'; isHidden = $false; createdDateTime = '2026-01-15T00:00:00Z'
                            catalog = [PSCustomObject]@{ displayName = 'General' }
                        })
                }
            }
            if ($Uri -like '*/settings') {
                return [PSCustomObject]@{
                    value = @([PSCustomObject]@{
                            templateId = '62375ab9-6b52-47ed-826b-58e47e0e304b'; displayName = 'Group.Unified'
                            Values = @(
                                [PSCustomObject]@{ Name = 'GroupLifetimeInDays'; Value = '180' }
                                [PSCustomObject]@{ Name = 'EnableGroupCreation'; Value = 'false' }
                                [PSCustomObject]@{ Name = 'AllowGuestsToAccessGroups'; Value = 'true' }
                                [PSCustomObject]@{ Name = 'AllowGuestsToBeGroupOwner'; Value = 'false' }
                            )
                        })
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }
    }

    It 'collects audit config, diagnostic settings, access reviews/packages and group expiration' {
        $result = Get-AuditGovernanceData -ExchangeConnected
        $result.AuditLogConfigAvailable | Should -BeTrue
        $result.UnifiedAuditLogEnabled | Should -BeTrue
        $result.AuditLogAgeLimitDays | Should -Be 90
        $result.DiagnosticSettingsAvailable | Should -BeTrue
        $result.DiagnosticSettingCount | Should -Be 1
        $result.DiagnosticSettings[0].Name | Should -Be 'sentinel-export'
        $result.DiagnosticSettings[0].EnabledLogs | Should -Be 'SignInLogs, AuditLogs'
        $result.AccessReviewsAvailable | Should -BeTrue
        $result.AccessReviewCount | Should -Be 2
        $result.InProgressAccessReviewCount | Should -Be 1
        $result.AccessReviews[0].Scope | Should -Be '/roleDefinitions/ga/members'
        $result.AccessReviews[0].ReviewerCount | Should -Be 2
        $result.AccessReviews[0].DurationDays | Should -Be 14
        $result.AccessPackagesAvailable | Should -BeTrue
        $result.AccessPackageCount | Should -Be 1
        $result.AccessPackages[0].Catalog | Should -Be 'General'
        $result.GroupUnifiedSettingFound | Should -BeTrue
        $result.GroupLifetimeInDays | Should -Be 180
        $result.GroupExpirationEnabled | Should -BeTrue
        $result.GroupCreationRestricted | Should -BeTrue
        $result.AllowGuestsToAccessGroups | Should -BeTrue
        $result.AllowGuestsToBeGroupOwner | Should -BeFalse
    }

    It 'hashes diagnostic workspace and storage resource IDs under -Redact' {
        $result = Get-AuditGovernanceData -ExchangeConnected -Redact
        $result.DiagnosticSettings[0].WorkspaceId | Should -Match '^workspace-[0-9a-f]{6}$'
        $result.DiagnosticSettings[0].StorageAccountId | Should -Match '^storage-[0-9a-f]{6}$'
        ($result | ConvertTo-Json -Depth 6) | Should -Not -Match 'law-soc|sasoc'
    }

    It 'notes when Exchange Online was not connected for audit log configuration' {
        $result = Get-AuditGovernanceData
        $result.AuditLogConfigAvailable | Should -BeFalse
        $result.UnifiedAuditLogEnabled | Should -BeNullOrEmpty
        $result.AuditLogNote | Should -Match 'Exchange Online was not connected'
        $result.AccessReviewCount | Should -Be 2
    }

    It 'records an explanatory note when Az diagnostic-setting cmdlets are unavailable' {
        Mock Get-Command -ModuleName TenantConfigReport -ParameterFilter { $Name -eq 'Get-AzDiagnosticSetting' } -MockWith { $null }
        $result = Get-AuditGovernanceData -ExchangeConnected
        $result.DiagnosticSettingsAvailable | Should -BeFalse
        $result.DiagnosticSettingCount | Should -Be 0
        $result.DiagnosticSettingsNote | Should -Match 'Azure Monitor'
        $result.AccessReviewCount | Should -Be 2
    }

    It 'continues when access reviews and access packages fail (licence not present)' {
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*accessReviews/definitions*') { throw 'AccessReview.Read.All not consented' }
            if ($Uri -like '*entitlementManagement/accessPackages*') { throw 'EntitlementManagement.Read.All not consented' }
            if ($Uri -like '*/settings') {
                return [PSCustomObject]@{ value = @([PSCustomObject]@{ templateId = '62375ab9-6b52-47ed-826b-58e47e0e304b'; displayName = 'Group.Unified'; Values = @([PSCustomObject]@{ Name = 'GroupLifetimeInDays'; Value = '0' }) }) }
            }
            throw "Unexpected Graph URI: $Uri"
        }
        $result = Get-AuditGovernanceData -ExchangeConnected
        $result.AccessReviewsAvailable | Should -BeFalse
        $result.AccessPackageCount | Should -Be 0
        $result.AccessPackagesAvailable | Should -BeFalse
        $result.GroupUnifiedSettingFound | Should -BeTrue
        $result.GroupLifetimeInDays | Should -Be 0
        $result.GroupExpirationEnabled | Should -BeFalse
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'accessReviews'
    }
}

Describe 'Get-LicenseIntelligenceData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-MgSubscribedSku -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{
                    SkuId = 'sku-1'; SkuPartNumber = 'ENTERPRISESECURITY'; PrepaidUnits = [PSCustomObject]@{ Enabled = 50 }
                    ServicePlans = @(
                        [PSCustomObject]@{ ServicePlanName = 'AAD_PREMIUM'; ProvisioningStatus = 'Success' }
                        [PSCustomObject]@{ ServicePlanName = 'ATP_ENTERPRISE'; ProvisioningStatus = 'Success' }
                        [PSCustomObject]@{ ServicePlanName = 'INTUNE_A'; ProvisioningStatus = 'Disabled' }
                    )
                }
                [PSCustomObject]@{
                    SkuId = 'sku-2'; SkuPartNumber = 'SPE_E5'; PrepaidUnits = [PSCustomObject]@{ Enabled = 25 }
                    ServicePlans = @(
                        [PSCustomObject]@{ ServicePlanName = 'AAD_PREMIUM_P2'; ProvisioningStatus = 'Success' }
                        [PSCustomObject]@{ ServicePlanName = 'THREAT_INTELLIGENCE'; ProvisioningStatus = 'Success' }
                        [PSCustomObject]@{ ServicePlanName = 'INTUNE_A'; ProvisioningStatus = 'Success' }
                    )
                }
                [PSCustomObject]@{
                    SkuId = 'sku-3'; SkuPartNumber = 'EXCHANGE_S_STANDARD'; PrepaidUnits = [PSCustomObject]@{ Enabled = 100 }
                    ServicePlans = @([PSCustomObject]@{ ServicePlanName = 'EXCHANGE_S_STANDARD'; ProvisioningStatus = 'Success' })
                }
                [PSCustomObject]@{
                    SkuId = 'sku-4'; SkuPartNumber = 'DISABLED_SKU'; PrepaidUnits = [PSCustomObject]@{ Enabled = 0 }
                    ServicePlans = @([PSCustomObject]@{ ServicePlanName = 'INTUNE_A'; ProvisioningStatus = 'Success' })
                }
            )
        }
        Mock Invoke-MgGraphRequest -ModuleName TenantConfigReport -MockWith {
            param($Uri, $Method)
            $null = $Method
            if ($Uri -like '*/users?*') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{
                            id = 'u1'; displayName = 'Alice Admin'; userPrincipalName = 'alice@contoso.com'
                            licenseAssignmentStates = @(
                                [PSCustomObject]@{ skuId = 'sku-1'; assignedByGroup = 'group-1'; state = 'Failed'; error = 'MutuallyExclusiveSkuConflict' }
                                [PSCustomObject]@{ skuId = 'sku-2'; assignedByGroup = ''; state = 'Active'; error = $null }
                            )
                        }
                        [PSCustomObject]@{
                            id = 'u2'; displayName = 'Bob User'; userPrincipalName = 'bob@contoso.com'
                            licenseAssignmentStates = @(
                                [PSCustomObject]@{ skuId = 'sku-2'; assignedByGroup = 'group-2'; state = 'Failed'; error = 'LicenseCountExceeded' }
                            )
                        }
                    )
                }
            }
            if ($Uri -like '*/directory/subscriptions') {
                return [PSCustomObject]@{
                    value = @(
                        [PSCustomObject]@{ skuPartNumber = 'SPE_E5'; status = 'Enabled'; totalLicenses = 25; isTrial = $false; nextLifecycleDateTime = (Get-Date).ToUniversalTime().AddDays(45).ToString('o') }
                        [PSCustomObject]@{ skuPartNumber = 'INTUNE_A'; status = 'Enabled'; totalLicenses = 30; isTrial = $true; nextLifecycleDateTime = (Get-Date).ToUniversalTime().AddDays(200).ToString('o') }
                        [PSCustomObject]@{ skuPartNumber = 'ENTERPRISESECURITY'; status = 'Enabled'; totalLicenses = 50; isTrial = $false; nextLifecycleDateTime = $null }
                    )
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }
    }

    It 'detects capabilities from enabled service plans and computes seats' {
        $result = Get-LicenseIntelligenceData
        $result.SkuDataAvailable | Should -BeTrue
        $result.HasEntraIdP1 | Should -BeTrue
        $result.HasEntraIdP2 | Should -BeTrue
        $result.HasDefenderForOfficeP1 | Should -BeTrue
        $result.HasDefenderForOfficeP2 | Should -BeTrue
        $result.HasIntune | Should -BeTrue
        $result.Capabilities | Should -HaveCount 5
        $entraP1 = $result.Capabilities | Where-Object { $_.Capability -eq 'Microsoft Entra ID P1' }
        $entraP1.Seats | Should -Be 50
        $entraP1.Skus | Should -Contain 'ENTERPRISESECURITY'
        $intune = $result.Capabilities | Where-Object { $_.Capability -eq 'Microsoft Intune' }
        $intune.Seats | Should -Be 25
        $intune.Skus | Should -Be @('SPE_E5')
    }

    It 'collects group-based licensing errors with SKU names' {
        $result = Get-LicenseIntelligenceData
        $result.GroupLicenseErrorsAvailable | Should -BeTrue
        $result.GroupLicenseErrorCount | Should -Be 2
        ($result.GroupLicenseErrors | Where-Object { $_.User -eq 'Alice Admin' }).Sku | Should -Be 'ENTERPRISESECURITY'
        ($result.GroupLicenseErrors | Where-Object { $_.User -eq 'Bob User' }).Sku | Should -Be 'SPE_E5'
        ($result.GroupLicenseErrors | Where-Object { $_.User -eq 'Bob User' }).Error | Should -Be 'LicenseCountExceeded'
    }

    It 'summarises commerce subscriptions, trials and near-term lifecycle actions' {
        $result = Get-LicenseIntelligenceData
        $result.SubscriptionDataAvailable | Should -BeTrue
        $result.SubscriptionCount | Should -Be 3
        $result.TrialCount | Should -Be 1
        $result.ExpiringWithin90Days | Should -Be 1
        ($result.Subscriptions | Where-Object { $_.SkuPartNumber -eq 'SPE_E5' }).ExpiringSoon | Should -BeTrue
        ($result.Subscriptions | Where-Object { $_.SkuPartNumber -eq 'INTUNE_A' }).IsTrial | Should -BeTrue
        ($result.Subscriptions | Where-Object { $_.SkuPartNumber -eq 'INTUNE_A' }).ExpiringSoon | Should -BeFalse
        ($result.Subscriptions | Where-Object { $_.SkuPartNumber -eq 'ENTERPRISESECURITY' }).DaysUntilLifecycle | Should -BeNullOrEmpty
    }

    It 'honours -SubscriptionExpiryWarnDays when flagging lifecycle actions' {
        $narrow = Get-LicenseIntelligenceData -SubscriptionExpiryWarnDays 30
        $narrow.ExpiringWithin90Days | Should -Be 0
        $narrow.SubscriptionExpiryWarnDays | Should -Be 30
        $wide = Get-LicenseIntelligenceData -SubscriptionExpiryWarnDays 250
        $wide.ExpiringWithin90Days | Should -Be 2
    }

    It 'hashes user names and UPNs in group licensing errors under -Redact' {
        $result = Get-LicenseIntelligenceData -Redact
        $json = $result | ConvertTo-Json -Depth 6
        $json | Should -Not -Match 'Alice Admin|Bob User|alice@contoso|bob@contoso'
        $result.GroupLicenseErrors[0].User | Should -Match '^User-[0-9a-f]{6}$'
        $result.GroupLicenseErrors[0].UserPrincipalName | Should -Match '^addr-[0-9a-f]{6}@redacted\.example$'
    }

    It 'reports no capabilities and still gathers errors/subscriptions when SKU data fails' {
        Mock Get-MgSubscribedSku -ModuleName TenantConfigReport -MockWith { throw 'Graph unavailable' }
        $result = Get-LicenseIntelligenceData
        $result | Should -Not -BeNullOrEmpty
        $result.SkuDataAvailable | Should -BeFalse
        $result.HasEntraIdP1 | Should -BeFalse
        $result.HasIntune | Should -BeFalse
        $result.GroupLicenseErrorCount | Should -Be 2
        (InModuleScope TenantConfigReport { $script:Warnings -join "`n" }) | Should -Match 'Get-MgSubscribedSku'
    }
}

Describe 'Get-SecureScoreData' {
    BeforeEach {
        Initialize-TenantReportState
        Mock Get-MgSecuritySecureScore -ModuleName TenantConfigReport -MockWith {
            [PSCustomObject]@{
                CurrentScore = 50; MaxScore = 100; CreatedDateTime = '2026-09-01T00:00:00Z'
                ControlScores = @(
                    [PSCustomObject]@{ ControlName = 'ID1'; ControlCategory = 'Identity'; Description = 'Identity control 1'; Score = 10 }
                    [PSCustomObject]@{ ControlName = 'ID2'; ControlCategory = 'Identity'; Description = 'Identity control 2'; Score = 2 }
                    [PSCustomObject]@{ ControlName = 'DEV1'; ControlCategory = 'Device'; Description = 'Device control'; Score = 3 }
                    [PSCustomObject]@{ ControlName = 'APP1'; ControlCategory = 'Apps'; Description = 'App control'; Score = 1 }
                )
            }
        }
        Mock Get-MgSecuritySecureScoreControlProfile -ModuleName TenantConfigReport -MockWith {
            @(
                [PSCustomObject]@{ Id = 'ID1'; MaxScore = 10 }
                [PSCustomObject]@{ Id = 'ID2'; MaxScore = 10 }
                [PSCustomObject]@{ Id = 'DEV1'; MaxScore = 10 }
                [PSCustomObject]@{ Id = 'APP1'; MaxScore = 10 }
            )
        }
    }

    It 'builds a breakdown for every Secure Score category, not just Identity and Device' {
        $result = Get-SecureScoreData
        $result.OverallPercent | Should -Be 50
        $result.Categories | Should -HaveCount 3
        ($result.Categories | Where-Object { $_.Name -eq 'Apps' }).Percent | Should -Be 10
        ($result.Categories | Where-Object { $_.Name -eq 'Device' }).Percent | Should -Be 30
        ($result.Categories | Where-Object { $_.Name -eq 'Identity' }).Percent | Should -Be 60
        ($result.Categories | Where-Object { $_.Name -eq 'Identity' }).ControlCount | Should -Be 2
        ($result.Categories | Where-Object { $_.Name -eq 'Apps' }).ControlCount | Should -Be 1
    }

    It 'keeps legacy Identity/Device fields for compatibility' {
        $result = Get-SecureScoreData
        $result.IdentityPercent | Should -Be 60
        $result.IdentityControlCount | Should -Be 2
        $result.DevicePercent | Should -Be 30
        $result.DeviceControlCount | Should -Be 1
        $result.TopOpportunities | Should -HaveCount 1
        $result.TopOpportunities[0].ControlName | Should -Be 'ID2'
        $result.TopOpportunities[0].Gap | Should -Be 8
        $result.DeviceTopOpportunities | Should -HaveCount 1
        $result.DeviceTopOpportunities[0].ControlName | Should -Be 'DEV1'
    }

    It 'ranks overall opportunities across every category by points available' {
        $result = Get-SecureScoreData
        $result.OverallTopOpportunities | Should -HaveCount 3
        $result.OverallTopOpportunities[0].ControlName | Should -Be 'APP1'
        $result.OverallTopOpportunities[0].Category | Should -Be 'Apps'
        $result.OverallTopOpportunities[0].Gap | Should -Be 9
        $result.OverallTopOpportunities[1].ControlName | Should -Be 'ID2'
        $result.OverallTopOpportunities[1].Category | Should -Be 'Identity'
        $result.OverallTopOpportunities[2].ControlName | Should -Be 'DEV1'
    }
}

Describe 'Get-ReportThresholds' {
    It 'returns the documented defaults when no thresholds are stored' {
        $data = New-MockReportData
        $t = Get-ReportThresholds -Data $data
        $t.StaleAccountDays | Should -Be 90
        $t.StaleDeviceDays | Should -Be 90
        $t.LicenseNearLimitPercent | Should -Be 90
        $t.AppCredentialWarnDays | Should -Be 90
        $t.AppCredentialCriticalDays | Should -Be 30
        $t.SubscriptionExpiryWarnDays | Should -Be 90
        $t.MfaGoodPercent | Should -Be 90
        $t.MfaWarnPercent | Should -Be 60
        $t.SecureScoreGoodPercent | Should -Be 70
        $t.SecureScoreWarnPercent | Should -Be 40
    }

    It 'overlays stored Meta.Thresholds values onto the defaults' {
        $data = New-MockReportData
        $data.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue ([PSCustomObject]@{
            StaleAccountDays = 45; AppCredentialWarnDays = 120; AppCredentialCriticalDays = 14; MfaGoodPercent = 95
        }) -Force
        $t = Get-ReportThresholds -Data $data
        $t.StaleAccountDays | Should -Be 45
        $t.AppCredentialWarnDays | Should -Be 120
        $t.AppCredentialCriticalDays | Should -Be 14
        $t.MfaGoodPercent | Should -Be 95
        $t.StaleDeviceDays | Should -Be 90
    }

    It 'keeps paired thresholds in a sensible order even if stored values are inconsistent' {
        $data = New-MockReportData
        $data.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue ([PSCustomObject]@{
            AppCredentialWarnDays = 30; AppCredentialCriticalDays = 60
            MfaGoodPercent = 70; MfaWarnPercent = 80
            SecureScoreGoodPercent = 60; SecureScoreWarnPercent = 75
        }) -Force
        $t = Get-ReportThresholds -Data $data
        $t.AppCredentialCriticalDays | Should -Be 29
        $t.MfaWarnPercent | Should -Be 69
        $t.SecureScoreWarnPercent | Should -Be 59
    }

    It 'falls back to defaults for a null data object' {
        $t = Get-ReportThresholds -Data $null
        $t.StaleAccountDays | Should -Be 90
        $t.MfaGoodPercent | Should -Be 90
    }
}

Describe 'Get-ReportFindings' {
    It 'returns structured findings with status, detail and remediation for every check' {
        $data = New-MockReportData
        $findings = @(Get-ReportFindings -Data $data)
        $findings.Count | Should -BeGreaterThan 10
        foreach ($f in $findings) {
            $f.Section | Should -Not -BeNullOrEmpty
            $f.Check | Should -Not -BeNullOrEmpty
            @('Critical', 'Warning', 'OK') | Should -Contain $f.Status
            $f.Detail | Should -Not -BeNullOrEmpty
            $f.Remediation | Should -Not -BeNullOrEmpty
        }
    }

    It 'flags critical and warning issues with actionable remediation guidance' {
        $data = New-MockReportData
        $findings = @(Get-ReportFindings -Data $data)
        $adminMfa = $findings | Where-Object { $_.Check -eq 'Admins without MFA' }
        $adminMfa.Status | Should -Be 'Critical'
        $adminMfa.Remediation | Should -Match 'Conditional Access'
        $mfaCoverage = $findings | Where-Object { $_.Check -eq 'MFA capable users' }
        $mfaCoverage.Status | Should -Be 'Warning'
        $mfaCoverage.Remediation | Should -Match 'registration campaign'
        $ownerless = $findings | Where-Object { $_.Check -eq 'Ownerless groups' }
        $ownerless.Status | Should -Be 'Warning'
        $ownerless.Remediation | Should -Match 'at least two owners'
    }

    It 'orders findings Critical, then Warning, then OK' {
        $data = New-MockReportData
        $findings = @(Get-ReportFindings -Data $data)
        $order = @{ Critical = 0; Warning = 1; Info = 2; OK = 3 }
        for ($i = 1; $i -lt $findings.Count; $i++) {
            $order[$findings[$i - 1].Status] | Should -BeLessOrEqual $order[$findings[$i].Status]
        }
    }

    It 'applies stored thresholds when grading MFA, Secure Score and detail text' {
        $data = New-MockReportData
        $data.AppCredentials.Within30 = 1
        $data.AppCredentials.ActionRequired = 1
        $data.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue ([PSCustomObject]@{
            StaleAccountDays = 30; SecureScoreGoodPercent = 80; SecureScoreWarnPercent = 60
            MfaGoodPercent = 75; MfaWarnPercent = 50; AppCredentialWarnDays = 45; AppCredentialCriticalDays = 10
        }) -Force
        $findings = @(Get-ReportFindings -Data $data)
        ($findings | Where-Object { $_.Check -eq 'MFA capable users' }).Status | Should -Be 'OK'
        ($findings | Where-Object { $_.Check -eq 'Overall Secure Score' }).Status | Should -Be 'Warning'
        ($findings | Where-Object { $_.Check -eq 'Overall Secure Score' }).Detail | Should -Match '80%'
        ($findings | Where-Object { $_.Check -eq 'Stale enabled accounts' }).Detail | Should -Match '30\+ days'
        ($findings | Where-Object { $_.Check -eq 'Expiring or expired app credentials' }).Status | Should -Be 'Critical'
        ($findings | Where-Object { $_.Check -eq 'Expiring or expired app credentials' }).Detail | Should -Match '10 days'
    }

    It 'is robust when sections are missing' {
        $data = New-MockReportData
        foreach ($key in @('Users', 'Groups', 'AdminRoles', 'Mfa', 'ConditionalAccess', 'UserSettings', 'AuthMethods', 'RiskyUsers', 'PrivilegedAccess', 'Licenses', 'AppCredentials', 'LicenseIntelligence', 'DomainAuth', 'MailboxForwarding', 'ExchangeSecurity', 'SharePoint', 'Teams', 'ExternalCollaboration', 'Devices', 'AuditGovernance', 'SecureScore')) {
            $data.$key = $null
        }
        { Get-ReportFindings -Data $data } | Should -Not -Throw
        (@(Get-ReportFindings -Data $data)).Count | Should -Be 0
    }
}

Describe 'Configurable collector thresholds' {
    BeforeEach {
        Initialize-TenantReportState
    }

    It 'Get-UsersData counts stale accounts using -StaleAccountDays' {
        Mock Get-MgUser -ModuleName TenantConfigReport -MockWith {
            param($All, $Property)
            $null = $Property
            @(
                [PSCustomObject]@{
                    Id = 'u1'; DisplayName = 'Recent'; UserPrincipalName = 'recent@contoso.com'; AccountEnabled = $true
                    UserType = 'Member'; OnPremisesSyncEnabled = $false; AssignedLicenses = @(); CreatedDateTime = (Get-Date).AddYears(-1)
                    SignInActivity = [PSCustomObject]@{ LastSignInDateTime = (Get-Date).AddDays(-10) }
                }
                [PSCustomObject]@{
                    Id = 'u2'; DisplayName = 'Old'; UserPrincipalName = 'old@contoso.com'; AccountEnabled = $true
                    UserType = 'Member'; OnPremisesSyncEnabled = $false; AssignedLicenses = @(); CreatedDateTime = (Get-Date).AddYears(-1)
                    SignInActivity = [PSCustomObject]@{ LastSignInDateTime = (Get-Date).AddDays(-45) }
                }
            )
        }
        $default = Get-UsersData
        $default.StaleOver90Days | Should -Be 0
        $default.StaleThresholdDays | Should -Be 90
        $custom = Get-UsersData -StaleAccountDays 30
        $custom.StaleOver90Days | Should -Be 1
        $custom.StaleThresholdDays | Should -Be 30
    }

    It 'Get-LicensesData flags near-limit SKUs using -NearLimitPercent' {
        Mock Get-MgSubscribedSku -ModuleName TenantConfigReport -MockWith {
            @([PSCustomObject]@{ SkuPartNumber = 'SPE_E3'; PrepaidUnits = [PSCustomObject]@{ Enabled = 100 }; ConsumedUnits = 70 })
        }
        (Get-LicensesData).Detail[0].NearLimit | Should -BeFalse
        (Get-LicensesData -NearLimitPercent 70).Detail[0].NearLimit | Should -BeTrue
    }
}

Describe 'ConvertTo-ReportCsv and ConvertTo-ReportJson' {
    It 'produces a CSV with a header row and remediation guidance' {
        $data = New-MockReportData
        $csv = ConvertTo-ReportCsv -Data $data
        $lines = $csv -split "`r?`n"
        $lines[0] | Should -Be '"Status","Section","Check","Detail","Remediation"'
        $lines.Count | Should -BeGreaterThan 1
        $csv | Should -Match 'Conditional Access'
    }

    It 'produces JSON containing every report section, findings and thresholds' {
        $data = New-MockReportData
        $data.Meta | Add-Member -NotePropertyName Thresholds -NotePropertyValue ([PSCustomObject]@{ MfaGoodPercent = 95 }) -Force
        $json = ConvertTo-ReportJson -Data $data | ConvertFrom-Json
        $json.Findings.Count | Should -BeGreaterThan 0
        $json.Meta.Thresholds.MfaGoodPercent | Should -Be 95
        $json.TenantInfo.DisplayName | Should -Be 'Contoso Ltd'
        $json.Findings[0].Remediation | Should -Not -BeNullOrEmpty
    }

    It 'uses a pre-attached Findings list when present' {
        $data = New-MockReportData
        $data.Findings = @([PSCustomObject]@{ Section = 'Test'; Check = 'Injected'; Status = 'OK'; Detail = 'd'; Remediation = 'r' })
        $json = ConvertTo-ReportJson -Data $data | ConvertFrom-Json
        $json.Findings.Count | Should -Be 1
        $json.Findings[0].Check | Should -Be 'Injected'
    }
}
