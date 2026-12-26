#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
DESCRIPTION:
    Windows 11 and Windows Server hardening helper. Without -AuditOnly the script applies
    its baseline; with -AuditOnly it only reports. Read the image README and complete the
    forensics questions first. Nothing in the script is tied to a specific image, user,
    or domain; every account, share, service, and path is discovered at run time.
    # works on any Windows 11 or Windows Server image.
    # Made by Sheeshkidayyy github.com/sheeshkidayyy Also know as Sheesh
#>
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
    [switch]$Apply,
    [switch]$AuditOnly,
    [switch]$Yes,
    [switch]$NonInteractive,
    [switch]$SkipKnownPasswordCheck,
    [switch]$RemoveEveryoneNetworkLogonRight,
    [switch]$KeepEveryoneNetworkLogonRight,
    [string[]]$RequiredServices=@(),
    [hashtable]$RequiredShares=@{},
    [string[]]$KeepShares=@(),
    [string[]]$RemoveShares=@(),
    [string[]]$ProtectedShareNames=@('AFA','AFA$','CyberPatriot','CyberPatriot$'),
    [string[]]$ProtectedSharePaths=@('C:\AFA','C:\CyberPatriot'),
    [string[]]$ProtectedPaths=@(),
    [string[]]$ProtectedAccounts=@(),
    [switch]$AllowAutoLogonPasswordReset,
    [string[]]$RequiredSoftware=@(),
    [string[]]$ProhibitedSoftware=@(),
    [switch]$SkipSoftwareAudit,
    [int[]]$AllowedPorts=@(),
    [switch]$SkipToolHunt,
    [switch]$SkipFileSearch,
    [hashtable]$RequiredGroups=@{},
    [ValidateSet('All')][string]$AuditCoverage='All',
    [switch]$ResetAllUserPasswords,
    [ValidateRange(12,14)][int]$MinimumPasswordLength=14,
    [ValidateRange(1,24)][int]$PasswordHistory=5,
    [ValidateRange(0,998)][int]$MinimumPasswordAge=5,
    [ValidateRange(1,999)][int]$MaximumPasswordAge=30,
    [ValidateRange(5,50)][int]$LockoutThreshold=5,
    [ValidateRange(1,99999)][int]$LockoutMinutes=60,
    [ValidateRange(10,128)][int]$KnownPasswordMinimumLength=10,
    [ValidateRange(12,128)][int]$GeneratedPasswordLength=18,
    [string[]]$AuthorizedUsers=@(),
    [string[]]$AuthorizedAdministrators=@(),
    [string]$ReportPath='',
    [string]$RunRoot='',
    [string[]]$PasswordExemptUsers=@(),
    [ValidateRange(1024,4194304)][int]$SecurityLogSizeKB=196608,
    [ValidateRange(1024,4194304)][int]$ApplicationLogSizeKB=32768,
    [ValidateRange(1024,4194304)][int]$SystemLogSizeKB=32768,
    [switch]$Detailed,
    [switch]$PassThru
)
Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if ($env:OS -ne 'Windows_NT') { throw 'Run this script in Windows PowerShell on a Windows 11 or Windows Server system.' }
if ($Apply -and $AuditOnly) { throw 'Choose either -Apply or -AuditOnly, not both.' }
if (-not $AuditOnly) {
    $Apply = $true
    $Yes = $true
} else {
    $Apply = $false
}
if ($MinimumPasswordAge -ge $MaximumPasswordAge) { throw 'MinimumPasswordAge must be below MaximumPasswordAge.' }
if ($Apply -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference='None' }
$script:CallerCmdlet=$PSCmdlet
$script:ProductTitle='CYPat Manifest Enforcer V5'
$script:Results=[System.Collections.Generic.List[object]]::new()
$script:RunDirectory=$null
$script:ResetPasswordAccounts=@{}
$script:ServiceDecisions=[ordered]@{}
$script:AutomaticUpdatesDecision=$null
$script:AutomaticUpdatesMode=$null
$script:RemoteAssistanceDecision=$null
$script:Inventory=[ordered]@{}
$script:FileTrustCache=@{}
$script:BlankPolicyRestoreError=$null
$script:ProtectedServices=@{}
$script:HasUserAllowlist=$PSBoundParameters.ContainsKey('AuthorizedUsers')
$script:HasAdminAllowlist=$PSBoundParameters.ContainsKey('AuthorizedAdministrators')
$script:NetworkRightRemovalSelected = -not [bool]$KeepEveryoneNetworkLogonRight
$script:SkipToolHuntEffective = [bool]($SkipToolHunt -or $SkipFileSearch)
$script:PendingPortDecisions=[System.Collections.Generic.List[object]]::new()
$script:ShareReviewInitialStatus=''
$script:ShareReviewInitialStartMode=''
$script:ShareReviewAttemptedServerStart=$false
$script:ScoringComponentNames=@('ccsclient','ccs client','cyberpatriot','afa')
$script:ScoringComponentRoots=@('C:\CyberPatriot','C:\AFA')
$script:ExtraProtectedPaths=@($ProtectedPaths | Where-Object { $_ })
$script:ImplicitProtectedAccounts=[System.Collections.Generic.List[string]]::new()
$script:UntrustedSoftwareCache=@{}
$computer=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
$os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$script:IsDomainController=$computer.DomainRole -in @(4,5)
$script:IsDomainJoined=[bool]$computer.PartOfDomain
$script:Inventory.Computer=[pscustomobject]@{Name=$env:COMPUTERNAME;OS=$os.Caption;Version=$os.Version;DomainRole=$computer.DomainRole;DomainJoined=$script:IsDomainJoined;Domain=$computer.Domain}
if ($Apply) {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) { throw 'Apply requires an elevated Windows PowerShell session.' }
}


# CYPat-V5-ServiceFirewallGuard-v1
$script:PracticeRangeSnapshot = $null
$script:NetworkRequested = @{}
$script:NetworkOutcome = @{SMB='Preserve'; RDP='Preserve'; Print='Preserve'}
$script:ShareReviewComplete = $false
$script:RetainedShareNames = @()
$script:PrintPresent = $true

function Test-CYPatServiceOff {
    param([string]$Name)
    $s = Get-Service -Name $Name -ErrorAction Stop
    return ($s.Status -eq 'Stopped' -and (Get-ServiceStartMode $s) -eq 'Disabled')
}

function Test-CYPatSmbNeededForPrint {
    if (-not $script:PrintPresent -or $script:NetworkOutcome['Print'] -eq 'OffVerified') { return $false }
    $rpc = Get-RegistryState 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' 'RpcProtocols'
    $spooler = Get-Service -Name Spooler -ErrorAction Stop
    if ($spooler.Status -eq 'Stopped' -and (Get-ServiceStartMode $spooler) -eq 'Disabled') { return $false }
    if ($rpc.Exists) { return $true }
    # Absent policy: modern Windows 11 defaults to TCP; be conservative on Server/older builds.
    return ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22621)
}

function Get-CYPatProtectedRanges {
    foreach ($p in $AllowedPorts) {
        if ($p -ge 1 -and $p -le 65535) { [pscustomobject]@{Lo=$p; Hi=$p} }
    }
    $ports = @(123)
    # Keep ports currently owned by SSH and SQL out of generic firewall cleanup.
    # No TCP port is assumed for SQL. SSH's port 22 is covered separately below.
    foreach ($service in @(Get-Service -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'sshd' -or (Test-PracticeSqlEngine $_.Name))
    })) {
        try {
            foreach ($listener in @(Get-PracticeServiceTcp $service.Name)) { $ports += [int]$listener.LocalPort }
        } catch {
            # If ownership cannot be read, do not mutate generic port rules.
            [pscustomobject]@{Lo=1; Hi=65535}
        }
    }
    if ($script:NetworkOutcome['SMB'] -ne 'OffVerified' -or (Test-CYPatSmbNeededForPrint)) {
        $ports += @(137,138,139,445)
    }
    if ($script:NetworkOutcome['RDP'] -ne 'OffVerified') {
        $p = Get-RdpConfiguredPort
        if ($p) { $ports += $p }
        else { [pscustomobject]@{Lo=1; Hi=65535} }
    }
    if ($script:PrintPresent -and $script:NetworkOutcome['Print'] -ne 'OffVerified') {
        $ports += @(135,515,631)
        $rpc = Get-RegistryState 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' 'RpcTcpPort'
        $p=0
        if ([int]::TryParse([string]$rpc.Value,[ref]$p) -and $p -ge 1 -and $p -le 65535) {
            $ports += $p
        } else {
            # This protects cleanup only. It does not create a firewall exception.
            [pscustomobject]@{Lo=49152; Hi=65535}
        }
    }
    $known = @{WinRM=@(5985,5986); FTPSVC=@(20,21); SMTPSVC=@(25); W3SVC=@(80,443);
               DNS=@(53); DHCPServer=@(67,68,546,547); TlntSvr=@(23); SNMP=@(161,162);
               RemoteAccess=@(500,1701,1723,4500); sshd=@(22)}
    foreach ($name in $known.Keys) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $service -and ($script:ServiceDecisions[$name] -ne 'N' -or
            -not (Test-CYPatServiceOff $name))) { $ports += $known[$name] }
    }
    foreach ($p in ($ports | Sort-Object -Unique)) { [pscustomobject]@{Lo=$p; Hi=$p} }
}

function Test-CYPatPortProtected {
    param([int]$Port)
    $rangeList = if ($null -ne $script:PracticeRangeSnapshot) { $script:PracticeRangeSnapshot } else { @(Get-CYPatProtectedRanges) }
    foreach ($range in $rangeList) {
        if ($Port -ge $range.Lo -and $Port -le $range.Hi) { return $true }
    }
    return $false
}

function Test-CYPatRuleOverlap {
    param($Rule, [object[]]$Ranges)
    if (-not $Ranges.Count) { return $false }
    $filters = @($Rule | Get-NetFirewallPortFilter -ErrorAction Stop)
    if ($filters.Count -ne 1) { return $true }
    $proto = [string]$filters[0].Protocol
    if ($proto -in @('ICMPv4','ICMPv6','1','58')) { return $false }
    if ($proto -notin @('TCP','UDP','6','17','Any','256')) { return $true }
    $ports = @($filters[0].LocalPort)
    if (-not $ports.Count) { return $true }
    foreach ($entry in $ports) {
        foreach ($token in ([string]$entry -split ',')) {
            if ($token.Trim() -notmatch '^([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?$') { return $true }
            $lo = [int]$Matches[1]; $hi = $lo
            if ($Matches.ContainsKey(2)) { $hi = [int]$Matches[2] }
            if ($lo -lt 1 -or $hi -lt $lo -or $hi -gt 65535) { return $true }
            foreach ($r in $Ranges) {
                if ($lo -le $r.Hi -and $hi -ge $r.Lo) { return $true }
            }
        }
    }
    return $false
}

function Invoke-CYPatPrintDecision {
    $s = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $script:PrintPresent = $null -ne $s
    if (-not $script:PrintPresent -or -not $Apply -or $WhatIfPreference) { return }
    $required = Test-ServiceProtected 'Spooler'
    $choice = Read-YesNo 'Keep accepting incoming printer connections on this PC? Y preserves existing scope; N turns off inbound Spooler RPC'
    $script:NetworkRequested['Print'] = $choice
    if ($choice -eq 'Y') {
        if ($s.Status -ne 'Running') { Set-SelectedService 'Spooler' 'Y' }
        $p = Get-RegistryState 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint'
        $live = Get-Service -Name Spooler -ErrorAction Stop
        $script:NetworkOutcome['Print'] = if ($live.Status -eq 'Running' -and [string]$p.Value -ne '2') { 'Keep' } else { 'Review' }
        Add-Result 'Service firewall' 'Printer sharing' REVIEW 'Existing print rules and policy were preserved; no print port was opened.' 'Verify printer sharing, effective policy, and a client test page.'
        return
    }
    if ($choice -ne 'N') { return }
    if ($required -or (Test-RemoteSession)) {
        Add-Result 'Service firewall' 'Printer sharing' REVIEW 'Inbound print shutdown was refused: protected spooler or remote session.' 'Use the console and review service requirements.'
        return
    }
    $local = Read-YesNo 'Keep the Print Spooler for local printing or printing to another server?'
    $script:NetworkRequested['Spooler'] = $local
    if ($local -eq 'N') {
        Set-SelectedService 'Spooler' 'N'
        if (Test-CYPatServiceOff 'Spooler') { $script:NetworkOutcome['Print']='OffVerified' }
        return
    }
    if ($local -ne 'Y') { return }
    if ($script:IsDomainJoined) {
        Add-Result 'Service firewall' 'Printer sharing' REVIEW 'Inbound print policy was left to the governing domain policy.' 'Disable Allow Print Spooler to accept client connections in the governing policy if approved.'
        return
    }
    $key='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers'
    Set-RegistryBaseline 'Service firewall' $key 'RegisterSpoolerRemoteRpcEndPoint' 2
    if ([string](Get-RegistryState $key 'RegisterSpoolerRemoteRpcEndPoint').Value -ne '2') { return }
    if ((Get-Service -Name Spooler -ErrorAction Stop).Status -ne 'Running') {
        Set-SelectedService 'Spooler' 'Y'
    } elseif ($script:CallerCmdlet.ShouldProcess('Spooler','Restart to apply inbound printer policy (may interrupt jobs)')) {
        $restart = Read-YesNo 'Restart Print Spooler now to apply the inbound policy? Active print jobs may be interrupted'
        if ($restart -eq 'Y') { Restart-Service -Name Spooler -ErrorAction Stop }
    }
    Add-Result 'Service firewall' 'Printer sharing' REVIEW 'Inbound policy reads Disabled. The generic cleanup still preserves print-related traffic until manually verified.' 'If not restarted, restart the spooler when safe. Test that local printing works and inbound Spooler RPC is unavailable; review other print transports separately.'
}

function Invoke-CYPatSmbDecision {
    if (-not $Apply -or $WhatIfPreference) { return }
    $s = Get-Service -Name LanmanServer -ErrorAction SilentlyContinue
    if ($null -eq $s) { return }
    $choice = if (Test-ServiceProtected 'LanmanServer') { 'Y' }
        else { Read-YesNo 'Keep hosting SMB file shares (LanmanServer)? Y keeps the server; N stops inbound file sharing, not the SMB client' }
    $script:NetworkRequested['SMB'] = $choice
    if ($choice -eq 'Y') {
        Set-SelectedService 'LanmanServer' 'Y'
        $script:NetworkOutcome['SMB'] = if (Test-ShareServiceRunning) { 'Keep' } else { 'Review' }
        Invoke-ExistingServiceFirewall 'FPS-SMB-In-TCP' 'TCP' 445 $true -VerifyOnly
        return
    }
    if ($choice -ne 'N') { return }
    if (-not $script:ShareReviewComplete -or $script:RetainedShareNames.Count -or
        $RequiredShares.Count -or $KeepShares.Count -or $script:IsDomainController -or
        (Test-RemoteSession) -or (Test-CYPatSmbNeededForPrint)) {
        Add-Result 'Service firewall' 'SMB file server' REVIEW 'SMB shutdown refused: share review incomplete, a retained share or printing may need SMB, or this is a remote session/domain controller.' 'Review at the VM console; no SMB firewall rule was disabled.'
        return
    }
    if (Test-ShareServiceRunning) {
        $retained = @(Get-SmbShare -IncludeHidden -ErrorAction Stop | Where-Object {
            (Test-ScenarioShare -Name $_.Name -Path $_.Path) -or
            -not (Test-ProtectedShare -Name $_.Name -Path $_.Path -Special (Get-OptionalProperty $_ 'Special' $false))
        })
        if ($retained.Count) {
            Add-Result 'Service firewall' 'SMB file server' REVIEW 'A share that must be reviewed is still present. Service was retained.' ''
            return
        }
        $sessions = @(Get-SmbSession -ErrorAction Stop)
        if ($sessions.Count) {
            Add-Result 'Service firewall' 'SMB file server' REVIEW 'SMB shutdown refused because SMB sessions are active.' 'Disconnect users safely and retry at the console.'
            return
        }
    }
    Set-SelectedService 'LanmanServer' 'N'
    if (-not (Test-CYPatServiceOff 'LanmanServer')) {
        Add-Result 'Service firewall' 'SMB file server' REVIEW 'SMB shutdown did not verify; firewall unchanged.' ''
        return
    }
    $script:NetworkOutcome['SMB']='OffVerified'
    if (-not (Test-CYPatPortProtected 445)) {
        Invoke-ExistingServiceFirewall 'FPS-SMB-In-TCP' 'TCP' 445 $false
    }
}

function Add-Result {
    param([string]$Category, [string]$Item,
        [ValidateSet('PASS','CHANGED','REVIEW','FAILED','SKIPPED')][string]$Status,
        [string]$Evidence, [string]$Recommendation)
    $script:Results.Add([pscustomobject]@{Category=$Category;Item=$Item;Status=$Status;Evidence=$Evidence;Recommendation=$Recommendation})
}

# ---------------------------------------------------------------------------
# V5 protected-component guard.
#
# The scoring client (C:\CyberPatriot\CCSClient.exe), C:\AFA, the private run
# folder, and any -ProtectedPaths entry must never be reported as a removal
# candidate. V4's trusted-root test only knew Windows and Program Files, so it
# listed the scoring client as a service binary "outside trusted roots". Every
# audit below calls one of these helpers before adding a finding.
# ---------------------------------------------------------------------------
function Get-NormalizedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $value = $Path.Trim().Trim('"')
    if ($value -match '^\\\\\?\\') { $value = $value.Substring(4) }
    if ($value -match '^(?i)\\SystemRoot\\') { $value = Join-Path $env:SystemRoot ($value -replace '^(?i)\\SystemRoot\\','') }
    if ($value -match '^(?i)System32\\') { $value = Join-Path $env:SystemRoot $value }
    $value = [Environment]::ExpandEnvironmentVariables($value)
    if ($value -match '^[A-Za-z]:[^\\]') { $value = $value.Substring(0,2) + '\' + $value.Substring(2) }
    if ($value -match '^[A-Za-z]:$') { return ($value + '\') }
    return $value.TrimEnd('\')
}

function Join-DrivePath {
    # Join-Path 'C:' 'Users' is drive-relative, not C:\Users. Always build an absolute path.
    param([string]$Drive,[string]$Child)
    if ([string]::IsNullOrWhiteSpace($Drive)) { return $Child }
    return ($Drive.TrimEnd('\') + '\' + $Child.TrimStart('\'))
}

function Get-ProtectedRootList {
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($root in $script:ScoringComponentRoots) { if ($root) { $roots.Add($root) } }
    foreach ($root in $script:ExtraProtectedPaths) { if ($root) { $roots.Add($root) } }
    $roots.Add((Join-Path $env:ProgramData 'CYPatV5'))
    if ($script:RunDirectory) { $roots.Add($script:RunDirectory) }
    return @($roots | ForEach-Object { Get-NormalizedPath $_ } | Where-Object { $_ } | Sort-Object -Unique)
}

function Test-ProtectedPath {
    param([string]$Path)
    $value = Get-NormalizedPath $Path
    if (-not $value) { return $false }
    foreach ($root in Get-ProtectedRootList) {
        $clean = $root.TrimEnd('\')
        if ($value.Equals($clean,[StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ($value.StartsWith($clean+'\',[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-ScoringComponentText {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    $value = $Text.ToLowerInvariant()
    foreach ($name in $script:ScoringComponentNames) {
        if ($name -and $value.Contains($name)) { return $true }
    }
    return $false
}

function Test-ProtectedComponent {
    param([string]$Path='',[string]$Name='')
    if ($Path -and (Test-ProtectedPath $Path)) { return $true }
    if ($Name -and (Test-ScoringComponentText $Name)) { return $true }
    return $false
}

# The role-based service list. VMware guest agents are added by Initialize-RequiredServices;
# this list covers the scoring client and the AFA helper that the README forbids touching.
function Get-ScoringComponentServiceNames {
    return @('CCS Client','CCSClient','CyberPatriot','AFA','AFAHelper')
}

function Test-ScoringComponentService {
    param([string]$Name,[string]$DisplayName='',[string]$Path='')
    if ($Name -and ((Get-ScoringComponentServiceNames) -contains $Name)) { return $true }
    if (Test-ProtectedComponent -Path $Path) { return $true }
    if (Test-ScoringComponentText $Name) { return $true }
    if ($DisplayName -and (Test-ScoringComponentText $DisplayName)) { return $true }
    return $false
}

# The auto-logon account is protected from password resets by default. Resetting
# it can strand the image at the logon screen, which is a documented README trap.
# The current session account is deliberately NOT protected: an elevated session
# keeps its token, so resetting it does not log the operator out, and it is often
# the built-in Administrator that must be reset for scoring.
function Get-ProtectedAccountList {
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($name in @($PasswordExemptUsers) + @($ProtectedAccounts)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$name)) { $list.Add(([string]$name).Trim()) }
    }
    if (-not $AllowAutoLogonPasswordReset) {
        $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Winlogon'
        $autoUser = [string](Get-RegistryState $winlogon 'DefaultUserName').Value
        $autoDomain = [string](Get-RegistryState $winlogon 'DefaultDomainName').Value
        if (-not [string]::IsNullOrWhiteSpace($autoUser)) {
            $list.Add($autoUser.Trim())
            if (-not [string]::IsNullOrWhiteSpace($autoDomain)) { $list.Add("$autoDomain\$autoUser") }
        }
    }
    return @($list | Where-Object { $_ } | Sort-Object -Unique)
}

function Test-ProtectedAccount {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $plain = ($Name -split '\\')[-1]
    foreach ($protected in Get-ProtectedAccountList) {
        if ($protected.Equals($Name,[StringComparison]::OrdinalIgnoreCase)) { return $true }
        if (($protected -split '\\')[-1].Equals($plain,[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Initialize-PrivateRun {
    param([string]$Root='')
    if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Join-Path $env:ProgramData 'CYPatV5\Runs' }
    $Root = [Environment]::ExpandEnvironmentVariables($Root)
    if (-not (Test-Path -LiteralPath $Root)) { New-Item -Path $Root -ItemType Directory -Force -ErrorAction Stop | Out-Null }
    $stamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'
    $suffix = [guid]::NewGuid().ToString('N').Substring(0,8)
    $run = Join-Path $Root "$stamp-$suffix"
    New-Item -Path $run -ItemType Directory -Force -ErrorAction Stop | Out-Null
    New-Item -Path (Join-Path $run 'Quarantine') -ItemType Directory -Force -ErrorAction Stop | Out-Null
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $inheritance = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    foreach ($principal in $systemSid,$adminSid) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($principal,'FullControl',$inheritance,$propagation,'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $run -AclObject $acl -ErrorAction Stop
    Set-Acl -LiteralPath (Join-Path $run 'Quarantine') -AclObject $acl -ErrorAction Stop
    $script:RunDirectory = $run
    $header = @(
        "$($script:ProductTitle) - private run folder",
        "Created : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
        "Computer: $env:COMPUTERNAME",
        ''
    )
    Set-Content -LiteralPath (Join-Path $run 'Changed-Passwords.txt') -Value ($header + @('Format: timestamp | account | new password')) -Encoding UTF8 -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $run 'Ledger.txt') -Value ($header + @('Format: timestamp | action | target | detail')) -Encoding UTF8 -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $run 'Quarantine.txt') -Value ($header + @('Format: timestamp | action | file | original path | SHA256 | notes')) -Encoding UTF8 -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $run 'Password-Help.txt') -Value @(
        "$($script:ProductTitle) - manual password reference",
        '',
        'Use these commands from an elevated PowerShell or Command Prompt when the',
        'script could not set or verify an account password.',
        '',
        '  net user "<account>" "<new-password>"     set a new password',
        '  net user "<account>" /passwordreq:yes     require a password',
        '  net user "<account>" /expires:never       only when policy allows it',
        '  net user "<account>"                      read back the account state',
        '  lusrmgr.msc                               GUI: Users > right-click > Set Password',
        '',
        'Disabled accounts stay disabled. Add /active:yes only when the README says so.',
        'The new password must meet the configured length and complexity policy.',
        'Record each password before closing the window; this file never stores them.'
    ) -Encoding UTF8 -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $run 'README.txt') -Value @(
        "$($script:ProductTitle) - private plain-text run folder",
        '',
        'Report.txt              Full findings, inventory detail, security policy, and user rights.',
        'Changed-Passwords.txt   Passwords generated by this run. Keep private.',
        'Ledger.txt              Every change made by this run, in order.',
        'Quarantine.txt          Files stopped, copied, or removed, with SHA-256.',
        'Password-Help.txt       Manual password commands for any account the script could not fix.',
        'Quarantine\             Copies of removed files. This folder can contain binary files.',
        '',
        'This folder is restricted to SYSTEM and BUILTIN\Administrators.',
        'Report, password, ledger, and quarantine records are plain text; no JSON or CSV.',
        'The Server service may be started temporarily to review SMB shares, then restored.'
    ) -Encoding UTF8 -ErrorAction Stop
    return $run
}
function Write-PrivateLine {
    param([string]$FileName,[string]$Line)
    if ([string]::IsNullOrWhiteSpace($script:RunDirectory)) { return }
    $path = Join-Path $script:RunDirectory $FileName
    Add-Content -LiteralPath $path -Value $Line -Encoding UTF8 -ErrorAction Stop
}
function Add-Ledger {
    param([string]$Action,[string]$Target,[string]$Detail='')
    try {
        $line = '{0} | {1} | {2} | {3}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Action, $Target, ([string]$Detail -replace '[\r\n]+',' ')
        Write-PrivateLine 'Ledger.txt' $line
    } catch { Write-Warning "Ledger write failed: $($_.Exception.Message)" }
}
function Invoke-Check {
    param([string]$Name, [scriptblock]$Action)
    try { & $Action }
    catch { Add-Result 'Check' $Name 'FAILED' $_.Exception.Message 'Review the error and retry this check.' }
}

function Invoke-Setting {
    param([string]$Category, [string]$Item, [scriptblock]$Test,
        [scriptblock]$Action, [string]$Evidence, [string]$Recommendation, [switch]$Manual)
    try {
        if (& $Test) { Add-Result $Category $Item 'PASS' $Evidence ''; return }
        if ($Manual -or -not $Apply) { Add-Result $Category $Item 'REVIEW' $Evidence $Recommendation; return }
        if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess($Item, $Recommendation)) {
            Add-Result $Category $Item 'SKIPPED' 'Change was not approved by ShouldProcess.' $Recommendation
            return
        }
        & $Action | Out-Null
        if (-not (& $Test)) { throw 'The change did not pass readback verification.' }
        Add-Result $Category $Item 'CHANGED' 'Applied and verified.' ''
        Add-Ledger 'CHANGED' "$Category/$Item" $Evidence
    } catch { Add-Result $Category $Item 'FAILED' $_.Exception.Message $Recommendation }
}

function Get-RegistryState {
    param([string]$Path, [string]$Name)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        $property = $item.PSObject.Properties[$Name]
        if ($null -ne $property) { return [pscustomobject]@{Exists=$true;Value=$property.Value} }
    }
    return [pscustomobject]@{Exists=$false;Value=$null}
}

function Set-RegistryBaseline {
    param([string]$Category, [string]$Path, [string]$Name, $Value,
        [string]$Type='DWord', [switch]$Manual)
    Invoke-Setting $Category "$Path\$Name" {
        $state = Get-RegistryState $Path $Name
        $state.Exists -and (($state.Value -join "`0") -eq ($Value -join "`0"))
    } {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
    } "Required value: $Value" "Set $Name to $Value." -Manual:$Manual
}

function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $command = Get-Command -Name $File -CommandType Application -ErrorAction Stop
    $output = & $command.Source @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) { throw "$File exited with code ${exitCode}: $($output -join ' ')" }
    $output
}

function ConvertFrom-SecurityPolicyLines {
    param([string[]]$Lines)
    $policy = @{}; $section = ''
    foreach ($line in $Lines) {
        $text = $line.Trim().TrimStart([char]0xFEFF)
        if ($text -match '^\[([^\]]+)\]$') { $section=$matches[1]; $policy[$section]=@{} }
        elseif ($section -and $text -notmatch '^;' -and $text -match '^([^=]+?)\s*=\s*(.*)$') {
            $policy[$section][$matches[1].Trim()] = $matches[2].Trim()
        }
    }
    return $policy
}

function Get-SecurityPolicy {
    $prefix = Join-Path ([IO.Path]::GetTempPath()) ('CYPat-export-' + [guid]::NewGuid().ToString('N'))
    try {
        $diagnostics=New-Object 'System.Collections.Generic.List[string]'
        foreach ($merged in @($true,$false)) {
            if (-not $merged -and ($script:IsDomainController -or $script:IsDomainJoined)) { break }
            if (Test-Path -LiteralPath "$prefix.inf") { Remove-Item -LiteralPath "$prefix.inf" -ErrorAction Stop }
            $arguments=@('/export','/cfg',"$prefix.inf",'/areas','SECURITYPOLICY','USER_RIGHTS','/log',"$prefix.log",'/quiet')
            if ($merged) { $arguments+='/mergedpolicy' }
            Invoke-Native 'secedit.exe' $arguments | Out-Null
            if (-not (Test-Path -LiteralPath "$prefix.inf")) { throw 'Security policy export produced no file.' }
            $bytes=[IO.File]::ReadAllBytes("$prefix.inf")
            # Secedit may export UTF-16 without a BOM; Get-Content then decodes it as ANSI in Windows PowerShell.
            if ($bytes.Length -ge 4 -and (($bytes[0] -eq 255 -and $bytes[1] -eq 254) -or ($bytes[1] -eq 0 -and $bytes[3] -eq 0))) { $text=[Text.Encoding]::Unicode.GetString($bytes) }
            elseif ($bytes.Length -ge 4 -and (($bytes[0] -eq 254 -and $bytes[1] -eq 255) -or ($bytes[0] -eq 0 -and $bytes[2] -eq 0))) { $text=[Text.Encoding]::BigEndianUnicode.GetString($bytes) }
            else { $text=[IO.File]::ReadAllText("$prefix.inf") }
            $policy=ConvertFrom-SecurityPolicyLines ([regex]::Split($text,'\r?\n'))
            if ($policy.ContainsKey('System Access')) { return $policy }
            $mode='local'; if ($merged) { $mode='merged' }
            $diagnostics.Add(('{0} export: {1} bytes, sections: {2}' -f $mode,$bytes.Length,(($policy.Keys | Sort-Object) -join ', ')))
        }
        throw ('Security policy export has no System Access section. ' + ($diagnostics -join '; ') + '. Check secedit permissions and the local security database; no policy was changed.')
    } finally {
        foreach ($file in @("$prefix.inf","$prefix.log")) {
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
        }
    }
}

function Test-PolicyValue {
    param([string]$Name, $Current, $Desired)
    $actual = 0; $target = 0
    if (-not [int]::TryParse([string]$Current,[ref]$actual) -or -not [int]::TryParse([string]$Desired,[ref]$target)) {
        return ([string]$Current -eq [string]$Desired)
    }
    switch ($Name) {
        'MaximumPasswordAge' { return ($actual -gt 0 -and $actual -le $target) -or ($actual -eq $target) }
        'LockoutBadCount' { return ($actual -ge 5 -and $actual -le $target) -or ($actual -eq $target) }
        { $_ -in @('MinimumPasswordLength','MinimumPasswordAge','PasswordHistorySize','LockoutDuration','ResetLockoutCount') } {
            return $actual -ge $target
        }
        default { return $actual -eq $target }
    }
}

function Invoke-LocalAccountPolicy {
    param([System.Collections.IDictionary]$Baseline)
    $recommendation = 'Apply the local password and lockout baseline; retain stronger values.'
    if ($script:IsDomainController -or $script:IsDomainJoined) {
        Add-Result 'Accounts' 'Password and lockout policy' 'REVIEW' 'Domain policy controls this server; local policy was not changed.' 'Review the applicable domain GPO.'
        return
    }
    Invoke-Setting 'Accounts' 'Password and lockout policy' {
        $policy = Get-SecurityPolicy
        if (-not $policy.ContainsKey('System Access')) { return $false }
        foreach ($key in $Baseline.Keys) {
            if (-not $policy['System Access'].ContainsKey($key) -or -not (Test-PolicyValue $key $policy['System Access'][$key] $Baseline[$key])) { return $false }
        }
        return $true
    } {
        $policy = Get-SecurityPolicy
        $prefix = Join-Path ([IO.Path]::GetTempPath()) ('CYPat-policy-' + [guid]::NewGuid().ToString('N'))
        try {
            $lines = @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[System Access]')
            foreach ($key in $Baseline.Keys) {
                if (-not $policy.ContainsKey('System Access') -or -not $policy['System Access'].ContainsKey($key) -or -not (Test-PolicyValue $key $policy['System Access'][$key] $Baseline[$key])) {
                    $lines += "$key = $($Baseline[$key])"
                }
            }
            $lines | Set-Content -LiteralPath "$prefix.inf" -Encoding Unicode -ErrorAction Stop
            Invoke-Native 'secedit.exe' @('/configure','/db',"$prefix.sdb",'/cfg',"$prefix.inf",'/areas','SECURITYPOLICY','/log',"$prefix.log",'/quiet') | Out-Null
        } finally {
            foreach ($file in @("$prefix.inf","$prefix.sdb","$prefix.log","$prefix.jfm","$prefix.sdb.jfm")) {
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
            }
        }
    } 'Merged password and lockout settings checked against the baseline.' $recommendation
}

function Get-NetworkLogonPrincipals {
    $policy=Get-SecurityPolicy
    if (-not $policy.ContainsKey('Privilege Rights') -or -not $policy['Privilege Rights'].ContainsKey('SeNetworkLogonRight')) {
        throw 'Security policy export does not contain SeNetworkLogonRight; no user right was changed.'
    }
    $principals=@(([string]$policy['Privilege Rights']['SeNetworkLogonRight']) -split ',' | ForEach-Object { $_.Trim() })
    if ($principals.Count -eq 0 -or @($principals | Where-Object { -not $_ }).Count -gt 0) {
        throw 'SeNetworkLogonRight contains an empty principal; no user right was changed.'
    }
    return $principals
}

function Invoke-NetworkLogonRightDecision {
    $principals=@(Get-NetworkLogonPrincipals)
    if (@($principals | Where-Object { $_ -match '^(\*?S-1-1-0|Everyone)$' }).Count -eq 0) {
        Add-Result 'User rights' 'SeNetworkLogonRight without Everyone' PASS 'Everyone is not assigned this right.' ''
        return
    }
    if ($script:IsDomainJoined) {
        Add-Result 'User rights' 'Domain policy may control SeNetworkLogonRight' REVIEW 'The local right will be updated, but a governing GPO may override it.' 'Verify the effective right and governing GPO after the run.'
    }
    Invoke-Setting 'User rights' 'SeNetworkLogonRight without Everyone' {
        $principals=@(Get-NetworkLogonPrincipals)
        return @($principals | Where-Object { $_ -match '^(\*?S-1-1-0|Everyone)$' }).Count -eq 0
    } {
        $principals=@(Get-NetworkLogonPrincipals)
        $remaining=@($principals | Where-Object { $_ -notmatch '^(\*?S-1-1-0|Everyone)$' })
        if ($remaining.Count -eq $principals.Count) { return }
        $hasAdministrators=($remaining -contains '*S-1-5-32-544') -or ($remaining -contains 'S-1-5-32-544')
        $hasUsers=($remaining -contains '*S-1-5-32-545') -or ($remaining -contains 'S-1-5-32-545') -or
            ($remaining -contains '*S-1-5-11') -or ($remaining -contains 'S-1-5-11')
        # Keep legitimate network access after Everyone is removed. Add the
        # standard local groups only when the existing right would otherwise
        # leave no authorized principals.
        if (-not $hasAdministrators) { $remaining += '*S-1-5-32-544' }
        if (-not $hasUsers) { $remaining += '*S-1-5-32-545' }
        $remaining=@($remaining | Select-Object -Unique)
        $prefix=Join-Path ([IO.Path]::GetTempPath()) ('CYPat-network-right-' + [guid]::NewGuid().ToString('N'))
        try {
            $lines=@('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1',
                '[Privilege Rights]',('SeNetworkLogonRight = ' + ($remaining -join ',')))
            $lines | Set-Content -LiteralPath "$prefix.inf" -Encoding Unicode -ErrorAction Stop
            Invoke-Native 'secedit.exe' @('/validate',"$prefix.inf") | Out-Null
            Invoke-Native 'secedit.exe' @('/configure','/db',"$prefix.sdb",'/cfg',"$prefix.inf",'/areas','USER_RIGHTS','/log',"$prefix.log",'/quiet') | Out-Null
        } finally {
            foreach ($file in @("$prefix.inf","$prefix.sdb","$prefix.log","$prefix.jfm","$prefix.sdb.jfm")) {
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
            }
        }
    } 'Everyone is present in SeNetworkLogonRight.' 'Remove only Everyone and preserve Administrators, Users, and all other assigned principals.'
    $result=$script:Results[$script:Results.Count-1]
    if ($result.Item -eq 'SeNetworkLogonRight without Everyone' -and $result.Status -eq 'CHANGED') {
        Write-Host 'Removed Everyone from Access this computer from the network.' -ForegroundColor Green
    }
}

function Read-YesNo {
    param([string]$Prompt)
    if ($NonInteractive) { return $null }
    $answer = (Read-Host "$Prompt [Y/N]").Trim().ToUpperInvariant()
    if ($answer -in @('Y','YES')) { return 'Y' }
    if ($answer -in @('N','NO')) { return 'N' }
    Write-Warning 'No valid Y/N answer was received; the current setting was left unchanged.'
    return $null
}

function Test-RemoteSession {
    $senderInfo = Get-Variable -Name PSSenderInfo -ErrorAction SilentlyContinue
    return ($env:SESSIONNAME -like 'RDP*') -or ($null -ne $senderInfo -and $null -ne $senderInfo.Value)
}

function Get-ServiceStartMode {
    param($Service)
    $property = $Service.PSObject.Properties['StartType']
    if ($null -ne $property) { return [string]$property.Value }
    $name = $Service.Name.Replace("'","''")
    $instance = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction Stop
    if ($instance.StartMode -eq 'Auto') { return 'Automatic' }
    return [string]$instance.StartMode
}

function Get-CoreProperty {
    param($Object, [string]$Name, $Default=$null)
    if ($null -ne $Object) {
        $property = $Object.PSObject.Properties[$Name]
        if ($null -ne $property) { return $property.Value }
    }
    return $Default
}

function Test-ServiceProtected {
    param([string]$Name)
    $state = Get-Variable -Name ProtectedServices -Scope Script -ErrorAction SilentlyContinue
    return $null -ne $state -and $null -ne $state.Value -and $state.Value.ContainsKey($Name)
}

function Add-RequiredServiceProtection {
    param([string]$Name, [string]$Reason, [switch]$Primary, [switch]$ProtectOnly)
    if ($Primary) { $script:RequiredPrimaryServices[$Name]=$true }
    if ($script:ProtectedServices.ContainsKey($Name)) {
        if (-not $ProtectOnly -and $script:PracticePreserveOnly.ContainsKey($Name)) {
            $script:PracticePreserveOnly.Remove($Name)
            $script:ProtectedServices.Remove($Name)
        } else { return }
    }
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $service) { Add-Result 'Required services' $Name 'FAILED' "Required service or dependency is not installed ($Reason)." 'Review the README and installed roles; no role was created.'; return }
    $script:ProtectedServices[$service.Name]=$Reason
    if ($service.Name -eq 'LanmanServer') { $script:RequiredLogical['SMB']=$true }
    if ($service.Name -eq 'TermService') { $script:RequiredLogical['RDP']=$true }
    foreach ($dependency in @(Get-CoreProperty $service 'ServicesDependedOn' @())) {
        $dependencyName = [string](Get-CoreProperty $dependency 'Name' '')
        if ($dependencyName) {
            $preserve = $ProtectOnly -or $service.Name -eq 'sshd' -or (Test-PracticeSqlEngine $service.Name)
            Add-RequiredServiceProtection $dependencyName "Dependency of $($service.Name), $Reason" -ProtectOnly:$preserve
        }
        else { Add-Result 'Required services' $service.Name 'REVIEW' 'A required dependency could not be identified.' 'Review service dependencies at the console.' }
    }
    if ($ProtectOnly) { $script:PracticePreserveOnly[$service.Name] = $true }
    else { $script:RequiredServiceOrder.Add($service.Name) }
}

# Practice VM changes: use exact Database Engine names, never a wildcard action.
function Test-PracticeSqlEngine {
    param([string]$Name)
    return ($Name -match '^MSSQL(?:SERVER|\$[\p{L}\p{Nd}_#$]+)$')
}

function Get-PracticeServiceTcp {
    param([string]$Name)
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($null -eq $svc -or [int]$svc.ProcessId -le 4 -or $svc.State -ne 'Running') { return }
    Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { [int]$_.OwningProcess -eq [int]$svc.ProcessId }
}

function Invoke-PracticeServicePrompt {
    param($Service)
    $name = [string]$Service.Name
    $state = "$($Service.Status)/$(Get-ServiceStartMode $Service)"
    if (Test-ServiceProtected $name) {
        Add-Result 'Required services' "$name selection" SKIPPED "Already required ($state); the off option does not override RequiredServices or a dependency." ''
        return
    }
    if (-not $Apply -or $WhatIfPreference -or $NonInteractive) {
        Add-Result 'Required services' "$name selection" SKIPPED "Current=$state; interactive service changes are off in this mode." ''
        return
    }
    $label = if ($name -eq 'sshd') { 'OpenSSH Server' } else { 'SQL Server Database Engine' }
    $answer = ([string](Read-Host "$label ($name; $state): [Y] Turn on and require [N] Stop and disable [Enter] Leave unchanged")).Trim()
    if ($answer -in @('Y','YES')) {
        Add-RequiredServiceProtection $name 'Selected in the required-services prompt' -Primary
    } elseif ($answer -in @('N','NO')) {
        $script:PracticePendingOff.Add($name)
    } else {
        Add-Result 'Required services' "$name selection" SKIPPED "Current=$state; left unchanged." ''
    }
}

function Invoke-PracticeServiceChange {
    param([string]$Name,[string]$Choice)
    if (-not $Apply -or $WhatIfPreference -or $NonInteractive) { return }
    $sql = Test-PracticeSqlEngine $Name
    if ($sql -and (Get-Service -Name ClusSvc -ErrorAction SilentlyContinue)) {
        Add-Result Services $Name REVIEW 'Failover clustering is installed; no SQL service change was made.' 'Use the cluster-aware management tools.'
        return
    }
    $service = Get-Service -Name $Name -ErrorAction Stop
    $start = Get-ServiceStartMode $service
    if ($Choice -eq 'N') {
        if ((Test-ServiceProtected $Name) -or (Test-RemoteSession) -or
            $env:SESSIONNAME -ine 'Console' -or $env:SSH_CONNECTION -or $env:SSH_CLIENT) {
            Add-Result Services $Name REVIEW 'Shutdown refused: this is a required service or the session was not identified as the local console.' ''
            return
        }
        if ($sql -and $service.Status -ne 'Stopped') {
            Write-Warning "Stopping $Name disconnects sessions and may interrupt applications and jobs."
            if ((Read-Host "Type the exact service name $Name to confirm shutdown") -cne $Name) { return }
        }
    }
    Invoke-Setting Services $Name {
        $live = Get-Service -Name $Name -ErrorAction Stop
        if ($Choice -eq 'Y') {
            return ($live.Status -eq 'Running' -and (Get-ServiceStartMode $live) -ne 'Disabled')
        }
        return ($live.Status -eq 'Stopped' -and (Get-ServiceStartMode $live) -eq 'Disabled')
    } {
        $live = Get-Service -Name $Name -ErrorAction Stop
        if ($Choice -eq 'N') {
            if (Test-ServiceProtected $Name) { throw 'Service is required.' }
            if (@($live.DependentServices | Where-Object { $_.Status -ne 'Stopped' }).Count) {
                throw 'One or more dependent services are active; no forced stop was attempted.'
            }
            if ($sql) {
                $agentName = if ($Name -ieq 'MSSQLSERVER') { 'SQLSERVERAGENT' } else { 'SQLAgent$' + ($Name.Substring(6)) }
                $agent = Get-Service -Name $agentName -ErrorAction SilentlyContinue
                if ($null -ne $agent -and $agent.Status -ne 'Stopped') { throw 'SQL Server Agent is active; review jobs before stopping this instance.' }
            }
            if ($live.Status -ne 'Stopped') { Stop-Service -Name $Name -ErrorAction Stop }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
            return
        }
        if ($live.Status -notin @('Stopped','Running')) { throw "Service is $($live.Status); review manually." }
        if (@($live.ServicesDependedOn | Where-Object { $_.Status -ne 'Running' }).Count) {
            throw 'A service dependency is not running. This action does not start dependencies implicitly.'
        }
        $cim = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        $raw = [Environment]::ExpandEnvironmentVariables(([string]$cim.PathName).Trim())
        $exe = ConvertFrom-ServiceCommandLine $raw
        if (-not $exe -or $exe -notmatch '^[A-Za-z]:\\' -or
            ($exe -match '\s' -and -not $raw.StartsWith('"'))) { throw 'The service executable path is ambiguous.' }
        $exe = [IO.Path]::GetFullPath($exe)
        if ($sql) {
            $instance = if ($Name -ieq 'MSSQLSERVER') { 'MSSQLSERVER' } else { $Name.Substring(6) }
            $prefix = (Join-Path $env:ProgramFiles 'Microsoft SQL Server') + '\'
            $arguments = $raw.Substring($exe.Length + $(if ($raw.StartsWith('"')) { 2 } else { 0 })).Trim()
            if (-not $exe.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
                $exe -notmatch '\\MSSQL\\Binn\\sqlservr\.exe$' -or
                ($arguments -and $arguments -notmatch ('^-s\s*"?'+[regex]::Escape($instance)+'"?$')) -or
                ($Name -ine 'MSSQLSERVER' -and -not $arguments)) { throw 'Nonstandard SQL executable or service arguments; review the instance in SQL Server Configuration Manager.' }
        } else {
            $expected = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
            if ($raw.Trim('"') -ine $expected -or $exe -ine $expected) { throw 'Nonstandard OpenSSH executable or service arguments; review manually.' }
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
            $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw 'A valid Microsoft signature could not be verified; no startup change was made.'
        }
        if (-not $sql) {
            $config = Join-Path $env:ProgramData 'ssh\sshd_config'
            if (-not (Test-Path -LiteralPath $config -PathType Leaf)) { throw 'No existing sshd_config; review initial setup manually.' }
            Invoke-Native $exe @('-t','-f',$config) | Out-Null
        }
        $prior = Get-ServiceStartMode $live
        if ($prior -eq 'Disabled') { Set-Service -Name $Name -StartupType Manual -ErrorAction Stop }
        try {
            if ($live.Status -ne 'Running') { Start-Service -Name $Name -ErrorAction Stop }
        } catch {
            if ($prior -eq 'Disabled' -and (Get-Service -Name $Name -ErrorAction Stop).Status -eq 'Stopped') {
                Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
            }
            throw
        }
    } "Requested $Choice; initial state=$($service.Status)/$start." 'Change only the named service; preserve any existing enabled startup type.'
}

function Invoke-PracticeSqlReport {
    foreach ($service in @(Get-Service -ErrorAction Stop | Where-Object { Test-PracticeSqlEngine $_.Name })) {
        $state = "$($service.Status)/$(Get-ServiceStartMode $service)"
        try {
            $listeners = @(Get-PracticeServiceTcp $service.Name)
            $ports = @($listeners | ForEach-Object { "[$($_.LocalAddress)]:$($_.LocalPort)" })
            $detail = if ($ports.Count) { $ports -join ', ' } else { 'none observed' }
            Add-Result SQL $service.Name REVIEW "State=$state; local TCP listeners: $detail. Client access not tested." 'From an authorized client, connect to the intended instance using its configured transport and run a read-only test query.'
        } catch {
            Add-Result SQL $service.Name REVIEW "State=$state; local TCP listener inventory unavailable. Client access not tested." ''
        }
    }
}

function Initialize-RequiredServices {
    $script:ProtectedServices=@{}; $script:RequiredLogical=@{}; $script:RequiredPrimaryServices=@{}
    $script:PracticePreserveOnly = @{}
    $script:RequiredServiceOrder=New-Object 'System.Collections.Generic.List[string]'
    $aliases=@{
        SMB=@('LanmanServer'); RDP=@('TermService','SessionEnv','UmRdpService')
        DNS=@('DNS'); DHCP=@('DHCPServer'); IIS=@('W3SVC','WAS'); FTP=@('FTPSVC')
        SMTP=@('SMTPSVC'); WinRM=@('WinRM'); SSH=@('sshd'); Print=@('Spooler')
    }
    $sqlServices = @(Get-Service -ErrorAction Stop | Where-Object { Test-PracticeSqlEngine $_.Name } | Sort-Object Name)
    $sshService = Get-Service -Name sshd -ErrorAction SilentlyContinue
    foreach ($entry in $RequiredServices) {
        $name=[string]$entry
        if (-not $name.Trim() -or [WildcardPattern]::ContainsWildcardCharacters($name)) {
            Add-Result 'Required services' $name 'FAILED' 'Required service entry must be an exact service name or supported alias.' 'Correct RequiredServices.'; continue
        }
        if ($name -eq 'SQL') {
            if ($sqlServices.Count -eq 1) {
                Add-RequiredServiceProtection $sqlServices[0].Name 'Required by SQL (only installed engine)' -Primary
            } else {
                Add-Result 'Required services' SQL REVIEW "The SQL alias requires exactly one installed engine; found $($sqlServices.Count)." 'With multiple instances, pass the exact service names or select them individually.'
            }
            continue
        }
        if ($aliases.ContainsKey($name)) {
            $script:RequiredLogical[$name]=$true
            $found=$false
            foreach ($candidate in $aliases[$name]) {
                $service=Get-Service -Name $candidate -ErrorAction SilentlyContinue
                if ($null -ne $service) {
                    $found=$true; $primary=($name -ne 'RDP' -or $candidate -eq 'TermService')
                    Add-RequiredServiceProtection $service.Name "Required by $name" -Primary:$primary
                }
            }
            if (-not $found) { Add-Result 'Required services' $name 'FAILED' 'No installed service matches this required role.' 'Review the README and installed roles; no role was created.' }
        } else { Add-RequiredServiceProtection $name "Explicitly required: $name" -Primary }
    }
    if ($RequiredShares.Count) {
        $script:RequiredLogical['SMB']=$true
        Add-RequiredServiceProtection 'LanmanServer' 'Required shares' -Primary
    }
    $script:PracticePendingOff = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $sshService) {
        Invoke-Check 'OpenSSH decision' { Invoke-PracticeServicePrompt $sshService }
    } else {
        Add-Result 'Required services' SSH SKIPPED 'OpenSSH Server (sshd) is not installed; no prompt or installation.' ''
    }
    if (-not $sqlServices.Count) {
        Add-Result 'Required services' SQL SKIPPED 'No SQL Server Database Engine is installed; no prompt or installation.' ''
    }
    foreach ($sqlService in $sqlServices) {
        Invoke-Check $sqlService.Name { Invoke-PracticeServicePrompt $sqlService }
    }
    foreach ($offName in $script:PracticePendingOff) {
        Invoke-Check "$offName shutdown" { Set-SelectedService $offName 'N' }
    }
    $protectedList = @($script:ProtectedServices.Keys | Sort-Object)
    if ($protectedList.Count) { Write-Host "Effective protected services: $($protectedList -join ', ')" -ForegroundColor Cyan }
    Add-Result 'System time' 'Clock and sync' SKIPPED 'No system clock, time zone, Windows Time, or NTP configuration action is scheduled.' ''
    # Start dependencies before their consumers; retain non-disabled dependency start modes.
    foreach ($name in $script:RequiredServiceOrder) {
        $script:ServiceDecisions[$name]='Y'
        if ($name -notin @('LanmanServer','TermService')) { Invoke-Check $name { Set-SelectedService $name 'Y' } }
    }
}

function Set-SelectedService {
    param([string]$Name, [string]$Choice)
    if ($Name -in @('W32Time','vmictimesync')) {
        Add-Result 'System time' $Name SKIPPED 'Time synchronization service state and startup mode are preserved.' ''
        return
    }
    if ($Name -eq 'sshd' -or (Test-PracticeSqlEngine $Name)) {
        Invoke-PracticeServiceChange -Name $Name -Choice $Choice
        return
    }
    $service = Get-Service -Name $Name -ErrorAction Stop
    $protected=Test-ServiceProtected $Name
    if ($Choice -eq 'N' -and $protected) {
        $script:ServiceDecisions[$Name]='Y'
        Add-Result 'Required services' $Name 'REVIEW' "N was refused: $($script:ProtectedServices[$Name]). Service was retained." 'Change RequiredServices only after reviewing the README.'
        return
    }
    $senderInfo = Get-Variable -Name PSSenderInfo -ErrorAction SilentlyContinue
    if ($Choice -eq 'N' -and $Name -eq 'WinRM' -and $null -ne $senderInfo -and $null -ne $senderInfo.Value) {
        Add-Result 'Services' $Name 'REVIEW' 'PowerShell remoting session detected; disabling WinRM was refused.' 'Use the local console to review WinRM.'
        return
    }
    if ($Choice -eq 'N' -and $Name -eq 'TermService' -and (Test-RemoteSession)) {
        Add-Result 'Services' $Name 'REVIEW' 'Remote session detected; disabling Remote Desktop was refused.' 'Use the local console to review RDP.'
        return
    }
    if ($script:IsDomainController -and $Name -in @('DNS','DHCPServer','LanmanServer','Netlogon','NTDS','DFSR','Kdc')) {
        Add-Result 'Services' $Name 'REVIEW' 'Domain controller role service was retained.' 'Review domain role requirements.'
        return
    }
    if ($Choice -eq 'N' -and $Name -eq 'TermService') {
        # UmRdpService and SessionEnv are part of the Remote Desktop stack and
        # would otherwise block the scored TermService disable.
        foreach ($dependencyName in @('UmRdpService','SessionEnv')) {
            $dependencyService=Get-Service -Name $dependencyName -ErrorAction SilentlyContinue
            if ($null -ne $dependencyService -and [string]$dependencyService.Status -ne 'Stopped') {
                try {
                    Stop-Service -Name $dependencyName -ErrorAction Stop
                    Add-Result 'Services' $dependencyName 'CHANGED' 'Stopped so TermService could be disabled with the RDP decision.' ''
                } catch {
                    Add-Result 'Services' $dependencyName 'REVIEW' $_.Exception.Message 'Stop this Remote Desktop dependency at the console before disabling TermService.'
                }
            }
        }
        $service=Get-Service -Name $Name -ErrorAction Stop
    }
    if ($Choice -eq 'N') {
        $dependents = @($service.DependentServices | Where-Object { [string]$_.Status -eq 'Running' })
        if ($dependents.Count -gt 0) {
            Add-Result 'Services' $Name 'REVIEW' ('Running dependent services: ' + (($dependents | ForEach-Object {$_.Name}) -join ', ')) 'Review dependencies at the console before stopping this service.'
            return
        }
    }
    $desiredStatus = 'Stopped'; $desiredStart = 'Disabled'
    if ($Choice -eq 'Y') {
        $desiredStatus='Running'; $desiredStart='Automatic'
        if ($protected -and -not $script:RequiredPrimaryServices.ContainsKey($Name)) {
            $desiredStart=Get-ServiceStartMode $service
            if ($desiredStart -eq 'Disabled') { $desiredStart='Manual' }
        }
    }
    Invoke-Setting 'Services' $Name {
        $current = Get-Service -Name $Name -ErrorAction Stop
        ([string]$current.Status -eq $desiredStatus) -and ((Get-ServiceStartMode $current) -eq $desiredStart)
    } {
        if ($Choice -eq 'Y') {
            if ((Get-ServiceStartMode (Get-Service -Name $Name -ErrorAction Stop)) -ne $desiredStart) { Set-Service -Name $Name -StartupType $desiredStart -ErrorAction Stop }
            if ([string](Get-Service -Name $Name -ErrorAction Stop).Status -ne 'Running') { Start-Service -Name $Name -ErrorAction Stop }
        } else {
            if ([string](Get-Service -Name $Name -ErrorAction Stop).Status -ne 'Stopped') { Stop-Service -Name $Name -ErrorAction Stop }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
        }
    } "Requested $desiredStatus / $desiredStart." "Set service $Name to $desiredStatus / $desiredStart."
}

function Invoke-ServiceDecision {
    param([string]$Label, [string[]]$Names, [string]$Warning)
    $installed = @($Names | ForEach-Object { Get-Service -Name $_ -ErrorAction SilentlyContinue })
    if ($installed.Count -eq 0) { Add-Result 'Services' $Label 'SKIPPED' 'Service is not installed.' ''; return }
    $optional=@($installed | Where-Object {-not (Test-ServiceProtected $_.Name)})
    $choice=$null
    if ($optional.Count -gt 0) {
        if ($Warning) { Write-Warning $Warning }
        $choice=Read-YesNo "Keep $Label enabled and running?"
    }
    foreach ($service in $installed) {
        $selected=$choice
        if (Test-ServiceProtected $service.Name) { $selected='Y' }
        $script:ServiceDecisions[$service.Name]=$selected
        if (-not $selected) { Add-Result 'Services' $service.Name 'REVIEW' 'No explicit Y/N decision; service was not changed.' 'Run interactively to select Y or N.' }
        else {
            Invoke-Check $service.Name { Set-SelectedService $service.Name $selected }
            # Record the effective state, not just the requested answer. A
            # protected service or a running dependent can refuse a disable.
            $current=Get-Service -Name $service.Name -ErrorAction SilentlyContinue
            if ($null -ne $current) {
                $currentMode=Get-ServiceStartMode $current
                $script:ServiceDecisions[$service.Name]=if ([string]$current.Status -eq 'Stopped' -and $currentMode -eq 'Disabled') { 'N' } else { 'Y' }
            }
        }
    }
}

function Get-SshEvidence {
    $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
    $capability = $null
    if (Get-Command Get-WindowsCapability -ErrorAction SilentlyContinue) {
        try { $capability = @(Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop | Select-Object -First 1) | Select-Object -First 1 }
        catch { $capability = $null }
    }
    $binary = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
    $sshDirectory = Join-Path $env:ProgramData 'ssh'
    $configPath = Join-Path $sshDirectory 'sshd_config'
    $listeners = @()
    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        try { $listeners = @(Get-PracticeServiceTcp 'sshd') } catch { $listeners = @() }
    }
    $firewallRules = @()
    if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
        try {
            $firewallRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
                ([string](Get-OptionalProperty $_ 'DisplayName' '')) -match '(?i)ssh|openssh' -or
                ([string](Get-OptionalProperty $_ 'Name' '')) -match '(?i)ssh|openssh'
            })
        } catch { $firewallRules = @() }
    }
    $config = [ordered]@{}
    $configExists = Test-Path -LiteralPath $configPath -PathType Leaf
    if ($configExists) {
        foreach ($line in @(Get-Content -LiteralPath $configPath -ErrorAction Stop)) {
            $trimmed = $line.Trim()
            if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
            if ($trimmed -match '^([^\s]+)\s+(.+)$') { $config[$matches[1].ToLowerInvariant()] = $matches[2].Trim() }
        }
    }
    $hostKeys = @()
    if (Test-Path -LiteralPath $sshDirectory -PathType Container) {
        $hostKeys = @(Get-ChildItem -LiteralPath $sshDirectory -Filter 'ssh_host_*_key' -File -Force -ErrorAction SilentlyContinue)
    }
    $authorizedKeys = @()
    $administratorKeys = Join-Path $sshDirectory 'administrators_authorized_keys'
    if (Test-Path -LiteralPath $administratorKeys -PathType Leaf) { $authorizedKeys += $administratorKeys }
    $userKeyPattern = Join-Path $env:SystemDrive 'Users\*\.ssh\authorized_keys'
    $authorizedKeys += @(Get-ChildItem -Path $userKeyPattern -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $capabilityState = if ($null -ne $capability) { [string](Get-OptionalProperty $capability 'State' '') } else { '' }
    $serviceState = if ($null -ne $service) { [string]$service.Status } else { 'NotInstalled' }
    $serviceStart = if ($null -ne $service) { Get-ServiceStartMode $service } else { 'NotInstalled' }
    $listenerText = @($listeners | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) PID=$($_.OwningProcess)" }) -join '; '
    $ruleText = @($firewallRules | ForEach-Object { "$([string](Get-OptionalProperty $_ 'DisplayName' '')) [$([string](Get-OptionalProperty $_ 'Enabled' ''))]" }) -join '; '
    $found = ($null -ne $service) -or ($capabilityState -and $capabilityState -ne 'NotPresent') -or
        (Test-Path -LiteralPath $binary -PathType Leaf) -or ($listeners.Count -gt 0) -or
        $configExists -or ($hostKeys.Count -gt 0) -or ($authorizedKeys.Count -gt 0)
    return [pscustomobject]@{
        Found=$found; Service=$service; ServiceStatus=$serviceState; ServiceStartMode=$serviceStart;
        Capability=$capabilityState; Binary=$binary; BinaryExists=(Test-Path -LiteralPath $binary -PathType Leaf);
        Listeners=$listeners; ListenerText=$listenerText; FirewallRules=$firewallRules; FirewallText=$ruleText;
        ConfigPath=$configPath; ConfigExists=$configExists; Config=$config;
        HostKeys=@($hostKeys | ForEach-Object { $_.FullName }); AuthorizedKeys=@($authorizedKeys);
        Protected=(Test-ServiceProtected 'sshd')
    }
}
function Invoke-SshConfigAudit {
    param($Evidence)
    if (-not $Evidence.ConfigExists) {
        Add-Result SSH 'sshd_config' SKIPPED 'No sshd_config file was found at the standard OpenSSH Server path.' ''
        return
    }
    $config = $Evidence.Config
    $get = {
        param([string]$Name)
        if ($config.Contains($Name)) { return ([string]$config[$Name]).Trim('"') }
        return ''
    }
    $findings = [System.Collections.Generic.List[string]]::new()
    $permitRoot = & $get 'permitrootlogin'
    if ($permitRoot -match '^(?i)yes$') { $findings.Add('PermitRootLogin=yes') }
    $passwordAuth = & $get 'passwordauthentication'
    if ($passwordAuth -match '^(?i)yes$') { $findings.Add('PasswordAuthentication=yes') }
    $emptyPasswords = & $get 'permitemptypasswords'
    if ($emptyPasswords -match '^(?i)yes$') { $findings.Add('PermitEmptyPasswords=yes') }
    $x11 = & $get 'x11forwarding'
    if ($x11 -match '^(?i)yes$') { $findings.Add('X11Forwarding=yes') }
    $tcpForward = & $get 'allowtcpforwarding'
    if ($tcpForward -match '^(?i)yes$') { $findings.Add('AllowTcpForwarding=yes') }
    $pubkey = & $get 'pubkeyauthentication'
    if ($pubkey -match '^(?i)no$') { $findings.Add('PubkeyAuthentication=no') }
    $maxAuth = & $get 'maxauthtries'
    $maxAuthValue=0
    if ([int]::TryParse($maxAuth,[ref]$maxAuthValue) -and $maxAuthValue -gt 6) { $findings.Add("MaxAuthTries=$maxAuthValue") }
    $grace = & $get 'logingracetime'
    $graceValue=0
    if ([int]::TryParse($grace,[ref]$graceValue) -and $graceValue -gt 120) { $findings.Add("LoginGraceTime=$graceValue") }
    if ($findings.Count) {
        Add-Result SSH 'sshd_config review' REVIEW ($findings -join '; ') 'Review these values against the scenario. This script does not rewrite sshd_config automatically.'
    } else {
        Add-Result SSH 'sshd_config review' PASS 'No weak values matched the audited OpenSSH settings (root login, password auth, empty passwords, forwarding, key auth, MaxAuthTries, LoginGraceTime).' ''
    }
    if ($Evidence.AuthorizedKeys.Count) {
        Add-Result SSH 'Authorized keys' REVIEW (($Evidence.AuthorizedKeys | ForEach-Object { [string]$_ }) -join '; ') 'Authorized key files can provide persistent access. Confirm every key against the scenario; contents are deliberately not printed.'
    } else {
        Add-Result SSH 'Authorized keys' PASS 'No administrators_authorized_keys or per-user authorized_keys file was found.' ''
    }
    if ($Evidence.HostKeys.Count) {
        Add-Result SSH 'Host keys' PASS "Host key files present: $($Evidence.HostKeys.Count)." ''
    }
}
function Invoke-SshAudit {
    $evidence = Get-SshEvidence
    $script:Inventory.Ssh = $evidence
    if (-not $evidence.Found) {
        Add-Result SSH 'OpenSSH server' SKIPPED 'No installed service or standard OpenSSH artifacts found.' ''
        return
    }
    $detail = if ($evidence.ListenerText) { $evidence.ListenerText } else { 'none observed or inventory unavailable' }
    Add-Result SSH 'OpenSSH server' REVIEW "State=$($evidence.ServiceStatus)/$($evidence.ServiceStartMode); local TCP listeners: $detail. Client access not tested." 'For required SSH, verify a login from an authorized client using the intended port.'
    Invoke-SshConfigAudit $evidence
}

function Invoke-BaselineServiceStartup {
    # AppIDSvc is a Manual/trigger service. Forcing its startup type fails on
    # images whose service ACL denies administrators, and it is unnecessary unless
    # AppLocker policy exists. It is handled separately below.
    foreach ($name in @('EventLog','EFS','PolicyAgent','Sppsvc')) {
        $service=Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            Add-Result Services "$name baseline" SKIPPED 'Service is not installed on this image.' ''
            continue
        }
        Invoke-Setting Services "$name baseline" {
            $current=Get-Service -Name $name -ErrorAction Stop
            (Get-ServiceStartMode $current) -eq 'Automatic' -and $current.Status -eq 'Running'
        } {
            $current=Get-Service -Name $name -ErrorAction Stop
            if ((Get-ServiceStartMode $current) -ne 'Automatic') { Set-Service -Name $name -StartupType Automatic -ErrorAction Stop }
            if ($current.Status -ne 'Running') { Start-Service -Name $name -ErrorAction Stop }
        } 'Baseline services should be Automatic and Running where the image supports them.' 'Start the service and verify its dependencies; report a platform limitation instead of forcing a disabled service.'
    }
    $appId = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
    if ($null -eq $appId) {
        Add-Result Services 'AppIDSvc baseline' SKIPPED 'Service is not installed on this image.' ''
        return
    }
    $appLockerPolicy = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
    if (-not $appLockerPolicy) {
        Add-Result Services 'AppIDSvc baseline' PASS "Status=$($appId.Status)/$(Get-ServiceStartMode $appId); no AppLocker policy is configured, so the Manual trigger service is left at its default." ''
        return
    }
    if ($appId.Status -eq 'Running') {
        Add-Result Services 'AppIDSvc baseline' PASS "Status=$($appId.Status)/$(Get-ServiceStartMode $appId); AppLocker policy exists and the service is running." ''
        return
    }
    try {
        Start-Service -Name AppIDSvc -ErrorAction Stop
        $after = Get-Service -Name AppIDSvc -ErrorAction Stop
        if ($after.Status -ne 'Running') { throw "AppIDSvc reports $($after.Status) after Start-Service." }
        Add-Result Services 'AppIDSvc baseline' CHANGED "Started AppIDSvc for the configured AppLocker policy; status=$($after.Status), start mode remains $(Get-ServiceStartMode $after)." ''
    } catch {
        Add-Result Services 'AppIDSvc baseline' REVIEW "AppLocker policy exists but AppIDSvc could not be started: $($_.Exception.Message)" 'Start the service manually or verify the AppLocker policy; a service ACL may block the change.'
    }
}
function Read-ConfigureAutomaticUpdatesMode {
    Write-Host 'Configure Automatic Updates options (same radio buttons as the GPO):' -ForegroundColor Cyan
    Write-Host '  [2] Notify for download and auto-install' -ForegroundColor Gray
    Write-Host '  [3] Automatically download updates and notify for install (GPO default)' -ForegroundColor Gray
    Write-Host '  [4] Automatically download updates and scheduled install' -ForegroundColor Gray
    for ($attempt=1; $attempt -le 3; $attempt++) {
        $answer = (Read-Host 'Choose the Configure Automatic Updates option [2/3/4]').Trim()
        if ($answer -in @('2','3','4')) { return [int]$answer }
        Write-Warning 'Enter 2, 3, or 4. Nothing is applied by default.'
    }
    Write-Warning 'No valid Configure Automatic Updates option was received; the policy was not changed.'
    return $null
}
function Get-AutomaticUpdatesPlan {
    param([string]$Decision='', [int]$Mode=0)
    if ($Decision -eq 'Y' -and $Mode -in @(2,3,4)) {
        $label = switch ($Mode) {
            2 { 'notify for download and auto-install' }
            3 { 'automatically download updates and notify for install' }
            4 { 'automatically download updates and schedule install' }
        }
        return [pscustomobject]@{ Apply=$true; NoAutoUpdate=0; AUOptions=$Mode; Status='PASS';
            Evidence="Configure Automatic Updates is Enabled with option $Mode ($label)."
            Recommendation='Configure Automatic Updates is set at Computer Configuration > Administrative Templates > Windows Components > Windows Update > Manage end user experience.' }
    }
    if ($Decision -eq 'Y') {
        return [pscustomobject]@{ Apply=$false; NoAutoUpdate=$null; AUOptions=$null; Status='REVIEW';
            Evidence='Automatic updates were enabled, but no Configure Automatic Updates option was selected.'
            Recommendation='Run again and choose 2, 3, or 4 to apply the GPO radio button (NoAutoUpdate=0 with AUOptions=2, 3, or 4).' }
    }
    if ($Decision -eq 'N') {
        return [pscustomobject]@{ Apply=$true; NoAutoUpdate=1; AUOptions=$null; Status='SKIPPED';
            Evidence='Automatic updates are off by operator decision.'
            Recommendation='Answer Y for the Windows Update question and pick 2, 3, or 4 to enable Configure Automatic Updates.' }
    }
    return [pscustomobject]@{ Apply=$false; NoAutoUpdate=$null; AUOptions=$null; Status='REVIEW';
        Evidence='No Windows Update decision was recorded; the Configure Automatic Updates policy was not changed.'
        Recommendation='Run interactively and answer the Windows Update question: Y enables automatic updates and asks for option 2, 3, or 4; N disables them.' }
}
function Invoke-AutomaticUpdatesPolicy {
    param([string]$Decision='', [int]$Mode=0)
    $updatePolicy='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $auPolicy="$updatePolicy\AU"
    $plan=Get-AutomaticUpdatesPlan -Decision $Decision -Mode $Mode
    if ($plan.Apply) {
        Set-RegistryBaseline Updates "$auPolicy" NoAutoUpdate $plan.NoAutoUpdate
        if ($plan.AUOptions) { Set-RegistryBaseline Updates "$auPolicy" AUOptions $plan.AUOptions }
    }
    # A daily detection cadence belongs with every enabled automatic-update mode.
    # 22 hours is the ADMX maximum and is therefore at least once per day.
    if ($Decision -eq 'Y' -and $Mode -in @(2,3,4) -and $plan.Apply) {
        Set-RegistryBaseline Updates "$auPolicy" DetectionFrequencyEnabled 1
        $frequency = Get-RegistryState $auPolicy DetectionFrequency
        $frequencyText = if ($frequency.Exists) { [string]$frequency.Value } else { 'not set' }
        Invoke-Setting Updates 'Daily update detection frequency' {
            $current = Get-RegistryState $auPolicy DetectionFrequency
            if (-not $current.Exists) { return $false }
            $hours=0
            return [int]::TryParse([string]$current.Value,[ref]$hours) -and $hours -ge 1 -and $hours -le 22
        } {
            if (-not (Test-Path -LiteralPath $auPolicy)) { New-Item -Path $auPolicy -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath $auPolicy -Name DetectionFrequency -Value 22 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        } "Current=$frequencyText; required 1-22 hours (22 is the ADMX maximum and checks at least daily)." 'Set Automatic Updates detection frequency to 22 hours; a governing GPO may override it. Microsoft documents that this policy has effect only with an intranet/WSUS update source.'
        if ($Mode -eq 4) {
            Set-RegistryBaseline Updates "$auPolicy" ScheduledInstallDay 0
            $installTime = Get-RegistryState $auPolicy ScheduledInstallTime
            $validTime=$false
            if ($installTime.Exists) {
                $hour=0
                $validTime=[int]::TryParse([string]$installTime.Value,[ref]$hour) -and $hour -ge 0 -and $hour -le 23
            }
            if (-not $validTime) { Set-RegistryBaseline Updates "$auPolicy" ScheduledInstallTime 3 }
            else { Add-Result Updates 'Scheduled install time' PASS "Existing ScheduledInstallTime=$($installTime.Value) was preserved with the new daily schedule." '' }
        }
    }
    $state=Get-RegistryState $auPolicy NoAutoUpdate
    $options=Get-RegistryState $auPolicy AUOptions
    $frequencyState=Get-RegistryState $auPolicy DetectionFrequency
    $frequencyEnabled=Get-RegistryState $auPolicy DetectionFrequencyEnabled
    $installDay=Get-RegistryState $auPolicy ScheduledInstallDay
    $installTime=Get-RegistryState $auPolicy ScheduledInstallTime
    $wsus=Get-RegistryState $updatePolicy WUServer
    $useWsus=Get-RegistryState $auPolicy UseWUServer
    $noAutoUpdateText = if ($state.Exists) { [string]$state.Value } else { 'not set' }
    $optionsText = if ($options.Exists) { [string]$options.Value } else { 'not set' }
    $policyMatches=$plan.Apply -and $state.Exists -and ([string]$state.Value -eq [string]$plan.NoAutoUpdate)
    if ($plan.Apply -and $plan.AUOptions) {
        $policyMatches=$policyMatches -and $options.Exists -and ([string]$options.Value -eq [string]$plan.AUOptions)
    }
    $status = if ($plan.Apply) { if ($policyMatches) { $plan.Status } else { 'REVIEW' } } else { $plan.Status }
    Add-Result Updates 'Configure Automatic Updates' $status "$($plan.Evidence) NoAutoUpdate=$noAutoUpdateText; AUOptions=$optionsText; WSUS=$($wsus.Value); UseWUServer=$($useWsus.Value)" $plan.Recommendation
    $frequencyText = if ($frequencyState.Exists) { [string]$frequencyState.Value } else { 'not set' }
    $frequencyEnabledText = if ($frequencyEnabled.Exists) { [string]$frequencyEnabled.Value } else { 'not set' }
    $installDayText = if ($installDay.Exists) { [string]$installDay.Value } else { 'not set' }
    $installTimeText = if ($installTime.Exists) { [string]$installTime.Value } else { 'not set' }
    $script:Inventory.UpdatePolicy = [pscustomobject]@{
        NoAutoUpdate=$noAutoUpdateText; AUOptions=$optionsText;
        DetectionFrequencyEnabled=$frequencyEnabledText;
        DetectionFrequency=$frequencyText;
        ScheduledInstallDay=$installDayText;
        ScheduledInstallTime=$installTimeText
    }
    if ($Decision -eq 'Y' -and (Get-Service -Name wuauserv -ErrorAction SilentlyContinue)) {
        Invoke-Setting Updates 'Windows Update service start mode' {
            (Get-ServiceStartMode (Get-Service -Name wuauserv -ErrorAction Stop)) -ne 'Disabled'
        } {
            Set-Service -Name wuauserv -StartupType Automatic -ErrorAction Stop
        } 'Automatic Updates needs the Windows Update service (wuauserv) to be enabled.' 'Re-enable the Windows Update service if the scenario disables it.'
    }
}
function Invoke-WindowsUpdateDecision {
    $service = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        $script:AutomaticUpdatesDecision=$null
        $script:AutomaticUpdatesMode=$null
        Add-Result 'Services' 'Windows Update' SKIPPED 'The Windows Update service (wuauserv) is not installed on this image.' 'Configure Automatic Updates cannot be enforced without the Windows Update service.'
        return
    }
    Write-Warning 'Y enables the Windows Update service and the Configure Automatic Updates policy (Computer Configuration > Administrative Templates > Windows Components > Windows Update > Manage end user experience). N disables both. No update is ever downloaded or installed by this script.'
    $choice = Read-YesNo 'Enable Windows Update automatic updates? Y enables them; N disables them'
    if ($choice -eq 'N') {
        $script:AutomaticUpdatesDecision='N'
        $script:AutomaticUpdatesMode=$null
        $script:ServiceDecisions['wuauserv']='N'
        Invoke-Check 'wuauserv' { Set-SelectedService 'wuauserv' 'N' }
        return
    }
    if ($choice -ne 'Y') {
        $script:AutomaticUpdatesDecision=$null
        $script:AutomaticUpdatesMode=$null
        $script:ServiceDecisions['wuauserv']=$null
        Add-Result 'Services' 'wuauserv' REVIEW 'No valid Y/N answer was received; the Windows Update service and the automatic-updates policy were not changed.' 'Run interactively and answer Y or N for Windows Update.'
        return
    }
    $mode = Read-ConfigureAutomaticUpdatesMode
    $script:AutomaticUpdatesDecision='Y'
    $script:AutomaticUpdatesMode=$mode
    $script:ServiceDecisions['wuauserv']='Y'
    Invoke-Check 'wuauserv' { Set-SelectedService 'wuauserv' 'Y' }
    if ($null -eq $mode) {
        Add-Result Updates 'Configure Automatic Updates' REVIEW 'Automatic updates were enabled, but no Configure Automatic Updates option was selected.' 'Run again and choose 2, 3, or 4 to apply the GPO radio button (NoAutoUpdate=0 with AUOptions=2, 3, or 4).'
    }
}

function Invoke-RdpDecision {
    if (-not $Apply -or $WhatIfPreference) { return }
    $choice=if (Test-ServiceProtected 'TermService') { 'Y' } else {
        Read-YesNo 'Enable inbound Remote Desktop? Y enables RDP and preserves rule scope; N disables it from the local console'
    }
    $script:NetworkRequested['RDP']=$choice
    if (-not $choice) { return }
    if ($choice -eq 'N' -and (Test-RemoteSession)) {
        Add-Result 'Remote access' 'RDP' REVIEW 'Remote session detected. RDP shutdown was refused; generic firewall cleanup will preserve it.' 'Use the VM console.'
        return
    }
    $path='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $policy=Get-RegistryState 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDenyTSConnections'
    $port=Get-RdpConfiguredPort
    $deny=if ($choice -eq 'Y') { 0 } else { 1 }
    if ($policy.Exists -and [string]$policy.Value -ne [string]$deny) {
        Add-Result 'Remote access' 'RDP' REVIEW 'Governing policy conflicts with the requested state; local RDP was not changed.' 'Review the governing policy at the console.'
        return
    }
    if ($choice -eq 'N') {
        foreach ($svc in 'SessionEnv','UmRdpService') {
            if (Test-ServiceProtected $svc) {
                Add-Result 'Remote access' 'RDP' REVIEW "Required helper $svc prevents RDP shutdown." ''
                return
            }
        }
        if (-not $script:CallerCmdlet.ShouldProcess('RDP','Stop RDP services and disable inbound Remote Desktop')) { return }
    }
    Set-SelectedService 'TermService' $choice
    $service=Get-Service -Name TermService -ErrorAction Stop
    if ($choice -eq 'N' -and -not (Test-CYPatServiceOff 'TermService')) {
        Add-Result 'Remote access' 'RDP' REVIEW 'Shutdown was not verified; RDP firewall rules were left unchanged.' ''
        return
    }
    if ($choice -eq 'Y' -and $service.Status -ne 'Running') {
        Add-Result 'Remote access' 'RDP' REVIEW 'TermService did not reach Running; RDP firewall rules were left unchanged.' ''
        return
    }
    Set-RegistryBaseline 'Remote access' $path 'fDenyTSConnections' $deny
    if ([string](Get-RegistryState $path 'fDenyTSConnections').Value -ne [string]$deny) {
        Add-Result 'Remote access' 'RDP' REVIEW 'The listener setting did not verify; firewall rules were left unchanged.' ''
        return
    }
    if ($choice -eq 'Y') {
        $script:NetworkOutcome['RDP']='Keep'
        if ($null -ne $port) {
            Invoke-ExistingServiceFirewall 'RemoteDesktop-UserMode-In-TCP' 'TCP' $port $true -VerifyOnly
            Invoke-ExistingServiceFirewall 'RemoteDesktop-UserMode-In-UDP' 'UDP' $port $true -VerifyOnly
        }
    } else {
        $script:NetworkOutcome['RDP']='OffVerified'
        if ($null -ne $port -and -not (Test-CYPatPortProtected $port)) {
            Invoke-ExistingServiceFirewall 'RemoteDesktop-UserMode-In-TCP' 'TCP' $port $false
            Invoke-ExistingServiceFirewall 'RemoteDesktop-UserMode-In-UDP' 'UDP' $port $false
        }
    }
}

function Invoke-RemoteAssistanceDecision {
    $path='HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
    $state=Get-RegistryState $path fAllowToGetHelp
    $current=if ($state.Exists) { [string]$state.Value } else { 'not set' }
    if (-not $Apply) {
        Add-Result 'Remote access' 'Remote Assistance' REVIEW "fAllowToGetHelp=$current" 'Run with -Apply and answer Y to enable or N to disable Remote Assistance.'
        return
    }
    if ($NonInteractive) {
        Add-Result 'Remote access' 'Remote Assistance' REVIEW "fAllowToGetHelp=$current; NonInteractive mode cannot ask the enable/disable question." 'Run interactively and answer Y to enable or N to disable Remote Assistance.'
        return
    }
    Write-Warning 'Remote Assistance allows another user to view or control this session. Enable it only when the scenario requires it.'
    $choice=Read-YesNo 'Enable Remote Assistance? Y enables it; N disables it'
    if ($choice -eq 'Y') {
        $script:RemoteAssistanceDecision='Y'
        Set-RegistryBaseline 'Remote access' $path fAllowToGetHelp 1
        return
    }
    if ($choice -eq 'N') {
        $script:RemoteAssistanceDecision='N'
        Set-RegistryBaseline 'Remote access' $path fAllowToGetHelp 0
        return
    }
    Add-Result 'Remote access' 'Remote Assistance' REVIEW "fAllowToGetHelp=$current; no valid Y/N answer was received." 'Run again and answer Y to enable or N to disable Remote Assistance.'
}

function Get-RdpConfiguredPort {
    $state=Get-RegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'
    if (-not $state.Exists) { return 3389 }
    $port=0
    if ([int]::TryParse([string]$state.Value,[ref]$port) -and $port -gt 0 -and $port -le 65535) { return $port }
    Add-Result 'Remote access' 'RDP port' 'FAILED' 'Configured RDP port is unreadable or outside 1-65535.' 'Review the listener at the local console.'
    return $null
}

function Invoke-ExistingServiceFirewall {
    param([string]$Name,[string]$Protocol,[int]$Port,[bool]$Enabled=$true,[switch]$VerifyOnly)
    Invoke-Check $Name {
        $rules=@(Get-NetFirewallRule -Name $Name -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
        if ($rules.Count -ne 1) { Add-Result 'Required firewall' $Name 'REVIEW' 'Exactly one active built-in rule was not found.' 'Review service firewall rules; no rule was created.'; return }
        $rule=$rules[0]
        $filters=@(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop)
        $valid=([string](Get-CoreProperty $rule 'Direction') -eq 'Inbound') -and ([string](Get-CoreProperty $rule 'Action') -eq 'Allow') -and $filters.Count -eq 1
        if ($valid) {
            $actualProtocol=[string](Get-CoreProperty $filters[0] 'Protocol')
            $ports=@(Get-CoreProperty $filters[0] 'LocalPort')
            $protocolNumber='6'; if ($Protocol -eq 'UDP') { $protocolNumber='17' }
            $valid=($actualProtocol -in @($Protocol,$protocolNumber)) -and $ports.Count -eq 1 -and [string]$ports[0] -eq [string]$Port
        }
        if (-not $valid) { Add-Result 'Required firewall' $Name 'REVIEW' "Rule action/direction/port conflicts with required inbound Allow $Protocol/$Port." 'Review the existing rule or configured listener; port and scope were not changed.'; return }
        $desired=[string]$Enabled
        $test={ [string](Get-NetFirewallRule -Name $Name -PolicyStore ActiveStore -ErrorAction Stop).Enabled -eq $desired }
        if ($VerifyOnly) {
            $status='REVIEW'; if (& $test) { $status='PASS' } elseif ($Apply) { $status='FAILED' }
            Add-Result 'Required firewall' $Name $status "Active inbound Allow $Protocol/$Port; expected Enabled=$desired." 'Review effective firewall policy.'
            return
        }
        $gpo=([string](Get-CoreProperty $rule 'PolicyStoreSourceType') -eq 'GroupPolicy')
        Invoke-Setting 'Required firewall' $Name $test {
            Set-NetFirewallRule -Name $Name -PolicyStore PersistentStore -Enabled $desired -ErrorAction Stop | Out-Null
        } "Active inbound Allow $Protocol/$Port; expected Enabled=$desired." 'Enable or disable only this existing local built-in service rule.' -Manual:$gpo
    }
}

function Invoke-RequiredServiceFirewall {
    param([switch]$VerifyOnly)
    if ($script:RequiredLogical.ContainsKey('SMB') -and $VerifyOnly) { Invoke-ExistingServiceFirewall 'FPS-SMB-In-TCP' 'TCP' 445 $true -VerifyOnly }
    if ($script:RequiredLogical.ContainsKey('RDP') -and $VerifyOnly) {
        $port=Get-RdpConfiguredPort
        if ($null -ne $port) {
            Invoke-ExistingServiceFirewall 'RemoteDesktop-UserMode-In-TCP' 'TCP' $port $true -VerifyOnly:$VerifyOnly
            Invoke-ExistingServiceFirewall 'RemoteDesktop-UserMode-In-UDP' 'UDP' $port $true -VerifyOnly:$VerifyOnly
        }
    }
}

function Invoke-RequiredServicesVerification {
    foreach ($name in $script:ProtectedServices.Keys) {
        Invoke-Check $name {
            $service=Get-Service -Name $name -ErrorAction SilentlyContinue
            $valid=$null -ne $service -and [string]$service.Status -eq 'Running' -and (Get-ServiceStartMode $service) -ne 'Disabled'
            $status='REVIEW'; if ($valid) { $status='PASS' } elseif ($Apply) { $status='FAILED' }
            Add-Result 'Required services' $name $status "Required service must be running and not disabled: $($script:ProtectedServices[$name])." 'Review required service state and dependencies.'
        }
    }
    if ($script:RequiredLogical.ContainsKey('RDP')) {
        $state=Get-RegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
        $status='REVIEW'; if ($state.Exists -and [int]$state.Value -eq 0) { $status='PASS' } elseif ($Apply) { $status='FAILED' }
        Add-Result 'Required services' 'RDP listener' $status 'Required RDP listener must have fDenyTSConnections=0.' 'Review RDP at the console.'
    }
    Invoke-RequiredServiceFirewall -VerifyOnly
}


# Policy planning and read-only inventory. Every apply path uses Invoke-Setting.
function Get-AccountPolicyPlan {
    param([hashtable]$Policy,[hashtable]$Baseline)
    $delta = [ordered]@{}; $issues = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $Baseline.Keys) {
        if ($name -in @('LockoutDuration','ResetLockoutCount')) { continue }
        $desired = [int]$Baseline[$name]; $current = 0
        if ($Policy.ContainsKey($name)) {
            if (-not [int]::TryParse([string]$Policy[$name],[ref]$current)) {
                $issues.Add("$name has an unreadable value; review manually."); continue
            }
        } else { $delta[$name] = $desired; continue }
        $needsChange = switch ($name) {
            'MaximumPasswordAge' { $current -le 0 -or $current -gt $desired }
            'LockoutBadCount' { $current -lt 5 -or $current -gt $desired }
            'PasswordComplexity' { $current -ne 1 }
            'ClearTextPassword' { $current -ne 0 }
            default { $current -lt $desired }
        }
        if ($needsChange) { $delta[$name] = $desired }
    }
    $reset = [int]$Baseline.ResetLockoutCount; $duration = [int]$Baseline.LockoutDuration
    $validReset = $true; $validDuration = $true
    if ($Policy.ContainsKey('ResetLockoutCount')) {
        $raw = 0; $validReset = [int]::TryParse([string]$Policy.ResetLockoutCount,[ref]$raw)
        if ($validReset -and $raw -gt $reset) { $reset = $raw }
        if (-not $validReset) { $issues.Add('ResetLockoutCount is unreadable; review lockout settings manually.') }
    }
    if ($Policy.ContainsKey('LockoutDuration')) {
        $raw = 0; $validDuration = [int]::TryParse([string]$Policy.LockoutDuration,[ref]$raw)
        if ($validDuration -and $raw -eq 0) {
            $issues.Add('Lockout duration is indefinite (administrator must unlock). Review before changing it.'); $duration = 0
        } elseif ($validDuration -and $raw -gt $duration) { $duration = $raw }
        if (-not $validDuration) { $issues.Add('LockoutDuration is unreadable; review lockout settings manually.') }
    }
    if ($validReset -and $validDuration) {
        if ($duration -gt 0) { $duration = [Math]::Max($duration,$reset) }
        if (-not $Policy.ContainsKey('ResetLockoutCount') -or [int]$Policy.ResetLockoutCount -lt $reset) { $delta.ResetLockoutCount = $reset }
        if ($duration -gt 0 -and (-not $Policy.ContainsKey('LockoutDuration') -or [int]$Policy.LockoutDuration -lt $duration)) { $delta.LockoutDuration = $duration }
    }
    # Never emit an invalid minimum-age/maximum-age pair.
    $minAge = if ($delta.Contains('MinimumPasswordAge')) { [int]$delta.MinimumPasswordAge } elseif ($Policy.ContainsKey('MinimumPasswordAge')) { $x=0; if ([int]::TryParse([string]$Policy.MinimumPasswordAge,[ref]$x)) { $x } else { 0 } } else { 0 }
    $maxAge = if ($delta.Contains('MaximumPasswordAge')) { [int]$delta.MaximumPasswordAge } elseif ($Policy.ContainsKey('MaximumPasswordAge')) { $x=0; if ([int]::TryParse([string]$Policy.MaximumPasswordAge,[ref]$x)) { $x } else { 0 } } else { 0 }
    if ($maxAge -gt 0 -and $minAge -ge $maxAge) {
        $delta.Remove('MinimumPasswordAge'); $delta.Remove('MaximumPasswordAge')
        $issues.Add('Minimum password age must be lower than maximum password age; reconcile manually.')
    }
    [pscustomobject]@{ Delta=$delta; Issues=@($issues) }
}
function Test-AuditCoverage { param([int]$Actual,[int]$Required); return ($Actual -band $Required) -eq $Required }
function Test-BroadExecutableExclusion { param([string]$Extension); return $Extension.Trim().TrimStart('.').ToLowerInvariant() -eq 'exe' }
function Get-OptionalProperty {
    param($Object,[string]$Name,$Default=$null)
    if ($null -eq $Object) { return $Default }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }; return $Default
}
function ConvertFrom-SecureStringToPlainText {
    param([securestring]$Value)
    if ($null -eq $Value -or $Value.Length -eq 0) { return '' }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) } }
}
function Read-KnownPassword {
    param([string]$UserName)
    $senderInfo=Get-Variable -Name PSSenderInfo -ErrorAction SilentlyContinue
    if ([Environment]::UserInteractive -and ($null -eq $senderInfo -or $null -eq $senderInfo.Value)) {
        try {
            $credential=Get-Credential -UserName $UserName -Message "Paste or type the known password for $UserName. Cancel to skip this account." -ErrorAction Stop
            if ($null -eq $credential) { return $null }
            $enteredUser=([string]$credential.UserName -split '\\')[-1]
            if ($enteredUser -ine $UserName) {
                Write-Warning "The credential dialog named $enteredUser instead of $UserName; this account was skipped."
                return $null
            }
            return $credential.Password
        } catch {
            Write-Warning 'The credential dialog was unavailable; using the masked console prompt.'
        }
    }
    return Read-Host "Known/current password for $UserName (blank if unknown)" -AsSecureString
}
function Test-PasswordComplexity {
    param([string]$Password,[int]$MinimumLength=$KnownPasswordMinimumLength)
    if ([string]::IsNullOrEmpty($Password) -or $Password.Length -lt $MinimumLength) { return $false }
    $classes = 0
    if ($Password -match '[a-z]') { $classes++ }
    if ($Password -match '[A-Z]') { $classes++ }
    if ($Password -match '\d') { $classes++ }
    if ($Password -match '[^a-zA-Z0-9]') { $classes++ }
    return $classes -ge 3
}
function New-ComplexPassword {
    param([int]$Length=$GeneratedPasswordLength)
    $upper='ABCDEFGHJKLMNPQRSTUVWXYZ'; $lower='abcdefghijkmnopqrstuvwxyz'
    $digits='23456789'; $symbols='!@#$%^&*_-+='
    $sets=@($upper,$lower,$digits,$symbols); $all=($sets -join '')
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        do {
            $chars=New-Object 'System.Collections.Generic.List[char]'
            foreach ($set in $sets) { $chars.Add($set[(Get-SecureRandomIndex $rng $set.Length)]) }
            while ($chars.Count -lt $Length) { $chars.Add($all[(Get-SecureRandomIndex $rng $all.Length)]) }
            for ($i=0; $i -lt $chars.Count; $i++) {
                $j=Get-SecureRandomIndex $rng $chars.Count
                $tmp=$chars[$i]; $chars[$i]=$chars[$j]; $chars[$j]=$tmp
            }
            $candidate=-join $chars
        } until (Test-PasswordComplexity $candidate 10)
        return $candidate
    } finally { $rng.Dispose() }
}
function Get-SecureRandomIndex {
    param([Security.Cryptography.RandomNumberGenerator]$Generator,[int]$ExclusiveMax)
    $bytes=New-Object byte[] 4
    do {
        $Generator.GetBytes($bytes)
        $value=[BitConverter]::ToUInt32($bytes,0)
        $limit=[uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$ExclusiveMax)
    } while ($value -ge $limit)
    return [int]($value % [uint32]$ExclusiveMax)
}
function Initialize-AccountProbe {
    # Compiled once per session. NetUserGetInfo gives the bad-password count and the
    # lockout flag; LogonUser tests exactly one password and never impersonates.
    if ('CYPatAccountProbe.Probe' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace CYPatAccountProbe
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct USER_INFO_3
    {
        public IntPtr name;
        public IntPtr password;
        public uint passwordAge;
        public uint privilege;
        public IntPtr homeDir;
        public IntPtr comment;
        public uint flags;
        public IntPtr scriptPath;
        public uint authFlags;
        public IntPtr fullName;
        public IntPtr userComment;
        public IntPtr parameters;
        public IntPtr workstations;
        public uint lastLogon;
        public uint lastLogoff;
        public uint accountExpires;
        public uint maxStorage;
        public uint unitsPerWeek;
        public IntPtr logonHours;
        public uint badPasswordCount;
        public uint logonCount;
        public IntPtr logonServer;
        public uint countryCode;
        public uint codePage;
        public uint userId;
        public uint primaryGroupId;
        public IntPtr profile;
        public IntPtr homeDirDrive;
        public uint passwordExpired;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct USER_MODALS_INFO_3
    {
        public uint lockoutDuration;
        public uint lockoutObservationWindow;
        public uint lockoutThreshold;
    }

    public sealed class AccountState
    {
        public int BadAttempts;
        public bool Locked;
    }

    internal static class NativeMethods
    {
        [DllImport("netapi32.dll", CharSet=CharSet.Unicode)]
        internal static extern int NetUserGetInfo(string server, string user, int level, out IntPtr buffer);

        [DllImport("netapi32.dll", CharSet=CharSet.Unicode)]
        internal static extern int NetUserModalsGet(string server, int level, out IntPtr buffer);

        [DllImport("netapi32.dll")]
        internal static extern int NetApiBufferFree(IntPtr buffer);

        [DllImport("advapi32.dll", EntryPoint="LogonUserW", CharSet=CharSet.Unicode, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool LogonUser(string user, string domain, string password, int logonType, int logonProvider, out IntPtr token);

        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);
    }

    public static class Probe
    {
        public static AccountState GetState(string name)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int error = NativeMethods.NetUserGetInfo(null, name, 3, out buffer);
                if (error != 0) throw new System.ComponentModel.Win32Exception(error);
                USER_INFO_3 info = (USER_INFO_3)Marshal.PtrToStructure(buffer, typeof(USER_INFO_3));
                AccountState state = new AccountState();
                state.BadAttempts = unchecked((int)info.badPasswordCount);
                state.Locked = (info.flags & 0x0010u) != 0;
                return state;
            }
            finally
            {
                if (buffer != IntPtr.Zero) NativeMethods.NetApiBufferFree(buffer);
            }
        }

        public static int GetLockoutThreshold()
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int error = NativeMethods.NetUserModalsGet(null, 3, out buffer);
                if (error != 0) throw new System.ComponentModel.Win32Exception(error);
                USER_MODALS_INFO_3 info = (USER_MODALS_INFO_3)Marshal.PtrToStructure(buffer, typeof(USER_MODALS_INFO_3));
                return checked((int)info.lockoutThreshold);
            }
            finally
            {
                if (buffer != IntPtr.Zero) NativeMethods.NetApiBufferFree(buffer);
            }
        }

        // Tests only the supplied local password. The token is closed immediately and
        // no process is launched with it.
        public static int CheckPassword(string user, string password)
        {
            IntPtr token = IntPtr.Zero;
            bool ok = NativeMethods.LogonUser(user, ".", password, 2, 0, out token);
            int error = ok ? 0 : Marshal.GetLastWin32Error();
            if (!ok && error == 0) error = 1326;
            if (token != IntPtr.Zero) NativeMethods.CloseHandle(token);
            return error;
        }
    }
}
'@ -ErrorAction Stop
}
function Get-LimitBlankPasswordUse {
    $state = Get-RegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LimitBlankPasswordUse'
    if (-not $state.Exists -or $null -eq $state.Value) { return $null }
    $parsed = 0
    if (-not [int]::TryParse([string]$state.Value, [ref]$parsed)) { return $null }
    return $parsed
}
function Set-LimitBlankPasswordUse {
    param([int]$Value)
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
    New-ItemProperty -LiteralPath $path -Name 'LimitBlankPasswordUse' -Value $Value -PropertyType DWord -Force -ErrorAction Stop | Out-Null
}
function Test-BlankLocalPassword {
    param([string]$Name,[bool]$Enabled=$true)
    if (-not $Enabled) { return [pscustomobject]@{Status='Unknown';Code=$null;PolicyLifted=$false;Evidence='Account is disabled; an empty-password logon cannot be tested.'} }
    try { Initialize-AccountProbe }
    catch { return [pscustomobject]@{Status='Unknown';Code=$null;PolicyLifted=$false;Evidence="Native account probe unavailable: $($_.Exception.Message)"} }
    try {
        $state=[CYPatAccountProbe.Probe]::GetState($Name)
        $threshold=[CYPatAccountProbe.Probe]::GetLockoutThreshold()
        if ($state.Locked) { return [pscustomobject]@{Status='Unknown';Code=$null;PolicyLifted=$false;Evidence='Empty-password test skipped: the account is locked out.'} }
        if ($threshold -gt 0 -and [int]$state.BadAttempts -ge ($threshold - 1)) {
            return [pscustomobject]@{Status='Unknown';Code=$null;PolicyLifted=$false;Evidence="Empty-password test skipped: $($state.BadAttempts) earlier bad-password attempt(s) leave no safe headroom under lockout threshold $threshold."}
        }
        # Windows rejects an empty password with 1326/1327 while LimitBlankPasswordUse=1,
        # even when the account is genuinely blank. Lift the restriction for this one
        # attempt only, then restore the original value in finally. The later registry
        # audit also writes LimitBlankPasswordUse=1, so an interrupted run self-heals.
        $original=Get-LimitBlankPasswordUse
        $restore=if ($null -eq $original) { 1 } else { [int]$original }
        $lifted=$false
        $liftError=$null
        $restoreError=$null
        $code=$null
        try {
            if ($restore -ne 0) {
                try {
                    Set-LimitBlankPasswordUse 0
                    $lifted=((Get-LimitBlankPasswordUse) -eq 0)
                    if (-not $lifted) { $liftError='the policy readback did not show 0' }
                } catch { $liftError=$_.Exception.Message; $lifted=$false }
            } else { $lifted=$true }
            # Exactly one attempt. A rejection can still increase the local bad-password count.
            $code=[CYPatAccountProbe.Probe]::CheckPassword($Name,'')
        } finally {
            if ($restore -ne 0) {
                try { Set-LimitBlankPasswordUse $restore }
                catch {
                    $restoreError=$_.Exception.Message
                    $script:BlankPolicyRestoreError="LimitBlankPasswordUse could not be restored to $restore after the probe: $restoreError"
                }
            }
        }
        $policyNote=if ($restoreError) { " The registry restore failed: $restoreError. The registry audit later sets it back to 1." }
            elseif ($restore -eq 0) { ' The blank-password policy was already disabled.' }
            elseif ($lifted) { ' The blank-password policy was lifted for this one attempt and restored.' }
            elseif ($liftError) { " The blank-password policy could not be lifted ($liftError), so the result is treated conservatively." }
            else { '' }
        if ($code -eq 0) { return [pscustomobject]@{Status='ConfirmedBlank';Code=0;PolicyLifted=$lifted;Evidence="One empty-password local logon succeeded; the token was closed immediately.$policyNote"} }
        # 1330 = password expired, 1907 = password must change. Both mean the supplied
        # (empty) password was correct, so the account is still blank.
        if ($code -in 1330,1907) { return [pscustomobject]@{Status='ConfirmedBlank';Code=$code;PolicyLifted=$lifted;Evidence="An empty-password logon was accepted but flagged (Windows error $code); the token was closed immediately.$policyNote"} }
        # 1327 = ERROR_ACCOUNT_RESTRICTION. For a local account with an empty password this
        # is the blank-password policy, so the password is still blank and must be reset.
        # That reading only holds when the restriction was actually in force before the
        # probe; with blank logons already permitted, 1327 means some other restriction.
        if ($code -eq 1327 -and $restore -ne 0) { return [pscustomobject]@{Status='ConfirmedBlank';Code=$code;PolicyLifted=$lifted;Evidence="An empty-password logon was blocked by an account restriction (Windows error 1327), which for a local account means the password is blank.$policyNote"} }
        if ($code -eq 1327) { return [pscustomobject]@{Status='Unknown';Code=$code;PolicyLifted=$lifted;Evidence='An empty-password logon was blocked by an account restriction (Windows error 1327) even though blank-password logons were already permitted. That is not proof of a blank password, so the account is left for manual review.'} }
        # 1326 proves a real password only when the lift was confirmed by readback.
        if ($code -eq 1326 -and $lifted) { return [pscustomobject]@{Status='HasPassword';Code=$code;PolicyLifted=$true;Evidence='An empty-password logon was rejected (Windows error 1326) with blank-password logons permitted by policy, so this account already has a password.'} }
        if ($code -eq 1326) { return [pscustomobject]@{Status='Unknown';Code=$code;PolicyLifted=$false;Evidence="An empty-password logon was rejected (Windows error 1326) while the blank-password policy could not be lifted. A rejection under that policy is not proof of a password, so the account is reset rather than trusted.$policyNote"} }
        return [pscustomobject]@{Status='Unknown';Code=$code;PolicyLifted=$lifted;Evidence="Empty-password logon was inconclusive (Windows error $code).$policyNote"}
    } catch {
        return [pscustomobject]@{Status='Unknown';Code=$null;PolicyLifted=$false;Evidence="Account probe failed: $($_.Exception.Message)"}
    }
}
function Test-AppliedPassword {
    param([string]$Name,[string]$Password,[bool]$Enabled=$true)
    if ([string]::IsNullOrEmpty($Password)) { return [pscustomobject]@{Verified=$false;Evidence='No candidate password was supplied.'} }
    if (-not $Enabled) { return [pscustomobject]@{Verified=$false;Evidence='Account is disabled, so a verification logon cannot be made.'} }
    try {
        Initialize-AccountProbe
        # A wrong verification attempt counts against lockout. Stop before the last
        # permitted failure so a stuck password cannot lock the account out.
        $state=[CYPatAccountProbe.Probe]::GetState($Name)
        $threshold=[CYPatAccountProbe.Probe]::GetLockoutThreshold()
        if ($state.Locked) { return [pscustomobject]@{Verified=$false;Evidence='The account is locked out, so the new password was not verified.'} }
        if ($threshold -gt 0 -and [int]$state.BadAttempts -ge ($threshold - 1)) {
            return [pscustomobject]@{Verified=$false;Evidence="Verification skipped: $($state.BadAttempts) earlier bad-password attempt(s) leave no safe headroom under lockout threshold $threshold."}
        }
        $code=[CYPatAccountProbe.Probe]::CheckPassword($Name,$Password)
        if ($code -eq 0) { return [pscustomobject]@{Verified=$true;Evidence='A local logon with the new password succeeded.'} }
        if ($code -in 1330,1907) { return [pscustomobject]@{Verified=$true;Evidence="A local logon accepted the new password but flagged it (Windows error ${code}: expired or must-change)."} }
        return [pscustomobject]@{Verified=$false;Evidence="A local logon with the new password failed (Windows error $code)."}
    } catch { return [pscustomobject]@{Verified=$false;Evidence="Password verification failed: $($_.Exception.Message)"} }
}
function Get-PasswordState {
    param($User)
    if ($null -eq $User) { return [pscustomobject]@{Passwordless=$false;HasPassword=$true;Required='unknown';LastSet='unknown';Reason='account not found'} }
    $required='unknown'; $lastSet='unknown'; $passwordless=$false; $hasPassword=$true; $reasons=@()
    $requiredProperty=$User.PSObject.Properties['PasswordRequired']
    if ($null -ne $requiredProperty) {
        $required=[string]$requiredProperty.Value
        if (-not $requiredProperty.Value) { $passwordless=$true; $reasons+='PasswordRequired=False' }
    }
    $lastProperty=$User.PSObject.Properties['PasswordLastSet']
    if ($null -ne $lastProperty) {
        $value=$lastProperty.Value
        if ($null -eq $value) {
            $lastSet='<null>'; $passwordless=$true; $hasPassword=$false; $reasons+='PasswordLastSet=<null>'
        } else {
            try {
                $date=[datetime]$value
                $lastSet=$date.ToString('yyyy-MM-dd HH:mm:ss')
                # Windows reports "never set" as 1601-01-01, not as null.
                if ($date.Year -le 1601) { $passwordless=$true; $hasPassword=$false; $reasons+="PasswordLastSet=$lastSet (never set)" }
            } catch { $lastSet=[string]$value }
        }
    }
    if (-not $reasons.Count) { $reasons+='a password is set' }
    return [pscustomobject]@{Passwordless=$passwordless;HasPassword=$hasPassword;Required=$required;LastSet=$lastSet;Reason=($reasons -join '; ')}
}
function Get-ManualPasswordHelp {
    param([string]$Name='<account>',[switch]$Disabled,[switch]$MultiLine)
    $steps=[System.Collections.Generic.List[string]]::new()
    $steps.Add("Manual password change for $Name (run from an elevated PowerShell or Command Prompt):")
    $steps.Add("  1. net user `"$Name`" `"<new-password>`"")
    $steps.Add("  2. net user `"$Name`" /passwordreq:yes")
    if ($Disabled) { $steps.Add('  3. Keep the account disabled. Do not add /active:yes unless the README requires it.') }
    else { $steps.Add("  3. net user `"$Name`" /expires:never    (only when the password policy allows it)") }
    $steps.Add("  GUI: Win+R, run lusrmgr.msc, open Users, right-click $Name, choose Set Password.")
    $steps.Add("  PowerShell: `$p=Read-Host -AsSecureString 'New password'; Set-LocalUser -Name '$Name' -Password `$p")
    $steps.Add("  Check: net user `"$Name`"   ->   'Password required    Yes'")
    $steps.Add('  The new password must meet length and complexity policy. Record it before closing the window.')
    if ($MultiLine) { return ($steps -join [Environment]::NewLine) }
    return ("net user `"$Name`" `"<new-password>`"; net user `"$Name`" /passwordreq:yes; GUI: lusrmgr.msc > Users > $Name > Set Password.")
}
function Test-PasswordlessAccount {
    param($User)
    if ($null -eq $User -or -not $User.Enabled) { return $false }
    # Guest, DefaultAccount and WDAGUtilityAccount are built-in and normally disabled.
    if ($User.SID.Value -match '-(501|503|504)$') { return $false }
    return (Get-PasswordState $User).Passwordless
}
function Get-EffectiveMinimumPasswordLength {
    try {
        $policy=Get-SecurityPolicy
        if ($policy.ContainsKey('System Access') -and $policy['System Access'].ContainsKey('MinimumPasswordLength')) {
            $value=0
            if ([int]::TryParse([string]$policy['System Access']['MinimumPasswordLength'],[ref]$value) -and $value -gt 0) { return $value }
        }
    } catch {
        # secedit may be unavailable or the policy may not expose the value; fall
        # back to the configured minimum so the generated password is never short.
        Write-Verbose "Minimum password length could not be read from local security policy: $($_.Exception.Message)"
    }
    return 0
}
function Set-LocalAccountPassword {
    param([string]$Name,[string]$Password,[bool]$CanVerify=$true)
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $secure=$null
    try {
        # Build the SecureString directly; ConvertTo-SecureString -AsPlainText trips a
        # PSScriptAnalyzer error even though the password is generated in memory.
        $secure=New-Object System.Security.SecureString
        foreach ($character in $Password.ToCharArray()) { $secure.AppendChar($character) }
        $secure.MakeReadOnly()
        Set-LocalUser -Name $Name -Password $secure -ErrorAction Stop
        if (-not $CanVerify) { return 'Set-LocalUser' }
        # Set-LocalUser can return success while the account still rejects the new
        # password (blank-password accounts are the usual case). Verify before trusting.
        $check=Test-AppliedPassword -Name $Name -Password $Password -Enabled $true
        if ($check.Verified) { return 'Set-LocalUser' }
        $errors.Add("Set-LocalUser did not stick: $($check.Evidence)")
    } catch {
        $errors.Add("Set-LocalUser: $($_.Exception.Message)")
    } finally {
        if ($null -ne $secure) { $secure.Dispose() }
    }
    try {
        $computer=if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { '.' }
        $account=[ADSI]"WinNT://$computer/$Name,user"
        $account.SetPassword($Password)
        if (-not $CanVerify) { return 'ADSI WinNT provider' }
        $check=Test-AppliedPassword -Name $Name -Password $Password -Enabled $true
        if ($check.Verified) { return 'ADSI WinNT provider' }
        $errors.Add("ADSI did not stick: $($check.Evidence)")
    } catch {
        $errors.Add("ADSI: $($_.Exception.Message)")
    }
    # Last resort for an account that never had a password. The generated password is
    # briefly on the command line, so this path is used only after both APIs fail.
    try {
        Invoke-Native 'net.exe' @('user', $Name, $Password) | Out-Null
        return 'net user'
    } catch {
        $errors.Add("net user: $($_.Exception.Message)")
        throw ($errors -join ' | ')
    }
}
function Set-LocalPasswordRequired {
    param([string]$Name)
    # Set-LocalUser has no -PasswordRequired parameter. Clear ADS_UF_PASSWD_NOTREQD
    # (0x20) through the WinNT provider, which also works for disabled accounts.
    $firstError=$null
    try {
        $computer=if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { '.' }
        $account=[ADSI]"WinNT://$computer/$Name,user"
        $flags=[int]$account.UserFlags
        if ($flags -band 0x20) {
            $account.UserFlags = ($flags -band (-bnot 0x20))
            $account.SetInfo()
            return 'ADSI UserFlags (cleared ADS_UF_PASSWD_NOTREQD)'
        }
        return 'ADSI UserFlags (ADS_UF_PASSWD_NOTREQD was already clear)'
    } catch {
        $firstError=$_.Exception.Message
    }
    try {
        Invoke-Native 'net.exe' @('user',$Name,'/passwordreq:yes') | Out-Null
        return "net user /passwordreq:yes (ADSI UserFlags failed: $firstError)"
    } catch {
        throw "ADSI UserFlags failed: $firstError. net user fallback failed: $($_.Exception.Message)"
    }
}
function Invoke-PasswordlessReset {
    param([object[]]$Users=@())
    # V5: the auto-logon account is exempt by default. Resetting it can strand the
    # image at the logon screen, which the README warns about.
    $exempt = @(Get-ProtectedAccountList | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    $minimumLength=Get-EffectiveMinimumPasswordLength
    $passwordLength=[Math]::Max($GeneratedPasswordLength,$minimumLength)
    $states = @($Users | ForEach-Object {
        $user=$_
        if ($null -eq $user) { return }
        $sid=[string](Get-OptionalProperty $user 'SID' '')
        if ($sid -match '-(501|503|504)$') { return }
        [pscustomobject]@{
            User=$user
            Name=[string]$user.Name
            Enabled=[bool](Get-OptionalProperty $user 'Enabled' $false)
            State=(Get-PasswordState $user)
        }
    })
    $targets = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $states) {
        if ($item.State.Passwordless) { $targets.Add($item) }
    }
    # Flags alone miss an account whose password is blank but whose PasswordLastSet is
    # populated. In Apply mode, one empty-password logon per eligible account settles it.
    $probeAllowed = $Apply -and -not $WhatIfPreference
    $probes = [System.Collections.Generic.List[object]]::new()
    $probeByAccount = @{}
    if ($probeAllowed) {
        foreach ($item in $states) {
            if (-not $item.Enabled) { continue }
            if (Test-ProtectedAccount $item.Name) { continue }
            $probe = Test-BlankLocalPassword -Name $item.Name -Enabled $true
            $probeByAccount[$item.Name] = $probe
            $probes.Add([pscustomobject]@{Name=$item.Name;Probe=$probe})
            if ($probe.Status -eq 'ConfirmedBlank' -and -not $item.State.Passwordless) {
                $targets.Add([pscustomobject]@{
                    User=$item.User; Name=$item.Name; Enabled=$true
                    State=[pscustomobject]@{
                        Passwordless=$true; HasPassword=$false; Required='unknown'; LastSet='unknown'
                        Reason='an empty-password local logon succeeded'
                    }
                })
            }
        }
    }
    if ($probeAllowed) {
        $confirmed = @($probes | Where-Object { $_.Probe.Status -eq 'ConfirmedBlank' })
        $held = @($probes | Where-Object { $_.Probe.Status -eq 'Unknown' })
        if ($confirmed.Count) {
            Add-Result Accounts 'Empty-password probe' REVIEW "$($confirmed.Count) of $($probes.Count) tested account(s) were confirmed blank: $(($confirmed.Name) -join ', ')." 'Each confirmed account is reset below, including accounts whose PasswordRequired flag looked correct.'
        } elseif ($probes.Count -and $held.Count -eq 0) {
            Add-Result Accounts 'Empty-password probe' PASS "Tested $($probes.Count) enabled account(s) with one empty local logon each, with LimitBlankPasswordUse lifted and restored; every attempt was rejected, so those accounts already have a password." ''
        } elseif ($probes.Count) {
            Add-Result Accounts 'Empty-password probe' REVIEW "Tested $($probes.Count) enabled account(s); $($held.Count) result(s) were inconclusive." 'An inconclusive probe never counts as proof of a password. Flagged accounts are reset from the account flags.'
        }
        if ($held.Count) {
            Add-Result Accounts 'Empty-password probe exceptions' REVIEW (($held | ForEach-Object { "$($_.Name): $($_.Probe.Evidence)" }) -join '; ') 'A locked, restricted, or previously failed account may need a manual reset. Check the row and the Password-Help.txt commands.'
        }
        if ($script:BlankPolicyRestoreError) {
            Add-Result Accounts 'Blank-password policy restore' REVIEW $script:BlankPolicyRestoreError 'Set HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse back to 1 manually if the registry audit does not run; the script sets it to 1 later in Apply mode.'
            $script:BlankPolicyRestoreError=$null
        }
    } else {
        Add-Result Accounts 'Empty-password probe' SKIPPED 'AuditOnly and WhatIf compare account flags only; no logon is attempted.' 'Run with -Apply to test one empty password per eligible account.'
    }
    if (-not $targets.Count) {
        Add-Result Accounts 'Passwordless accounts' PASS 'No local account is missing a password requirement, a password set date, or an empty-password logon result.' ''
        return
    }
    if ($Apply -and -not $WhatIfPreference -and [string]::IsNullOrWhiteSpace($script:RunDirectory)) {
        Add-Result Accounts 'Passwordless reset' FAILED 'The private run folder is unavailable; refusing to reset passwords without a durable record.' 'Fix the run-folder path or pass -RunRoot to a writable folder, then re-run.'
        return
    }
    foreach ($item in $targets) {
        $name = $item.Name
        $facts = "Enabled=$($item.Enabled); $($item.State.Reason)"
        if (Test-ProtectedAccount $name) {
            $reason = if ($AllowAutoLogonPasswordReset) { 'Listed in -PasswordExemptUsers or -ProtectedAccounts.' } else { 'Excluded as the auto-logon account or a listed protected account. Use -AllowAutoLogonPasswordReset only when the README allows it.' }
            Add-Result Accounts "Passwordless/$name" SKIPPED $facts ($reason + ' ' + (Get-ManualPasswordHelp -Name $name))
            Add-Ledger 'EXEMPT' "Account/$name" 'Passwordless account left unchanged by the protected-account list.'
            continue
        }
        if (-not $Apply) {
            Add-Result Accounts "Passwordless/$name" REVIEW $facts 'Run with -Apply to set a password or clear the password-not-required flag.'
            continue
        }
        # Set a password unless a probe with the blank-password policy lifted positively
        # proved that the account already has one AND the account still shows a password
        # date. A rejection under the default policy is not proof, and a null/1601 date
        # always forces a reset.
        $needsPassword = $true
        $probe = if ($probeByAccount.ContainsKey($name)) { $probeByAccount[$name] } else { $null }
        if ($null -ne $probe -and $probe.Status -eq 'HasPassword' -and $item.State.HasPassword) { $needsPassword = $false }
        $action = if ($needsPassword) { 'Generate and set a password for this passwordless account' } else { 'Clear the password-not-required flag on this account' }
        if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess($name,$action)) {
            Add-Result Accounts "Passwordless/$name" SKIPPED $facts 'Change suppressed by -WhatIf or ShouldProcess.'
            continue
        }
        try {
            if (-not $needsPassword) {
                $flagMethod = Set-LocalPasswordRequired -Name $name
                $after = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
                $afterState = Get-PasswordState $after
                if ($afterState.Passwordless) {
                    Add-Result Accounts "Passwordless/$name" REVIEW "$facts; the password-not-required flag could not be cleared via $flagMethod ($($afterState.Reason))." ("The account still reports the password-not-required flag. " + (Get-ManualPasswordHelp -Name $name))
                } else {
                    $probeNote = if ($null -ne $probe -and $probe.Status -eq 'HasPassword') { ' An empty-password logon was rejected with the blank-password policy lifted, which is the evidence that a password exists.' } else { '' }
                    Add-Result Accounts "Passwordless/$name" CHANGED "$facts; existing password was retained and PasswordRequired was cleared via $flagMethod (PasswordRequired=$($afterState.Required), PasswordLastSet=$($afterState.LastSet)).$probeNote" ''
                }
                continue
            }
            $password = New-ComplexPassword $passwordLength
            $method = Set-LocalAccountPassword -Name $name -Password $password -CanVerify:$item.Enabled
            $flagMethod = $null
            try { $flagMethod = Set-LocalPasswordRequired -Name $name }
            catch {
                Add-Result Accounts "Passwordless/$name flag" REVIEW $_.Exception.Message ("The password was set, but the password-not-required flag could not be cleared. " + (Get-ManualPasswordHelp -Name $name))
            }
            try { Set-LocalUser -Name $name -PasswordNeverExpires $false -ErrorAction Stop }
            catch {
                Add-Result Accounts "Passwordless/$name password expiry" REVIEW $_.Exception.Message 'The password was set, but the "password never expires" flag could not be cleared. Clear it manually if the account policy requires it.'
            }
            $after = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
            $afterState = Get-PasswordState $after
            $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            Write-Host "NEW PASSWORD for $name : $password" -ForegroundColor Yellow
            try { Write-PrivateLine 'Changed-Passwords.txt' "$stamp | $name | $password" }
            catch { Add-Result Accounts "Passwordless/$name record" FAILED $_.Exception.Message 'The password was set but could not be written to the private run folder. Record it manually.' }
            $flagDetail = if ($flagMethod) { " PasswordRequired cleared via $flagMethod." } else { '' }
            Add-Ledger 'PASSWORD' "Account/$name" "Generated and set a password via $method; the previous password was blank or unknown.$flagDetail"
            $verification = Test-AppliedPassword -Name $name -Password $password -Enabled $item.Enabled
            if (-not $item.Enabled) {
                $verification = [pscustomobject]@{Verified=(-not $afterState.Passwordless);Evidence='Account is disabled; the password flags were read back instead of a logon.'}
            }
            if ($verification.Verified) {
                Add-Result Accounts "Passwordless/$name" CHANGED "$facts; new password applied via $method and verified ($($verification.Evidence)) (PasswordRequired=$($afterState.Required), PasswordLastSet=$($afterState.LastSet)). Saved in the private run folder.$flagDetail" ''
                $script:ResetPasswordAccounts[$name] = $true
            } else {
                Add-Result Accounts "Passwordless/$name" REVIEW "$facts; the password was applied at $stamp but verification failed ($($verification.Evidence)). The candidate is in Changed-Passwords.txt." ("Reset the account with the saved password. " + (Get-ManualPasswordHelp -Name $name))
            }
        } catch {
            Add-Result Accounts "Passwordless/$name" FAILED $_.Exception.Message ("The automatic reset failed. " + (Get-ManualPasswordHelp -Name $name -MultiLine -Disabled:(-not $item.Enabled)))
        }
    }
}
function Invoke-AllUserPasswordReset {
    if (-not $ResetAllUserPasswords) { return }
    if ($script:IsDomainController) {
        Add-Result Accounts 'All-user password reset' SKIPPED 'Domain controller detected; local-account password reset does not apply.' 'Review domain accounts and fine-grained password policies manually.'
        return
    }
    $users=@(Get-LocalUser -ErrorAction Stop)
    # V5: the auto-logon account and -ProtectedAccounts are exempt unless
    # -AllowAutoLogonPasswordReset is supplied.
    $exempt = @(Get-ProtectedAccountList | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    $targets=@($users | Where-Object {
        $_.Enabled -and $_.SID.Value -notmatch '-(501|503|504)$' -and -not (Test-ProtectedAccount $_.Name)
    })
    if (-not $targets.Count) {
        Add-Result Accounts 'All-user password reset' PASS 'No enabled local accounts remain after exclusions.' ''
        return
    }
    if (-not $Apply) {
        Add-Result Accounts 'All-user password reset' REVIEW "Would reset $($targets.Count) enabled local account(s): $(($targets.Name) -join ', ')." 'Run with -Apply and answer Y to reset every enabled local account.'
        return
    }
    if ($WhatIfPreference) {
        Add-Result Accounts 'All-user password reset' SKIPPED "Change suppressed by -WhatIf; targets: $(($targets.Name) -join ', ')." ''
        return
    }
    if ($NonInteractive) {
        Add-Result Accounts 'All-user password reset' REVIEW "NonInteractive mode cannot confirm an all-user reset. Targets: $(($targets.Name) -join ', ')." 'Run interactively and answer Y, or reset passwords manually.'
        return
    }
    Write-Warning 'This resets every enabled local account, including the built-in Administrator (RID 500). Make sure the README has no documented password exceptions.'
    $choice=Read-YesNo "Reset passwords for $($targets.Count) enabled local account(s)? Y resets all; N skips"
    if ($choice -ne 'Y') {
        Add-Result Accounts 'All-user password reset' SKIPPED "Operator did not approve the all-user reset. Targets: $(($targets.Name) -join ', ')." 'Run again and answer Y if the scenario requires every account to have a new password.'
        return
    }
    if ([string]::IsNullOrWhiteSpace($script:RunDirectory)) {
        Add-Result Accounts 'All-user password reset' FAILED 'The private run folder is unavailable; refusing to reset passwords without a durable record.' 'Fix the run-folder path or pass -RunRoot to a writable folder, then re-run.'
        return
    }
    $minimumLength=Get-EffectiveMinimumPasswordLength
    $passwordLength=[Math]::Max($GeneratedPasswordLength,$minimumLength)
    foreach ($user in $targets) {
        $name=[string]$user.Name
        if ($script:ResetPasswordAccounts.ContainsKey($name)) {
            Add-Result Accounts "All-user password/$name" SKIPPED 'A generated password was already applied earlier in this run.' ''
            continue
        }
        try {
            $password=New-ComplexPassword $passwordLength
            $method=Set-LocalAccountPassword -Name $name -Password $password
            $flagMethod=$null
            try { $flagMethod=Set-LocalPasswordRequired -Name $name }
            catch {
                Add-Result Accounts "All-user password/$name flag" REVIEW $_.Exception.Message ("The password was set, but the password-not-required flag could not be cleared. " + (Get-ManualPasswordHelp -Name $name))
            }
            try { Set-LocalUser -Name $name -PasswordNeverExpires $false -ErrorAction Stop }
            catch {
                Add-Result Accounts "All-user password/$name expiry" REVIEW $_.Exception.Message 'The password was set, but the "password never expires" flag could not be cleared. Clear it manually if the account policy requires it.'
            }
            $after=Get-LocalUser -Name $name -ErrorAction Stop
            $afterState=Get-PasswordState $after
            $stamp=Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            Write-Host "NEW PASSWORD for $name : $password" -ForegroundColor Yellow
            try { Write-PrivateLine 'Changed-Passwords.txt' "$stamp | $name | $password" }
            catch { Add-Result Accounts "All-user password/$name record" FAILED $_.Exception.Message 'The password was set but could not be written to the private run folder. Record it manually.' }
            $flagDetail = if ($flagMethod) { " PasswordRequired cleared via $flagMethod." } else { '' }
            Add-Ledger 'PASSWORD' "Account/$name" "All-user reset: generated and set a password via $method.$flagDetail"
            $verification = Test-AppliedPassword -Name $name -Password $password -Enabled $true
            if ($verification.Verified) {
                Add-Result Accounts "All-user password/$name" CHANGED "New password applied via $method and verified ($($verification.Evidence)) (PasswordRequired=$($afterState.Required), PasswordLastSet=$($afterState.LastSet)). Saved in the private run folder.$flagDetail" ''
                $script:ResetPasswordAccounts[$name]=$true
            } else {
                Add-Result Accounts "All-user password/$name" REVIEW "The password was applied at $stamp but verification failed ($($verification.Evidence)). The candidate is in Changed-Passwords.txt." ("Reset the account with the saved password. " + (Get-ManualPasswordHelp -Name $name))
            }
        } catch {
            Add-Result Accounts "All-user password/$name" FAILED $_.Exception.Message ("The automatic reset failed. " + (Get-ManualPasswordHelp -Name $name -MultiLine))
        }
    }
}
function Invoke-KnownPasswordWorkflow {
    param([object[]]$Users)
    if ($SkipKnownPasswordCheck) { Add-Result Accounts 'Known password check' SKIPPED 'Skipped by -SkipKnownPasswordCheck.' ''; return }
    if ($NonInteractive) {
        Add-Result Accounts 'Known password check' REVIEW 'NonInteractive mode cannot ask for README-known/current passwords.' 'Run interactively to enter known weak passwords, or change known weak passwords manually.'
        return
    }
    if ($WhatIfPreference) { Add-Result Accounts 'Known password check' SKIPPED 'Change suppressed by -WhatIf.' ''; return }
    if ($Apply -and [string]::IsNullOrWhiteSpace($script:RunDirectory)) {
        Add-Result Accounts 'Known password check' FAILED 'The private run folder is unavailable; refusing to generate passwords without a durable record.' 'Fix the run-folder path or pass -RunRoot to a writable folder, then re-run.'
        return
    }
    $targets=@($Users | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(500|501|503|504)$' -and -not $script:ResetPasswordAccounts.ContainsKey($_.Name) -and -not (Test-ProtectedAccount $_.Name) })
    if (-not $targets.Count) { return }
    if (@($Users | Where-Object { (Test-ProtectedAccount $_.Name) -and $_.SID.Value -notmatch '-(501|503|504)$' }).Count) {
        Add-Result Accounts 'Known password access' SKIPPED 'The auto-logon or listed protected account is excluded from the known-password workflow so the image cannot be stranded at the logon screen.' 'Use -AllowAutoLogonPasswordReset only when the README says that account may change.'
    }
    Write-Host 'Known-password check: enter only README-listed or otherwise known passwords. Paste into the credential dialog; cancel it to skip an unknown account. Console fallback accepts a blank answer to skip.' -ForegroundColor Yellow
    foreach ($user in $targets) {
        $plain = $null
        try {
            $secure = Read-KnownPassword -UserName $user.Name
            $plain = ConvertFrom-SecureStringToPlainText $secure
            if ([string]::IsNullOrEmpty($plain)) { continue }
            if (Test-PasswordComplexity $plain $KnownPasswordMinimumLength) {
                Add-Result Accounts "Known password/$($user.Name)" PASS 'Supplied known password meets the configured complexity floor.' ''
                continue
            }
            if (-not $Apply) {
                Add-Result Accounts "Known password/$($user.Name)" REVIEW 'Supplied known password is weak.' 'In apply mode, this script generates and sets a complex replacement.'
                continue
            }
            try {
                $newPassword = New-ComplexPassword $GeneratedPasswordLength
                $secureNew = ConvertTo-SecureString $newPassword -AsPlainText -Force
                Set-LocalUser -Name $user.Name -Password $secureNew -ErrorAction Stop
                $flagMethod = $null
                try { $flagMethod = Set-LocalPasswordRequired -Name $user.Name }
                catch {
                    Add-Result Accounts "Known password/$($user.Name) flag" REVIEW $_.Exception.Message ("The password was set, but the password-not-required flag could not be cleared. " + (Get-ManualPasswordHelp -Name $user.Name))
                }
                try { Set-LocalUser -Name $user.Name -PasswordNeverExpires $false -ErrorAction Stop }
                catch {
                    Add-Result Accounts "Known password/$($user.Name) expiry" REVIEW $_.Exception.Message 'The password was set, but the "password never expires" flag could not be cleared. Clear it manually if the account policy requires it.'
                }
                $after = Get-LocalUser -Name $user.Name -ErrorAction Stop
                $afterState = Get-PasswordState $after
                if (-not $afterState.HasPassword) { throw 'Readback still reports no password date for this account.' }
                $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                Write-Host "NEW PASSWORD for $($user.Name): $newPassword" -ForegroundColor Yellow
                $flagDetail = if ($flagMethod) { " PasswordRequired cleared via $flagMethod." } else { '' }
                try { Write-PrivateLine 'Changed-Passwords.txt' "$stamp | $($user.Name) | $newPassword" }
                catch { Add-Result Accounts "Known password/$($user.Name) record" FAILED $_.Exception.Message 'The password was set but could not be written to the private run folder. Record it manually.' }
                Add-Ledger 'PASSWORD' "Account/$($user.Name)" "Known weak password replaced with a generated password.$flagDetail"
                $verification = Test-AppliedPassword -Name $user.Name -Password $newPassword -Enabled $true
                if ($verification.Verified) {
                    Add-Result Accounts "Known password/$($user.Name)" CHANGED "Weak supplied password replaced and verified ($($verification.Evidence)) (PasswordRequired=$($afterState.Required), PasswordLastSet=$($afterState.LastSet)); the generated password was printed once and saved in the private run folder.$flagDetail" ''
                } else {
                    Add-Result Accounts "Known password/$($user.Name)" REVIEW "The replacement password was applied but verification failed ($($verification.Evidence)). The candidate is in Changed-Passwords.txt." ("Set the password again with the saved value. " + (Get-ManualPasswordHelp -Name $user.Name))
                }
            } catch {
                Add-Result Accounts "Known password/$($user.Name)" FAILED $_.Exception.Message ("Set the password manually, then verify the account password date. " + (Get-ManualPasswordHelp -Name $user.Name -MultiLine))
            }
        } catch {
            Add-Result Accounts "Known password/$($user.Name)" FAILED $_.Exception.Message ("Enter the password again, or change it manually. " + (Get-ManualPasswordHelp -Name $user.Name))
        } finally {
            $plain = $null
        }
    }
}
function Get-CYPatReviewProtection {
    param($User, [string]$SessionSid)
    if ($User.SID.Value -eq $SessionSid) { return 'running account' }
    if ($User.SID.Value -match '-(500|501|503|504)$') { return 'built-in account' }
    if (Test-ProtectedAccount $User.Name) { return 'protected or password-exempt account' }
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ([string](Get-RegistryState $key 'AutoAdminLogon').Value -eq '1') {
        $autoName = ([string](Get-RegistryState $key 'DefaultUserName').Value -split '\\')[-1]
        if ($autoName -and $autoName -ieq $User.Name) { return 'automatic logon account' }
    }
    return ''
}

function Invoke-CYPatLocalUserReview {
    param([object[]]$Users)
    if (-not $Apply -or $NonInteractive -or $WhatIfPreference -or $script:IsDomainController) { return }

    $adminGroup = [Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $usersGroup = [Security.Principal.SecurityIdentifier]'S-1-5-32-545'
    $sessionSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $readAdmins = {
        Get-LocalGroupMember -SID $adminGroup -ErrorAction Stop | ForEach-Object { [string]$_.SID }
    }
    $hasOtherAdmin = {
        param($LocalUsers, $AdminSids, [string]$ExcludedSid)
        return (@($LocalUsers | Where-Object {
            $_.Enabled -and $_.SID.Value -ne $ExcludedSid -and
            $_.SID.Value -notmatch '-(501|503|504)$' -and $_.SID.Value -in $AdminSids
        }).Count -gt 0)
    }
    Write-Host "`nLOCAL USER REVIEW (before password management)" -ForegroundColor Cyan
    Write-Host 'Roles refer to direct membership in the local Administrators group.'
    Write-Host 'Enter keeps the account in this menu. Normal password checks still follow.'

    foreach ($entry in ($Users | Sort-Object Name)) {
        $sid = $entry.SID
        $name = $entry.Name
        $item = "Local user review/$name"
        try {
            $liveUsers = @(Get-LocalUser -ErrorAction Stop)
            $user = @($liveUsers | Where-Object { $_.SID.Value -eq $sid.Value })
            if ($user.Count -ne 1) { continue }
            $user = $user[0]
            $name = $user.Name
            $item = "Local user review/$name"
            $adminSids = @(& $readAdmins)
            $isAdmin = $sid.Value -in $adminSids
            $role = if ($isAdmin) { 'Admin' } else { 'Standard' }
            $enabled = if ($user.Enabled) { 'Enabled' } else { 'Disabled' }
            $protection = Get-CYPatReviewProtection $user $sessionSid
            if (-not $protection -and $isAdmin -and $user.Enabled -and
                -not (& $hasOtherAdmin $liveUsers $adminSids $sid.Value)) {
                $protection = 'last enabled direct local administrator'
            }
        } catch {
            Add-Result Accounts $item FAILED $_.Exception.Message 'No account changes were attempted.'
            Write-Warning "Ending local user review: $($_.Exception.Message)"
            return
        }
        Write-Host "`nAccount: $name | Current role: $role | $enabled" -ForegroundColor Cyan
        $options = @('K','Q')
        if ($protection) {
            Write-Host "[K] Keep  [Q] End user review (protected: $protection)"
        } else {
            $roleOption = if ($isAdmin) { '[S] Make Standard' } else { '[A] Make Admin' }
            $options += $(if ($isAdmin) { 'S' } else { 'A' })
            $options += 'D'
            Write-Host "[K] Keep  $roleOption  [D] Delete account only  [Q] End user review"
        }

        try {
            do {
                $choice = ([string](Read-Host 'Choice [K]')).Trim().ToUpperInvariant()
                if (-not $choice) { $choice = 'K' }
                if ($choice -notin $options) { Write-Warning "Choose $($options -join ', ')." }
            } until ($choice -in $options)
        } catch {
            Write-Warning "User review ended because the prompt could not be read: $($_.Exception.Message)"
            return
        }
        if ($choice -eq 'Q') {
            Write-Host 'User review ended. Continuing to normal account and password checks.'
            return
        }
        if ($choice -eq 'K') {
            Add-Result Accounts $item SKIPPED 'Kept in user review. Normal password checks still apply.' ''
            continue
        }

        try {
            $profileNote = ''
            if ($choice -eq 'D') {
                $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$($sid.Value)'" -ErrorAction Stop)
                if (@($profiles | Where-Object Loaded).Count) {
                    throw 'The profile is loaded. Sign the user out before deleting the account.'
                }
                $paths = @($profiles | ForEach-Object { $_.LocalPath } | Where-Object { $_ })
                $profileNote = if ($paths.Count) { "Profile path: $($paths -join '; ')." } else { 'No local profile path reported.' }
                Write-Host $profileNote
                Write-Warning 'Deletes only the account. Back up any needed encrypted files first.'
                if ((Read-Host "Type the exact username '$name' to confirm") -cne $name) {
                    Write-Host 'Deletion cancelled. Account kept.'
                    Add-Result Accounts $item SKIPPED 'Deletion not confirmed.' ''
                    continue
                }
            }
            $target = "$name ($($sid.Value))"
            $action = switch ($choice) {
                'A' { 'Make local account Admin' }
                'S' { 'Make local account Standard' }
                'D' { 'Delete local account only' }
            }
            if (-not $script:CallerCmdlet.ShouldProcess($target, $action)) { continue }

            $liveUsers = @(Get-LocalUser -ErrorAction Stop)
            $fresh = @($liveUsers | Where-Object { $_.SID.Value -eq $sid.Value })
            if ($fresh.Count -ne 1 -or $fresh[0].Name -cne $name) {
                throw 'Account changed during the prompt. Review it again before making changes.'
            }
            $freshUser = $fresh[0]
            $adminSids = @(& $readAdmins)
            if (($sid.Value -in $adminSids) -ne $isAdmin -or (Get-CYPatReviewProtection $freshUser $sessionSid)) {
                throw 'Role or protection changed during the prompt. No account change was made.'
            }
            if ($isAdmin -and $freshUser.Enabled -and $choice -in @('S','D') -and
                -not (& $hasOtherAdmin $liveUsers $adminSids $sid.Value)) {
                throw 'Refusing to remove the last enabled direct local administrator.'
            }

            if ($choice -eq 'D') {
                if (@(Get-CimInstance Win32_UserProfile -Filter "SID='$($sid.Value)'" -ErrorAction Stop |
                    Where-Object Loaded).Count) { throw 'The profile is now loaded. Account retained.' }
                Remove-LocalUser -SID $sid -Confirm:$false -ErrorAction Stop
                if (@(Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -eq $sid.Value }).Count) {
                    throw 'The deleted account SID was still present during verification.'
                }
                $detail = "Deleted the account only; no profile or file changes. $profileNote"
            } else {
                if ($choice -eq 'S') {
                    $readUsers = {
                        Get-LocalGroupMember -SID $usersGroup -ErrorAction Stop | ForEach-Object { [string]$_.SID }
                    }
                    if ($sid.Value -notin @(& $readUsers)) {
                        Add-LocalGroupMember -SID $usersGroup -Member $freshUser -Confirm:$false -ErrorAction Stop
                        Add-Ledger 'ACCOUNT REVIEW' $target 'Added direct Users membership before demotion.'
                        if ($sid.Value -notin @(& $readUsers)) { throw 'Users membership did not verify; account was not demoted.' }
                    }
                    Remove-LocalGroupMember -SID $adminGroup -Member $freshUser -Confirm:$false -ErrorAction Stop
                    $detail = 'Current role: Standard. Direct Administrators membership removed.'
                } else {
                    Add-LocalGroupMember -SID $adminGroup -Member $freshUser -Confirm:$false -ErrorAction Stop
                    $detail = 'Current role: Admin. Direct Administrators membership added.'
                }
                if (($sid.Value -in @(& $readAdmins)) -ne ($choice -eq 'A')) {
                    throw 'Administrators membership did not match the requested role.'
                }
            }
            Write-Host "${name}: $detail" -ForegroundColor Green
            Add-Ledger 'ACCOUNT REVIEW' $target $detail
            Add-Result Accounts $item CHANGED $detail ''
        } catch {
            Write-Warning "${name}: $($_.Exception.Message)"
            Add-Result Accounts $item FAILED $_.Exception.Message 'Check current account and group state before retrying.'
        }
    }
}

function Invoke-AccountAudit {
    if ($script:IsDomainController) {
        Add-Result Accounts 'Domain accounts' REVIEW 'This is a domain controller; local-account commands do not describe domain accounts.' 'Review AD users, service accounts, privileged groups, fine-grained password policies, and the scenario. Domain changes are manual.'
        if (Get-Command Get-ADDefaultDomainPasswordPolicy -ErrorAction SilentlyContinue) {
            $script:Inventory.DomainPasswordPolicy = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop | Select-Object MinPasswordLength,PasswordHistoryCount,MinPasswordAge,MaxPasswordAge,ComplexityEnabled,ReversibleEncryptionEnabled,LockoutThreshold,LockoutDuration,LockoutObservationWindow
        }
        return
    }
    $users = @(Get-LocalUser -ErrorAction Stop)
    if ($Apply -and -not $NonInteractive -and -not $WhatIfPreference) {
        Invoke-Check 'Interactive local user review' { Invoke-CYPatLocalUserReview -Users $users }
        $users = @(Get-LocalUser -ErrorAction Stop)
    }
    $cimUsers = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)
    $script:Inventory.Accounts = @($users | Select-Object Name,Enabled,SID,PasswordRequired,PasswordLastSet,PasswordExpires,LastLogon)
    $candidates = @($users | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' })
    $guest = @($users | Where-Object { $_.SID.Value -match '-501$' } | Select-Object -First 1)
    if ($guest.Count) {
        if ($script:HasUserAllowlist -and ($guest[0].Name -in $AuthorizedUsers -or $guest[0].Name -in $AuthorizedAdministrators)) {
            Add-Result Accounts 'Built-in Guest' REVIEW 'Guest is enabled and appears in the supplied allowlist.' 'Confirm this is intentional; an enabled Guest account is normally a scored finding.'
        } else {
            Invoke-Setting Accounts 'Built-in Guest disabled' { -not (Get-LocalUser -Name $guest[0].Name -ErrorAction Stop).Enabled } {
                Disable-LocalUser -Name $guest[0].Name -ErrorAction Stop
            } 'Built-in Guest should be disabled.' 'Verify no documented workflow depends on Guest access.'
        }
    }
    if ($script:HasUserAllowlist) {
        $unknown = @($candidates | Where-Object { $_.Name -notin $AuthorizedUsers -and $_.Name -notin $AuthorizedAdministrators })
        if ($unknown.Count) { Add-Result Accounts 'Not in supplied allowlist' REVIEW ($unknown.Name -join ', ') 'Confirm service/system accounts and the README before removing any account.' }
        else { Add-Result Accounts 'User allowlist' PASS 'All ordinary accounts match the supplied lists.' '' }
    } else {
        Add-Result Accounts 'Authorization' REVIEW (($candidates | ForEach-Object { "$($_.Name) (enabled=$($_.Enabled))" }) -join ', ') 'Compare with README; supply -AuthorizedUsers and -AuthorizedAdministrators to narrow future output. Review known weak passwords manually.'
    }
    Invoke-PasswordlessReset -Users $users
    Invoke-AllUserPasswordReset
    $users = @(Get-LocalUser -ErrorAction Stop)
    $cimUsers = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)
    $script:Inventory.Accounts = @($users | Select-Object Name,Enabled,SID,PasswordRequired,PasswordLastSet,PasswordExpires,LastLogon)
    foreach ($user in $users | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-501$' }) {
        $machineUser = $cimUsers | Where-Object SID -eq $user.SID.Value | Select-Object -First 1
        $facts = [System.Collections.Generic.List[string]]::new()
        if (-not $user.PasswordRequired) { $facts.Add('Password not required') }
        if ($machineUser -and -not $machineUser.PasswordExpires) {
            $name = [string]$user.Name
            Invoke-Setting Accounts "$name password expiration" { $null -ne (Get-LocalUser -Name $name -ErrorAction Stop).PasswordExpires } {
                Set-LocalUser -Name $name -PasswordNeverExpires $false -ErrorAction Stop
            } 'Local user password should expire under the account policy.' 'Preserve only documented service-account exceptions.'
        }
        if ($facts.Count) { Add-Result Accounts $user.Name REVIEW ($facts -join '; ') 'Verify purpose, password strength, and account policy. Account changes are manual.' }
    }
    Invoke-KnownPasswordWorkflow -Users $users
    $memberships = [ordered]@{}
    foreach ($rid in 544,555,551,547) {
        $group = Get-LocalGroup -SID "S-1-5-32-$rid" -ErrorAction SilentlyContinue
        if (-not $group) { continue }
        try { $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop) }
        catch { Add-Result Accounts $group.Name REVIEW $_.Exception.Message 'Resolve every member, including deleted/domain SIDs; do not assume an empty group.'; continue }
        $memberships[$group.Name] = @($members | Select-Object Name,SID,ObjectClass,PrincipalSource)
        if (-not $members.Count) { continue }
        if ($rid -eq 544 -and $script:HasAdminAllowlist) {
            $unknown = @($members | Where-Object {
                $_.Name -notin $AuthorizedAdministrators -and ($_.Name -replace '^.*\\','') -notin $AuthorizedAdministrators
            })
            if ($unknown.Count) { Add-Result Accounts $group.Name REVIEW ($unknown.Name -join ', ') 'These members are absent from the supplied administrator list; check domain groups and README.' }
            else { Add-Result Accounts $group.Name PASS 'Membership matches the supplied administrator list.' '' }
        } else { Add-Result Accounts $group.Name REVIEW ($members.Name -join ', ') 'Confirm every privileged or remote-access member against the scenario.' }
    }
    $script:Inventory.Groups = $memberships
    $passwordIssues=@($script:Results | Where-Object {
        $_.Category -eq 'Accounts' -and $_.Status -in @('FAILED','REVIEW') -and
        $_.Item -match '^(?i)(Passwordless|All-user password|Known password)/'
    } | ForEach-Object {
        $account=$_.Item -replace '^(?i)(Passwordless|All-user password|Known password)/',''
        $account=$account -replace '(?i)\s+(flag|record|password expiry)$',''
        [pscustomobject]@{Account=$account;Status=$_.Status}
    } | Group-Object Account | ForEach-Object {
        $status=if (@($_.Group.Status) -contains 'FAILED') { 'FAILED' } else { 'REVIEW' }
        [pscustomobject]@{Account=$_.Name;Status=$status}
    } | Sort-Object Account)
    if ($passwordIssues.Count) {
        Write-Host 'PASSWORDS NEEDING MANUAL ATTENTION' -ForegroundColor Yellow
        if ($script:RunDirectory) { Write-Host "  Manual commands: $(Join-Path $script:RunDirectory 'Password-Help.txt')" -ForegroundColor Yellow }
        foreach ($entry in $passwordIssues) {
            Write-Host "  $($entry.Account) [$($entry.Status)] : $(Get-ManualPasswordHelp -Name $entry.Account)" -ForegroundColor Yellow
        }
    }
}
function Get-UserRightPrincipals {
    param($Rights,[string]$Name)
    if ($null -eq $Rights -or -not $Rights.ContainsKey($Name)) { return @() }
    $raw = [string]$Rights[$Name]
    return @($raw -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
function Test-AdministratorsOnly {
    param([string[]]$Principals)
    if ($null -eq $Principals -or $Principals.Count -eq 0) { return $false }
    foreach ($principal in $Principals) {
        if ($principal -notmatch '^(\*?S-1-5-32-544|(BUILTIN\\)?Administrators)$') { return $false }
    }
    return $true
}
function Invoke-AdministratorsOnlyRight {
    param([string]$Name,[string]$Label)
    $principals = @()
    try {
        $policy = Get-SecurityPolicy
        if ($policy.ContainsKey('Privilege Rights')) { $principals = @(Get-UserRightPrincipals $policy['Privilege Rights'] $Name) }
    } catch {
        Add-Result 'User rights' $Label FAILED "Unable to read the current right: $($_.Exception.Message)" 'Correct this in secpol.msc or the governing GPO.'
        return
    }
    $current = if ($principals.Count) { $principals -join ', ' } else { 'not assigned' }
    if (Test-AdministratorsOnly $principals) {
        Add-Result 'User rights' $Label PASS "Assigned principals: $current. Administrators only." ''
        return
    }
    if (-not $Apply) {
        Add-Result 'User rights' $Label REVIEW "Current principals: $current. Required: *S-1-5-32-544 (Administrators) only." 'Run with -Apply to replace every non-Administrators principal.'
        return
    }
    try {
        $prefix = Join-Path ([IO.Path]::GetTempPath()) ('CYPat-right-' + [guid]::NewGuid().ToString('N'))
        try {
            $lines = @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1',
                '[Privilege Rights]',"$Name = *S-1-5-32-544")
            $lines | Set-Content -LiteralPath "$prefix.inf" -Encoding Unicode -ErrorAction Stop
            Invoke-Native 'secedit.exe' @('/validate',"$prefix.inf") | Out-Null
            Invoke-Native 'secedit.exe' @('/configure','/db',"$prefix.sdb",'/cfg',"$prefix.inf",'/areas','USER_RIGHTS','/log',"$prefix.log",'/quiet') | Out-Null
        } finally {
            foreach ($file in @("$prefix.inf","$prefix.sdb","$prefix.log","$prefix.jfm","$prefix.sdb.jfm")) {
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
            }
        }
        $afterPolicy = Get-SecurityPolicy
        $after = if ($afterPolicy.ContainsKey('Privilege Rights')) { @(Get-UserRightPrincipals $afterPolicy['Privilege Rights'] $Name) } else { @() }
        if (-not (Test-AdministratorsOnly $after)) {
            $seen = if ($after.Count) { $after -join ', ' } else { 'not assigned' }
            throw "Readback principals: $seen"
        }
        Add-Ledger 'USER RIGHT' $Name "Previous: $current; new: $($after -join ', ')"
        Add-Result 'User rights' $Label CHANGED "Previous principals: $current. New: $($after -join ', ')." ''
    } catch {
        Add-Result 'User rights' $Label FAILED $_.Exception.Message 'Correct this in secpol.msc or the governing GPO.'
    }
}
function Invoke-SecurityPolicyAudit {
    $policy = Get-SecurityPolicy
    $script:Inventory.SecurityPolicy = $policy
    if (-not $policy.ContainsKey('System Access')) {
        Add-Result 'Account policy' 'Export incomplete' FAILED "Security policy export lacks System Access. Sections returned: $($policy.Keys -join ', ')." 'Run the saved .ps1 from elevated Windows PowerShell. Inspect secpol.msc and net accounts locally; no account-policy changes were attempted. Send this diagnostic if it persists.'
    } else {
        $baseline = @{MinimumPasswordLength=$MinimumPasswordLength;PasswordHistorySize=$PasswordHistory;MinimumPasswordAge=$MinimumPasswordAge;MaximumPasswordAge=$MaximumPasswordAge;PasswordComplexity=1;ClearTextPassword=0;LockoutBadCount=$LockoutThreshold;LockoutDuration=$LockoutMinutes;ResetLockoutCount=$LockoutMinutes}
        if ($policy['System Access'].ContainsKey('AllowAdministratorLockout')) {
            $baseline['AllowAdministratorLockout'] = 1
        } else {
            Add-Result 'Account policy' 'Allow Administrator account lockout' REVIEW 'This build does not expose AllowAdministratorLockout; the setting requires the October 2022 cumulative update (KB5020282).' 'Install current cumulative updates, then re-run. Verify the built-in Administrator can be locked out by network logons.'
        }
        $plan = Get-AccountPolicyPlan $policy['System Access'] $baseline
        foreach ($issue in $plan.Issues) { Add-Result 'Account policy' 'Policy exception' REVIEW $issue 'Review in secpol.msc or the governing domain GPO.' }
        if ($plan.Delta.Count) { Invoke-LocalAccountPolicy -Baseline $plan.Delta }
        elseif (-not $plan.Issues.Count) { Add-Result 'Account policy' 'Password and lockout baseline' PASS 'Current exported settings meet or exceed the selected baseline.' '' }
        try {
            $verifiedPolicy=Get-SecurityPolicy
            if ($verifiedPolicy.ContainsKey('System Access') -and $verifiedPolicy['System Access'].ContainsKey('PasswordHistorySize')) {
                $history=0
                if ([int]::TryParse([string]$verifiedPolicy['System Access']['PasswordHistorySize'],[ref]$history)) {
                    if ($history -ge $PasswordHistory) {
                        Add-Result 'Account policy' 'Password history' PASS "PasswordHistorySize=$history; required minimum=$PasswordHistory. A sufficient history is being kept." ''
                    } else {
                        Add-Result 'Account policy' 'Password history' REVIEW "PasswordHistorySize=$history; required minimum=$PasswordHistory." 'Raise the password history through the local policy or governing GPO.'
                    }
                } else {
                    Add-Result 'Account policy' 'Password history' REVIEW 'PasswordHistorySize is unreadable.' 'Review the password history in secpol.msc or the governing GPO.'
                }
            }
        } catch {
            Add-Result 'Account policy' 'Password history verification' REVIEW $_.Exception.Message 'Verify PasswordHistorySize in secpol.msc or the governing GPO.'
        }
    }
    if ($policy.ContainsKey('Privilege Rights')) {
        $rights = $policy['Privilege Rights']
        foreach ($name in 'SeNetworkLogonRight','SeRemoteInteractiveLogonRight','SeDebugPrivilege','SeBackupPrivilege','SeRestorePrivilege') {
            if (-not $rights.ContainsKey($name)) { continue }
            $assignment = [string]$rights[$name]
            if ($assignment -match '(^|,)\s*\*?S-1-1-0\s*(,|$)|(^|,)\s*Everyone\s*(,|$)') {
                Add-Result 'User rights' $name REVIEW $assignment 'Everyone has this right. Remove only that principal after confirming required groups and domain GPO; never replace the full list blindly.'
            } elseif ($name -eq 'SeNetworkLogonRight') {
                Add-Result 'User rights' $name PASS "Everyone is absent. Assigned principals: $assignment" ''
            } elseif ($name -eq 'SeRemoteInteractiveLogonRight') {
                Add-Result 'User rights' $name REVIEW $assignment 'Verify these SIDs/groups are authorized for network or RDP logon. Account for deny rights and GPO overrides.'
            } else { Add-Result 'User rights' $name PASS 'Everyone is not assigned this privilege; detailed assignments are in the private Report.txt.' '' }
        }
        if ($script:IsDomainJoined) {
            Add-Result 'User rights' 'Domain policy may control privileged user rights' REVIEW 'Local SeTakeOwnershipPrivilege and SeSecurityPrivilege assignments will be set to Administrators only, but a governing GPO may override them.' 'Verify the effective rights and the governing GPO after the run.'
        }
        Invoke-AdministratorsOnlyRight 'SeTakeOwnershipPrivilege' 'Take ownership of files or other objects (Administrators only)'
        Invoke-AdministratorsOnlyRight 'SeSecurityPrivilege' 'Manage auditing and security log (Administrators only)'
    } else { Add-Result 'User rights' 'Export unavailable' REVIEW 'No Privilege Rights section was returned.' 'Inspect effective user rights in secpol.msc and domain GPO.' }
}
function Initialize-AuditReader {
    if ('CYPatGeneralV51.AuditReader' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace CYPatGeneralV51 {
    public sealed class AuditSubcategory { public string Guid; public string Name; }
    public static class AuditReader {
        [StructLayout(LayoutKind.Sequential)] private struct Policy {
            public Guid SubCategory; public uint Information; public Guid Category;
        }
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditQuerySystemPolicy([In] Guid[] ids, uint count, out IntPtr data);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditSetSystemPolicy([In] Policy[] policies, uint count);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditEnumerateSubCategories(IntPtr category,
            [MarshalAs(UnmanagedType.U1)] bool all, out IntPtr data, out uint count);
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditLookupSubCategoryNameW(ref Guid id, out IntPtr name);
        [DllImport("advapi32.dll")] private static extern void AuditFree(IntPtr data);
        public static uint Read(string id) {
            IntPtr data;
            if (!AuditQuerySystemPolicy(new Guid[] { new Guid(id) }, 1, out data))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try { return ((Policy)Marshal.PtrToStructure(data, typeof(Policy))).Information; }
            finally { AuditFree(data); }
        }
        public static void Write(string id, uint mask) {
            Policy policy = new Policy();
            policy.SubCategory = new Guid(id);
            policy.Information = mask;
            policy.Category = Guid.Empty;
            if (!AuditSetSystemPolicy(new Policy[] { policy }, 1))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        public static AuditSubcategory[] Enumerate() {
            IntPtr data; uint count;
            if (!AuditEnumerateSubCategories(IntPtr.Zero, true, out data, out count))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                AuditSubcategory[] entries = new AuditSubcategory[count];
                for (uint index=0; index<count; index++) {
                    Guid id = (Guid)Marshal.PtrToStructure(IntPtr.Add(data, checked((int)index * 16)), typeof(Guid));
                    string display = id.ToString("B"); IntPtr name;
                    if (AuditLookupSubCategoryNameW(ref id, out name)) {
                        try { display = Marshal.PtrToStringUni(name); } finally { AuditFree(name); }
                    }
                    entries[index] = new AuditSubcategory { Guid=id.ToString("B"), Name=display };
                }
                return entries;
            } finally { AuditFree(data); }
        }
    }
}
'@ -ErrorAction Stop
}
function Get-AuditSubcategories { Initialize-AuditReader; [CYPatGeneralV51.AuditReader]::Enumerate() }
function Get-AuditMask { param([string]$Guid); [CYPatGeneralV51.AuditReader]::Read($Guid) }
function Invoke-AuditPolicyAudit {
    Initialize-AuditReader
    $available = @(Get-AuditSubcategories)
    if (-not $available.Count) { throw 'Windows returned no audit subcategories; no audit checks were attempted.' }
    # Every available subcategory is checked; AuditCoverage=Core was removed so
    # Security State Change, Computer Account Management, Detailed File Share,
    # and every other subcategory must carry both Success and Failure.
    $requirements = @($available | ForEach-Object { @{Name=$_.Name;Guid=$_.Guid} })
    $script:Inventory.AuditCoverage='All'
    $script:Inventory.AuditSubcategories=@($requirements | ForEach-Object { [pscustomobject]@{Name=$_.Name;Guid=$_.Guid;RequiredMask=3} })
    if ($Apply -and -not $WhatIfPreference) {
        # Fast path: auditpol applies both bits to every category at once.
        # Per-subcategory readback below is authoritative.
        try {
            Invoke-Native 'auditpol.exe' @('/set','/category:*','/success:enable','/failure:enable') | Out-Null
            Add-Ledger 'AUDIT' 'Category-wide' 'auditpol enabled Success and Failure for every category.'
        } catch {
            Add-Result 'Audit policy' 'Category-wide enable' 'REVIEW' $_.Exception.Message 'Per-subcategory enforcement will still be attempted; check the governing GPO if it fails.'
        }
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    $changed = 0
    foreach ($requirement in $requirements) {
        $guid = [string]$requirement.Guid
        $name = [string]$requirement.Name
        try { $mask = [int](Get-AuditMask $guid) }
        catch {
            $missing.Add($name)
            Add-Result 'Audit policy' $name 'REVIEW' "Unable to read the audit mask: $($_.Exception.Message)" 'Inspect this subcategory with auditpol /get /subcategory in the governing policy.'
            continue
        }
        if (($mask -band 3) -eq 3) {
            Add-Result 'Audit policy' $name 'PASS' 'Success and Failure auditing are enabled.' ''
            continue
        }
        $states = @()
        if ($mask -band 1) { $states += 'Success enabled' } else { $states += 'Success missing' }
        if ($mask -band 2) { $states += 'Failure enabled' } else { $states += 'Failure missing' }
        if (-not $Apply) {
            $missing.Add($name)
            Add-Result 'Audit policy' $name 'REVIEW' "Mask=$mask ($($states -join '; '))." 'Run with -Apply to enable Success and Failure for every checked subcategory.'
            continue
        }
        if ($WhatIfPreference) {
            $missing.Add($name)
            Add-Result 'Audit policy' $name 'SKIPPED' "Mask=$mask ($($states -join '; '))." 'Change suppressed by -WhatIf.'
            continue
        }
        try {
            [CYPatGeneralV51.AuditReader]::Write($guid, 3)
        } catch {
            try {
                Invoke-Native 'auditpol.exe' @('/set','/subcategory',$guid,'/success:enable','/failure:enable') | Out-Null
            } catch {
                $missing.Add($name)
                Add-Result 'Audit policy' $name 'FAILED' "Unable to enable auditing: $($_.Exception.Message)" 'Enable this subcategory in secpol.msc or auditpol; check the effective GPO.'
                continue
            }
        }
        try {
            $after = [int](Get-AuditMask $guid)
            if (($after -band 3) -ne 3) { throw "Readback mask=$after; Success and Failure are not both set." }
            $changed++
            Add-Result 'Audit policy' $name 'CHANGED' "Before: $($states -join '; '). After: Success and Failure enabled and verified." ''
            Add-Ledger 'AUDIT' $name 'Enabled Success and Failure auditing.'
        } catch {
            $missing.Add($name)
            Add-Result 'Audit policy' $name 'FAILED' $_.Exception.Message 'Check for a governing GPO or a subcategory that does not accept both bits.'
        }
    }
    if ($missing.Count) {
        $modeHint = if ($Apply) { 'Check the governing GPO and each failed subcategory; re-run -AuditOnly to confirm.' } else { 'Run with -Apply to enable every subcategory automatically.' }
        Add-Result 'Audit policy' 'Coverage summary' 'REVIEW' "$($missing.Count) of $($requirements.Count) checked subcategory(ies) are missing Success or Failure auditing: $($missing -join ', ')." $modeHint
    } else {
        Add-Result 'Audit policy' 'Coverage summary' 'PASS' "All $($requirements.Count) checked subcategory(ies) have Success and Failure auditing." ''
    }
    if ($changed) { Write-Host "Enabled Success+Failure auditing on $changed subcategory(ies)." -ForegroundColor Green }
    Set-RegistryBaseline 'Audit policy' 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
    Set-RegistryBaseline 'Audit policy' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
}
function Invoke-RegistryAudit {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    foreach ($setting in @(
        @('Authentication',$lsa,'LimitBlankPasswordUse',1),
        @('Authentication',$lsa,'NoLMHash',1),
        @('Authentication',$lsa,'RestrictAnonymous',1),
        @('Authentication',$lsa,'RestrictAnonymousSAM',1),
        @('Authentication',$lsa,'DisableDomainCreds',1),
        @('Audit',$lsa,'AuditBaseObjects',0),
        @('Authentication',$lsa,'EveryoneIncludesAnonymous',0),
        @('Logon',$system,'DisableCAD',0),
        @('Logon',$system,'DontDisplayLastUserName',1),
        @('Logon',$system,'DontDisplayLockedUserId',3),
        @('Logon',$system,'MaxDevicePasswordFailedAttempts',5),
        @('UAC',$system,'EnableLUA',1),
        @('UAC',$system,'EnableSecureUIAPaths',1),
        @('UAC',$system,'ValidateAdminCodeSignatures',1),
        @('UAC',$system,'PromptOnSecureDesktop',1),
        @('UAC',$system,'ConsentPromptBehaviorAdmin',2),
        @('Devices',$system,'UndockWithoutLogon',0),
        @('AutoRun','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoDriveTypeAutoRun',255),
        @('AutoRun','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoAutorun',1),
        @('AutoRun','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoAutoplayfornonVolume',1),
        @('Installer','HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','AlwaysInstallElevated',0),
        @('Installer','HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer','AlwaysInstallElevated',0),
        @('Credential exposure','HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest','UseLogonCredential',0),
        @('Point and Print','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','RestrictDriverInstallationToAdministrators',1),
        @('Name resolution','HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters','EnableMDNS',0)
    )) { Set-RegistryBaseline $setting[0] $setting[1] $setting[2] $setting[3] }
    # Interactive logon: Machine inactivity limit. Values 1-1800 are retained so a
    # stronger timeout is not weakened to the requested 1800 seconds.
    $inactivity=Get-RegistryState $system InactivityTimeoutSecs
    $inactivityText=if ($inactivity.Exists) { [string]$inactivity.Value } else { 'not set' }
    Invoke-Setting 'Logon' 'Machine inactivity limit (1800 seconds)' {
        $current=Get-RegistryState $system InactivityTimeoutSecs
        if (-not $current.Exists) { return $false }
        $seconds=0
        return [int]::TryParse([string]$current.Value,[ref]$seconds) -and $seconds -ge 1 -and $seconds -le 1800
    } {
        if (-not (Test-Path -LiteralPath $system)) { New-Item -Path $system -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $system -Name InactivityTimeoutSecs -Value 1800 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
    } "Current=$inactivityText; required 1-1800 seconds." 'Set the machine inactivity limit to 1800 seconds or retain a shorter value.'
    # Interactive logon: Require domain controller authentication to unlock. The
    # setting is meaningful only on domain-joined or domain-controller systems.
    $forceUnlock = if ($script:IsDomainJoined -or $script:IsDomainController) { 1 } else { 0 }
    $forceUnlockState=Get-RegistryState $system ForceUnlockLogon
    $forceUnlockText=if ($forceUnlockState.Exists) { [string]$forceUnlockState.Value } else { 'not set' }
    Invoke-Setting 'Logon' 'Domain controller authentication to unlock' {
        $current=Get-RegistryState $system ForceUnlockLogon
        return $current.Exists -and ([string]$current.Value -eq [string]$forceUnlock)
    } {
        if (-not (Test-Path -LiteralPath $system)) { New-Item -Path $system -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $system -Name ForceUnlockLogon -Value $forceUnlock -PropertyType DWord -Force -ErrorAction Stop | Out-Null
    } "Current=$forceUnlockText; domainJoined=$($script:IsDomainJoined); domainController=$($script:IsDomainController); required=$forceUnlock." 'Enable this requirement on domain-joined systems and disable it on standalone systems.'
    # Netlogon secure channel. Domain-only: on a standalone host the value has no
    # effect, so writing it there adds noise without protection.
    if ($script:IsDomainJoined -or $script:IsDomainController) {
        Set-RegistryBaseline 'Secure channel' 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' FullSecureChannelProtection 1
    } else {
        Add-Result 'Secure channel' 'Netlogon full secure channel protection' SKIPPED 'The host is not domain-joined; the value applies only to domain members.' ''
    }
    # Shutdown: Clear virtual memory pagefile.
    Set-RegistryBaseline 'Shutdown' 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' ClearPageFileAtShutdown 1
    # LSA protection.
    Set-RegistryBaseline 'LSA protection' $lsa ProtectionMode 1
    Set-RegistryBaseline 'Credential UI' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' EnumerateAdministrators 0
    Set-RegistryBaseline 'Password policy' 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM' RelaxMinimumPasswordLengthLimits 0
    Set-RegistryBaseline 'Password policy' 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM' MinimumPasswordLengthAudit 12
    Set-RegistryBaseline 'Devices' 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AllocateDASD '0' -Type String
    Set-RegistryBaseline 'Devices' 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' AddPrinterDrivers 1
    Set-RegistryBaseline 'Devices' 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AllocateCDRoms '1' -Type String
    Set-RegistryBaseline 'Devices' 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AllocateFloppies '1' -Type String
    Set-RegistryBaseline 'SMB signing' 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' RequireSecuritySignature 1
    Set-RegistryBaseline 'SMB signing' 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' RequireSecuritySignature 1
    Set-RegistryBaseline 'Legacy authentication' $lsa LmCompatibilityLevel 5
    Set-RegistryBaseline 'Legacy authentication' "$lsa\MSV1_0" NtlmMinClientSec 537395200
    Set-RegistryBaseline 'Legacy authentication' "$lsa\MSV1_0" NtlmMinServerSec 537395200
    Set-RegistryBaseline 'NTLM auditing' "$lsa\MSV1_0" AuditReceivingNTLMTraffic 2
    Set-RegistryBaseline 'NTLM auditing' 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' AuditNTLMInDomain 7
    Set-RegistryBaseline 'NTLM auditing' "$lsa\MSV1_0" RestrictSendingNTLMTraffic 1
    Set-RegistryBaseline 'LDAP signing' 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' LDAPServerIntegrity 2
    Set-RegistryBaseline 'Name resolution' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0
    Set-RegistryBaseline Logon 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' CachedLogonsCount '2' -Type String
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $autoLogon = Get-RegistryState $winlogon AutoAdminLogon
    $savedPassword = Get-RegistryState $winlogon DefaultPassword
    if ($autoLogon.Value -eq '1' -or $savedPassword.Exists) {
        Add-Result Logon 'Automatic logon / stored credential' REVIEW 'AutoAdminLogon is enabled or DefaultPassword exists. Credential value is deliberately omitted.' 'Review requirements; remove stored credentials manually. Never include their contents in reports.'
    }
    # Values that are correct on most images but can cost more than they gain when
    # applied blind. Report the state; the operator decides with the README.
    foreach ($manual in @(
        @('LSA protection (RunAsPPL)','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RunAsPPL','Requires a reboot and blocks unsigned LSASS drivers. Enable manually only when the image allows a restart.'),
        @('Null-session access','HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RestrictNullSessAccess','Can break anonymous share access. Confirm the README before setting it to 1.'),
        @('WPAD','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp','DisableWpad','Can break proxy auto-discovery. Confirm no proxy-dependent application before enabling.')
    )) {
        $state=Get-RegistryState $manual[1] $manual[2]
        if ($state.Exists -and [string]$state.Value -eq '1') {
            Add-Result 'Registry review' $manual[0] PASS 'Current=1.' ''
        } else {
            $current=if ($state.Exists) { [string]$state.Value } else { 'not set' }
            Add-Result 'Registry review' $manual[0] REVIEW "Current=$current; recommended=1." $manual[3]
        }
    }
}
function Invoke-DefenderAudit {
    $defenderService = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    if ($null -eq $defenderService) {
        $feature = $null
        if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
            try { $feature = @(Get-WindowsFeature -ErrorAction Stop | Where-Object { $_.Name -like '*Defender*' } | Select-Object -First 1) | Select-Object -First 1 }
            catch { $feature = $null }
        }
        if ($null -ne $feature -and -not $feature.Installed) {
            if ($Apply -and -not $WhatIfPreference) {
                try {
                    Install-WindowsFeature -Name $feature.Name -ErrorAction Stop | Out-Null
                    Add-Ledger 'INSTALL' 'Defender' "Installed Windows feature $($feature.Name)."
                } catch {
                    Add-Result Defender 'Defender installation' FAILED $_.Exception.Message 'Install the Windows Defender feature, then re-run. A restart may be required.'
                    return
                }
            } else {
                Add-Result Defender 'Defender installation' REVIEW "Windows Defender feature $($feature.Name) is not installed." 'Run with -Apply to install it, or install the feature manually and re-run.'
                return
            }
        }
        $defenderService = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    }
    if ($null -eq $defenderService) {
        Add-Result Defender 'WinDefend service' FAILED 'The Microsoft Defender Antivirus service (WinDefend) is not installed.' 'Install the Windows Defender feature or repair the image; Defender must be installed and used.'
        return
    }
    $script:Inventory.DefenderService = [pscustomobject]@{Name=$defenderService.Name;Status=[string]$defenderService.Status;StartMode=(Get-ServiceStartMode $defenderService)}
    Invoke-Setting Defender 'WinDefend service' {
        $current=Get-Service -Name WinDefend -ErrorAction Stop
        (Get-ServiceStartMode $current) -eq 'Automatic' -and $current.Status -eq 'Running'
    } {
        $current=Get-Service -Name WinDefend -ErrorAction Stop
        if ((Get-ServiceStartMode $current) -ne 'Automatic') { Set-Service -Name WinDefend -StartupType Automatic -ErrorAction Stop }
        if ($current.Status -ne 'Running') { Start-Service -Name WinDefend -ErrorAction Stop }
    } 'Microsoft Defender Antivirus service must be installed, Automatic, and Running.' 'Start WinDefend and check for a disabling policy. Defender must be the active antivirus engine.'
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        Add-Result Defender 'Availability' FAILED 'The WinDefend service exists, but the Defender cmdlets are unavailable.' 'Repair the Defender platform and re-run; do not leave the image without an active antivirus engine.'
        return
    }
    # Policy keys can override the local preferences that Get-MpPreference reports.
    # Verify them without writing: a policy-managed image is reported, not fought.
    $defenderPolicy='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $disableAntiSpyware=Get-RegistryState $defenderPolicy 'DisableAntiSpyware'
    if ($disableAntiSpyware.Exists -and [int]$disableAntiSpyware.Value -ne 0) {
        Add-Result Defender 'DisableAntiSpyware policy' REVIEW "Policy value=$($disableAntiSpyware.Value)." 'A policy disables Defender. Remove it in the governing GPO or local policy; do not edit the value while a GPO owns it.'
    } else {
        Add-Result Defender 'DisableAntiSpyware policy' PASS 'Policy is absent or 0.' ''
    }
    $realTimePolicy=Get-RegistryState "$defenderPolicy\Real-Time Protection" 'DisableRealtimeMonitoring'
    if ($realTimePolicy.Exists -and [int]$realTimePolicy.Value -ne 0) {
        Add-Result Defender 'DisableRealtimeMonitoring policy' REVIEW "Policy value=$($realTimePolicy.Value)." 'A policy disables real-time protection. Remove it in the governing GPO or local policy.'
    } else {
        Add-Result Defender 'DisableRealtimeMonitoring policy' PASS 'Policy is absent or 0.' ''
    }
    $status = Get-MpComputerStatus -ErrorAction Stop
    $script:Inventory.Defender = $status | Select-Object AntivirusEnabled,AMRunningMode,RealTimeProtectionEnabled,BehaviorMonitorEnabled,AntivirusSignatureLastUpdated,IsTamperProtected
    $mode = Get-OptionalProperty $status AMRunningMode ''
    if ($mode -match 'Passive|EDR' -or -not $status.AntivirusEnabled) {
        Add-Result Defender 'Defender in use' REVIEW "AntivirusEnabled=$($status.AntivirusEnabled); AMRunningMode=$mode" 'Defender must be the active antivirus engine. Remove any passive-mode or third-party-AV policy that prevents it from being used, then re-run.'
    } else {
        Add-Result Defender 'Defender in use' PASS "AntivirusEnabled=$($status.AntivirusEnabled); AMRunningMode=$mode; RealTimeProtection=$($status.RealTimeProtectionEnabled)." ''
    }
    if ($mode -match 'Passive|EDR') { Add-Result Defender 'Protection mode' REVIEW $mode 'Verify approved antivirus; do not force Defender active over another product.' }
    else {
        $preferences = Get-MpPreference -ErrorAction Stop
        foreach ($name in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning') {
            if ($null -eq (Get-OptionalProperty $preferences $name)) { continue }
            Invoke-Setting Defender $name { (Get-MpPreference -ErrorAction Stop).$name -eq $false } {
                $arguments = @{ErrorAction='Stop'}; $arguments[$name]=$false; Set-MpPreference @arguments
            } 'The protection preference should not be disabled.' 'Tamper protection or a GPO may require manual repair; verify effective protection.'
        }
        $actual = Get-MpComputerStatus -ErrorAction Stop
        if (-not $actual.AntivirusEnabled -or -not $actual.RealTimeProtectionEnabled -or -not $actual.BehaviorMonitorEnabled) {
            Add-Result Defender 'Effective protection' REVIEW "AV=$($actual.AntivirusEnabled); realtime=$($actual.RealTimeProtectionEnabled); behavior=$($actual.BehaviorMonitorEnabled)" 'Check passive mode, tamper protection, GPO, and Defender services. Changing a preference alone does not prove protection is running.'
        } else { Add-Result Defender 'Effective protection' PASS 'Antivirus, real-time, and behavior protection are enabled.' '' }
    }
    $preferences = Get-MpPreference -ErrorAction Stop
    $extensionValues = @(Get-OptionalProperty $preferences ExclusionExtension @() | Where-Object { $_ })
    $broadExtensions = @($extensionValues | Where-Object { Test-BroadExecutableExclusion $_ } | Select-Object -Unique)
    if ($broadExtensions.Count) {
        Invoke-Setting Defender 'Executable extension exclusions' {
            $current = @(Get-OptionalProperty (Get-MpPreference -ErrorAction Stop) ExclusionExtension @() | Where-Object { $_ })
            @($current | Where-Object { Test-BroadExecutableExclusion $_ }).Count -eq 0
        } {
            $current = @(Get-OptionalProperty (Get-MpPreference -ErrorAction Stop) ExclusionExtension @() | Where-Object { $_ })
            foreach ($extension in @($current | Where-Object { Test-BroadExecutableExclusion $_ } | Select-Object -Unique)) {
                Remove-MpPreference -ExclusionExtension $extension -ErrorAction Stop
            }
        } "Executable extensions excluded: $($broadExtensions -join ', ')" 'Remove exe/.exe from Defender extension exclusions. Other exclusions stay review-only unless the README proves they are unauthorized.'
        # Re-read effective preferences so the review below does not report a
        # just-removed extension from the earlier snapshot.
        $preferences = Get-MpPreference -ErrorAction Stop
    }
    foreach ($property in 'ExclusionExtension','ExclusionPath','ExclusionProcess') {
        $values = @(Get-OptionalProperty $preferences $property @() | Where-Object { $_ })
        if ($property -eq 'ExclusionExtension') { $values = @($values | Where-Object { -not (Test-BroadExecutableExclusion $_) }) }
        if ($values.Count) {
            $hint = 'Validate each exclusion against the role and README; do not clear legitimate exclusions.'
            Add-Result Defender $property REVIEW ($values -join ', ') "$hint Approved local removals use Remove-MpPreference; policy exclusions must be fixed in their governing GPO."
        }
    }
    foreach ($kind in 'Extensions','Paths','Processes') {
        $key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\$kind"
        if (Test-Path -LiteralPath $key) {
            $names = @((Get-Item -LiteralPath $key -ErrorAction Stop).GetValueNames() | Where-Object { $_ })
            if ($kind -eq 'Extensions') {
                $broadPolicy = @($names | Where-Object { Test-BroadExecutableExclusion $_ } | Select-Object -Unique)
                if ($broadPolicy.Count) {
                    Invoke-Setting Defender 'Policy executable extension exclusions' {
                        if (-not (Test-Path -LiteralPath $key)) { return $true }
                        $current = @((Get-Item -LiteralPath $key -ErrorAction Stop).GetValueNames() | Where-Object { $_ })
                        @($current | Where-Object { Test-BroadExecutableExclusion $_ }).Count -eq 0
                    } {
                        $current = @((Get-Item -LiteralPath $key -ErrorAction Stop).GetValueNames() | Where-Object { $_ })
                        foreach ($name in @($current | Where-Object { Test-BroadExecutableExclusion $_ } | Select-Object -Unique)) {
                            Remove-ItemProperty -LiteralPath $key -Name $name -Force -ErrorAction Stop
                        }
                    } "Policy executable extensions excluded: $($broadPolicy -join ', ')" 'Remove exe/.exe from local Defender policy extension exclusions. Domain GPO may reapply this value; verify effective policy after gpupdate.'
                    $names = @($names | Where-Object { -not (Test-BroadExecutableExclusion $_) })
                }
            }
            if ($names.Count) { Add-Result Defender "Policy exclusions/$kind" REVIEW ($names -join ', ') 'Policy and local exclusions can merge; fix unauthorized values in the governing GPO and recheck Get-MpPreference.' }
        }
    }
    $signatureTime = Get-OptionalProperty $status AntivirusSignatureLastUpdated
    if (-not $signatureTime -or ((Get-Date)-[datetime]$signatureTime).TotalDays -gt 7) { Add-Result Defender 'Signatures' REVIEW ([string]$signatureTime) 'Update security intelligence through permitted sources; no update download is started by this script.' }
    $threats = @(Get-MpThreat -ErrorAction Stop | Where-Object { $_.IsActive })
    if ($threats.Count) { Add-Result Defender 'Active detections' REVIEW ($threats.ThreatName -join ', ') 'Record forensic evidence, then quarantine confirmed threats manually.' }
}
function Get-Smb1OptionalFeatureState {
    # Returns 'Disabled', 'DisabledWithPayloadRemoved', 'Enabled', or 'NotAvailable'.
    # Newer Windows 11 and Windows Server builds no longer ship the SMB1 optional
    # feature at all, and Get-WindowsOptionalFeature throws for an unknown name.
    if (-not (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)) { return 'NotAvailable' }
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
        if ($null -eq $feature) { return 'NotAvailable' }
        return [string]$feature.State
    } catch {
        return 'NotAvailable'
    }
}
function Test-Smb1OptionalFeatureDisabled {
    $state = Get-Smb1OptionalFeatureState
    return $state -eq 'NotAvailable' -or $state -eq 'Disabled' -or $state -eq 'DisabledWithPayloadRemoved'
}
function Invoke-SmbAudit {
    if (-not (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue)) { Add-Result SMB 'Server configuration' SKIPPED 'SMB cmdlets are unavailable.' ''; return }
    Invoke-Setting SMB 'SMB1 server support' { -not (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Confirm:$false -ErrorAction Stop
    } 'SMB1 should be disabled; SMB2/3 and the file sharing service are preserved.' 'Check legacy dependencies before apply. Optional-feature removal and client-driver cleanup remain manual.'
    Invoke-Setting SMB 'SMB2/3 server support' { (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB2Protocol } {
        Set-SmbServerConfiguration -EnableSMB2Protocol $true -Confirm:$false -ErrorAction Stop
    } 'Modern SMB2/3 server support should remain enabled.' 'SMB2/3 is the supported replacement for SMB1.'
    Invoke-Setting SMB 'Server signing required' { (Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature } {
        Set-SmbServerConfiguration -RequireSecuritySignature $true -Confirm:$false -ErrorAction Stop
    } 'SMB server signing should be required.' 'Check required third-party SMB client compatibility.'
    Invoke-Setting SMB 'Client signing required' { (Get-SmbClientConfiguration -ErrorAction Stop).RequireSecuritySignature } {
        Set-SmbClientConfiguration -RequireSecuritySignature $true -Confirm:$false -ErrorAction Stop
    } 'SMB client signing should be required.' 'Check required third-party SMB server compatibility.'
    Invoke-Setting SMB 'Insecure guest logons disabled' { -not (Get-SmbClientConfiguration -ErrorAction Stop).EnableInsecureGuestLogons } {
        Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Confirm:$false -ErrorAction Stop
    } 'Unauthenticated SMB guest logons should be disabled.' 'Use authenticated access to required shares.'
    $smb1FeatureState = Get-Smb1OptionalFeatureState
    if ($smb1FeatureState -eq 'NotAvailable') {
        Add-Result SMB 'SMB1 optional feature' PASS 'The SMB1 optional feature is not present on this system (Windows removed it or it was never installed).' ''
    } else {
        Invoke-Setting SMB 'SMB1 optional feature' {
            Test-Smb1OptionalFeatureDisabled
        } {
            Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Out-Null
        } "SMB1 optional feature should be disabled (current state: $smb1FeatureState). Restart may be required for full removal from service." 'Preserve SMB2/3 and required shares.'
    }
    # The SMB1 feature can be disabled while the mrxsmb10 driver still starts.
    $mrxsmb10 = Get-Service -Name mrxsmb10 -ErrorAction SilentlyContinue
    if ($null -ne $mrxsmb10) {
        if (Test-Smb1OptionalFeatureDisabled) {
            Invoke-Setting SMB 'SMB1 client driver (mrxsmb10)' {
                (Get-ServiceStartMode (Get-Service -Name mrxsmb10 -ErrorAction Stop)) -eq 'Disabled'
            } {
                Invoke-Native 'sc.exe' @('config','mrxsmb10','start=','disabled') | Out-Null
            } 'SMB1 is disabled; the mrxsmb10 driver should not start.' 'Disable the driver only after SMB1 is off. Required SMB2/3 shares are unaffected.'
        } else {
            Add-Result SMB 'SMB1 client driver (mrxsmb10)' REVIEW "Current start mode=$(Get-ServiceStartMode $mrxsmb10); SMB1 is still enabled." 'Disable SMB1 first; then disable the mrxsmb10 driver.'
        }
    }
    try {
        $shares = @(Get-SmbShareForReview)
        $script:Inventory.SharesBeforeDecisions = @($shares | Select-Object Name,Path,Special,Description)
    } catch {
        Add-Result SMB 'Share inventory after SMB changes' REVIEW $_.Exception.Message 'Start the Server service and rerun; the share decision pass could not enumerate shares.'
    }
}
function Test-ShareServiceRunning {
    $service=Get-Service -Name LanmanServer -ErrorAction SilentlyContinue
    return ($null -ne $service -and $service.Status -eq 'Running')
}
function Ensure-ShareServiceRunning {
    # Get-SmbShare fails outright when the Server service is stopped. SMB1 changes
    # in Invoke-SmbAudit can stop it, so every share pass calls this first and
    # retries once. The prior service state is captured for Restore-ShareServiceState.
    param([switch]$Quiet)
    $service=Get-Service -Name LanmanServer -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        if (-not $Quiet) { Add-Result Shares 'LanmanServer availability' FAILED 'The Server service is not installed.' 'Review the image role and SMB installation.' }
        return $false
    }
    if ($service.Status -eq 'Running') {
        if (-not $Quiet) { Add-Result Shares 'LanmanServer availability' PASS 'The Server service is running for share review.' '' }
        return $true
    }
    if (-not $Apply -or $WhatIfPreference) {
        if (-not $Quiet) { Add-Result Shares 'LanmanServer availability' REVIEW "Current=$($service.Status). AuditOnly and WhatIf do not start the Server service." 'Run with -Apply to start it temporarily for the share review, then restore its prior state.' }
        return $false
    }
    if (Test-RemoteSession) {
        Add-Result Shares 'LanmanServer availability' REVIEW 'Temporary SMB start requires the local console.' ''
        return $false
    }
    if (-not $script:CallerCmdlet.ShouldProcess('LanmanServer','Temporarily start SMB to inspect shares')) { return $false }
    $script:ShareReviewAttemptedServerStart=$true
    try {
        if ((Get-ServiceStartMode $service) -eq 'Disabled') { Set-Service -Name LanmanServer -StartupType Manual -ErrorAction Stop }
        Start-Service -Name LanmanServer -ErrorAction Stop
        $running=$false
        for ($attempt=0; $attempt -lt 30; $attempt++) {
            if ((Get-Service -Name LanmanServer -ErrorAction Stop).Status -eq 'Running') { $running=$true; break }
            Start-Sleep -Milliseconds 500
        }
        if (-not $running) { throw 'The Server service did not reach Running within 15 seconds.' }
        # A real state change is always recorded, even in quiet mode; quiet only
        # suppresses a duplicate "already running" PASS row.
        Add-Result Shares 'LanmanServer availability' CHANGED 'Started the Server service for share review; its prior state is restored afterward unless SMB is required.' ''
        return $true
    } catch {
        Add-Result Shares 'LanmanServer availability' FAILED $_.Exception.Message 'Start the Server service manually, then review shares before optional service decisions.'
        return $false
    }
}
function Get-SmbShareForReview {
    # Enumerate shares, restarting the Server service once if SMB changes stopped it.
    try { return @(Get-SmbShare -IncludeHidden -ErrorAction Stop) }
    catch {
        if (-not (Ensure-ShareServiceRunning -Quiet)) { throw }
        return @(Get-SmbShare -IncludeHidden -ErrorAction Stop)
    }
}
function Invoke-ShareServicePreparation {
    [void](Ensure-ShareServiceRunning)
}
function Restore-ShareServiceState {
    if (-not $Apply -or $WhatIfPreference -or -not $script:ShareReviewAttemptedServerStart -or
        $script:ShareReviewInitialStatus -ne 'Stopped' -or (Test-ServiceProtected 'LanmanServer')) { return }
    try {
        $service=Get-Service -Name LanmanServer -ErrorAction Stop
        $dependents=@($service.DependentServices | Where-Object { $_.Status -eq 'Running' })
        if ($service.Status -eq 'Running') {
            Stop-Service -Name LanmanServer -ErrorAction Stop
        }
        if ($script:ShareReviewInitialStartMode -eq 'Disabled' -and (Get-ServiceStartMode (Get-Service -Name LanmanServer -ErrorAction Stop)) -ne 'Disabled') {
            Set-Service -Name LanmanServer -StartupType Disabled -ErrorAction Stop
        }
        if ((Get-Service -Name LanmanServer -ErrorAction Stop).Status -eq 'Stopped') {
            $detail='The Server service was returned to its initially stopped state.'

            Add-Result Shares 'LanmanServer state restored' PASS $detail ''
        } else {
            Add-Result Shares 'LanmanServer state restored' FAILED 'The Server service is still running.' 'Review the service at the console.'
        }
    } catch {
        Add-Result Shares 'LanmanServer state restored' FAILED $_.Exception.Message 'Review the service and its dependents at the console.'
    }
}
function Get-RequiredShareMismatch {
    param([object[]]$Shares)
    foreach ($name in $RequiredShares.Keys) {
        $expected=[string]$RequiredShares[$name]
        if ([string]::IsNullOrWhiteSpace([string]$name) -or [WildcardPattern]::ContainsWildcardCharacters([string]$name) -or [string]::IsNullOrWhiteSpace($expected)) {
            return 'RequiredShares must map exact share names to nonempty paths.'
        }
        $found=@($Shares | Where-Object { $_.Name -eq $name })
        if ($found.Count -ne 1 -or ([string]$found[0].Path).TrimEnd([char]92) -ne $expected.TrimEnd([char]92)) {
            return "Required share $name is absent or does not point to $expected."
        }
    }
    return ''
}
function Test-ScenarioShare {
    param([string]$Name, [string]$Path='')
    $names=@($ProtectedShareNames | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($Name -and ($names -contains $Name)) { return $true }
    $paths=@($ProtectedSharePaths | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().TrimEnd('\') } | Where-Object { $_ })
    foreach ($base in $paths) {
        if ([string]::IsNullOrWhiteSpace($Path)) { continue }
        $normalized=$Path.TrimEnd('\')
        if ($normalized -ieq $base -or $normalized -like "$base\*") { return $true }
    }
    return $false
}
function Test-ProtectedShare {
    param([string]$Name, [string]$Path='', [object]$Special=$null)
    # Windows marks administrative shares (ADMIN$, C$, IPC$, PRINT$) with the
    # Special flag; that flag is the authoritative signal. The name list is the
    # fallback for when only a name is available (for example -RemoveShares).
    # USERS$ is not in the name list; it is an ordinary hidden share unless Windows
    # marks it special.
    if ($null -ne $Special -and [bool]$Special) { return $true }
    if (Test-ScenarioShare -Name $Name -Path $Path) { return $true }
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($Name -in @('ADMIN$','IPC$','SYSVOL','NETLOGON','PRINT$')) { return $true }
    if ($Name -match '^[A-Za-z]\$$') { return $true }
    return $false
}
function Test-RiskySharePrincipal {
    param([string]$Identity)
    if ([string]::IsNullOrWhiteSpace($Identity)) { return $false }
    $text=$Identity.Trim()
    if ($text -match '^S-1-') { return $text -in @('S-1-1-0','S-1-5-7','S-1-5-32-546') }
    if ($text -match '(?i)(^|\\)(Everyone|ANONYMOUS LOGON|Guests?)$') { return $true }
    try {
        $sid=(New-Object -TypeName Security.Principal.NTAccount -ArgumentList $text).Translate([Security.Principal.SecurityIdentifier]).Value
        return $sid -in @('S-1-1-0','S-1-5-7','S-1-5-32-546')
    } catch { return $false }
}
function Test-SensitiveSharePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        $full=[IO.Path]::GetFullPath($Path).TrimEnd('\')
        $roots=@($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData,(Join-Path $env:SystemDrive 'Users'))
        foreach ($root in $roots) {
            if ([string]::IsNullOrWhiteSpace($root)) { continue }
            $normalized=[IO.Path]::GetFullPath($root).TrimEnd('\')
            if ($full -ieq $normalized -or $full -like "$normalized\*") { return $true }
        }
        $driveRoot=[IO.Path]::GetPathRoot($full)
        if ($driveRoot -and $full -ieq $driveRoot.TrimEnd('\')) { return $true }
    } catch { return $false }
    return $false
}
function Get-SharePermissionFindings {
    param($Share)
    $path=[string](Get-OptionalProperty $Share 'Path' '')
    $special=[bool](Get-OptionalProperty $Share 'Special' $false)
    $sensitive=(Test-SensitiveSharePath $path) -and -not (Test-ProtectedShare -Name ([string]$Share.Name) -Path $path -Special $special)
    $finding=[pscustomobject]@{
        Name=[string]$Share.Name; Path=$path; Special=$special; Sensitive=$sensitive; Pathless=$false;
        ShareAces=@(); ShareRisky=@(); NtfsExplicitRisky=@(); NtfsInheritedRisky=@(); Errors=@()
    }
    if ([string]::IsNullOrWhiteSpace($path)) {
        # IPC$, ADMIN$, and other pathless special shares are normal Windows shares.
        $finding.Pathless=$true
        return $finding
    }
    try { $finding.ShareAces=@(Get-SmbShareAccess -Name $Share.Name -ErrorAction Stop) }
    catch { $finding.Errors += "Share ACL: $($_.Exception.Message)" }
    foreach ($ace in @($finding.ShareAces)) {
        if ([string](Get-OptionalProperty $ace 'AccessControlType' '') -eq 'Allow' -and (Test-RiskySharePrincipal ([string](Get-OptionalProperty $ace 'AccountName' '')))) {
            $finding.ShareRisky += $ace
        }
    }
    if (-not (Test-Path -LiteralPath $path)) {
        $finding.Errors += "NTFS ACL: share path does not exist ($path)."
        return $finding
    }
    try {
        $aclPath=if ($path.Length -gt 3) { $path.TrimEnd('\') } else { $path }
        $acl=Get-Acl -LiteralPath $aclPath -ErrorAction Stop
        foreach ($ace in @($acl.Access)) {
            if ([string](Get-OptionalProperty $ace 'AccessControlType' '') -ne 'Allow') { continue }
            $identity=[string](Get-OptionalProperty (Get-OptionalProperty $ace 'IdentityReference' $null) 'Value' '')
            if (-not (Test-RiskySharePrincipal $identity)) { continue }
            if ([bool](Get-OptionalProperty $ace 'IsInherited' $false)) { $finding.NtfsInheritedRisky += $ace }
            else { $finding.NtfsExplicitRisky += $ace }
        }
    } catch { $finding.Errors += "NTFS ACL: $($_.Exception.Message)" }
    return $finding
}
function Invoke-SharePermissionAudit {
    if (-not (Get-Command Get-SmbShareAccess -ErrorAction SilentlyContinue)) {
        Add-Result Shares 'Share permission audit' SKIPPED 'Get-SmbShareAccess is unavailable.' 'Review share and NTFS permissions manually.'
        return
    }
    $shares=@(Get-SmbShareForReview)
    $findings=[System.Collections.Generic.List[object]]::new()
    foreach ($share in $shares) {
        $sharePath=[string](Get-OptionalProperty $share 'Path' '')
        if ([string]::IsNullOrWhiteSpace($sharePath)) {
            # IPC$, ADMIN$, and other pathless special shares are normal Windows shares.
            continue
        }
        $finding=Get-SharePermissionFindings $share
        $findings.Add($finding)
        $shareRisky=@($finding.ShareRisky)
        $explicitRisky=@($finding.NtfsExplicitRisky)
        $inheritedRisky=@($finding.NtfsInheritedRisky)
        $riskyCount=$shareRisky.Count + $explicitRisky.Count
        $shareText=@($shareRisky | ForEach-Object { "$([string](Get-OptionalProperty $_ 'AccountName' ''))=$([string](Get-OptionalProperty $_ 'AccessRight' ''))" }) -join ', '
        $ntfsText=@($explicitRisky | ForEach-Object { "$([string](Get-OptionalProperty (Get-OptionalProperty $_ 'IdentityReference' $null) 'Value' ''))=$([string](Get-OptionalProperty $_ 'FileSystemRights' ''))" }) -join ', '
        $inheritedText=@($inheritedRisky | ForEach-Object { "$([string](Get-OptionalProperty (Get-OptionalProperty $_ 'IdentityReference' $null) 'Value' ''))=$([string](Get-OptionalProperty $_ 'FileSystemRights' ''))" }) -join ', '
        $evidence="Path=$($finding.Path); special=$($finding.Special); sensitive=$($finding.Sensitive); shareRisky=[$shareText]; ntfsExplicitRisky=[$ntfsText]; ntfsInheritedRisky=[$inheritedText]"
        if ($finding.Errors.Count) { $evidence += "; errors=$($finding.Errors -join ' | ')" }
        if ($finding.Sensitive) {
            # A detected high-risk share is a REVIEW finding, not a failed change.
            # FAILED stays reserved for an action that ran and did not read back.
            Add-Result Shares "$($finding.Name) sensitive share root" REVIEW $evidence 'A share rooted at Windows, Program Files, ProgramData, Users, or a drive root is high risk. Confirm the README requires it and restrict its permissions.'
        }
        if (-not $riskyCount -and -not $inheritedRisky.Count -and -not $finding.Errors.Count) {
            Add-Result Shares "$($finding.Name) permissions" PASS 'No Everyone, ANONYMOUS LOGON, or Guests Allow ACE is present at the share or NTFS root.' ''
        } elseif (-not $riskyCount -and $inheritedRisky.Count) {
            Add-Result Shares "$($finding.Name) inherited NTFS permissions" REVIEW $evidence 'Risky inherited ACEs come from the parent folder. Fix the parent ACL; this script does not rewrite inherited permissions.'
        } elseif ($riskyCount -or $finding.Errors.Count) {
            Add-Result Shares "$($finding.Name) permissions" REVIEW $evidence 'Remove Everyone, ANONYMOUS LOGON, and Guests Allow ACEs from the share and explicit NTFS root ACL only after confirming required access.'
        }
        if (-not $riskyCount -or -not $Apply) { continue }
        if ($NonInteractive) {
            Add-Result Shares "$($finding.Name) permission hardening" REVIEW 'NonInteractive mode will not change share or NTFS permissions.' 'Run interactively and answer Y to remove risky Allow ACEs, or N to leave them.'
            continue
        }
        if ($WhatIfPreference) {
            Add-Result Shares "$($finding.Name) permission hardening" SKIPPED 'Change suppressed by -WhatIf.' ''
            continue
        }
        $choice=Read-YesNo "Harden permissions on share $($finding.Name)? Y removes Everyone/ANONYMOUS LOGON/Guests Allow ACEs; N leaves them"
        if ($choice -ne 'Y') {
            Add-Result Shares "$($finding.Name) permission hardening" SKIPPED 'Risky share or explicit NTFS ACEs were left unchanged by operator decision.' 'Review the required access and remove only the risky Allow ACEs.'
            continue
        }
        try {
            foreach ($ace in @($finding.ShareRisky)) {
                $account=[string](Get-OptionalProperty $ace 'AccountName' '')
                if ($account) { Revoke-SmbShareAccess -Name $finding.Name -AccountName $account -Force -ErrorAction Stop | Out-Null }
            }
            if ($finding.NtfsExplicitRisky.Count) {
                $aclPath=if ($finding.Path.Length -gt 3) { $finding.Path.TrimEnd('\') } else { $finding.Path }
                $acl=Get-Acl -LiteralPath $aclPath -ErrorAction Stop
                foreach ($ace in @($finding.NtfsExplicitRisky)) {
                    $removed=$acl.RemoveAccessRule($ace)
                    if (-not $removed) { $acl.RemoveAccessRuleSpecific($ace) }
                }
                Set-Acl -LiteralPath $aclPath -AclObject $acl -ErrorAction Stop
            }
            $after=Get-SharePermissionFindings $share
            if ($after.ShareRisky.Count -eq 0 -and $after.NtfsExplicitRisky.Count -eq 0) {
                Add-Result Shares "$($finding.Name) permission hardening" CHANGED "Removed risky share-level and explicit NTFS Allow ACEs; inherited ACEs were preserved. $evidence" ''
                Add-Ledger 'ACL' "Share/$($finding.Name)" 'Removed Everyone/ANONYMOUS LOGON/Guests Allow ACEs from share and explicit NTFS root ACL.'
            } else {
                Add-Result Shares "$($finding.Name) permission hardening" REVIEW 'One or more risky ACEs remain after readback.' 'Inspect the share and NTFS ACL manually; a governing policy or inherited ACE may be restoring access.'
            }
        } catch {
            Add-Result Shares "$($finding.Name) permission hardening" FAILED $_.Exception.Message 'Inspect the share and NTFS ACL manually; no broad permission reset was attempted.'
        }
    }
    $script:Inventory.SharePermissions=@($findings)
}
function Invoke-ShareDecisions {
    $shares=@(Get-SmbShareForReview)
    foreach ($share in @($shares | Where-Object { Test-ScenarioShare -Name $_.Name -Path $_.Path })) {
        Add-Result Shares "$($share.Name) protected" PASS "Scenario-protected share retained at $($share.Path)." ''
    }
    $mismatch=Get-RequiredShareMismatch -Shares $shares
    if ($mismatch) {
        Add-Result Shares 'Required shares' FAILED $mismatch 'Check the scenario README and restore required shares before removing any share.'
        return
    }
    foreach ($name in $RequiredShares.Keys) { Add-Result Shares "Required share $name" PASS "Present at $($RequiredShares[$name])." '' }
    foreach ($name in $KeepShares) {
        if ([string]::IsNullOrWhiteSpace($name) -or [WildcardPattern]::ContainsWildcardCharacters($name)) {
            Add-Result Shares 'KeepShares input' FAILED 'KeepShares must contain exact, nonempty share names.' 'Correct the approved share names before rerunning.'
            return
        }
    }
    $selected=@($RemoveShares | Select-Object -Unique)
    if (-not $NonInteractive) {
        foreach ($share in @($shares | Where-Object {
            $_.ScopeName -eq '*' -and -not (Test-ProtectedShare -Name $_.Name -Path $_.Path -Special (Get-OptionalProperty $_ 'Special' $false))
        })) {
            if ($RequiredShares.ContainsKey($share.Name) -or $share.Name -in $KeepShares -or $share.Name -in $selected) { continue }
            $choice=Read-YesNo "Remove user share $($share.Name) at $($share.Path)? Y stops sharing; N keeps it"
            if ($choice -eq 'Y') { $selected+=@($share.Name) }
            elseif ($choice -eq 'N') { Add-Result Shares "$($share.Name) retained" PASS 'The share was kept by operator decision.' '' }
            else { Add-Result Shares "$($share.Name) retained" REVIEW 'No valid share decision was received.' 'Check the image README and rerun to decide whether this share is required.' }
        }
    }
    foreach ($name in @($selected | Select-Object -Unique)) {
        if ([string]::IsNullOrWhiteSpace($name) -or [WildcardPattern]::ContainsWildcardCharacters($name)) {
            Add-Result Shares 'Share removal request' FAILED 'RemoveShares must contain exact, nonempty share names.' 'Correct the list using the scenario README.'
            continue
        }
        if ($RequiredShares.ContainsKey($name) -or $name -in $KeepShares -or (Test-ProtectedShare $name)) {
            Add-Result Shares $name REVIEW 'A required, scenario-protected, or administrative share was retained.' 'This script will not remove that share.'
            continue
        }
        $target=@($shares | Where-Object { $_.Name -eq $name })
        if ($target.Count -eq 0) { Add-Result Shares "$name removed" PASS 'The share is absent.' ''; Write-Host "$name is already unshared." -ForegroundColor Green; continue }
        if (Test-ProtectedShare -Name $target[0].Name -Path $target[0].Path -Special (Get-OptionalProperty $target[0] 'Special' $false)) {
            Add-Result Shares $name REVIEW 'A protected scenario or administrative share was retained.' 'This script will not remove that share.'
            continue
        }
        if ($target.Count -ne 1 -or $target[0].ScopeName -ne '*') {
            Add-Result Shares "$name removed" REVIEW "Expected one local share; found $($target.Count), Scope=$($target[0].ScopeName)." 'Inspect this share and its scope before trying again.'
            continue
        }
        $connectedUsers=[int](Get-OptionalProperty $target[0] CurrentUsers 0)
        if ($connectedUsers -gt 0) { Write-Warning "Removing $name will disconnect $connectedUsers active SMB connection(s)." }
        Invoke-Setting Shares "$name removed" {
            return @((Get-SmbShare -IncludeHidden -ErrorAction Stop) | Where-Object { $_.Name -eq $name }).Count -eq 0
        } {
            $current=@(Get-SmbShare -IncludeHidden -ErrorAction Stop)
            $currentMismatch=Get-RequiredShareMismatch -Shares $current
            if ($currentMismatch) { throw "Required share changed since inspection: $currentMismatch" }
            $currentTarget=@($current | Where-Object { $_.Name -eq $name })
            if ($currentTarget.Count -eq 1 -and (Test-ProtectedShare -Name $currentTarget[0].Name -Path $currentTarget[0].Path -Special (Get-OptionalProperty $currentTarget[0] 'Special' $false))) {
                throw 'Target share is protected; no share was removed.'
            }
            if ($currentTarget.Count -ne 1 -or $currentTarget[0].ScopeName -ne '*') {
                throw 'Target share changed or its scope is no longer local; no share was removed.'
            }
            Remove-SmbShare -InputObject $currentTarget[0] -Force -Confirm:$false -ErrorAction Stop
        } 'Only the selected share definition is removed; its files remain.' "Stop sharing $name as authorized by the scenario."
        $result=$script:Results[$script:Results.Count-1]
        if ($result.Item -eq "$name removed" -and $result.Status -eq 'CHANGED') {
            Write-Host "Stopped sharing $name; the share's files remain." -ForegroundColor Green
        }
    }
    $remaining=@(Get-SmbShareForReview)
    $script:RetainedShareNames=@($remaining | Where-Object {
        $_.Name -in $KeepShares -or $RequiredShares.ContainsKey($_.Name) -or
        (Test-ScenarioShare -Name $_.Name -Path $_.Path) -or
        -not (Test-ProtectedShare -Name $_.Name -Path $_.Path -Special (Get-OptionalProperty $_ 'Special' $false))
    } | ForEach-Object { $_.Name })
    $script:ShareReviewComplete = @($remaining | Where-Object { $_.Name -in $selected }).Count -eq 0
    $script:Inventory.Shares=@($remaining | Select-Object Name,Path,Special,Description)
    $ordinary=@($remaining | Where-Object {
        -not $RequiredShares.ContainsKey($_.Name) -and $_.Name -notin $KeepShares -and
        -not (Test-ProtectedShare -Name $_.Name -Path $_.Path -Special (Get-OptionalProperty $_ 'Special' $false))
    })
    if ($ordinary.Count) {
        Add-Result Shares 'Remaining ordinary shares' REVIEW (($ordinary | ForEach-Object { "$($_.Name)=$($_.Path)" }) -join '; ') 'Compare these shares with the README. Windows administrative shares (ADMIN$, C$, IPC$, PRINT$) and the scenario-protected list are excluded; USERS$ is an ordinary hidden share unless Windows marks it special, so decide it from the README.'
    }
}
function Invoke-FirewallAudit {
    # The Windows Defender Firewall service must exist, start automatically, and be
    # running before profile policy can be effective.
    $firewallService = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
    if ($null -eq $firewallService) {
        Add-Result Firewall 'MpsSvc service' FAILED 'The Windows Defender Firewall service (MpsSvc) is not installed.' 'Repair the Windows Firewall service before relying on any profile setting.'
    } else {
        Invoke-Setting Firewall 'MpsSvc service' {
            $current = Get-Service -Name MpsSvc -ErrorAction Stop
            (Get-ServiceStartMode $current) -eq 'Automatic' -and $current.Status -eq 'Running'
        } {
            $current = Get-Service -Name MpsSvc -ErrorAction Stop
            if ((Get-ServiceStartMode $current) -ne 'Automatic') { Set-Service -Name MpsSvc -StartupType Automatic -ErrorAction Stop }
            if ($current.Status -ne 'Running') { Start-Service -Name MpsSvc -ErrorAction Stop }
        } "Current=$($firewallService.Status)/$(Get-ServiceStartMode $firewallService)." 'Set the Windows Defender Firewall service to Automatic and start it.'
    }
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    foreach ($firewallProfile in $profiles) {
        $name = [string]$firewallProfile.Name
        Invoke-Setting Firewall "$name profile enabled" {
            (Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop).Enabled -eq 'True'
        } {
            Set-NetFirewallProfile -Profile $name -Enabled True -ErrorAction Stop
        } "Current=$($firewallProfile.Enabled). At least one profile must be enabled and every profile should be on." 'Enable this firewall profile. Existing allow rules are preserved; verify required-service rules at the local console before apply.' -Manual:((Test-RemoteSession) -or @(Get-CYPatProtectedRanges).Count -gt 0)
        Invoke-Setting Firewall "$name inbound default" {
            (Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop).DefaultInboundAction -eq 'Block'
        } {
            Set-NetFirewallProfile -Profile $name -DefaultInboundAction Block -ErrorAction Stop
        } "Current=$($firewallProfile.DefaultInboundAction). Default inbound should be Block." 'Retain necessary allow rules at the local console; a governing GPO may override local settings. Remote-session changes remain manual.' -Manual:((Test-RemoteSession) -or @(Get-CYPatProtectedRanges).Count -gt 0)
        Invoke-Setting Firewall "$name outbound default" {
            (Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop).DefaultOutboundAction -eq 'Allow'
        } {
            Set-NetFirewallProfile -Profile $name -DefaultOutboundAction Allow -ErrorAction Stop
        } "Current=$($firewallProfile.DefaultOutboundAction). Default outbound should be Allow so normal client/server traffic is not broken." 'Set outbound to Allow unless the scenario documents a block-outbound design.'
        Invoke-Setting Firewall "$name local rule merge" {
            $current=(Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop).AllowLocalFirewallRules
            if ([string]$current -eq 'False') { return $true }
            $policyKey="HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\${name}Profile"
            $policyValue=Get-RegistryState $policyKey 'AllowLocalPolicyMerge'
            return $policyValue.Exists -and [int]$policyValue.Value -eq 0
        } {
            try {
                Set-NetFirewallProfile -Profile $name -AllowLocalFirewallRules 'False' -ErrorAction Stop
            } catch {
                Write-Verbose "Set-NetFirewallProfile AllowLocalFirewallRules failed for ${name}; using the policy registry value. $($_.Exception.Message)"
            }
            $policyKey="HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\${name}Profile"
            if (-not (Test-Path -LiteralPath $policyKey)) { New-Item -Path $policyKey -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath $policyKey -Name AllowLocalPolicyMerge -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        } "Current=$($firewallProfile.AllowLocalFirewallRules). Local firewall rule merging should be disabled." 'Disable local rule merge so domain or centrally managed firewall policy cannot be silently loosened by local rules. Confirm that required services (RDP, SMB, management) are allowed by the governing policy first; local-only allow rules stop applying when merging is off.' -Manual
        Invoke-Setting Firewall "$name notifications" {
            $current=(Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop).NotifyOnListen
            if ([string]$current -eq 'False') { return $true }
            $policyKey="HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\${name}Profile"
            $policyValue=Get-RegistryState $policyKey 'DisableNotifications'
            return $policyValue.Exists -and [int]$policyValue.Value -eq 1
        } {
            try {
                Set-NetFirewallProfile -Profile $name -NotifyOnListen 'False' -ErrorAction Stop
            } catch {
                Write-Verbose "Set-NetFirewallProfile NotifyOnListen failed for ${name}; using the policy registry value. $($_.Exception.Message)"
            }
            $policyKey="HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\${name}Profile"
            if (-not (Test-Path -LiteralPath $policyKey)) { New-Item -Path $policyKey -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath $policyKey -Name DisableNotifications -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        } "Current=$($firewallProfile.NotifyOnListen). Listen notifications should be off." 'Disable firewall listen notifications to prevent blocked-program prompts from training users to allow traffic.'
        Invoke-Setting Firewall "$name firewall logging" {
            $current = Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop
            [string]$current.LogBlocked -eq 'True' -and [string]$current.LogAllowed -eq 'True' -and [string]$current.LogFileName -and [int]$current.LogMaxSizeKilobytes -ge 4096 -and [string]$current.AllowUnicastResponseToMulticast -eq 'False'
        } {
            $logDirectory = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall'
            if (-not (Test-Path -LiteralPath $logDirectory)) { New-Item -Path $logDirectory -ItemType Directory -Force -ErrorAction Stop | Out-Null }
            Set-NetFirewallProfile -Profile $name -LogBlocked True -LogAllowed True -LogFileName '%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log' -LogMaxSizeKilobytes 16384 -AllowUnicastResponseToMulticast False -ErrorAction Stop
        } "Current LogBlocked=$($firewallProfile.LogBlocked); LogAllowed=$($firewallProfile.LogAllowed); file=$($firewallProfile.LogFileName); size=$($firewallProfile.LogMaxSizeKilobytes) KB; unicastResponse=$($firewallProfile.AllowUnicastResponseToMulticast)." 'Log allowed and blocked packets and stop unicast responses to multicast/broadcast, which reveal the host on the network.'
    }
    # Re-read the profiles after the per-profile settings above. Using the first
    # snapshot here reported "Enabled profiles: ; total=3" even when every profile
    # had just been enabled.
    $finalProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    $script:Inventory.Firewall = @($finalProfiles | ForEach-Object {
        [pscustomobject]@{
            Name=[string]$_.Name; Enabled=[string]$_.Enabled;
            DefaultInboundAction=[string]$_.DefaultInboundAction;
            DefaultOutboundAction=[string]$_.DefaultOutboundAction;
            AllowLocalFirewallRules=[string]$_.AllowLocalFirewallRules;
            NotifyOnListen=[string]$_.NotifyOnListen;
            LogBlocked=[string]$_.LogBlocked; LogAllowed=[string]$_.LogAllowed; LogFileName=[string]$_.LogFileName;
            LogMaxSizeKilobytes=[string]$_.LogMaxSizeKilobytes
        }
    })
    $enabledProfiles = @($finalProfiles | Where-Object { $_.Enabled -eq 'True' })
    if ($enabledProfiles.Count -eq $finalProfiles.Count) {
        Add-Result Firewall 'Firewall protection' PASS "All $($finalProfiles.Count) active firewall profile(s) are enabled. See per-setting rows for inbound defaults, merge, and logging." ''
    } else {
        $disabledNames = @($finalProfiles | Where-Object { $_.Enabled -ne 'True' } | ForEach-Object { $_.Name })
        Add-Result Firewall 'Firewall protection' REVIEW "Still disabled: $($disabledNames -join ', '); total=$($finalProfiles.Count)." 'Enable every firewall profile; verify the governing GPO if a profile keeps reverting.'
    }
    $wide = [System.Collections.Generic.List[string]]::new()
    foreach ($rule in Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop) {
        $port = $rule | Get-NetFirewallPortFilter -ErrorAction Stop
        $address = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop
        $application = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
        $service = $rule | Get-NetFirewallServiceFilter -ErrorAction Stop
        # Port Any alone is normal for many program-specific rules.
        $package=Get-OptionalProperty $application Package 'Any'
        if (@($port.LocalPort) -contains 'Any' -and @($address.RemoteAddress) -contains 'Any' -and @($application.Program) -contains 'Any' -and @($service.Service) -contains 'Any' -and @($package) -contains 'Any') { $wide.Add($rule.DisplayName) }
    }
    if ($wide.Count) { Add-Result Firewall 'Broad inbound rules' REVIEW (($wide | Sort-Object -Unique) -join '; ') 'Review protocol and profile scope and the scenario before narrowing any rule.' }
}
function Get-ServerInventory {
    $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath)
    # Command lines may contain credentials; deliberately collect paths and PIDs only.
    $script:Inventory.Processes = $processes
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
        $connection=$_; $process=$processes | Where-Object ProcessId -eq $connection.OwningProcess | Select-Object -First 1
        [pscustomobject]@{Address=$connection.LocalAddress;Port=$connection.LocalPort;PID=$connection.OwningProcess;Process=(Get-OptionalProperty $process Name);Path=(Get-OptionalProperty $process ExecutablePath)}
    })
    $script:Inventory.TcpListeners = $listeners
    $script:Inventory.UdpListeners = @(Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess)
    $apps = @(foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        Get-ItemProperty -Path $key -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation
    })
    $script:Inventory.Applications = @($apps | Sort-Object DisplayName,DisplayVersion -Unique)
    $userPathPattern = '(?i)\\Users\\[^\\]+\\(AppData|Downloads|Desktop)\\|\\(Temp|ProgramData)\\'
    $unusual = @($listeners | Where-Object { $_.Path -match $userPathPattern })
    if ($unusual.Count) { Add-Result Forensics 'Listeners from writable locations' REVIEW (($unusual | ForEach-Object { "$($_.Process) PID=$($_.PID) $($_.Address):$($_.Port) $($_.Path)" }) -join '; ') 'Investigate paths, signatures, and purpose; a writable path is a lead, not proof of malware. Record evidence before remediation.' }
    Add-Result Forensics 'Processes, ports, software' REVIEW "Collected $($processes.Count) processes, $($listeners.Count) TCP listeners, and $($apps.Count) application entries." 'Use -ReportPath or -PassThru to inspect the full inventory. Portable and per-user software need a separate search; answer forensics before deleting anything.'
}
function Get-FileSignatureStatus {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'file not found' }
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $subject = if ($signature.SignerCertificate) { [string]$signature.SignerCertificate.Subject } else { '' }
        if ($signature.Status -eq 'Valid' -and $subject -match 'O=Microsoft Corporation') { return 'Valid Microsoft signature' }
        return "$($signature.Status) ($subject)"
    } catch { return "unavailable: $($_.Exception.Message)" }
}
function Get-BackdoorCandidates {
    $names = @('nc.exe','ncat.exe','netcat.exe','mfc.exe','nc64.exe','cryptcat.exe')
    $listeners = @()
    if ($script:Inventory.Contains('TcpListeners')) { $listeners = @($script:Inventory.TcpListeners) }
    $processes = @()
    if ($script:Inventory.Contains('Processes')) { $processes = @($script:Inventory.Processes) }
    $seen = @{}
    $candidates = [System.Collections.Generic.List[object]]::new()
    foreach ($process in $processes) {
        $processName = [string](Get-OptionalProperty $process Name '')
        if (-not $processName -or ($names -notcontains $processName.ToLowerInvariant())) { continue }
        $path = [string](Get-OptionalProperty $process ExecutablePath '')
        if (Test-ProtectedComponent -Path $path -Name $processName) { continue }
        $key = if ($path) { $path.ToLowerInvariant() } else { "pid:$($process.ProcessId)" }
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $ports = @($listeners | Where-Object { $_.PID -eq $process.ProcessId } | ForEach-Object { "$($_.Address):$($_.Port)" })
        $candidates.Add([pscustomobject]@{
            Name=$processName;PID=[int]$process.ProcessId;Path=$path;
            Ports=($ports -join ', ');Signature=(Get-FileSignatureStatus $path)
        })
    }
    foreach ($directory in @((Join-Path $env:SystemRoot 'System32'),(Join-Path $env:SystemRoot 'SysWOW64'))) {
        foreach ($name in $names) {
            $path = Join-Path $directory $name
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            $key = $path.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $candidates.Add([pscustomobject]@{Name=$name;PID=$null;Path=$path;Ports='';Signature=(Get-FileSignatureStatus $path)})
        }
    }
    return @($candidates)
}
function Invoke-BackdoorDecision {
    $candidates = @(Get-BackdoorCandidates)
    if (-not $candidates.Count) {
        Add-Result Backdoor 'Netcat/backdoor scan' PASS 'No running process and no System32/SysWOW64 file matched the netcat family (nc, ncat, netcat, mfc, nc64, cryptcat).' ''
        return
    }
    $script:Inventory.BackdoorCandidates = $candidates
    foreach ($candidate in $candidates) {
        $label = "$($candidate.Name) PID=$($candidate.PID) path=$($candidate.Path) signature=$($candidate.Signature)"
        if ($candidate.Signature -eq 'Valid Microsoft signature') {
            Add-Result Backdoor 'Signed Microsoft candidate' REVIEW $label 'A valid Microsoft-signed binary was not stopped or removed; confirm the scenario before changing it.'
            continue
        }
        if (-not $Apply) {
            Add-Result Backdoor 'Backdoor candidate' REVIEW "$label; listeners=$($candidate.Ports)" 'Run with -Apply interactively and answer Y to stop and quarantine this file.'
            continue
        }
        if ($WhatIfPreference) {
            Add-Result Backdoor 'Backdoor candidate' SKIPPED $label 'Change suppressed by -WhatIf.'
            continue
        }
        if ($NonInteractive) {
            Add-Result Backdoor 'Backdoor candidate' REVIEW $label 'NonInteractive mode will not stop or delete a file. Resolve this manually or run interactively.'
            continue
        }
        $answer = Read-YesNo "Stop and quarantine $($candidate.Name) at $($candidate.Path)?"
        if ($answer -eq 'N') {
            Add-Result Backdoor "Backdoor/$($candidate.Name)" SKIPPED $label 'Left unchanged by operator decision.'
            Add-Ledger 'BACKDOOR' "File/$($candidate.Path)" 'Operator answered N; no change.'
            continue
        }
        if ($answer -ne 'Y') {
            Add-Result Backdoor "Backdoor/$($candidate.Name)" REVIEW $label 'No valid Y/N answer was received; the process and file were left unchanged.'
            Add-Ledger 'BACKDOOR' "File/$($candidate.Path)" 'No valid Y/N answer; no change.'
            continue
        }
        if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess($candidate.Path,'Stop the process, quarantine the file, and delete the original')) {
            Add-Result Backdoor "Backdoor/$($candidate.Name)" SKIPPED 'Change was not approved by ShouldProcess.' 'Re-run without -WhatIf and answer Y.'
            continue
        }
        try {
            if ([string]::IsNullOrWhiteSpace($script:RunDirectory)) { throw 'The private run folder is unavailable; refusing to delete without a quarantine copy.' }
            $path = [string]$candidate.Path
            if ([string]::IsNullOrWhiteSpace($path)) { throw 'No executable path was returned; stop the process and locate the file manually.' }
            $hash = ''
            if (Test-Path -LiteralPath $path -PathType Leaf) { $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash }
            $stamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'
            $quarantineName = "$stamp-$($candidate.Name)"
            $quarantinePath = Join-Path (Join-Path $script:RunDirectory 'Quarantine') $quarantineName
            if ($candidate.PID) {
                $process = Get-Process -Id $candidate.PID -ErrorAction SilentlyContinue
                if ($process) { Stop-Process -Id $candidate.PID -Force -ErrorAction Stop; Start-Sleep -Milliseconds 300 }
            }
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Copy-Item -LiteralPath $path -Destination $quarantinePath -Force -ErrorAction Stop
                if ($hash) {
                    $copiedHash = (Get-FileHash -LiteralPath $quarantinePath -Algorithm SHA256 -ErrorAction Stop).Hash
                    if ($copiedHash -ne $hash) { throw 'Quarantine copy hash does not match the original.' }
                }
                Remove-Item -LiteralPath $path -Force -ErrorAction Stop
                if (Test-Path -LiteralPath $path) { throw 'The original file still exists after removal.' }
            }
            $record = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | QUARANTINED | $($candidate.Name) | $path | $hash | PID=$($candidate.PID); listeners=$($candidate.Ports); signature=$($candidate.Signature); copy=$quarantineName"
            Write-PrivateLine 'Quarantine.txt' $record
            Add-Ledger 'QUARANTINE' "File/$path" "SHA256=$hash; copy=$quarantineName"
            Add-Result Backdoor "Backdoor/$($candidate.Name)" CHANGED "Process stopped (if running); file copied to $quarantinePath, hash verified, and original deleted." ''
            Write-Host "QUARANTINED $path -> $quarantinePath" -ForegroundColor Yellow
        } catch {
            Add-Result Backdoor "Backdoor/$($candidate.Name)" FAILED $_.Exception.Message 'Stop the process and remove the file manually, or resolve the ACL/ownership problem and re-run.'
        }
    }
}
function Test-UserWritableLocation {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    # Defender's platform folder lives under ProgramData but is ACL-protected and
    # is the normal location for MpCmdRun.exe and the Defender services/tasks.
    if ($Path -match '(?i)^C:\\ProgramData\\Microsoft\\Windows Defender(\\|$)') { return $false }
    return [bool]($Path -match '(?i)\\Users\\[^\\]+\\(AppData|Downloads|Desktop)\\|\\(Temp|Windows\\Temp|ProgramData|Public|Recycle\.Bin|PerfLogs)\\')
}
function Test-TrustedProgramLocation {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    # The scoring component and C:\AFA are trusted by definition. V4 did not know
    # them, so it reported C:\CyberPatriot\CCSClient.exe as an outside-root binary.
    if (Test-ProtectedPath $Path) { return $true }
    foreach ($root in @($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)})) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        if ($Path.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function ConvertFrom-ServiceCommandLine {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    $text=$CommandLine.Trim()
    if ($text.StartsWith('"')) {
        $end=$text.IndexOf('"',1)
        if ($end -gt 1) { return $text.Substring(1,$end-1) }
        return ''
    }
    if ($text -match '(?i)^(.+?\.(exe|sys|com|bat|cmd|dll))(\s|$)') { return $Matches[1] }
    return ($text -split '\s+',2)[0]
}
function Resolve-ServiceImagePath {
    # Service and driver registry values can use NT prefixes that Test-Path does not
    # resolve directly ('\??\C:\...', '\SystemRoot\System32\...', 'System32\...').
    param([string]$CommandLine)
    $binary=[string](ConvertFrom-ServiceCommandLine $CommandLine)
    if (-not $binary) { return '' }
    if ($binary -match '^\\\?\?\\') { $binary=$binary.Substring(4) }
    if ($binary -match '^(?i)\\SystemRoot\\') { $binary=[IO.Path]::Combine($env:SystemRoot, ($binary -replace '^(?i)\\SystemRoot\\','')) }
    elseif ($binary -match '^(?i)System32\\') { $binary=[IO.Path]::Combine($env:SystemRoot, $binary) }
    return $binary
}
function Get-FileTrust {
    param([string]$Path)
    $result=[pscustomobject]@{Status='file not found';Subject='';Valid=$false;Microsoft=$false}
    if ([string]::IsNullOrWhiteSpace($Path)) { return $result }
    $cacheKey=$Path.ToLowerInvariant()
    if ($script:FileTrustCache.ContainsKey($cacheKey)) { return $script:FileTrustCache[$cacheKey] }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { $script:FileTrustCache[$cacheKey]=$result; return $result }
    try {
        $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $subject=if ($signature.SignerCertificate) { [string]$signature.SignerCertificate.Subject } else { '' }
        $result.Status=[string]$signature.Status
        $result.Subject=$subject
        $result.Valid=($signature.Status -eq 'Valid')
        $result.Microsoft=($signature.Status -eq 'Valid' -and $subject -match 'O=Microsoft Corporation')
    } catch { $result.Status="unavailable: $($_.Exception.Message)" }
    $script:FileTrustCache[$cacheKey]=$result
    return $result
}
function Invoke-ServiceBinaryAudit {
    # Gap 1: a service whose image path is writable, missing, unquoted, or unsigned is
    # the most common persistence location on a competition image.
    $services=@(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,DisplayName,State,StartMode,StartName,PathName)
    $script:Inventory.Services=@($services)
    $outside=[System.Collections.Generic.List[string]]::new()
    $missing=[System.Collections.Generic.List[string]]::new()
    $unquoted=[System.Collections.Generic.List[string]]::new()
    $unsigned=[System.Collections.Generic.List[string]]::new()
    $named=[System.Collections.Generic.List[string]]::new()
    $protected=[System.Collections.Generic.List[string]]::new()
    foreach ($service in $services) {
        $raw=[string]$service.PathName
        $binary=Resolve-ServiceImagePath $raw
        if (Test-ScoringComponentService -Name ([string]$service.Name) -DisplayName ([string]$service.DisplayName) -Path $binary) {
            $protected.Add("$($service.Name) [$($service.StartMode)/$($service.State)]")
            continue
        }
        if (-not $binary) { continue }
        if (-not [IO.Path]::IsPathRooted($binary)) { $missing.Add("$($service.Name) -> $raw"); continue }
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { $missing.Add("$($service.Name) -> $binary"); continue }
        if (Test-UserWritableLocation $binary) { $outside.Add("$($service.Name) [$($service.StartMode)/$($service.State)] -> $binary") }
        elseif (-not (Test-TrustedProgramLocation $binary)) { $outside.Add("$($service.Name) [$($service.StartMode)/$($service.State)] -> $binary") }
        if (-not $raw.TrimStart().StartsWith('"') -and $binary -match '\s') { $unquoted.Add("$($service.Name) -> $binary") }
        $trust=Get-FileTrust $binary
        if (-not $trust.Valid) { $unsigned.Add("$($service.Name) -> $binary [$($trust.Status)]") }
        if ($service.StartName -and $service.StartName -notmatch '(?i)^(LocalSystem|NT AUTHORITY\\(SYSTEM|LocalService|NetworkService)|NT SERVICE\\.+|LocalService|NetworkService)$') {
            $named.Add("$($service.Name) as $($service.StartName)")
        }
    }
    if ($outside.Count) {
        Add-Result Services 'Service binaries outside trusted roots' REVIEW ($outside -join '; ') 'A service binary under Users, Temp, ProgramData, Public, or a non-standard root is a persistence lead. Confirm the vendor and the README before stopping or removing anything.'
    } else {
        Add-Result Services 'Service binaries outside trusted roots' PASS "All $($services.Count) services that expose a path resolve under Windows, Program Files, or another protected root." ''
    }
    if ($missing.Count) { Add-Result Services 'Service binary missing' REVIEW ($missing -join '; ') 'A service points at a file that no longer exists. Confirm whether the service is required; a missing path is common after a rushed image cleanup.' }
    if ($unquoted.Count) { Add-Result Services 'Unquoted service paths' REVIEW ($unquoted -join '; ') 'An unquoted path containing a space can be hijacked by a same-named executable in an earlier directory. Quote the path on a copy of the service and verify the change.' }
    if ($unsigned.Count) { Add-Result Services 'Unsigned service binaries' REVIEW ($unsigned -join '; ') 'Windows cannot verify the publisher, or the file is catalog-signed and reports as NotSigned here. Check with signtool or the file properties before touching the service; some third-party agents are legitimately installed.' }
    if ($named.Count) { Add-Result Services 'Services running as a named account' REVIEW ($named -join '; ') 'Verify each named logon account is required and holds only the rights the service needs.' }
    if ($protected.Count) { Add-Result Services 'Protected scoring components' SKIPPED (($protected -join '; ') + ' — excluded as protected scoring components.') 'The README forbids stopping or disabling these. They are never offered for removal or modification.' }
}
function Invoke-ProcessAnomalyAudit {
    # Gap 2: masquerading system binaries and unsigned executables outside protected roots.
    $processes=@()
    if ($script:Inventory.Contains('Processes')) { $processes=@($script:Inventory.Processes) }
    $systemNames=@('smss','csrss','wininit','winlogon','services','lsass','svchost','spoolsv','taskhostw','dwm','conhost','dllhost','lsm','fontdrvhost','sihost','ctfmon','userinit','runtimebroker','searchindexer','wmiprvse','audiodg','explorer')
    $wrongHost=[System.Collections.Generic.List[string]]::new()
    $untrusted=[System.Collections.Generic.List[string]]::new()
    $seen=@{}
    $systemPrefix=([string]$env:SystemRoot).TrimEnd('\')+'\'
    foreach ($process in $processes) {
        $path=[string](Get-OptionalProperty $process 'ExecutablePath' '')
        $name=[string](Get-OptionalProperty $process 'Name' '')
        if (-not $path -or -not $name) { continue }
        # The scoring client and C:\AFA are protected; never report them as anomalies.
        if (Test-ProtectedComponent -Path $path -Name $name) { continue }
        $key=$path.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key]=$true
        $base=[IO.Path]::GetFileNameWithoutExtension($name).ToLowerInvariant()
        $inWindows=$path.StartsWith($systemPrefix,[StringComparison]::OrdinalIgnoreCase)
        if (($systemNames -contains $base) -and -not $inWindows) { $wrongHost.Add("$name PID=$($process.ProcessId) $path") }
        $trust=Get-FileTrust $path
        if (-not $trust.Valid -and ((Test-UserWritableLocation $path) -or -not (Test-TrustedProgramLocation $path))) {
            $untrusted.Add("$name PID=$($process.ProcessId) $path [$($trust.Status)]")
        }
    }
    if ($wrongHost.Count) { Add-Result Processes 'Masquerading system process names' REVIEW ($wrongHost -join '; ') 'A system binary name outside System32 is a strong malware signal. Capture the path and hash, then handle it as evidence before stopping it.' }
    else { Add-Result Processes 'Masquerading system process names' PASS 'Every process using a core Windows binary name runs from the Windows directory.' '' }
    if ($untrusted.Count) { Add-Result Processes 'Unsigned processes outside protected roots' REVIEW ($untrusted -join '; ') 'An executable with no valid signature in a writable or non-standard folder needs forensic review. Do not stop it until the scenario is understood.' }
    else { Add-Result Processes 'Unsigned processes outside protected roots' PASS 'Every process outside a writable or non-standard folder carries a valid signature.' '' }
}
function Get-StartupFolderPaths {
    $folders=[System.Collections.Generic.List[string]]::new()
    $folders.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'))
    if ($env:APPDATA) { $folders.Add((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')) }
    $usersRoot=Join-Path $env:SystemDrive 'Users'
    if (Test-Path -LiteralPath $usersRoot) {
        foreach ($profileFolder in Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue) {
            $folders.Add((Join-Path $profileFolder.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
        }
    }
    return @($folders | Sort-Object -Unique)
}
function Invoke-StartupFolderAudit {
    # Gap 3: startup-folder shortcuts and scripts, machine-wide and per profile.
    $items=[System.Collections.Generic.List[object]]::new()
    foreach ($folder in Get-StartupFolderPaths) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue) {
            if ($file.Name -ieq 'desktop.ini') { continue }
            if (Test-ProtectedComponent -Path $file.FullName) { continue }
            $target=$file.FullName
            if ($file.Extension -ieq '.lnk') {
                try {
                    $shell=New-Object -ComObject WScript.Shell
                    $shortcut=$shell.CreateShortcut($file.FullName)
                    if ($shortcut.TargetPath) { $target=[string]$shortcut.TargetPath }
                    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut)
                    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
                } catch { $target=$file.FullName }
            }
            $trust=Get-FileTrust $target
            $items.Add([pscustomobject]@{File=$file.FullName;Target=$target;Signature=$trust.Status})
        }
    }
    if ($items.Count) {
        Add-Result Persistence 'Startup folder items' REVIEW (($items | ForEach-Object { "$($_.File) -> $($_.Target) [$($_.Signature)]" }) -join '; ') 'A hardened server image normally has no startup-folder items. Confirm each one against the README before removing it.'
    } else {
        Add-Result Persistence 'Startup folder items' PASS 'No startup-folder items were found for the machine or any user profile folder.' ''
    }
}
function Invoke-WmiPersistenceAudit {
    # Gap 4: permanent WMI event subscriptions are a fileless persistence mechanism.
    $filters=@()
    $consumers=@()
    $bindings=@()
    try { $filters=@(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction SilentlyContinue) } catch { $filters=@() }
    foreach ($className in 'CommandLineEventConsumer','ActiveScriptEventConsumer','LogFileEventConsumer','NTEventLogEventConsumer','SMTPEventConsumer') {
        try { $consumers+=@(Get-CimInstance -Namespace 'root\subscription' -ClassName $className -ErrorAction SilentlyContinue) }
        catch { Write-Verbose "WMI consumer class $className could not be read: $($_.Exception.Message)" }
    }
    try { $bindings=@(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue) } catch { $bindings=@() }
    $details=[System.Collections.Generic.List[string]]::new()
    foreach ($filter in $filters) { $details.Add("Filter '$($filter.Name)' query=$($filter.Query)") }
    foreach ($consumer in $consumers) {
        $command=[string](Get-OptionalProperty $consumer 'CommandLineTemplate' '')
        $scriptText=[string](Get-OptionalProperty $consumer 'ScriptText' '')
        if (-not $command -and $scriptText) { $command="script text of $($scriptText.Length) characters (not printed)" }
        if (-not $command) { $command=[string](Get-OptionalProperty $consumer 'ExecutablePath' '') }
        $details.Add("$($consumer.CimClass.CimClassName) '$($consumer.Name)' $command")
    }
    foreach ($binding in $bindings) {
        $filterRef=[string](Get-OptionalProperty $binding 'Filter' '')
        $consumerRef=[string](Get-OptionalProperty $binding 'Consumer' '')
        $details.Add("Binding filter=$filterRef consumer=$consumerRef")
    }
    # The SCM Event Log filter/consumer pair is installed by Windows itself.
    $unknownFilters = @($filters | Where-Object { [string]$_.Name -notin @('SCM Event Log Filter') })
    $unknownConsumers = @($consumers | Where-Object { [string]$_.Name -notin @('SCM Event Log Consumer') })
    $unknownBindings = @($bindings | Where-Object {
        ([string](Get-OptionalProperty $_ 'Filter' '')) -notmatch 'SCM Event Log Filter' -or
        ([string](Get-OptionalProperty $_ 'Consumer' '')) -notmatch 'SCM Event Log Consumer'
    })
    if ($details.Count -and -not $unknownFilters.Count -and -not $unknownConsumers.Count -and -not $unknownBindings.Count) {
        Add-Result Persistence 'WMI event subscriptions' PASS 'Only the built-in SCM Event Log filter/consumer/binding is present.' ''
    } elseif ($details.Count) {
        Add-Result Persistence 'WMI event subscriptions' REVIEW ($details -join '; ') 'Permanent WMI subscriptions survive reboots and are rarely legitimate on a competition image. Export the filter and consumer definitions before deleting anything.'
    } else {
        Add-Result Persistence 'WMI event subscriptions' PASS 'No permanent WMI event filter, consumer, or filter-to-consumer binding was found.' ''
    }
}
function Invoke-LolbinAudit {
    # Gap 5: argument patterns that turn signed system binaries into execution proxies.
    $patterns=@(
        @{Token='encoded command';Pattern='(?i)\s-(e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{24,}'},
        @{Token='download or expression cradle';Pattern='(?i)(invoke-expression|\biex\b|downloadstring|downloadfile|frombase64string)'},
        @{Token='certutil urlcache';Pattern='(?i)certutil(\.exe)?[^|]*?-urlcache'},
        @{Token='bitsadmin transfer';Pattern='(?i)bitsadmin(\.exe)?[^|]*?(/transfer|/addfile)'},
        @{Token='mshta remote content';Pattern='(?i)mshta(\.exe)?[^|]*?(https?://|javascript:|vbscript:)'},
        @{Token='regsvr32 scriptlet';Pattern='(?i)regsvr32(\.exe)?[^|]*?(scrobj\.dll|https?://)'},
        @{Token='wmic process create';Pattern='(?i)wmic(\.exe)?[^|]*?process\s+call\s+create'},
        @{Token='hidden PowerShell window';Pattern='(?i)powershell(\.exe)?[^|]*?-(w|wi|win|wind|windo|window|windows|windowstyle)\s+hidden'},
        @{Token='shadow copy deletion';Pattern='(?i)vssadmin(\.exe)?[^|]*?delete\s+shadows'},
        @{Token='recovery disabled';Pattern='(?i)bcdedit(\.exe)?[^|]*?recoveryenabled\s+no'},
        @{Token='scheduled task creation';Pattern='(?i)schtasks(\.exe)?[^|]*?/create'},
        @{Token='service creation';Pattern='(?i)\bsc(\.exe)?\s+create\s'},
        @{Token='local account creation';Pattern='(?i)\bnet(\.exe)?\s+user\s+\S+\s+/add'}
    )
    $processes=@(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,Name,CommandLine,ParentProcessId)
    $hits=[System.Collections.Generic.List[string]]::new()
    $seen=@{}
    foreach ($process in $processes) {
        if ([int]$process.ProcessId -eq $PID) { continue }
        $commandLine=[string]$process.CommandLine
        if ([string]::IsNullOrWhiteSpace($commandLine)) { continue }
        if (Test-ScoringComponentText "$($process.Name) $commandLine") { continue }
        if ($commandLine -match '(?i)/passwordreq:yes|secedit|wevtutil|auditpol') { continue }
        foreach ($entry in $patterns) {
            if ($commandLine -notmatch $entry.Pattern) { continue }
            $key="$($process.ProcessId):$($entry.Token)"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key]=$true
            $hits.Add("$($process.Name) PID=$($process.ProcessId) [$($entry.Token)]")
        }
    }
    if ($hits.Count) {
        Add-Result Persistence 'LOLBin command-line arguments' REVIEW ($hits -join '; ') 'The command text itself is not stored. Capture the full command line manually before acting, and confirm whether an administrator or the image ran it.'
    } else {
        Add-Result Persistence 'LOLBin command-line arguments' PASS "Scanned $($processes.Count) running processes for encoded commands, download cradles, scriptlet execution, and audit-evasion argument patterns." ''
    }
}
function Invoke-DriverBaselineAudit {
    # Gap 6: unsigned drivers and drivers loaded from outside the protected driver roots.
    $drivers=@(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Select-Object Name,DisplayName,State,StartMode,PathName)
    $script:Inventory.Drivers=@($drivers)
    $driverRoot=Join-Path $env:SystemRoot 'System32\drivers'
    $driverPrefix=$driverRoot.TrimEnd('\')+'\'
    $system32Prefix=(Join-Path $env:SystemRoot 'System32').TrimEnd('\')+'\'
    $outside=[System.Collections.Generic.List[string]]::new()
    $unsigned=[System.Collections.Generic.List[string]]::new()
    $missing=[System.Collections.Generic.List[string]]::new()
    foreach ($driver in $drivers) {
        $binary=Resolve-ServiceImagePath ([string]$driver.PathName)
        if (-not $binary) { continue }
        if (-not [IO.Path]::IsPathRooted($binary)) { $binary=[IO.Path]::Combine($driverRoot, $binary) }
        if (Test-ProtectedComponent -Path $binary -Name ([string]$driver.Name)) { continue }
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { $missing.Add("$($driver.Name) -> $binary"); continue }
        $trusted=($binary.StartsWith($driverPrefix,[StringComparison]::OrdinalIgnoreCase)) -or ($binary.StartsWith($system32Prefix,[StringComparison]::OrdinalIgnoreCase)) -or ($binary -match '(?i)\\System32\\DriverStore\\')
        if (-not $trusted) { $outside.Add("$($driver.Name) [$($driver.State)/$($driver.StartMode)] -> $binary") }
        $trust=Get-FileTrust $binary
        if (-not $trust.Valid) { $unsigned.Add("$($driver.Name) [$($driver.State)/$($driver.StartMode)] -> $binary [$($trust.Status)]") }
    }
    if ($outside.Count) { Add-Result Drivers 'Drivers outside protected driver roots' REVIEW ($outside -join '; ') 'A driver outside System32\drivers or DriverStore is unusual. Confirm the vendor and the device before disabling it; a bad driver change can prevent boot.' }
    else { Add-Result Drivers 'Drivers outside protected driver roots' PASS "All $($drivers.Count) loaded drivers resolve under System32\drivers or the DriverStore." '' }
    if ($unsigned.Count) { Add-Result Drivers 'Unsigned drivers' REVIEW ($unsigned -join '; ') 'Unsigned kernel code is a high-risk finding, or the file is catalog-signed and only reports as NotSigned here. Check the file properties or signtool, identify the device, capture the hash, and follow the README before removing the driver.' }
    else { Add-Result Drivers 'Unsigned drivers' PASS 'Every loaded driver has a valid signature.' '' }
    if ($missing.Count) { Add-Result Drivers 'Driver files missing' REVIEW ($missing -join '; ') 'The service entry exists but the driver file does not. Confirm whether a leftover entry can be removed safely.' }
}
function Get-ScheduledTaskActionData {
    param($Task)
    $paths = [System.Collections.Generic.List[string]]::new()
    $arguments = [System.Collections.Generic.List[string]]::new()
    foreach ($action in @(Get-OptionalProperty $Task 'Actions' @())) {
        if ($null -eq $action) { continue }
        $execute = [string](Get-OptionalProperty $action 'Execute' '')
        if ($execute) { $paths.Add($execute) }
        $argument = [string](Get-OptionalProperty $action 'Arguments' '')
        if ($argument) { $arguments.Add($argument) }
    }
    return [pscustomobject]@{ Paths=@($paths); Arguments=@($arguments) }
}
function Get-ScheduledTaskRisk {
    param($Task)
    $name = [string](Get-OptionalProperty $Task 'TaskName' '')
    $path = [string](Get-OptionalProperty $Task 'TaskPath' '')
    $fullName = "$path$name"
    if ($path -eq '\Microsoft\Windows\Time Synchronization\') {
        return [pscustomobject]@{Risk='Protected'; Reasons=@('Windows Time task, read-only.'); Name=$name; Path=$path; FullName=$fullName; ActionPaths=@(); PrivilegedPrincipal=''}
    }
    $reasons = [System.Collections.Generic.List[string]]::new()
    $risk = 'Info'
    $actionData = Get-ScheduledTaskActionData $Task
    $actionText = (@($actionData.Paths) -join '; ')
    $argumentText = (@($actionData.Arguments) -join ' ')
    # A task that runs the scoring client or lives under C:\CyberPatriot or C:\AFA
    # is a protected component. Never offer it for disable or removal.
    $isProtected=$false
    foreach ($actionPath in @($actionData.Paths)) {
        if (Test-ProtectedComponent -Path ([string]$actionPath)) { $isProtected=$true; break }
    }
    if (-not $isProtected) { $isProtected = Test-ScoringComponentText "$fullName $actionText" }
    if ($isProtected) {
        return [pscustomobject]@{
            Risk='Protected'; Reasons=@('Task action belongs to a protected scoring component.'); Name=$name; Path=$path; FullName=$fullName;
            ActionPaths=@($actionData.Paths); PrivilegedPrincipal=''
        }
    }
    if ($fullName -match '(?i)backup[_\-\s]?plan') {
        $reasons.Add('Task name matches the known irregular pattern backup_plan.')
        $risk = 'High'
    } elseif ($name -match '(?i)(^|[_\-\s])(payload|backdoor|malware|persist|persistence|evil|hack|keylog|mimikatz|netcat|nc)([_\-\s]|$)') {
        $reasons.Add('Task name contains a suspicious persistence or intrusion tool token.')
        $risk = 'High'
    }
    $userWritableAction = $false
    foreach ($actionPath in @($actionData.Paths)) {
        if (Test-UserWritableLocation ([string]$actionPath)) { $userWritableAction = $true; break }
    }
    if ($userWritableAction) {
        $reasons.Add('Task action executable is in a user-writable location.')
        $risk = 'High'
    }
    if ($argumentText -match '(?i)(-enc(odedcommand)?\b|frombase64string|invoke-expression|\biex\b|windowstyle\s+hidden|mshta|regsvr32\s+.*(/i:|scrobj)|rundll32\s+.*javascript|\bwscript\b|\bcscript\b|bitsadmin|certutil\s+.*-urlcache|\bcurl(\.exe)?\s|\bwget(\.exe)?\s)') {
        $reasons.Add('Task action arguments match a hidden, encoded, download, or script-host pattern.')
        $risk = 'High'
    }
    $knownUpdater = $fullName -match '(?i)^\\(MicrosoftEdgeUpdate|GoogleSystem\\GoogleUpdater|GoogleUpdate)'
    $settings = Get-OptionalProperty $Task 'Settings' $null
    if ([bool](Get-OptionalProperty $settings 'Hidden' $false) -and $path -notlike '\Microsoft\*' -and -not $knownUpdater) {
        $reasons.Add('Task is marked hidden.')
        if ($risk -eq 'Info') { $risk = 'Review' }
    }
    $principal = Get-OptionalProperty $Task 'Principal' $null
    $userId = [string](Get-OptionalProperty $principal 'UserId' '')
    if ($userWritableAction -and $userId -match '(?i)(SYSTEM|S-1-5-18|Administrators|S-1-5-32-544)') {
        $reasons.Add("Task runs as a privileged principal ($userId) from a user-writable path.")
        $risk = 'High'
    }
    if ($path -and $path -notlike '\Microsoft\*' -and -not $knownUpdater -and $risk -eq 'Info') {
        $reasons.Add('Task is outside the Microsoft namespace.')
        $risk = 'Review'
    }
    if ($risk -eq 'High' -and [string](Get-OptionalProperty $Task 'State' '') -eq 'Disabled') {
        $reasons.Add('The task is disabled, so the risk is historical rather than active.')
        $risk = 'Review'
    }
    return [pscustomobject]@{
        Risk=$risk; Reasons=@($reasons); Name=$name; Path=$path; FullName=$fullName;
        ActionPaths=@($actionData.Paths); PrivilegedPrincipal=$userId
    }
}
function Invoke-ScheduledTaskAudit {
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        Add-Result Persistence 'Scheduled task audit' SKIPPED 'The ScheduledTasks module is unavailable.' 'Inspect Task Scheduler and schtasks /query /xml manually for irregular tasks such as backup_plan.'
        return
    }
    try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) }
    catch {
        Add-Result Persistence 'Scheduled task audit' REVIEW "Unable to enumerate scheduled tasks: $($_.Exception.Message)" 'Run schtasks /query /xml as administrator and inspect tasks such as backup_plan manually.'
        return
    }
    $script:Inventory.ScheduledTasks = @($tasks | Select-Object TaskName,TaskPath,State,Author)
    $highRisk = [System.Collections.Generic.List[object]]::new()
    $review = [System.Collections.Generic.List[object]]::new()
    $protectedTasks = [System.Collections.Generic.List[object]]::new()
    foreach ($task in $tasks) {
        $risk = Get-ScheduledTaskRisk $task
        if ($risk.Risk -eq 'Protected') { $protectedTasks.Add($risk); continue }
        if ($risk.Risk -eq 'High') {
            $highRisk.Add($risk)
            $evidence = "HIGH RISK: $($risk.Reasons -join '; '); action=$($risk.ActionPaths -join ', ')"
            Add-Result Persistence "Task/$($risk.FullName)" REVIEW $evidence 'Confirm the task against the README and Task Scheduler XML. A task named backup_plan or one using hidden/encoded commands, user-writable executables, or a privileged principal is a persistence lead. Disable or remove it only after recording evidence.'
        } elseif ($risk.Risk -eq 'Review') {
            $review.Add($risk)
        }
    }
    if ($review.Count) {
        Add-Result Persistence 'Scheduled task review items' REVIEW (($review | ForEach-Object { "$($_.FullName) [$($_.Reasons -join '; ')]" }) -join '; ') 'Review actions, triggers, principal, and signatures. Non-Microsoft namespace and hidden state are leads, not proof; inspect the task evidence and the scenario before changing anything.'
    }
    if ($highRisk.Count) {
        Add-Result Persistence 'Irregular scheduled tasks' REVIEW "$($highRisk.Count) high-risk task(s): $(($highRisk | ForEach-Object { $_.FullName }) -join ', '). No task is removed automatically." 'Treat an unexpected backup_plan, encoded command, user-writable executable, or hidden privileged task as a persistence finding. Record the task XML, then disable or remove it per the scenario.'
    } elseif (-not $review.Count) {
        Add-Result Persistence 'Scheduled task review' PASS "No hidden, suspicious-name, user-writable, encoded-command, or non-Microsoft task was found among $($tasks.Count) scheduled task(s)." ''
    }
    if ($protectedTasks.Count) {
        Add-Result Persistence 'Protected scheduling components' SKIPPED (($protectedTasks | ForEach-Object { $_.FullName }) -join ', ') 'These tasks run a protected scoring component. The README forbids stopping or disabling them, so they are never offered for a decision.'
    }
    if (-not $Apply -or $NonInteractive -or $WhatIfPreference -or -not $highRisk.Count) { return }
    foreach ($risk in $highRisk) {
        $choice = Read-YesNo "Disable suspicious scheduled task $($risk.FullName)? Y disables it (reversible); N leaves it"
        if ($choice -ne 'Y') {
            Add-Result Persistence "Task/$($risk.FullName) action" SKIPPED 'High-risk task was left unchanged by operator decision.' 'Disable or remove the task manually after recording its XML and confirming the scenario.'
            continue
        }
        try {
            $task = Get-ScheduledTask -TaskName $risk.Name -TaskPath $risk.Path -ErrorAction Stop
            $evidencePath = ''
            if (-not [string]::IsNullOrWhiteSpace($script:RunDirectory)) {
                try {
                    $xml = Export-ScheduledTask -TaskName $risk.Name -TaskPath $risk.Path -ErrorAction Stop
                    $evidencePath = Join-Path $script:RunDirectory ("Task-$([guid]::NewGuid().ToString('N')).xml")
                    Set-Content -LiteralPath $evidencePath -Value $xml -Encoding UTF8 -ErrorAction Stop
                    Add-Ledger 'EVIDENCE' "Task/$($risk.FullName)" "Task XML exported to $evidencePath"
                } catch {
                    Add-Result Persistence "Task/$($risk.FullName) evidence" REVIEW $_.Exception.Message 'The task could not be exported; capture its XML manually before disabling it.'
                }
            }
            Disable-ScheduledTask -TaskName $risk.Name -TaskPath $risk.Path -Confirm:$false -ErrorAction Stop | Out-Null
            $after = Get-ScheduledTask -TaskName $risk.Name -TaskPath $risk.Path -ErrorAction Stop
            if ([string]$after.State -ne 'Disabled') { throw "Readback state is $($after.State), not Disabled." }
            Add-Result Persistence "Task/$($risk.FullName)" CHANGED "Task disabled and read back as Disabled.$(if ($evidencePath) { " XML saved to $evidencePath" } else { '' })" ''
            Add-Ledger 'TASK' "Task/$($risk.FullName)" 'Disabled a high-risk scheduled task after operator approval.'
        } catch {
            Add-Result Persistence "Task/$($risk.FullName) action" FAILED $_.Exception.Message 'Disable or remove the task manually after recording its XML and confirming the scenario.'
        }
    }
}
function Invoke-OtherAudits {
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $entries = @(Get-Content -LiteralPath $hostsPath -ErrorAction Stop | Where-Object { $_ -match '^\s*[^#\s]' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*(#.*)?$' })
    if ($entries.Count) { Add-Result Networking 'Hosts file entries' REVIEW ($entries -join '; ') 'Check each mapping against the scenario. No hosts file reset is performed.' }
    foreach ($adapter in Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop) {
        $index=$adapter.Index; $description=$adapter.Description
        Invoke-Setting Networking "NetBIOS/$description" {
            $current=Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "Index=$index" -ErrorAction Stop
            $current.TcpipNetbiosOptions -eq 2
        } {
            Invoke-CimMethod -InputObject $adapter -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=2} -ErrorAction Stop | Out-Null
        } "Current mode=$($adapter.TcpipNetbiosOptions); required mode=2 (disabled)." 'Disable NetBIOS over TCP/IP unless a documented legacy/WINS dependency exists.'
    }
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $item = Get-Item -LiteralPath $key -ErrorAction Stop
        foreach ($name in $item.GetValueNames()) {
            $command = [string]$item.GetValue($name)
            $binary = ConvertFrom-ServiceCommandLine $command
            if ($binary) { $binary = [Environment]::ExpandEnvironmentVariables($binary) }
            $evidence = "Registry location: $key; target=$binary"
            $riskyArguments = $command -match '(?i)(-enc(odedcommand)?\b|frombase64string|invoke-expression|\biex\b|\bmshta\b|\bregsvr32\b|\brundll32\b|\bwscript\b|\bcscript\b|bitsadmin|certutil\s+.*-urlcache|https?://)'
            if ($binary -and (Test-Path -LiteralPath $binary -PathType Leaf)) {
                $trust = Get-FileTrust $binary
                $evidence += " [$($trust.Status)]"
                if ($trust.Valid -and -not (Test-UserWritableLocation $binary) -and -not $riskyArguments) {
                    Add-Result Persistence "Run entry $name" PASS $evidence ''
                    continue
                }
            } elseif ($binary) {
                $evidence += ' [target not found]'
            }
            Add-Result Persistence "Run entry $name" REVIEW $evidence 'Inspect its command and publisher locally; commands are omitted to avoid exposing credentials. Removal is manual.'
        }
    }
    foreach ($file in 'sethc.exe','utilman.exe','osk.exe','magnify.exe') {
        $key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$file"
        $debugger = Get-RegistryState $key Debugger
        if ($debugger.Exists) { Add-Result Persistence "IFEO/$file" REVIEW 'Debugger redirection exists; command content is omitted.' 'Record evidence and inspect this logon-accessibility redirection. Disabling Sticky Keys shortcuts does not repair a substituted executable.' }
        $binary = Join-Path $env:SystemRoot "System32\$file"
        if (Test-Path -LiteralPath $binary) {
            $signature = Get-AuthenticodeSignature -LiteralPath $binary -ErrorAction Stop
            if ($signature.Status -ne 'Valid') { Add-Result Persistence "$file signature" REVIEW ([string]$signature.Status) 'Verify Windows file integrity and record evidence; do not overwrite the executable automatically.' }
        }
    }
    Invoke-ScheduledTaskAudit
    # Configure Automatic Updates: Computer Configuration > Administrative Templates >
    # Windows Components > Windows Update > Manage end user experience.
    # The GPO writes NoAutoUpdate plus AUOptions for the selected radio button:
    #   2 = notify for download and auto-install, 3 = automatically download and
    #   notify for install, 4 = automatically download and schedule install.
    # Disabled is NoAutoUpdate=1. The values follow the operator's Windows Update
    # answer; nothing is applied by default.
    $updatePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $auPolicy = "$updatePolicy\AU"
    $wsus = Get-RegistryState $updatePolicy WUServer
    $useWsus = Get-RegistryState $auPolicy UseWUServer
    Invoke-AutomaticUpdatesPolicy -Decision $script:AutomaticUpdatesDecision -Mode $(if ($script:AutomaticUpdatesMode) { $script:AutomaticUpdatesMode } else { 0 })
    if ($wsus.Exists) { Add-Result Updates 'WSUS update source' REVIEW "WSUS configured=$($wsus.Exists); UseWUServer=$($useWsus.Value)" 'Verify the legitimate update source/GPO. WSUS is not inherently malicious; it is preserved.' }
    $disableUx = Get-RegistryState $updatePolicy SetDisableUXWUAccess
    if ($disableUx.Exists -and ([string]$disableUx.Value -eq '1')) {
        Add-Result Updates 'Windows Update user experience' REVIEW 'SetDisableUXWUAccess=1 removes access to all Windows Update features.' 'Clear this value only when the scenario does not need the Windows Update experience hidden.'
    }
    $excludeDrivers = Get-RegistryState $updatePolicy ExcludeWUDriversInQualityUpdate
    if ($excludeDrivers.Exists) {
        Add-Result Updates 'Drivers in quality updates' REVIEW "ExcludeWUDriversInQualityUpdate=$($excludeDrivers.Value)" 'Confirm whether the scenario wants drivers excluded from Windows Update quality updates.'
    }
    $noInternetLocations = Get-RegistryState $updatePolicy DoNotConnectToWindowsUpdateInternetLocations
    if ($noInternetLocations.Exists -and ([string]$noInternetLocations.Value -eq '1')) {
        Add-Result Updates 'Windows Update source restriction' REVIEW 'DoNotConnectToWindowsUpdateInternetLocations=1 blocks the Windows Update service from reaching the Windows Update site.' 'Clear it if the scenario requires automatic update checks from Microsoft Update.'
    }
    $disableUpdateAccess = Get-RegistryState $updatePolicy DisableWindowsUpdateAccess
    if ($disableUpdateAccess.Exists -and ([string]$disableUpdateAccess.Value -eq '1')) {
        Add-Result Updates 'Windows Update access' REVIEW 'DisableWindowsUpdateAccess=1 blocks access to the Windows Update site.' 'Clear it if the scenario requires update checks to reach the Windows Update site.'
    }
    if (Get-Service -Name wuauserv -ErrorAction SilentlyContinue) {
        Invoke-Setting Updates 'Windows Update service start mode' {
            (Get-ServiceStartMode (Get-Service -Name wuauserv -ErrorAction Stop)) -ne 'Disabled'
        } {
            Set-Service -Name wuauserv -StartupType Automatic -ErrorAction Stop
        } 'Automatic Updates needs the Windows Update service (wuauserv) to be enabled.' 'Re-enable the Windows Update service if the scenario disables it.'
    }
    $script:Inventory.Hotfixes = @(Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID,InstalledOn)
    Add-Result Updates 'OS and required applications' REVIEW 'Installed hotfixes and application versions are collected; availability is not checked online.' 'Check Windows Update and official required-application updates under current round instructions; downloads and restarts are manual.'
    foreach ($certificate in Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop) {
        if ($certificate.NotAfter -lt (Get-Date)) { Add-Result Certificates 'Expired personal certificate' REVIEW "$($certificate.Subject); expires=$($certificate.NotAfter); thumbprint=$($certificate.Thumbprint)" 'Check whether a required service uses it; renew only the relevant certificate. No trust store is modified.' }
    }
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { $script:Inventory.BitLocker = @(Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionMethod) }
    if (Get-Service -Name EventLog -ErrorAction SilentlyContinue) {
        Invoke-Setting 'Event logs' 'Windows Event Log service' {
            $service = Get-Service -Name EventLog -ErrorAction Stop
            [string]$service.Status -eq 'Running' -and (Get-ServiceStartMode $service) -eq 'Automatic'
        } {
            Set-Service -Name EventLog -StartupType Automatic -ErrorAction Stop
            Start-Service -Name EventLog -ErrorAction Stop
        } "Status=$((Get-Service -Name EventLog -ErrorAction Stop).Status); required status=Running and start mode=Automatic." 'Keep the Windows Event Log service running. Disabling it blinds auditing, event collection, and the report verification performed later.'
    } else {
        Add-Result 'Event logs' 'Windows Event Log service' FAILED 'The EventLog service is not installed.' 'Restore the Windows Event Log service before relying on audit evidence.'
    }
    $logSizes = [ordered]@{Security=$SecurityLogSizeKB; Application=$ApplicationLogSizeKB; System=$SystemLogSizeKB}
    foreach ($log in $logSizes.Keys) {
        $requiredBytes = [int64]$logSizes[$log] * 1024
        $configuration = Get-WinEvent -ListLog $log -ErrorAction Stop
        Invoke-Setting 'Event logs' $log {
            $current=Get-WinEvent -ListLog $log -ErrorAction Stop
            $current.IsEnabled -and $current.MaximumSizeInBytes -ge $requiredBytes -and [string]$current.LogMode -eq 'Circular'
        } {
            try {
                # -MaximumSize is bytes. The parameter table above is in KB, so use
                # the converted value; passing the KB number silently set a 192 KB log
                # and the readback then failed.
                Limit-EventLog -LogName $log -MaximumSize $requiredBytes -OverflowAction OverwriteAsNeeded -ErrorAction Stop
                $applied = Get-WinEvent -ListLog $log -ErrorAction Stop
                if ($applied.MaximumSizeInBytes -lt $requiredBytes -or [string]$applied.LogMode -ne 'Circular') {
                    & wevtutil.exe sl $log /ms:$requiredBytes /rt:false | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "wevtutil exited with $LASTEXITCODE." }
                }
            } catch {
                $logKey="HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$log"
                New-ItemProperty -LiteralPath $logKey -Name MaxSize -Value ([int64]$requiredBytes) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                New-ItemProperty -LiteralPath $logKey -Name Retention -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            }
        } "Enabled=$($configuration.IsEnabled); max=$($configuration.MaximumSizeInBytes) bytes; mode=$($configuration.LogMode); required max>=$requiredBytes and OverwriteAsNeeded." 'Increase log capacity while preserving existing events. All-failure auditing needs the Security log headroom.'
    }
}
function Get-RecentEventRecord {
    # Small, capped query. An empty result means the query ran and found nothing.
    param([string]$LogName,[int[]]$Id,[int]$MaxEvents=15)
    $out=[System.Collections.Generic.List[object]]::new()
    foreach ($eventId in @($Id)) {
        try { $records=@(Get-WinEvent -FilterHashtable @{LogName=$LogName;Id=$eventId} -MaxEvents $MaxEvents -ErrorAction Stop) }
        catch { continue }
        foreach ($record in $records) {
            $text=''
            try { $text=(([string]$record.Message) -replace '\s+',' ').Trim() } catch { $text='' }
            if ($text.Length -gt 240) { $text=$text.Substring(0,240)+'...' }
            $out.Add([pscustomobject]@{Log=$LogName;Id=[int]$eventId;Time=$record.TimeCreated;Text=$text})
        }
    }
    return @($out | Sort-Object Time -Descending)
}
function Invoke-EventLogForensics {
    # Read-only. The event log records what ran before this script; a cleared log is
    # a finding in itself. Only four queries run, each capped, so the pass is quick.
    $security=$null; $system=$null
    try { $security=Get-WinEvent -ListLog Security -ErrorAction Stop } catch { }
    try { $system=Get-WinEvent -ListLog System -ErrorAction Stop } catch { }
    if ($null -eq $security -and $null -eq $system) {
        Add-Result 'Event logs' 'Log history' SKIPPED 'Neither the Security nor the System log could be read.' 'Run elevated and inspect Event Viewer manually. An unreadable log is not a clean log.'
        return
    }
    $cleared=@()
    if ($null -ne $security) { $cleared=@(Get-RecentEventRecord 'Security' @(1102,104) 10) }
    if ($cleared.Count) {
        foreach ($entry in $cleared) {
            $actor=''
            if ($entry.Text -match '(?i)Account Name:\s*(\S+)') { $actor=$Matches[1] }
            Add-Result 'Event logs' "Log cleared/$($entry.Id)" REVIEW "$($entry.Time.ToString('yyyy-MM-dd HH:mm:ss')) by '$actor'." 'A cleared log destroys evidence. Preserve the log file and answer any related forensics question before changing auditing.'
        }
    } else {
        Add-Result 'Event logs' 'Log cleared (1102/104)' PASS 'No log-clear event in the readable Security log.' ''
    }
    $records=[int](Get-OptionalProperty $security 'RecordCount' -1)
    if ($null -ne $security -and $records -eq 0) {
        Add-Result 'Event logs' 'Security log is empty' REVIEW 'The Security log exists but holds zero records.' 'A cleared log that has not repopulated looks the same. Check 1102 in archived or System logs before rebuilding auditing.'
    }
    $installs=@()
    if ($null -ne $system) { $installs=@(Get-RecentEventRecord 'System' @(7045) 15) }
    if ($installs.Count) {
        $names=@()
        foreach ($entry in $installs) {
            $name=''; $file=''
            if ($entry.Text -match '(?i)Service Name:\s*(.+?)\s+Service File Name:\s*(.+?)(\s+Service Type:|\s+Service Start Type:|$)') { $name=$Matches[1].Trim(); $file=$Matches[2].Trim() }
            $names += "$name ($file)"
        }
        Add-Result 'Event logs' 'Recent service installs (7045)' REVIEW "$($installs.Count) record(s): $(($names | Select-Object -First 6) -join '; ')" 'Match each install to the README and the software audit. A service installed from an unknown path is a persistence finding.'
    }
    $accounts=@()
    if ($null -ne $security) { $accounts=@(Get-RecentEventRecord 'Security' @(4720) 15) }
    if ($accounts.Count) {
        Add-Result 'Event logs' 'Recent account creations (4720)' REVIEW "$($accounts.Count) record(s) in the readable log." 'Confirm each new account against the README; preserve the record as evidence.'
    }
}
# Browser policies are verified in the registry. Runtime policy acceptance still
# needs chrome://policy, edge://policy or about:policies in each installed browser.
# Sources: https://chromeenterprise.google/policies/
# https://www.chromium.org/administrators/policy-templates/
# https://firefox-admin-docs.mozilla.org/reference/policies/
# https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/
function Set-BrowserPolicy {
    param([string]$Path,[string]$Name,$Value,[string]$Type='DWord',[int[]]$AcceptedValues=@())
    Invoke-Setting Browsers "$Path\$Name (registry policy)" {
        $state = Get-RegistryState $Path $Name
        if (-not $state.Exists) { return $false }
        if ([string](Get-Item -LiteralPath $Path -ErrorAction Stop).GetValueKind($Name) -ne $Type) { return $false }
        if ($AcceptedValues.Count) { return [int]$state.Value -in $AcceptedValues }
        return ($state.Value -join "`0") -eq ($Value -join "`0")
    } {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
    } "Registry policy requires $Type value $Value; stronger accepted values are retained." 'Set the documented machine policy, then verify browser policy acceptance and any GPO override.'
}
function Get-FirefoxPreferencesPolicy {
    param([string]$Path)
    $state = Get-RegistryState $Path Preferences
    if (-not $state.Exists) { return [pscustomobject]@{} }
    $document = ($state.Value -join "`n") | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $document -or $document -isnot [pscustomobject]) { throw 'Firefox Preferences policy is not a JSON object; review it without replacing its other preferences.' }
    return $document
}
function Set-FirefoxSafeBrowsing {
    $path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
    $lockedPreferences = @(
        @{Name='browser.safebrowsing.malware.enabled';Value=$true},
        @{Name='browser.safebrowsing.phishing.enabled';Value=$true},
        @{Name='browser.safebrowsing.downloads.enabled';Value=$true},
        @{Name='browser.safebrowsing.downloads.remote.enabled';Value=$true},
        @{Name='browser.safebrowsing.downloads.remote.block_potentially_unwanted';Value=$true},
        @{Name='browser.safebrowsing.downloads.remote.block_uncommon';Value=$true},
        @{Name='browser.safebrowsing.downloads.remote.block_dangerous';Value=$true},
        @{Name='browser.safebrowsing.downloads.remote.block_dangerous_host';Value=$true},
        @{Name='dom.security.https_only_mode';Value=$true},
        @{Name='dom.security.https_only_mode_pbmode';Value=$true},
        @{Name='signon.management.page.breach-alerts.enabled';Value=$true},
        @{Name='privacy.donottrackheader.enabled';Value=$true},
        @{Name='network.cookie.cookieBehavior';Value=1},
        @{Name='network.cookie.cookieBehavior.pbmode';Value=1},
        @{Name='accessibility.blockautorefresh';Value=$true},
        @{Name='app.update.interval';Value=86400},
        @{Name='app.update.background.interval';Value=86400},
        @{Name='xpinstall.whitelist.required';Value=$true},
        @{Name='security.OCSP.enabled';Value=1}
    )
    # Modern Preferences is REG_MULTI_SZ JSON. Preserve every unrelated preference.
    # Existing legacy subkeys override a same-named JSON value. Keep that format
    # when it is already present rather than dropping its other preferences.
    if (Test-Path -LiteralPath "$path\Preferences") {
        foreach ($preference in $lockedPreferences) {
            $value = if ($preference.Value -is [bool]) { if ($preference.Value) { 1 } else { 0 } } else { $preference.Value }
            Set-BrowserPolicy "$path\Preferences\$($preference.Name)" Value $value
            Set-BrowserPolicy "$path\Preferences\$($preference.Name)" Status 'locked' -Type String
        }
        return
    }
    Invoke-Setting Browsers 'Firefox locked security preferences (registry policy)' {
        $state = Get-RegistryState $path Preferences
        if (-not $state.Exists -or [string](Get-Item -LiteralPath $path -ErrorAction Stop).GetValueKind('Preferences') -ne 'MultiString') { return $false }
        $document = Get-FirefoxPreferencesPolicy $path
        foreach ($entry in $lockedPreferences) {
            $preference = Get-OptionalProperty $document $entry.Name
            $value = Get-OptionalProperty $preference Value
            if (($value -join "`0") -ne ($entry.Value -join "`0") -or (Get-OptionalProperty $preference Status) -ne 'locked') { return $false }
        }
        return $true
    } {
        $document = Get-FirefoxPreferencesPolicy $path
        foreach ($entry in $lockedPreferences) { $document | Add-Member -MemberType NoteProperty -Name $entry.Name -Value ([pscustomobject]@{Value=$entry.Value;Status='locked'}) -Force }
        $json = $document | ConvertTo-Json -Depth 100 -Compress
        if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $path -Name Preferences -Value ([string[]]@($json)) -PropertyType MultiString -Force -ErrorAction Stop | Out-Null
    } 'Firefox Safe Browsing (known malware/phishing site warnings), dangerous-download blocking (including dangerous, uncommon, and potentially unwanted files), breach alerts, Do Not Track, third-party cookie blocking (normal and private windows), HTTPS-Only Mode for normal and private windows, autorefresh blocking, daily update intervals, add-on install warning, and OCSP preferences must be enabled and locked.' 'Merge the protection preferences into the documented Preferences registry JSON, then verify about:policies.'
}
function Get-BrowserInstallations {
    param([object[]]$Profiles=@())
    $definitions = @(
        @{Name='Chrome';Pattern='^Google Chrome(\s|$)';Files=@('Google\Chrome\Application\chrome.exe');UserFiles=@('AppData\Local\Google\Chrome\Application\chrome.exe')},
        @{Name='Chromium';Pattern='(^|\s)Chromium(\s|$)';Files=@('Chromium\Application\chrome.exe','Chromium\chrome.exe','Chromium\Application\chromium.exe');UserFiles=@('AppData\Local\Chromium\Application\chrome.exe','AppData\Local\Chromium\Application\chromium.exe')},
        @{Name='Firefox';Pattern='Firefox';Files=@('Mozilla Firefox\firefox.exe');UserFiles=@('AppData\Local\Mozilla Firefox\firefox.exe')},
        @{Name='Edge';Pattern='Microsoft Edge';Files=@('Microsoft\Edge\Application\msedge.exe');UserFiles=@('AppData\Local\Microsoft\Edge\Application\msedge.exe')}
    )
    $paths = @{}; $detected = @{}
    $apps = if ($script:Inventory.Contains('Applications')) { @($script:Inventory['Applications']) } else { @() }
    foreach ($definition in $definitions) {
        $name = $definition.Name; $paths[$name] = [System.Collections.Generic.List[string]]::new()
        $matchedApps = @($apps | Where-Object { (Get-OptionalProperty $_ DisplayName '') -match $definition.Pattern })
        $detected[$name] = $matchedApps.Count -gt 0
        foreach ($root in @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique) {
            foreach ($relative in $definition.Files) {
                $candidate = Join-Path $root $relative
                if (Test-Path -LiteralPath $candidate -PathType Leaf) { $paths[$name].Add($candidate); $detected[$name]=$true }
            }
        }
        foreach ($application in $matchedApps) {
            $location = Get-OptionalProperty $application InstallLocation ''
            if (-not $location) { continue }
            $fileName = switch ($name) { 'Firefox' {'firefox.exe'}; 'Edge' {'msedge.exe'}; default {'chrome.exe'} }
            $candidate = Join-Path $location $fileName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $paths[$name].Add($candidate) }
        }
        foreach ($userProfile in $Profiles) {
            foreach ($relative in $definition.UserFiles) {
                $candidate = Join-Path $userProfile.LocalPath $relative
                if (Test-Path -LiteralPath $candidate -PathType Leaf) { $paths[$name].Add($candidate); $detected[$name]=$true }
            }
        }
    }
    foreach ($root in 'HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node','HKCU:\SOFTWARE','HKCU:\SOFTWARE\WOW6432Node') {
        foreach ($executable in 'chrome.exe','chromium.exe','firefox.exe','msedge.exe') {
            $key = "$root\Microsoft\Windows\CurrentVersion\App Paths\$executable"
            if (-not (Test-Path -LiteralPath $key)) { continue }
            try {
                $candidate = [Environment]::ExpandEnvironmentVariables([string](Get-Item -LiteralPath $key -ErrorAction Stop).GetValue('')).Trim('"')
                if (-not $candidate -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
                $name = switch ($executable) { 'firefox.exe' {'Firefox'}; 'msedge.exe' {'Edge'}; 'chromium.exe' {'Chromium'}; default { if ($candidate -match '\\Chromium\\') {'Chromium'} else {'Chrome'} } }
                $paths[$name].Add($candidate); $detected[$name]=$true
            } catch { Add-Result Browsers 'App Paths inventory' REVIEW "Unable to inspect $key : $($_.Exception.Message)" 'Inspect that registered browser path manually.' }
        }
    }
    foreach ($definition in $definitions) {
        $name = $definition.Name
        [pscustomobject]@{Name=$name;Detected=[bool]$detected[$name];Executables=@($paths[$name].ToArray() | Select-Object -Unique)}
    }
}
function Invoke-BrowserExtensionInventory {
    param([object[]]$Profiles=@())
    foreach ($userProfile in $Profiles) {
        $root = [string]$userProfile.LocalPath
        $firefox = Join-Path $root 'AppData\Roaming\Mozilla\Firefox\Profiles'
        try {
            if (Test-Path -LiteralPath $firefox) {
                foreach ($directory in Get-ChildItem -LiteralPath $firefox -Directory -ErrorAction Stop) {
                    $jsonPath = Join-Path $directory.FullName 'extensions.json'
                    if (-not (Test-Path -LiteralPath $jsonPath)) { continue }
                    try {
                        $document = Get-Content -LiteralPath $jsonPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        $addons = @(Get-OptionalProperty $document addons @() | Where-Object { (Get-OptionalProperty $_ type) -eq 'extension' -and -not (Get-OptionalProperty $_ isSystem $false) })
                        if ($addons.Count) { Add-Result Forensics 'Firefox browser extensions' REVIEW "$jsonPath : $(($addons | ForEach-Object { Get-OptionalProperty $_ id }) -join ', ')" 'Confirm extensions against README; inspect about:addons. Extensions are preserved.' }
                    } catch { Add-Result Forensics 'Firefox extension inventory' REVIEW "$jsonPath : $($_.Exception.Message)" 'Inspect the profile manually.' }
                }
            }
        } catch { Add-Result Forensics 'Firefox profile inventory' REVIEW $_.Exception.Message 'Inspect this user profile manually.' }
        foreach ($relative in 'AppData\Local\Google\Chrome\User Data','AppData\Local\Chromium\User Data','AppData\Local\Microsoft\Edge\User Data') {
            $data = Join-Path $root $relative
            try {
                if (-not (Test-Path -LiteralPath $data)) { continue }
                foreach ($directory in Get-ChildItem -LiteralPath $data -Directory -ErrorAction Stop | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }) {
                    $extensions = Join-Path $directory.FullName 'Extensions'
                    if (-not (Test-Path -LiteralPath $extensions)) { continue }
                    $ids = @(Get-ChildItem -LiteralPath $extensions -Directory -ErrorAction Stop | Select-Object -ExpandProperty Name)
                    if ($ids.Count) { Add-Result Forensics 'Chromium-family browser extensions' REVIEW "$extensions : $($ids -join ', ')" 'Confirm installed IDs and publishers against README; extensions and profile files are preserved.' }
                }
            } catch { Add-Result Forensics 'Chromium-family extension inventory' REVIEW "$data : $($_.Exception.Message)" 'Inspect the profile manually.' }
        }
    }
}
function Invoke-BrowserAudit {
    # Configure supported machine policies even when a browser is not detected.
    # This also covers per-user installations and subsequent browser installations.
    # SmartScreen is a Windows policy, not only a browser policy. "Block" means
    # "Warn and prevent bypass", which covers site and download warnings.
    $smartScreen = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    Set-BrowserPolicy $smartScreen EnableSmartScreen 1
    Set-BrowserPolicy $smartScreen ShellSmartScreenLevel 'Block' -Type String
    Set-BrowserPolicy $smartScreen SmartScreenPuaEnabled 1
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\PhishingFilter' PreventOverride 1
    $wtds = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WTDS\Components'
    if ($os.ProductType -eq 1 -and [Environment]::OSVersion.Version.Build -ge 22621) {
        Set-BrowserPolicy $wtds ServiceEnabled 1
        Set-BrowserPolicy $wtds NotifyMalicious 1
        Set-BrowserPolicy $wtds NotifyPasswordReuse 1
        Set-BrowserPolicy $wtds NotifyUnsafeApp 1
        Add-Result Browsers 'Enhanced Phishing Protection' PASS 'Windows 11 22H2+ policies ServiceEnabled, NotifyMalicious, NotifyPasswordReuse, and NotifyUnsafeApp are enabled.' ''
    } else {
        Add-Result Browsers 'Enhanced Phishing Protection' SKIPPED 'Windows 11 22H2+ only; this build has no equivalent SmartScreen policy.' 'Configure on Windows 11 clients if the scenario requires it.'
    }
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Google\Update' UpdateDefault 1
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Google\Update' AutoUpdateCheckPeriodMinutes 1440
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Google\Update' 'Update{8A69D345-D564-463C-AFF1-A69D9E530F96}' 1
    foreach ($path in 'HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Chromium') {
        Set-BrowserPolicy $path PasswordManagerEnabled 0
        Set-BrowserPolicy $path SafeBrowsingProtectionLevel 2
        Set-BrowserPolicy $path DownloadRestrictions 4 -AcceptedValues 1,2,3,4
        Set-BrowserPolicy $path PreventSmartScreenPromptOverride 1
        Set-BrowserPolicy $path PreventSmartScreenPromptOverrideForFiles 1
        Set-BrowserPolicy $path DefaultPopupsSetting 2
        Set-BrowserPolicy $path PasswordLeakDetectionEnabled 1
        Set-BrowserPolicy $path BlockThirdPartyCookies 1
        Set-BrowserPolicy $path EnableDoNotTrack 1
        Set-BrowserPolicy $path EnableOnlineRevocationChecks 1
        Set-BrowserPolicy $path HttpsOnlyMode 'force_enabled' -Type String
    }
    $firefox = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
    foreach ($setting in @(
        @($firefox,'PasswordManagerEnabled',0),@($firefox,'OfferToSaveLogins',0),
        @($firefox,'AppAutoUpdate',1),@($firefox,'DisableAppUpdate',0),@($firefox,'BackgroundAppUpdate',1),@($firefox,'HttpsOnlyMode','force_enabled','String'),
        @("$firefox\DisableSecurityBypass",'SafeBrowsing',1),@("$firefox\DisableSecurityBypass",'InvalidCertificate',1),
        @("$firefox\PopupBlocking",'Default',1),@("$firefox\PopupBlocking",'Locked',1),
        @("$firefox\EnableTrackingProtection",'Value',1),@("$firefox\EnableTrackingProtection",'Locked',1),
        @("$firefox\EnableTrackingProtection",'Cryptomining',1),@("$firefox\EnableTrackingProtection",'Fingerprinting',1)
    )) {
        $type = if ($setting.Count -ge 4) { $setting[3] } else { 'DWord' }
        Set-BrowserPolicy $setting[0] $setting[1] $setting[2] -Type $type
    }
    Set-FirefoxSafeBrowsing
    $edge = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' UpdateDefault 1
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' AutoUpdateCheckPeriodMinutes 1440
    Set-BrowserPolicy 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' 'Update{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}' 1
    Set-BrowserPolicy $edge PasswordManagerEnabled 0
    Set-BrowserPolicy $edge SmartScreenEnabled 1
    Set-BrowserPolicy $edge SmartScreenPuaEnabled 1
    Set-BrowserPolicy $edge PreventSmartScreenPromptOverride 1
    Set-BrowserPolicy $edge PreventSmartScreenPromptOverrideForFiles 1
    Set-BrowserPolicy $edge SmartScreenDnsRequestsEnabled 1
    Set-BrowserPolicy $edge DefaultPopupsSetting 2
    Set-BrowserPolicy $edge PasswordLeakDetectionEnabled 1
    Set-BrowserPolicy $edge BlockThirdPartyCookies 1
    Set-BrowserPolicy $edge EnableDoNotTrack 1
    Set-BrowserPolicy $edge EnableOnlineRevocationChecks 1
    Set-BrowserPolicy $edge HttpsOnlyMode 'force_enabled' -Type String
    $profiles = @()
    try { $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath }) }
    catch { Add-Result Forensics 'Browser user profile inventory' REVIEW $_.Exception.Message 'Inspect browser profiles manually; machine policies are checked separately.' }
    $installations = @(Get-BrowserInstallations -Profiles $profiles)
    $script:Inventory.Browsers = $installations
    foreach ($browser in $installations) {
        $evidence = if ($browser.Detected) { "Detected; executable paths: $($browser.Executables -join ', ')" } else { 'No installation detected in application inventory, standard paths, or registered App Paths.' }
        Add-Result Browsers "$($browser.Name) availability and machine policies" PASS $evidence 'Registry readback proves configured machine policy. Browser policy pages can still show cloud/GPO conflicts.'
        if ($browser.Name -eq 'Firefox') {
            foreach ($executable in $browser.Executables) {
                $policyFile = Join-Path (Split-Path -Parent $executable) 'distribution\policies.json'
                if (Test-Path -LiteralPath $policyFile -PathType Leaf) { Add-Result Forensics 'Firefox browser policy file' REVIEW $policyFile 'An additional policy file exists. Inspect it and effective about:policies for conflicts, precedence, and invalid values; this script preserves the file.' }
            }
        }
    }
    foreach ($path in 'HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Chromium','HKLM:\SOFTWARE\Policies\Microsoft\Edge') {
        $javascript = Get-RegistryState $path 'DefaultJavaScriptSetting'
        if ($javascript.Exists -and [int]$javascript.Value -eq 2) {
            Add-Result Browsers "$path JavaScript" REVIEW 'JavaScript is blocked by policy; this script did not change it.' 'Confirm JavaScript should remain enabled for the scenario.'
        } else {
            Add-Result Browsers "$path JavaScript" PASS 'JavaScript is not blocked by this policy path.' ''
        }
    }
    $firefoxRoot = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
    $firefoxJavaScript = $null
    $firefoxJavaScriptChecked = $true
    $legacyJavaScript = Get-RegistryState "$firefoxRoot\Preferences\javascript.enabled" 'Value'
    if ($legacyJavaScript.Exists) {
        $firefoxJavaScript = $legacyJavaScript.Value
    } elseif ((Get-RegistryState $firefoxRoot 'Preferences').Exists) {
        try {
            $document = Get-FirefoxPreferencesPolicy $firefoxRoot
            $preference = Get-OptionalProperty $document 'javascript.enabled'
            if ($null -ne $preference) { $firefoxJavaScript = Get-OptionalProperty $preference 'Value' }
        } catch {
            Add-Result Browsers 'Firefox JavaScript' REVIEW $_.Exception.Message 'Inspect the Firefox Preferences policy JSON manually.'
            $firefoxJavaScript = $null
            $firefoxJavaScriptChecked = $false
        }
    }
    if ($firefoxJavaScriptChecked) {
        $firefoxJavaScriptText = ([string]$firefoxJavaScript).Trim().ToLowerInvariant()
        if ($null -ne $firefoxJavaScript -and $firefoxJavaScriptText -in @('0','false')) {
            Add-Result Browsers 'Firefox JavaScript' REVIEW 'JavaScript is disabled by Firefox policy; this script did not change it.' 'Confirm JavaScript should remain enabled for the scenario.'
        } else {
            Add-Result Browsers 'Firefox JavaScript' PASS 'JavaScript is not disabled by policy.' ''
        }
    }
    Invoke-BrowserExtensionInventory -Profiles $profiles
    $policyResults = @($script:Results | Where-Object { $_.Category -eq 'Browsers' })
    $policyPassed = @($policyResults | Where-Object { $_.Status -in @('PASS','CHANGED') }).Count
    $policyReview = @($policyResults | Where-Object Status -eq 'REVIEW').Count
    $policyFailed = @($policyResults | Where-Object Status -eq 'FAILED').Count
    $policySkipped = @($policyResults | Where-Object Status -eq 'SKIPPED').Count
    $summaryStatus = if ($policyFailed) { 'FAILED' } elseif ($policyReview) { 'REVIEW' } elseif ($policySkipped) { 'SKIPPED' } else { 'PASS' }
    Add-Result Browsers 'SmartScreen and browser policy readback' $summaryStatus "Registry policy checks: verified=$policyPassed; review=$policyReview; failed=$policyFailed; skipped=$policySkipped. This summary is computed from per-policy readback, including Windows SmartScreen/PUA policies, Chrome/Chromium/Edge pop-up blocking, third-party cookie blocking, daily update checks, SmartScreen prompt override prevention, Firefox add-on install warnings and dangerous-download blocking, and Firefox locked preferences." 'Resolve any REVIEW or FAILED per-policy row; browser policy pages can still report cloud or GPO conflicts.'
}


function Resolve-TextReportPath {
    param([string]$Path)
    $extension = [IO.Path]::GetExtension($Path)
    if ($extension -in @('.json','.csv')) {
        $Path = [IO.Path]::ChangeExtension($Path,'.txt')
        Write-Warning "V5 writes plain text only; report path changed to $Path"
    }
    return $Path
}
function Export-CYPatReportText {
    param([string]$Path,[string]$Mode,[object]$Report)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('============================================================')
    $lines.Add($script:ProductTitle)
    $lines.Add('============================================================')
    $lines.Add("Run time  : $($Report.Time)")
    $lines.Add("Mode      : $Mode")
    if ($Report.Computer) {
        $lines.Add("Computer  : $($Report.Computer.Name)")
        $lines.Add("OS        : $($Report.Computer.OS)")
        $lines.Add("Domain    : $($Report.Computer.Domain) (joined=$($Report.Computer.DomainJoined))")
    }
    if ($script:RunDirectory) { $lines.Add("Run folder: $script:RunDirectory") }
    $lines.Add('')
    $lines.Add('SUMMARY')
    $lines.Add('-------')
    foreach ($status in 'PASS','CHANGED','REVIEW','FAILED','SKIPPED') {
        $count = @($Report.Results | Where-Object Status -eq $status).Count
        $lines.Add(('{0,-8}: {1}' -f $status,$count))
    }
    $lines.Add('')
    $lines.Add('FINDINGS BY CATEGORY')
    $lines.Add('---------------------')
    foreach ($category in @($Report.Results | ForEach-Object { $_.Category } | Select-Object -Unique)) {
        $lines.Add('')
        $lines.Add("[$category]")
        foreach ($entry in @($Report.Results | Where-Object Category -eq $category)) {
            $lines.Add("  $($entry.Status) - $($entry.Item)")
            if ($entry.Evidence) { $lines.Add("    Evidence: $($entry.Evidence)") }
            if ($entry.Recommendation) { $lines.Add("    Action  : $($entry.Recommendation)") }
        }
    }
    $lines.Add('')
    $lines.Add('ACCOUNTS')
    $lines.Add('--------')
    if ($Report.Inventory -and $Report.Inventory.Contains('Accounts')) {
        foreach ($account in @($Report.Inventory['Accounts'])) {
            $lines.Add(('  {0,-24} enabled={1,-5} passwordRequired={2,-5} passwordLastSet={3}' -f $account.Name,[string]$account.Enabled,[string]$account.PasswordRequired,[string]$account.PasswordLastSet))
        }
    } else { $lines.Add('  Account inventory was not collected.') }
    $lines.Add('')
    $lines.Add('GROUPS')
    $lines.Add('------')
    if ($Report.Inventory -and $Report.Inventory.Contains('Groups')) {
        foreach ($groupName in $Report.Inventory['Groups'].Keys) {
            $members = @($Report.Inventory['Groups'][$groupName] | ForEach-Object { $_.Name })
            $memberText = if ($members.Count) { $members -join ', ' } else { '(none)' }
            $lines.Add("  ${groupName}: $memberText")
        }
    } else { $lines.Add('  Group inventory was not collected.') }
    $lines.Add('')
    $lines.Add('PASSWORDLESS ACCOUNTS RESET')
    $lines.Add('---------------------------')
    if ($script:ResetPasswordAccounts.Count) {
        foreach ($name in $script:ResetPasswordAccounts.Keys) { $lines.Add("  $name (new password is in Changed-Passwords.txt)") }
    } else { $lines.Add('  None.') }
    $lines.Add('')
    $lines.Add('QUARANTINE')
    $lines.Add('----------')
    $quarantineFile = if ($script:RunDirectory) { Join-Path $script:RunDirectory 'Quarantine.txt' } else { '' }
    if ($quarantineFile -and (Test-Path -LiteralPath $quarantineFile)) {
        $records = @(Get-Content -LiteralPath $quarantineFile -ErrorAction Stop | Where-Object { $_ -match '^\d{4}-' })
        if ($records.Count) { foreach ($record in $records) { $lines.Add("  $record") } } else { $lines.Add('  No files were quarantined.') }
    } else { $lines.Add('  No quarantine records.') }
    $lines.Add('')
    $lines.Add('INVENTORY SUMMARY')
    $lines.Add('-----------------')
    if ($Report.Inventory -and $Report.Inventory.Contains('Processes')) { $lines.Add("  Processes           : $(@($Report.Inventory['Processes']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('TcpListeners')) { $lines.Add("  TCP listeners       : $(@($Report.Inventory['TcpListeners']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('Applications')) { $lines.Add("  Applications        : $(@($Report.Inventory['Applications']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('ScheduledTasks')) { $lines.Add("  Scheduled tasks     : $(@($Report.Inventory['ScheduledTasks']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('Hotfixes')) {
        $hotfixes = @($Report.Inventory['Hotfixes'] | ForEach-Object { $_.HotFixID }) -join ', '
        $lines.Add("  Recent hotfixes     : $hotfixes")
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('BackdoorCandidates')) { $lines.Add("  Backdoor candidates : $(@($Report.Inventory['BackdoorCandidates']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('Defender') -and $null -ne $Report.Inventory['Defender']) {
        $defenderInventory = $Report.Inventory['Defender']
        $defenderText = @($defenderInventory.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
        $lines.Add("  Defender            : $defenderText")
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Browsers')) {
        $detectedBrowsers = @($Report.Inventory['Browsers'] | Where-Object { Get-OptionalProperty $_ Detected $false } | ForEach-Object { Get-OptionalProperty $_ Name '' })
        $lines.Add("  Browsers detected   : $(if ($detectedBrowsers.Count) { $detectedBrowsers -join ', ' } else { 'none' })")
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Roles')) { $lines.Add("  Installed roles     : $(@($Report.Inventory['Roles']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('Shares')) { $lines.Add("  SMB shares          : $(@($Report.Inventory['Shares']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('SharePermissions')) { $lines.Add("  Share ACL rows      : $(@($Report.Inventory['SharePermissions']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('Ssh') -and $null -ne $Report.Inventory['Ssh']) {
        $sshSummary = $Report.Inventory['Ssh']
        $lines.Add("  OpenSSH             : found=$([string](Get-OptionalProperty $sshSummary Found $false)) service=$([string](Get-OptionalProperty $sshSummary ServiceStatus 'unknown'))/$([string](Get-OptionalProperty $sshSummary ServiceStartMode 'unknown'))")
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Firewall')) { $lines.Add("  Firewall profiles   : $(@($Report.Inventory['Firewall']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('DefenderService') -and $null -ne $Report.Inventory['DefenderService']) {
        $lines.Add("  WinDefend service   : $([string](Get-OptionalProperty $Report.Inventory['DefenderService'] Status ''))/$([string](Get-OptionalProperty $Report.Inventory['DefenderService'] StartMode ''))")
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('BitLocker')) { $lines.Add("  BitLocker volumes   : $(@($Report.Inventory['BitLocker']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('InstalledSoftwareCount')) { $lines.Add("  Installed software  : $($Report.Inventory['InstalledSoftwareCount'])") }
    if ($Report.Inventory -and $Report.Inventory.Contains('ToolHuntHits')) { $lines.Add("  Tool-hunt hits      : $(@($Report.Inventory['ToolHuntHits']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('ListenerAttribution')) { $lines.Add("  Attributed listeners: $(@($Report.Inventory['ListenerAttribution']).Count)") }
    if ($Report.Inventory -and $Report.Inventory.Contains('UserProfiles')) { $lines.Add("  User profiles       : $(@($Report.Inventory['UserProfiles']).Count)") }
    $lines.Add('')
    $lines.Add('INVENTORY DETAIL')
    $lines.Add('----------------')
    if ($Report.Inventory -and $Report.Inventory.Contains('ListenerAttribution')) {
        $attributed = @($Report.Inventory['ListenerAttribution'])
        $lines.Add('')
        $lines.Add("LISTENER ATTRIBUTION ($($attributed.Count))")
        foreach ($listener in $attributed) {
            $lines.Add(('  {0}/{1,-6} {2,-34} PID={3,-7} {4,-22} risk={5}' -f
                [string](Get-OptionalProperty $listener Protocol ''),
                [string](Get-OptionalProperty $listener Port ''),
                [string](Get-OptionalProperty $listener Address ''),
                [string](Get-OptionalProperty $listener PID ''),
                [string](Get-OptionalProperty $listener Process ''),
                [string](Get-OptionalProperty $listener Risk '')))
            $lines.Add("      service=$([string](Get-OptionalProperty $listener Service '')) path=$([string](Get-OptionalProperty $listener Path ''))")
            $lines.Add("      signature=$([string](Get-OptionalProperty $listener Signature '')) reason=$([string](Get-OptionalProperty $listener Reason ''))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('ToolHuntHits')) {
        $huntHits = @($Report.Inventory['ToolHuntHits'])
        $lines.Add('')
        $lines.Add("STATIC TOOL HUNT ($($huntHits.Count))")
        foreach ($hit in $huntHits) {
            $lines.Add("  $([string](Get-OptionalProperty $hit Path ''))")
            $lines.Add("      reason=$([string](Get-OptionalProperty $hit Reason '')) size=$([string](Get-OptionalProperty $hit Size '')) lastWrite=$([string](Get-OptionalProperty $hit LastWrite ''))")
            $lines.Add("      signature=$([string](Get-OptionalProperty $hit Signature '')) sha256=$([string](Get-OptionalProperty $hit Hash ''))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Processes')) {
        $processInventory = @($Report.Inventory['Processes'])
        $lines.Add('')
        $lines.Add("PROCESSES ($($processInventory.Count))")
        foreach ($processEntry in $processInventory) {
            $lines.Add(('  PID={0,-7} PPID={1,-7} {2,-28} {3}' -f
                (Get-OptionalProperty $processEntry ProcessId ''),
                (Get-OptionalProperty $processEntry ParentProcessId ''),
                (Get-OptionalProperty $processEntry Name ''),
                (Get-OptionalProperty $processEntry ExecutablePath '')))
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('TcpListeners')) {
        $listenerInventory = @($Report.Inventory['TcpListeners'])
        $lines.Add('')
        $lines.Add("TCP LISTENERS ($($listenerInventory.Count))")
        foreach ($listenerEntry in $listenerInventory) {
            $lines.Add(('  {0,-39} {1,-6} PID={2,-7} {3,-28} {4}' -f
                [string](Get-OptionalProperty $listenerEntry Address ''),
                [string](Get-OptionalProperty $listenerEntry Port ''),
                [string](Get-OptionalProperty $listenerEntry PID ''),
                [string](Get-OptionalProperty $listenerEntry Process ''),
                [string](Get-OptionalProperty $listenerEntry Path '')))
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('UdpListeners')) {
        $udpInventory = @($Report.Inventory['UdpListeners'])
        $lines.Add('')
        $lines.Add("UDP ENDPOINTS ($($udpInventory.Count))")
        foreach ($udpEntry in $udpInventory) {
            $lines.Add(('  {0,-39} {1,-6} PID={2}' -f
                [string](Get-OptionalProperty $udpEntry LocalAddress ''),
                [string](Get-OptionalProperty $udpEntry LocalPort ''),
                [string](Get-OptionalProperty $udpEntry OwningProcess '')))
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Applications')) {
        $applicationInventory = @($Report.Inventory['Applications'])
        $lines.Add('')
        $lines.Add("APPLICATIONS ($($applicationInventory.Count))")
        foreach ($applicationEntry in $applicationInventory) {
            $version = [string](Get-OptionalProperty $applicationEntry DisplayVersion '')
            $publisher = [string](Get-OptionalProperty $applicationEntry Publisher '')
            $location = [string](Get-OptionalProperty $applicationEntry InstallLocation '')
            $lines.Add(("  {0}{1}{2}{3}" -f
                [string](Get-OptionalProperty $applicationEntry DisplayName ''),
                $(if ($version) { " $version" } else { '' }),
                $(if ($publisher) { " [$publisher]" } else { '' }),
                $(if ($location) { " $location" } else { '' })))
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Services')) {
        $serviceInventory = @($Report.Inventory['Services'])
        $lines.Add('')
        $lines.Add("SERVICES ($($serviceInventory.Count))")
        foreach ($serviceEntry in $serviceInventory) {
            $lines.Add(('  {0,-40} {1,-8} {2,-9} {3}' -f
                [string](Get-OptionalProperty $serviceEntry Name ''),
                [string](Get-OptionalProperty $serviceEntry State ''),
                [string](Get-OptionalProperty $serviceEntry StartMode ''),
                [string](Get-OptionalProperty $serviceEntry PathName '')))
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Drivers')) {
        $driverInventory = @($Report.Inventory['Drivers'])
        $lines.Add('')
        $lines.Add("DRIVERS ($($driverInventory.Count))")
        foreach ($driverEntry in $driverInventory) {
            $lines.Add(('  {0,-40} {1,-8} {2,-9} {3}' -f
                [string](Get-OptionalProperty $driverEntry Name ''),
                [string](Get-OptionalProperty $driverEntry State ''),
                [string](Get-OptionalProperty $driverEntry StartMode ''),
                [string](Get-OptionalProperty $driverEntry PathName '')))
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('ScheduledTasks')) {
        $taskInventory = @($Report.Inventory['ScheduledTasks'])
        $lines.Add('')
        $lines.Add("SCHEDULED TASKS ($($taskInventory.Count))")
        foreach ($taskEntry in $taskInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $taskEntry TaskPath ''))$([string](Get-OptionalProperty $taskEntry TaskName '')) [$([string](Get-OptionalProperty $taskEntry State ''))]")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Shares')) {
        $shareInventory = @($Report.Inventory['Shares'])
        $lines.Add('')
        $lines.Add("SMB SHARES ($($shareInventory.Count))")
        foreach ($shareEntry in $shareInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $shareEntry Name '')) -> $([string](Get-OptionalProperty $shareEntry Path '')) special=$([string](Get-OptionalProperty $shareEntry Special $false))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Roles')) {
        $roleInventory = @($Report.Inventory['Roles'])
        $lines.Add('')
        $lines.Add("INSTALLED ROLES AND FEATURES ($($roleInventory.Count))")
        foreach ($roleEntry in $roleInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $roleEntry Name '')) - $([string](Get-OptionalProperty $roleEntry DisplayName ''))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Browsers')) {
        $browserInventory = @($Report.Inventory['Browsers'])
        $lines.Add('')
        $lines.Add("BROWSERS ($($browserInventory.Count))")
        foreach ($browserEntry in $browserInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $browserEntry Name '')) detected=$([string](Get-OptionalProperty $browserEntry Detected $false))")
            foreach ($executable in @(Get-OptionalProperty $browserEntry Executables @())) { $lines.Add("    $executable") }
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('SharePermissions')) {
        $sharePermissionInventory = @($Report.Inventory['SharePermissions'])
        $lines.Add('')
        $lines.Add("SHARE AND NTFS PERMISSIONS ($($sharePermissionInventory.Count))")
        foreach ($shareEntry in $sharePermissionInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $shareEntry Name '')) -> $([string](Get-OptionalProperty $shareEntry Path '')) special=$([string](Get-OptionalProperty $shareEntry Special $false)) sensitive=$([string](Get-OptionalProperty $shareEntry Sensitive $false))")
            $shareAceText = @(Get-OptionalProperty $shareEntry ShareAces @() | ForEach-Object { "$([string](Get-OptionalProperty $_ 'AccountName' ''))=$([string](Get-OptionalProperty $_ 'AccessRight' ''))" }) -join ', '
            $explicitText = @(Get-OptionalProperty $shareEntry NtfsExplicitRisky @() | ForEach-Object { "$([string](Get-OptionalProperty (Get-OptionalProperty $_ 'IdentityReference' $null) 'Value' ''))=$([string](Get-OptionalProperty $_ 'FileSystemRights' ''))" }) -join ', '
            $inheritedText = @(Get-OptionalProperty $shareEntry NtfsInheritedRisky @() | ForEach-Object { "$([string](Get-OptionalProperty (Get-OptionalProperty $_ 'IdentityReference' $null) 'Value' ''))=$([string](Get-OptionalProperty $_ 'FileSystemRights' ''))" }) -join ', '
            $lines.Add("    share ACEs        : $(if ($shareAceText) { $shareAceText } else { '(none)' })")
            $lines.Add("    explicit NTFS risk: $(if ($explicitText) { $explicitText } else { '(none)' })")
            $lines.Add("    inherited NTFS risk: $(if ($inheritedText) { $inheritedText } else { '(none)' })")
            foreach ($errorText in @(Get-OptionalProperty $shareEntry Errors @())) { $lines.Add("    error             : $errorText") }
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Ssh') -and $null -ne $Report.Inventory['Ssh']) {
        $sshInventory = $Report.Inventory['Ssh']
        $lines.Add('')
        $lines.Add('OPENSSH')
        foreach ($property in 'Found','ServiceStatus','ServiceStartMode','Capability','BinaryExists','ListenerText','FirewallText','ConfigExists','ConfigPath') {
            $lines.Add("  $property = $([string](Get-OptionalProperty $sshInventory $property ''))")
        }
        $lines.Add("  HostKeys = $(@(Get-OptionalProperty $sshInventory HostKeys @()).Count)")
        $lines.Add("  AuthorizedKeys = $(@(Get-OptionalProperty $sshInventory AuthorizedKeys @()).Count)")
        if ($sshInventory.ConfigExists -and $sshInventory.Config) {
            foreach ($key in @($sshInventory.Config.Keys | Sort-Object)) { $lines.Add("  sshd_config: $key = $($sshInventory.Config[$key])") }
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Firewall')) {
        $firewallInventory = @($Report.Inventory['Firewall'])
        $lines.Add('')
        $lines.Add("FIREWALL PROFILES ($($firewallInventory.Count))")
        foreach ($profileEntry in $firewallInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $profileEntry Name '')): enabled=$([string](Get-OptionalProperty $profileEntry Enabled '')) inbound=$([string](Get-OptionalProperty $profileEntry DefaultInboundAction '')) outbound=$([string](Get-OptionalProperty $profileEntry DefaultOutboundAction '')) localMerge=$([string](Get-OptionalProperty $profileEntry AllowLocalFirewallRules '')) notify=$([string](Get-OptionalProperty $profileEntry NotifyOnListen '')) logBlocked=$([string](Get-OptionalProperty $profileEntry LogBlocked '')) logFile=$([string](Get-OptionalProperty $profileEntry LogFileName '')) logMaxKB=$([string](Get-OptionalProperty $profileEntry LogMaxSizeKilobytes ''))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('DefenderService') -and $null -ne $Report.Inventory['DefenderService']) {
        $lines.Add('')
        $lines.Add('DEFENDER SERVICE')
        foreach ($property in $Report.Inventory['DefenderService'].PSObject.Properties) { $lines.Add("  $($property.Name) = $($property.Value)") }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Defender') -and $null -ne $Report.Inventory['Defender']) {
        $lines.Add('')
        $lines.Add('DEFENDER')
        foreach ($property in $Report.Inventory['Defender'].PSObject.Properties) { $lines.Add("  $($property.Name) = $($property.Value)") }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('UpdatePolicy') -and $null -ne $Report.Inventory['UpdatePolicy']) {
        $lines.Add('')
        $lines.Add('WINDOWS UPDATE POLICY')
        foreach ($property in $Report.Inventory['UpdatePolicy'].PSObject.Properties) { $lines.Add("  $($property.Name) = $($property.Value)") }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('Hotfixes')) {
        $hotfixInventory = @($Report.Inventory['Hotfixes'])
        $lines.Add('')
        $lines.Add("RECENT HOTFIXES ($($hotfixInventory.Count))")
        foreach ($hotfixEntry in $hotfixInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $hotfixEntry HotFixID '')) installed=$([string](Get-OptionalProperty $hotfixEntry InstalledOn ''))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('BackdoorCandidates')) {
        $backdoorInventory = @($Report.Inventory['BackdoorCandidates'])
        $lines.Add('')
        $lines.Add("BACKDOOR CANDIDATES ($($backdoorInventory.Count))")
        foreach ($backdoorEntry in $backdoorInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $backdoorEntry Name '')) PID=$([string](Get-OptionalProperty $backdoorEntry PID '')) listeners=$([string](Get-OptionalProperty $backdoorEntry Ports '')) signature=$([string](Get-OptionalProperty $backdoorEntry Signature '')) path=$([string](Get-OptionalProperty $backdoorEntry Path ''))")
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('SecurityPolicy')) {
        $securityPolicy = $Report.Inventory['SecurityPolicy']
        $lines.Add('')
        $lines.Add('SYSTEM ACCESS AND USER RIGHTS')
        $lines.Add('----------------------------')
        foreach ($section in 'System Access','Event Audit','Privilege Rights') {
            if (-not $securityPolicy.ContainsKey($section)) { continue }
            $lines.Add("  [$section]")
            foreach ($key in @($securityPolicy[$section].Keys | Sort-Object)) {
                $lines.Add("    $key = $($securityPolicy[$section][$key])")
            }
        }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('DomainPasswordPolicy') -and $null -ne $Report.Inventory['DomainPasswordPolicy']) {
        $lines.Add('')
        $lines.Add('DOMAIN PASSWORD POLICY')
        foreach ($property in $Report.Inventory['DomainPasswordPolicy'].PSObject.Properties) { $lines.Add("  $($property.Name) = $($property.Value)") }
    }
    if ($Report.Inventory -and $Report.Inventory.Contains('BitLocker')) {
        $bitLockerInventory = @($Report.Inventory['BitLocker'])
        $lines.Add('')
        $lines.Add("BITLOCKER ($($bitLockerInventory.Count))")
        foreach ($volumeEntry in $bitLockerInventory) {
            $lines.Add("  $([string](Get-OptionalProperty $volumeEntry MountPoint '')) status=$([string](Get-OptionalProperty $volumeEntry VolumeStatus '')) protection=$([string](Get-OptionalProperty $volumeEntry ProtectionStatus '')) method=$([string](Get-OptionalProperty $volumeEntry EncryptionMethod ''))")
        }
    }
    $lines.Add('')
    $lines.Add('Files in the private run folder: Report.txt, Changed-Passwords.txt, Ledger.txt, Quarantine.txt, Quarantine\')
    $lines.Add('Report, password, ledger, and quarantine records are plain text; Quarantine\ can contain the copied binary files themselves. Keep this folder private.')
    $lines.Add('')
    $lines.Add('Readback verifies registry and security-policy values only. Re-run the audit and check the image scorer after changes.')
    Set-Content -LiteralPath $Path -Value $lines -Encoding UTF8 -ErrorAction Stop
}
# ===========================================================================
# V5 additions - part A: installed software, static tool hunt, quarantine.
# These functions are appended to the V4 family. They use the same Add-Result,
# Add-Ledger, Read-YesNo, and private run folder contract.
# ===========================================================================

function Get-InstalledSoftwareList {
    # Two registry reads. No Win32_Product, no MSI enumeration: both are slow and
    # Win32_Product triggers a consistency check on every installed package.
    param([switch]$Refresh)
    if (-not $Refresh -and $script:Inventory.Contains('ApplicationsFull')) {
        return @($script:Inventory.ApplicationsFull)
    }
    $seen = @{}
    $list = [System.Collections.Generic.List[object]]::new()
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($key in $keys) {
        foreach ($item in @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)) {
            if ($null -eq $item) { continue }
            $display = [string](Get-OptionalProperty $item 'DisplayName' '')
            if ([string]::IsNullOrWhiteSpace($display)) { continue }
            $version = [string](Get-OptionalProperty $item 'DisplayVersion' '')
            $id = "$display|$version"
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $list.Add([pscustomobject]@{
                DisplayName          = $display
                DisplayVersion       = $version
                Publisher            = [string](Get-OptionalProperty $item 'Publisher' '')
                InstallLocation      = [string](Get-OptionalProperty $item 'InstallLocation' '')
                UninstallString      = [string](Get-OptionalProperty $item 'UninstallString' '')
                QuietUninstallString = [string](Get-OptionalProperty $item 'QuietUninstallString' '')
                RegistryKey          = [string](Get-OptionalProperty $item 'PSPath' '')
            })
        }
    }
    $script:Inventory.ApplicationsFull = @($list | Sort-Object DisplayName,DisplayVersion -Unique)
    return @($script:Inventory.ApplicationsFull)
}

function Get-RiskySoftwareCatalog {
    # A name catalog, not an image-specific list. Each pattern is matched against
    # DisplayName only, so a driver or service with a similar name is not caught.
    return @(
        @{ Category = 'Packet capture'; Pattern = '(?i)(wireshark|npcap|winpcap|dumpcap|tshark|windump|rawcap|pcap)' }
        @{ Category = 'Network scanner'; Pattern = '(?i)(^|[^a-z])(nmap|zenmap|masscan|zmap|angry\s*ip\s*scanner)([^a-z]|$)' }
        @{ Category = 'Netcat family'; Pattern = '(?i)(^|[^a-z])(netcat|ncat|nc64|cryptcat|socat|pnetcat)([^a-z]|$)' }
        @{ Category = 'Exploitation framework'; Pattern = '(?i)(metasploit|meterpreter|cobalt\s*strike|empire|psexec|paexec|beacon)' }
        @{ Category = 'Credential theft'; Pattern = '(?i)(mimikatz|lazagne|rubeus|sharphound|bloodhound|pwdump|fgdump|gsecdump|wce)' }
        @{ Category = 'Password attack'; Pattern = '(?i)(john\s*the\s*ripper|hashcat|hydra|aircrack|ophcrack|responder)' }
        @{ Category = 'Remote access'; Pattern = '(?i)(teamviewer|anydesk|tigervnc|tightvnc|ultravnc|realvnc|radmin|dameware|supremo|gotoassist|logmein|ngrok|rustdesk|ammyy)' }
        @{ Category = 'Peer to peer'; Pattern = '(?i)(bittorrent|utorrent|qbittorrent|frostwire|limewire|emule|deluge|vuze)' }
        @{ Category = 'Consumer bundleware'; Pattern = '(?i)(wildtangent|gamesapp|bonzi|webcake|mywebsearch|conduit)' }
        @{ Category = 'Cracking tool'; Pattern = '(?i)(cheat\s*engine|artmoney|keygen)' }
        @{ Category = 'Anonymity or tunnel'; Pattern = '(?i)(tor\s*browser|psiphon|hamachi|tunnelbear|hotspot\s*shield)' }
    )
}

function Test-SoftwareNameMatch {
    param([string]$DisplayName, [string[]]$Patterns)
    if ([string]::IsNullOrWhiteSpace($DisplayName) -or -not $Patterns) { return '' }
    foreach ($pattern in $Patterns) {
        if ([string]::IsNullOrWhiteSpace($pattern)) { continue }
        $regex = [regex]::Escape($pattern.Trim())
        if ($DisplayName -match $regex) { return $pattern }
    }
    return ''
}

function Test-SoftwareInstalled {
    param([string]$DisplayName)
    if ([string]::IsNullOrWhiteSpace($DisplayName)) { return $false }
    foreach ($app in @(Get-InstalledSoftwareList -Refresh)) {
        if ([string]$app.DisplayName -eq $DisplayName) { return $true }
    }
    return $false
}

function Split-InstallCommand {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $text = $CommandLine.Trim()
    if ($text.StartsWith('"')) {
        $end = $text.IndexOf('"',1)
        if ($end -gt 0) {
            return [pscustomobject]@{ File = $text.Substring(1,$end-1); Arguments = $text.Substring($end+1).Trim() }
        }
    }
    if ($text -match '^(?i)(.+?\.exe)(\s+.*)?$') {
        return [pscustomobject]@{ File = $Matches[1]; Arguments = ([string]$Matches[2]).Trim() }
    }
    $index = $text.IndexOf(' ')
    if ($index -lt 1) { return [pscustomobject]@{ File = $text; Arguments = '' } }
    return [pscustomobject]@{ File = $text.Substring(0,$index); Arguments = $text.Substring($index+1).Trim() }
}

function Invoke-SoftwareUninstall {
    param($Software)
    $command = [string]$Software.QuietUninstallString
    $silent = $true
    if ([string]::IsNullOrWhiteSpace($command)) {
        $command = [string]$Software.UninstallString
        $silent = $false
    }
    if ([string]::IsNullOrWhiteSpace($command)) {
        throw 'The product has no UninstallString in the registry; remove it from Settings > Apps manually.'
    }
    if ($command -match '(?i)msiexec' -and $command -notmatch '(?i)\s/(qn|quiet|passive)\b') {
        $command = $command.Trim() + ' /qn /norestart'
    }
    $parsed = Split-InstallCommand $command
    if ($null -eq $parsed -or -not $parsed.File) { throw "Could not parse the uninstall command: $command" }
    if (-not (Test-Path -LiteralPath $parsed.File -PathType Leaf)) {
        # MsiExec lives in System32 and Test-Path handles the bare name, so a miss
        # here means the uninstaller was already removed.
        $resolved = Get-Command -Name $parsed.File -CommandType Application -ErrorAction SilentlyContinue
        if ($null -eq $resolved) { throw "Uninstaller not found: $($parsed.File)" }
        $parsed.File = $resolved.Source
    }
    $startArguments = @{
        FilePath = $parsed.File
        Wait = $true
        PassThru = $true
        ErrorAction = 'Stop'
    }
    # Start-Process rejects an empty -ArgumentList. Many vendor uninstallers
    # (including WildTangent) register a quoted executable with no arguments.
    if (-not [string]::IsNullOrWhiteSpace($parsed.Arguments)) {
        $startArguments.ArgumentList = $parsed.Arguments
    }
    $process = Start-Process @startArguments
    return [pscustomobject]@{ ExitCode = $process.ExitCode; Command = $command; Silent = $silent }
}

function Invoke-InstalledSoftwareAudit {
    if ($SkipSoftwareAudit) {
        Add-Result Software 'Installed software evaluation' SKIPPED 'Skipped by -SkipSoftwareAudit.' ''
        return
    }
    $apps = @(Get-InstalledSoftwareList -Refresh)
    $script:Inventory.InstalledSoftwareCount = $apps.Count
    Add-Result Software 'Installed software inventory' PASS "$($apps.Count) product entries were read from the Uninstall registry keys (no MSI or WMI product enumeration)." ''

    # --- Required software: operator-supplied patterns only. -----------------
    $requiredPatterns = @($RequiredSoftware | Where-Object { $_ })
    if ($requiredPatterns.Count) {
        foreach ($pattern in $requiredPatterns) {
            $matches = @($apps | Where-Object { (Test-SoftwareNameMatch $_.DisplayName @($pattern)) })
            if (-not $matches.Count) {
                Add-Result Software "Required software/$pattern" REVIEW 'No installed product matches this required pattern.' 'Confirm the exact product name in Settings > Apps. A README-required product that is missing or was moved is a scored penalty; reinstall it at its default location.'
                continue
            }
            $detail = ($matches | ForEach-Object {
                $location = if ($_.InstallLocation) { $_.InstallLocation } else { 'no InstallLocation recorded' }
                "$($_.DisplayName) $($_.DisplayVersion) [$location]"
            }) -join '; '
            Add-Result Software "Required software/$pattern" PASS $detail ''
        }
    }

    # --- Risky software: built-in catalog plus -ProhibitedSoftware. ----------
    $prohibitedPatterns = @($ProhibitedSoftware | Where-Object { $_ })
    $risky = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($app in $apps) {
        if (Test-ProtectedComponent -Path ([string]$app.InstallLocation)) { continue }
        $matchedRequired = $false
        foreach ($pattern in $requiredPatterns) {
            if (Test-SoftwareNameMatch $app.DisplayName @($pattern)) { $matchedRequired = $true; break }
        }
        if ($matchedRequired) { continue }
        $category = ''
        foreach ($entry in Get-RiskySoftwareCatalog) {
            if ($app.DisplayName -match $entry.Pattern) { $category = $entry.Category; break }
        }
        $explicit = Test-SoftwareNameMatch $app.DisplayName $prohibitedPatterns
        if (-not $category -and $explicit) { $category = 'Listed by -ProhibitedSoftware' }
        if (-not $category) { continue }
        $key = "$($app.DisplayName)|$($app.DisplayVersion)"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $risky.Add([pscustomobject]@{ App = $app; Category = $category; Explicit = [bool]$explicit })
    }

    if (-not $risky.Count) {
        Add-Result Software 'Risky software' PASS 'No installed product matched the packet-capture, scanner, netcat, exploitation, credential-theft, password-attack, remote-access, peer-to-peer, bundleware, cracking, or tunnel catalog, and no -ProhibitedSoftware pattern matched.' ''
        return
    }

    foreach ($entry in $risky) {
        $app = $entry.App
        $location = if ($app.InstallLocation) { $app.InstallLocation } else { 'no InstallLocation recorded' }
        $evidence = "$($entry.Category): $($app.DisplayName) $($app.DisplayVersion) publisher=$($app.Publisher) location=$location"
        if (Test-ProtectedComponent -Path ([string]$app.InstallLocation)) {
            Add-Result Software "Software/$($app.DisplayName)" SKIPPED "$evidence — install path is a protected scoring component." 'Never remove a product that lives under C:\CyberPatriot or C:\AFA.'
            continue
        }
        # One vendor uninstaller often removes sibling entries. Do not prompt for
        # a product that is already gone and do not call a missing uninstaller.
        if (-not (Test-SoftwareInstalled -DisplayName $app.DisplayName)) {
            Add-Result Software "Software/$($app.DisplayName)" PASS "$evidence — already removed by an earlier uninstall in this run." ''
            continue
        }
        if ([string]::IsNullOrWhiteSpace($app.UninstallString)) {
            Add-Result Software "Software/$($app.DisplayName)" REVIEW "$evidence; no UninstallString is registered." 'Remove the product from Settings > Apps, or delete its folder only after confirming the README. Capture the path, version, and publisher first.'
            continue
        }
        if (-not $Apply) {
            Add-Result Software "Software/$($app.DisplayName)" REVIEW "$evidence; uninstall command present." 'Run with -Apply interactively and answer Y to uninstall this product. The packet-capture stack (Wireshark/Npcap) is a separate decision for the driver.'
            continue
        }
        if ($WhatIfPreference) {
            Add-Result Software "Software/$($app.DisplayName)" SKIPPED "$evidence — change suppressed by -WhatIf." ''
            continue
        }
        if ($NonInteractive) {
            Add-Result Software "Software/$($app.DisplayName)" REVIEW "$evidence; NonInteractive mode will not uninstall." 'Run interactively, or remove the product from Settings > Apps and re-run the audit.'
            continue
        }
        $message = "Uninstall $($app.DisplayName) $($app.DisplayVersion) [$($entry.Category)]?"
        if ($app.QuietUninstallString) { $message = "$message A silent uninstaller is registered." } else { $message = "$message The vendor uninstaller may open a window; finish it there." }
        $answer = Read-YesNo $message
        if ($answer -eq 'N') {
            Add-Result Software "Software/$($app.DisplayName)" SKIPPED "$evidence — left installed by operator decision." 'Confirm the README; a prohibited product left installed is usually a scored finding.'
            Add-Ledger 'SOFTWARE' "Product/$($app.DisplayName)" 'Operator answered N; product left installed.'
            continue
        }
        if ($answer -ne 'Y') {
            Add-Result Software "Software/$($app.DisplayName)" REVIEW "$evidence — no valid Y/N answer; product left installed." 'Re-run and answer Y or N.'
            continue
        }
        if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess($app.DisplayName,'Uninstall the product and verify it is gone')) {
            Add-Result Software "Software/$($app.DisplayName)" SKIPPED "$evidence — change not approved by ShouldProcess." ''
            continue
        }
        try {
            $result = Invoke-SoftwareUninstall -Software $app
            # Vendor uninstallers may spawn a child process and return immediately.
            # Poll the Uninstall registry for up to 45 seconds instead of deciding
            # after a fixed two-second sleep.
            $stillRegistered = $true
            $deadline = (Get-Date).AddSeconds(45)
            do {
                Start-Sleep -Seconds 2
                $stillRegistered = Test-SoftwareInstalled -DisplayName $app.DisplayName
            } while ($stillRegistered -and (Get-Date) -lt $deadline)
            if ($stillRegistered) {
                if ($result.ExitCode -ne 0) {
                    Add-Result Software "Software/$($app.DisplayName)" FAILED "$evidence; uninstaller exit code $($result.ExitCode) and the product is still registered." 'Finish the vendor uninstaller manually, then re-run the audit. A packet-capture driver may need its own removal decision.'
                    Add-Ledger 'SOFTWARE-FAILED' "Product/$($app.DisplayName)" "ExitCode=$($result.ExitCode); still registered."
                } else {
                    Add-Result Software "Software/$($app.DisplayName)" REVIEW "$evidence; uninstaller returned success but the product is still registered after 45 seconds." 'The vendor uninstaller may be waiting for a window or a reboot. Finish it manually, then re-run the audit; do not reboot mid-round.'
                    Add-Ledger 'SOFTWARE-REVIEW' "Product/$($app.DisplayName)" "ExitCode=0; still registered after wait."
                }
                continue
            }
            Add-Result Software "Software/$($app.DisplayName)" CHANGED "$evidence; uninstalled with exit code $($result.ExitCode) and the product is no longer registered." ''
            Add-Ledger 'SOFTWARE' "Product/$($app.DisplayName)" "Uninstalled $($app.DisplayVersion); exit code $($result.ExitCode)."
            Write-Host "UNINSTALLED $($app.DisplayName)" -ForegroundColor Yellow
        } catch {
            Add-Result Software "Software/$($app.DisplayName)" FAILED $_.Exception.Message 'Finish the vendor uninstaller manually. If the uninstaller needs a reboot, record the finding and reboot deliberately, never mid-round.'
        }
    }
}

# ---------------------------------------------------------------------------
# Static tool hunt. Bounded by directory list, depth, file count, and a wall
# clock so it cannot turn into a whole-disk walk.
# ---------------------------------------------------------------------------
function Get-ToolHuntRoots {
    $roots = [System.Collections.Generic.List[string]]::new()
    $drive = $env:SystemDrive
    foreach ($name in 'Tools','tools','Temp','hacking','Hacking','Share','Shares','transfer') {
        $path = Join-DrivePath $drive $name
        if (Test-Path -LiteralPath $path) { $roots.Add($path) }
    }
    $roots.Add((Join-DrivePath $env:SystemRoot 'Temp'))
    $roots.Add($env:ProgramData)
    $usersRoot = Join-DrivePath $drive 'Users'
    if (Test-Path -LiteralPath $usersRoot) {
        foreach ($profile in @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($profile.Name -in @('Public','Default','Default User','All Users')) { continue }
            foreach ($sub in 'Desktop','Downloads','Documents','AppData\Local\Temp','AppData\Roaming') {
                $path = Join-Path $profile.FullName $sub
                if (Test-Path -LiteralPath $path) { $roots.Add($path) }
            }
        }
    }
    return @($roots | Where-Object { $_ -and -not (Test-ProtectedPath $_) } | Sort-Object -Unique)
}

function Get-ToolHuntNameTable {
    return @{
        'nc.exe' = 'netcat'; 'ncat.exe' = 'ncat'; 'netcat.exe' = 'netcat'; 'nc64.exe' = 'netcat';
        'cryptcat.exe' = 'cryptcat'; 'socat.exe' = 'socat'; 'pnetcat.exe' = 'netcat';
        'psexec.exe' = 'PsExec'; 'psexesvc.exe' = 'PsExec service'; 'paexec.exe' = 'PAExec';
        'mimikatz.exe' = 'Mimikatz'; 'procdump.exe' = 'ProcDump'; 'pwdump.exe' = 'pwdump';
        'fgdump.exe' = 'fgdump'; 'wce.exe' = 'WCE'; 'gsecdump.exe' = 'gsecdump';
        'lazagne.exe' = 'LaZagne'; 'rubeus.exe' = 'Rubeus'; 'sharphound.exe' = 'SharpHound';
        'hashcat.exe' = 'Hashcat'; 'john.exe' = 'John the Ripper'; 'hydra.exe' = 'Hydra';
        'nmap.exe' = 'Nmap'; 'zenmap.exe' = 'Zenmap'; 'masscan.exe' = 'Masscan';
        'windump.exe' = 'WinDump'; 'tshark.exe' = 'tshark'; 'dumpcap.exe' = 'dumpcap'; 'rawcap.exe' = 'RawCap';
        'responder.exe' = 'Responder'; 'cobaltstrike.exe' = 'Cobalt Strike';
        'ngrok.exe' = 'ngrok'; 'chisel.exe' = 'Chisel'; 'plink.exe' = 'PuTTY link';
        'vncviewer.exe' = 'VNC viewer'; 'teamviewer.exe' = 'TeamViewer'
    }
}

function Get-ToolHuntScriptExtensions {
    return @('.ps1','.bat','.cmd','.vbs','.js','.hta','.wsf','.jse','.vbe')
}

function Invoke-QuarantineFile {
    # Copy, verify the hash, delete the original, and record both. Used by the
    # static hunt; the backdoor path keeps its own inline copy for compatibility.
    param([string]$Path,[string]$Reason,[string]$EvidencePath='')
    if ([string]::IsNullOrWhiteSpace($script:RunDirectory)) { throw 'The private run folder is unavailable; refusing to delete without a quarantine copy.' }
    if (Test-ProtectedPath $Path) { throw 'Refusing to quarantine a protected scoring component.' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'The file no longer exists.' }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    $stamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'
    $leaf = [IO.Path]::GetFileName($Path)
    $target = Join-Path (Join-Path $script:RunDirectory 'Quarantine') ("$stamp-$leaf.quarantine")
    Copy-Item -LiteralPath $Path -Destination $target -Force -ErrorAction Stop
    $copied = (Get-FileHash -LiteralPath $target -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($copied -ne $hash) { throw 'Quarantine copy hash does not match the original.' }
    Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $Path) { throw 'The original file still exists after removal.' }
    $record = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | QUARANTINED | $leaf | $Path | $hash | $Reason; copy=$([IO.Path]::GetFileName($target))"
    Write-PrivateLine 'Quarantine.txt' $record
    Add-Ledger 'QUARANTINE' "File/$Path" "SHA256=$hash; reason=$Reason; copy=$([IO.Path]::GetFileName($target))"
    return $target
}

function Invoke-StaticToolHunt {
    if ($script:SkipToolHuntEffective) {
        Add-Result 'Tool hunt' 'Static tool hunt' SKIPPED 'Skipped by -SkipToolHunt.' ''
        return
    }
    $names = Get-ToolHuntNameTable
    $scriptExtensions = Get-ToolHuntScriptExtensions
    $coreNames = @('smss.exe','csrss.exe','wininit.exe','winlogon.exe','services.exe','lsass.exe','svchost.exe','spoolsv.exe','taskhostw.exe','dwm.exe','conhost.exe','explorer.exe','cmd.exe','powershell.exe','pwsh.exe','regsvr32.exe','rundll32.exe','mshta.exe','wscript.exe','cscript.exe','certutil.exe','bitsadmin.exe','schtasks.exe','sc.exe','net.exe','net1.exe','wmic.exe','at.exe','attrib.exe','icacls.exe')
    $systemPrefix = ([string]$env:SystemRoot).TrimEnd('\') + '\'
    $doubleExtension = '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip|rar|7z|mp3|mp4|avi|csv)\.(exe|scr|com|bat|cmd|ps1|vbs|js|hta|wsf|jse|vbe)$'
    $hits = [System.Collections.Generic.List[object]]::new()
    $scanned = 0
    $stoppedEarly = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $fileCap = 30000
    $secondCap = 20

    :rootLoop foreach ($root in Get-ToolHuntRoots) {
        if ($stoppedEarly) { break }
        foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue)) {
            $scanned++
            if ($scanned -ge $fileCap -or $watch.Elapsed.TotalSeconds -ge $secondCap) { $stoppedEarly = $true; break }
            $full = [string]$file.FullName
            if (Test-ProtectedPath $full) { continue }
            $leaf = $file.Name
            $lower = $leaf.ToLowerInvariant()
            $reason = ''
            if ($names.ContainsKey($lower)) { $reason = "hacking tool: $($names[$lower])" }
            elseif ($coreNames -contains $lower -and -not $full.StartsWith($systemPrefix,[StringComparison]::OrdinalIgnoreCase)) { $reason = 'Windows binary name outside the Windows directory' }
            elseif ($leaf -match $doubleExtension) { $reason = 'disguised double extension' }
            elseif (($scriptExtensions -contains $file.Extension.ToLowerInvariant()) -and $root -notmatch '(?i)\\Program Files') { $reason = 'script in a drop folder' }
            if (-not $reason) { continue }
            $signature = Get-FileSignatureStatus $full
            # Microsoft ships signed maintenance scripts under ProgramData\Microsoft
            # (App-V and UE-V setup). A valid Microsoft signature there is not a
            # drop-folder tool; do not turn it into a Y/N quarantine prompt.
            if ($reason -eq 'script in a drop folder' -and $signature -eq 'Valid Microsoft signature' -and $full -match '(?i)^C:\\ProgramData\\Microsoft\\') { continue }
            $hash = ''
            try { $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $hash = 'unavailable' }
            $hits.Add([pscustomobject]@{
                Path = $full; Reason = $reason; Size = $file.Length; LastWrite = $file.LastWriteTime
                Signature = $signature; Hash = $hash
            })
            if ($hits.Count -ge 100) { $stoppedEarly = $true; break }
        }
    }
    $watch.Stop()
    $scope = "Scanned $scanned file(s) in $(@(Get-ToolHuntRoots).Count) drop folder(s) in $([Math]::Round($watch.Elapsed.TotalSeconds,1))s (depth 3, cap $fileCap files / $secondCap s)."
    if ($stoppedEarly) { $scope += ' The scan stopped at a cap; the remaining folders were not walked.' }

    if (-not $hits.Count) {
        Add-Result 'Tool hunt' 'Static tool hunt' PASS "$scope No hacking-tool name, Windows-name mimic, disguised double extension, or drop-folder script was found." ''
        return
    }

    $script:Inventory.ToolHuntHits = @($hits)
    foreach ($hit in $hits) {
        $label = "$($hit.Path) | $($hit.Reason) | $($hit.Size) bytes | last write $($hit.LastWrite) | $($hit.Signature) | SHA256=$($hit.Hash)"
        if ($hit.Signature -eq 'Valid Microsoft signature') {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" REVIEW "$label — valid Microsoft signature, so this is probably a support tool rather than malware." 'A Microsoft-signed tool in a drop folder is unusual but not proof of compromise. Confirm the scenario; do not delete a required support tool.'
            continue
        }
        if (-not $Apply) {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" REVIEW $label 'AuditOnly does not quarantine. Run with -Apply interactively and answer Y to copy the file to the private quarantine folder and delete the original.'
            continue
        }
        if ($WhatIfPreference -or $NonInteractive) {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" SKIPPED "$label — no interactive approval available." 'Re-run interactively and answer Y, or remove the file manually after recording its hash.'
            continue
        }
        $answer = Read-YesNo "Quarantine $($hit.Path) [$($hit.Reason)]?"
        if ($answer -eq 'N') {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" SKIPPED "$label — left in place by operator decision." 'Record why it belongs on the image.'
            Add-Ledger 'TOOLHUNT' "File/$($hit.Path)" 'Operator answered N; file left in place.'
            continue
        }
        if ($answer -ne 'Y') {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" REVIEW "$label — no valid Y/N answer; file left in place." 'Re-run and answer Y or N.'
            continue
        }
        if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess($hit.Path,'Copy to the private quarantine folder, verify the hash, and delete the original')) {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" SKIPPED "$label — change not approved by ShouldProcess." ''
            continue
        }
        try {
            $target = Invoke-QuarantineFile -Path $hit.Path -Reason $hit.Reason
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" CHANGED "$label — copied to $target, hash verified, original deleted." ''
            Write-Host "QUARANTINED $($hit.Path) -> $target" -ForegroundColor Yellow
        } catch {
            Add-Result 'Tool hunt' "Hit/$([IO.Path]::GetFileName($hit.Path))" FAILED $_.Exception.Message 'Stop the process that owns the file, or fix the ACL/ownership, then re-run. The original is never deleted without a verified copy.'
        }
    }
}

# ===========================================================================
# V5 additions - part B: listening-port attribution, inbound firewall review,
# profile hygiene, Defender depth, optional features, default browser, groups.
# ===========================================================================

function Get-PortCatalogEntry {
    param([int]$Port)
    switch ($Port) {
        7   { return [pscustomobject]@{ Name='Echo'; Risk='Risky'; Reason='Legacy Simple TCP/IP echo service; remove the SimpleTCP feature.' } }
        9   { return [pscustomobject]@{ Name='Discard'; Risk='Risky'; Reason='Legacy Simple TCP/IP discard service; remove the SimpleTCP feature.' } }
        13  { return [pscustomobject]@{ Name='Daytime'; Risk='Risky'; Reason='Legacy Simple TCP/IP daytime service; remove the SimpleTCP feature.' } }
        17  { return [pscustomobject]@{ Name='Quote of the day'; Risk='Risky'; Reason='Legacy Simple TCP/IP qotd service; remove the SimpleTCP feature.' } }
        19  { return [pscustomobject]@{ Name='Chargen'; Risk='Risky'; Reason='Legacy Simple TCP/IP chargen service; remove the SimpleTCP feature.' } }
        21  { return [pscustomobject]@{ Name='FTP control'; Risk='Risky'; Reason='Cleartext file transfer; almost never required on a competition image.' } }
        22  { return [pscustomobject]@{ Name='SSH'; Risk='Risky'; Reason='Remote shell. Required only when the README says SSH is a required service.' } }
        23  { return [pscustomobject]@{ Name='Telnet'; Risk='Risky'; Reason='Cleartext remote shell; should not be enabled.' } }
        25  { return [pscustomobject]@{ Name='SMTP'; Risk='Review'; Reason='Mail relay; confirm the role before keeping it.' } }
        53  { return [pscustomobject]@{ Name='DNS'; Risk='Expected'; Reason='DNS server or client resolver.' } }
        80  { return [pscustomobject]@{ Name='HTTP'; Risk='Review'; Reason='Web server. Confirm IIS or another required web role.' } }
        88  { return [pscustomobject]@{ Name='Kerberos'; Risk='Expected'; Reason='Domain controller service.' } }
        110 { return [pscustomobject]@{ Name='POP3'; Risk='Risky'; Reason='Cleartext mail retrieval.' } }
        123 { return [pscustomobject]@{ Name='NTP'; Risk='Expected'; Reason='Windows Time service; time sync is normally required.' } }
        135 { return [pscustomobject]@{ Name='RPC endpoint mapper'; Risk='Expected'; Reason='Core Windows RPC.' } }
        137 { return [pscustomobject]@{ Name='NetBIOS name'; Risk='Risky'; Reason='Legacy NetBIOS name service.' } }
        138 { return [pscustomobject]@{ Name='NetBIOS datagram'; Risk='Risky'; Reason='Legacy NetBIOS datagram service.' } }
        139 { return [pscustomobject]@{ Name='NetBIOS session'; Risk='Risky'; Reason='Legacy NetBIOS session service.' } }
        143 { return [pscustomobject]@{ Name='IMAP'; Risk='Risky'; Reason='Cleartext mail retrieval.' } }
        389 { return [pscustomobject]@{ Name='LDAP'; Risk='Expected'; Reason='Directory service.' } }
        443 { return [pscustomobject]@{ Name='HTTPS'; Risk='Review'; Reason='Web server. Confirm IIS or another required web role.' } }
        445 { return [pscustomobject]@{ Name='SMB'; Risk='Risky'; Reason='File sharing. Required only when the README requires shares; never expose it on a Public profile.' } }
        500 { return [pscustomobject]@{ Name='IKE'; Risk='Expected'; Reason='IPsec key exchange; normally required when IPsec or a VPN is configured.' } }
        636 { return [pscustomobject]@{ Name='LDAPS'; Risk='Expected'; Reason='Directory service over TLS.' } }
        1900 { return [pscustomobject]@{ Name='SSDP'; Risk='Risky'; Reason='UPnP discovery; not needed on a competition image.' } }
        1433 { return [pscustomobject]@{ Name='SQL Server'; Risk='Review'; Reason='Database listener. Confirm the README requires SQL.' } }
        3268 { return [pscustomobject]@{ Name='Global Catalog'; Risk='Expected'; Reason='Domain controller service.' } }
        3306 { return [pscustomobject]@{ Name='MySQL'; Risk='Risky'; Reason='Database listener that is not a Windows role.' } }
        3389 { return [pscustomobject]@{ Name='RDP'; Risk='Review'; Reason='Remote Desktop. Keep only when the README requires RDP.' } }
        4500 { return [pscustomobject]@{ Name='IPsec NAT-T'; Risk='Expected'; Reason='IPsec NAT traversal; normally required when IPsec or a VPN is configured.' } }
        5040 { return [pscustomobject]@{ Name='Connected Devices Platform'; Risk='Expected'; Reason='Windows CDPSvc listener on a loopback address.' } }
        5050 { return [pscustomobject]@{ Name='Connected Devices Platform'; Risk='Expected'; Reason='Windows CDPSvc device-discovery listener.' } }
        5353 { return [pscustomobject]@{ Name='mDNS'; Risk='Risky'; Reason='Multicast discovery; not needed for scoring.' } }
        5355 { return [pscustomobject]@{ Name='LLMNR'; Risk='Risky'; Reason='Link-local multicast name resolution; a classic spoofing target.' } }
        5900 { return [pscustomobject]@{ Name='VNC'; Risk='Risky'; Reason='Third-party remote control.' } }
        5938 { return [pscustomobject]@{ Name='TeamViewer'; Risk='Risky'; Reason='Third-party remote control.' } }
        5985 { return [pscustomobject]@{ Name='WinRM HTTP'; Risk='Review'; Reason='Remote management. Keep only when the README requires WinRM.' } }
        5986 { return [pscustomobject]@{ Name='WinRM HTTPS'; Risk='Review'; Reason='Remote management over TLS.' } }
        7680 { return [pscustomobject]@{ Name='Delivery Optimization'; Risk='Risky'; Reason='Peer-to-peer update delivery; not needed on a competition image.' } }
        8000 { return [pscustomobject]@{ Name='HTTP alternate'; Risk='Review'; Reason='Alternate web listener; identify the owner.' } }
        8080 { return [pscustomobject]@{ Name='HTTP proxy'; Risk='Review'; Reason='Alternate web or proxy listener; identify the owner.' } }
        8443 { return [pscustomobject]@{ Name='HTTPS alternate'; Risk='Review'; Reason='Alternate web listener; identify the owner.' } }
    }
    if ($Port -ge 49664 -and $Port -le 49700) {
        return [pscustomobject]@{ Name='RPC dynamic'; Risk='Expected'; Reason='Windows RPC dynamic endpoint.' }
    }
    return $null
}

function Test-RequiredLogicalPort {
    # A port that a README-required role depends on is never blocked or flagged.
    param([int]$Port)
    $state = Get-Variable -Name RequiredLogical -Scope Script -ErrorAction SilentlyContinue
    if ($null -eq $state -or $null -eq $state.Value) { return $false }
    $map = $state.Value
    if (Test-CYPatPortProtected $Port) { return $true }
    if (($Port -eq 5985 -or $Port -eq 5986) -and $map.ContainsKey('WinRM')) { return $true }
    if ($Port -eq 21 -and $map.ContainsKey('FTP')) { return $true }
    if ($Port -eq 53 -and $map.ContainsKey('DNS')) { return $true }
    if (($Port -eq 80 -or $Port -eq 443) -and $map.ContainsKey('IIS')) { return $true }
    if ($Port -eq 25 -and $map.ContainsKey('SMTP')) { return $true }
    return $false
}

function Get-ListenerOwner {
    param([int]$ProcessId)
    $result = [pscustomobject]@{ Process=''; Path=''; Service=''; Signature=''; Trusted=$false }
    if ($ProcessId -le 4) {
        $result.Process = 'System'
        $result.Path = ''
        $result.Signature = 'Kernel'
        $result.Trusted = $true
        return $result
    }
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
    if ($null -ne $process) {
        $result.Process = [string]$process.Name
        $result.Path = [string]$process.ExecutablePath
    }
    $service = Get-CimInstance Win32_Service -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $service) { $result.Service = [string]$service.Name }
    if ($result.Path) {
        $trust = Get-FileTrust $result.Path
        $result.Signature = [string]$trust.Status
        $result.Trusted = [bool]$trust.Valid
    } else {
        $result.Signature = 'path unavailable'
    }
    return $result
}

function Get-PortOwnerKey {
    # Every port that belongs to the same owner is answered together.
    # Do not name this parameter $PID: PowerShell reserves $PID as read-only and
    # binding -PID throws, which previously skipped the whole port question.
    param([string]$Service,[string]$Process,[string]$Path,[int]$ProcessId)
    if ($ProcessId -eq 4) { return 'system/kernel' }
    if ($Service) { return "service/$Service" }
    if ($Process) { return "process/$Process" }
    if ($Path) { return "path/$Path" }
    return 'unknown'
}
function Add-PortBlockRule {
    param([ValidateSet('TCP','UDP')][string]$Protocol,[ValidateRange(1,65535)][int]$Port)
    if ((Test-RequiredLogicalPort $Port) -or $AllowedPorts -contains $Port) { throw 'Port is protected.' }
    $id = "CYPatV5-Guard-$Protocol-$Port"
    $existing=@(Get-NetFirewallRule -Name $id -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    if ($existing.Count) { throw 'A same-name local rule exists. Inspect it manually; no rule was re-enabled or replaced.' }
    New-NetFirewallRule -Name $id -DisplayName "CYPat V5 guarded block $Protocol/$Port" -PolicyStore PersistentStore -Group 'CYPat V5 risky ports' -Direction Inbound -Action Block -Protocol $Protocol -LocalPort $Port -Profile Any -Enabled True -ErrorAction Stop | Out-Null
    $after=@(Get-NetFirewallRule -Name $id -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    if ($after.Count -ne 1 -or $after[0].Enabled -ne 'True' -or $after[0].Action -ne 'Block') {
        throw 'Local block was written but not verified in ActiveStore. Review the rule and effective policy.'
    }
    return $id
}
function Disable-InboundAllowRule {
    param($Rule)
    $ruleName = [string](Get-OptionalProperty $Rule 'Name' '')
    if (-not $ruleName) { throw 'The rule has no Name property; disable it in wf.msc.' }
    Set-NetFirewallRule -Name $ruleName -Enabled False -ErrorAction Stop | Out-Null
    $after = Get-NetFirewallRule -Name $ruleName -ErrorAction Stop
    if ([string](Get-OptionalProperty $after 'Enabled' '') -ne 'False') { throw "Rule $ruleName still reports Enabled=$(Get-OptionalProperty $after 'Enabled' '?')." }
    return $ruleName
}
function Invoke-PortDecisionApply {
    if (-not $Apply -or $WhatIfPreference -or $NonInteractive) { return }
    if (Test-RemoteSession) {
        Add-Result 'Port decisions' 'Port review' REVIEW 'Generic inbound firewall changes require the local console.' ''
        return
    }
    # One Y/N per owner, after every audit has finished. Earlier passes only collect.
    if (-not $script:PendingPortDecisions.Count) { return }
    $ownerCount = @($script:PendingPortDecisions | ForEach-Object { $_.OwnerKey } | Sort-Object -Unique).Count
    Write-Host "Port review found $($script:PendingPortDecisions.Count) risky/unknown port finding(s) across $ownerCount owner(s)." -ForegroundColor Cyan
    Write-Host 'Other fixes in this run may already have stopped some of these listeners; stale entries are skipped automatically.' -ForegroundColor Gray
    $review = Read-YesNo "Configure inbound port blocking now? Y reviews each owner; N leaves every port unchanged"
    # Keep the exact owner/port list in the private report even when the operator
    # declines, so the skipped findings are reviewable later.
    $reviewSummary = @($script:PendingPortDecisions | Group-Object OwnerKey | Sort-Object Name | ForEach-Object {
        $ports = @($_.Group | ForEach-Object { "$($_.Protocol)/$($_.Port)" } | Sort-Object -Unique)
        "$($_.Name): $($ports -join ', ')"
    }) -join '; '
    if ($review -eq 'N') {
        Add-Result 'Port decisions' 'Port review' SKIPPED "$($script:PendingPortDecisions.Count) finding(s) across $ownerCount owner(s) were left unchanged by operator decision. $reviewSummary" 'No port rule was added or disabled. Record why these ports are required, or rerun and answer Y.'
        Add-Ledger 'PORT' 'Port review' "Operator answered N; no port rules changed. $reviewSummary"
        return
    }
    if ($review -ne 'Y') {
        Add-Result 'Port decisions' 'Port review' REVIEW "$($script:PendingPortDecisions.Count) finding(s) across $ownerCount owner(s); no valid Y/N answer, so no port rule was changed. $reviewSummary" 'Rerun and answer Y to review the owners, or N to skip port changes.'
        return
    }
    $groups = @{}
    foreach ($item in $script:PendingPortDecisions) {
        if (-not $groups.ContainsKey($item.OwnerKey)) { $groups[$item.OwnerKey] = [System.Collections.Generic.List[object]]::new() }
        $groups[$item.OwnerKey].Add($item)
    }
    foreach ($owner in ($groups.Keys | Sort-Object)) {
        $items = @($groups[$owner])
        $blocks = @($items | Where-Object Kind -eq 'Block')
        $disables = @($items | Where-Object Kind -eq 'Disable')
        # A service disabled earlier in the run (for example simptcp after the
        # SimpleTCP feature was removed) no longer has a listener. Do not ask to
        # block a port that is already closed.
        $liveBlocks = [System.Collections.Generic.List[object]]::new()
        foreach ($block in $blocks) {
            $stillListening = $true
            try {
                if ($block.Protocol -eq 'TCP') {
                    $stillListening = @(Get-NetTCPConnection -State Listen -LocalPort ([int]$block.Port) -ErrorAction SilentlyContinue).Count -gt 0
                } else {
                    $stillListening = @(Get-NetUDPEndpoint -LocalPort ([int]$block.Port) -ErrorAction SilentlyContinue).Count -gt 0
                }
            } catch { $stillListening = $true }
            if ($stillListening) {
                $liveBlocks.Add($block)
            } else {
                Add-Result 'Port decisions' "$owner/$($block.Protocol)-$($block.Port)" PASS "No listener remains on $($block.Protocol)/$($block.Port); no Block rule was needed." ''
            }
        }
        $blocks = @($liveBlocks)
        $items = @($blocks + $disables)
        if (-not $items.Count) { continue }
        $ports = @($items | ForEach-Object { "$($_.Protocol)/$($_.Port)" } | Sort-Object -Unique)
        $question = "Owner $owner uses $($ports.Count) risky/unknown port(s): $($ports -join ', '). "
        if ($blocks.Count) { $question += "Add $($blocks.Count) inbound Block rule(s). " }
        if ($disables.Count) { $question += "Disable $($disables.Count) inbound allow rule(s). " }
        $question += 'Apply all? Y applies, N leaves everything'
        Write-Host "Port owner $owner -> $($ports -join ', ')" -ForegroundColor Cyan
        $answer = Read-YesNo $question
        $detail = "owner=$owner; ports=$($ports -join ', ')"
        if ($answer -eq 'N') {
            Add-Result 'Port decisions' $owner SKIPPED "$detail - left unchanged by operator decision." 'Record why these ports are required.'
            Add-Ledger 'PORT' $owner 'Operator answered N for the whole group; no rule changed.'
            continue
        }
        if ($answer -ne 'Y') {
            Add-Result 'Port decisions' $owner REVIEW "$detail - no valid Y/N answer; nothing changed." 'Re-run and answer Y or N.'
            continue
        }
        $changed=@(); $failed=@()
        foreach ($item in $items) {
            try {
                if ((Test-RequiredLogicalPort ([int]$item.Port)) -or $AllowedPorts -contains [int]$item.Port) {
                    Add-Result 'Port decisions' "$($item.Protocol)/$($item.Port)" REVIEW 'Protected by a service decision or AllowedPorts; no rule changed.' ''
                    continue
                }
                if ($item.Kind -eq 'Block') {
                    if ($script:CallerCmdlet.ShouldProcess("$($item.Protocol)/$($item.Port)",'Add exact inbound block')) {
                        $changed += "Block $($item.Protocol)/$($item.Port) -> $(Add-PortBlockRule $item.Protocol $item.Port)"
                    }
                } else {
                    foreach ($rule in $item.Rules) {
                        $name=[string]$rule.Name
                        if ($name -notmatch '^[A-Za-z0-9_.{}-]+$') {
                            Add-Result 'Port decisions' $name REVIEW 'Rule name is ambiguous; left unchanged.' ''
                            continue
                        }
                        $live=@(Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction Stop)
                        if ($live.Count -ne 1 -or $live[0].Direction -ne 'Inbound' -or $live[0].Action -ne 'Allow') {
                            Add-Result 'Port decisions' $name REVIEW 'Local rule is ambiguous or changed; left unchanged.' ''
                            continue
                        }
                        if ($live[0].Enabled -ne 'True') { continue }
                        $ranges=@(Get-CYPatProtectedRanges)
                        $ranges+=@(foreach ($p in @(21,25,53,80,443,445,3389,5985,5986)) {
                            if (Test-RequiredLogicalPort $p) { [pscustomobject]@{Lo=$p;Hi=$p} }
                        })
                        $svc=[string](Get-OptionalProperty ($live[0] | Get-NetFirewallServiceFilter -ErrorAction Stop) 'Service' '')
                        $app=[string](Get-OptionalProperty ($live[0] | Get-NetFirewallApplicationFilter -ErrorAction Stop) 'Program' '')
                        if ((Test-CYPatRuleOverlap $live[0] $ranges) -or
                            $svc -in @('sshd','W32Time','vmictimesync','SQLBrowser','SQLSERVERAGENT') -or
                            (Test-PracticeSqlEngine $svc) -or
                            $app -match '(?i)\\(sshd|sqlservr|sqlbrowser|sqlagent)\.exe$' -or
                            ($svc -and (Test-ServiceProtected $svc)) -or
                            (Test-ScoringComponentText "$name $($live[0].DisplayName) $svc") -or
                            ($app -and (Test-ProtectedComponent -Path $app))) {
                            Add-Result 'Port decisions' $name REVIEW 'Whole rule may cover protected traffic; left unchanged.' ''
                            continue
                        }
                        if ($script:CallerCmdlet.ShouldProcess($name,'Disable existing local inbound allow rule')) {
                            $changed += "Disabled $(Disable-InboundAllowRule $live[0]) for $($item.Protocol)/$($item.Port)"
                        }
                    }
                }
            } catch { $failed += "$($item.Protocol)/$($item.Port): $($_.Exception.Message)" }
        }
        if ($failed.Count) {
            Add-Result 'Port decisions' $owner FAILED "$detail. Changed: $($changed -join '; '). Failed: $($failed -join '; ')" 'Fix the failed rule manually in wf.msc; the other changes in this group were already applied.'
            Add-Ledger 'PORT' $owner "Partial group result; changed=$($changed -join '; '); failed=$($failed -join '; ')"
        } elseif (-not $changed.Count) {
            Add-Result 'Port decisions' $owner SKIPPED "$detail. No firewall changes were made." ''
        } else {
            Add-Result 'Port decisions' $owner CHANGED "$detail. $($changed -join '; ')" ''
            Add-Ledger 'PORT' $owner ($changed -join '; ')
        }
    }
}
function Invoke-PortAttribution {
    $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)
    if (-not $tcp.Count -and -not $udp.Count) {
        Add-Result Ports 'Listening-port attribution' SKIPPED 'No TCP listener or UDP endpoint could be read.' 'Run in elevated Windows PowerShell and check the TCP/IP stack.'
        return
    }
    $owners = @{}
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($connection in $tcp) {
        $pidValue = [int]$connection.OwningProcess
        if (-not $owners.ContainsKey($pidValue)) { $owners[$pidValue] = Get-ListenerOwner -ProcessId $pidValue }
        $owner = $owners[$pidValue]
        $port = [int]$connection.LocalPort
        $catalog = Get-PortCatalogEntry $port
        $allowed = ($AllowedPorts -contains $port)
        $risk = 'Unknown'
        $reason = 'Port is not in the catalog.'
        if ($catalog) { $risk = $catalog.Risk; $reason = $catalog.Reason }
        elseif ($port -ge 49152 -and $owner.Trusted) { $risk = 'Dynamic'; $reason = 'Ephemeral client port; not a service listener.' }
        if ($allowed) { $risk = 'Allowed'; $reason = 'Listed in -AllowedPorts.' }
        if (Test-RequiredLogicalPort $port) { $risk = 'Protected'; $reason = 'Port required by a protected role.' }
        if ($owner.Service -and (Test-ServiceProtected $owner.Service)) { $risk = 'Protected'; $reason = "Required service $($owner.Service)." }
        if ($owner.Path -and (Test-ProtectedComponent -Path $owner.Path)) { $risk = 'Protected'; $reason = 'Protected scoring component.' }
        $rows.Add([pscustomobject]@{
            Protocol='TCP'; Address=[string]$connection.LocalAddress; Port=$port; PID=$pidValue
            Process=$owner.Process; Service=$owner.Service; Path=$owner.Path; Signature=$owner.Signature
            Risk=$risk; Reason=$reason; Allowed=$allowed
        })
    }
    foreach ($endpoint in $udp) {
        $pidValue = [int]$endpoint.OwningProcess
        if (-not $owners.ContainsKey($pidValue)) { $owners[$pidValue] = Get-ListenerOwner -ProcessId $pidValue }
        $owner = $owners[$pidValue]
        $port = [int]$endpoint.LocalPort
        $catalog = Get-PortCatalogEntry $port
        $allowed = ($AllowedPorts -contains $port)
        $risk = 'Unknown'
        $reason = 'Port is not in the catalog.'
        if ($catalog) { $risk = $catalog.Risk; $reason = $catalog.Reason }
        elseif ($port -ge 49152 -and $owner.Trusted) { $risk = 'Dynamic'; $reason = 'Ephemeral client port; not a service listener.' }
        if ($allowed) { $risk = 'Allowed'; $reason = 'Listed in -AllowedPorts.' }
        if (Test-RequiredLogicalPort $port) { $risk = 'Protected'; $reason = 'Port required by a protected role.' }
        if ($owner.Service -and (Test-ServiceProtected $owner.Service)) { $risk = 'Protected'; $reason = "Required service $($owner.Service)." }
        if ($owner.Path -and (Test-ProtectedComponent -Path $owner.Path)) { $risk = 'Protected'; $reason = 'Protected scoring component.' }
        $rows.Add([pscustomobject]@{
            Protocol='UDP'; Address=[string]$endpoint.LocalAddress; Port=$port; PID=$pidValue
            Process=$owner.Process; Service=$owner.Service; Path=$owner.Path; Signature=$owner.Signature
            Risk=$risk; Reason=$reason; Allowed=$allowed
        })
    }
    $script:Inventory.ListenerAttribution = @($rows | Sort-Object Protocol,Port)
    $risky = @($rows | Where-Object { $_.Risk -in @('Risky','Unknown') })
    $protected = @($rows | Where-Object Risk -eq 'Protected')
    if ($protected.Count) {
        Add-Result Ports 'Protected listeners' SKIPPED (($protected | ForEach-Object { "$($_.Protocol)/$($_.Port) $($_.Process) $(if($_.Service){"service=$($_.Service)"}else{''})" }) -join '; ') 'Kept because the README requires the service or the listener is a protected scoring component.'
    }
    if (-not $risky.Count) {
        Add-Result Ports 'Listening-port attribution' PASS "Every one of the $($rows.Count) TCP/UDP listener(s) matched the port catalog, -AllowedPorts, or a required service." ''
        return
    }
    # One report row and one end-of-run question per owner/port. Get-NetTCPConnection
    # and Get-NetUDPEndpoint return one row per local address (IPv4, IPv6, loopback),
    # which previously printed the same port several times and asked repeated questions.
    $reportGroups = @{}
    foreach ($row in $risky) {
        $ownerKey = Get-PortOwnerKey -Service $row.Service -Process $row.Process -Path $row.Path -ProcessId $row.PID
        $key = "$($row.Protocol)|$($row.Port)|$ownerKey"
        if (-not $reportGroups.ContainsKey($key)) {
            $reportGroups[$key] = [pscustomobject]@{
                Protocol = $row.Protocol; Port = [int]$row.Port; OwnerKey = $ownerKey
                First = $row; Addresses = [System.Collections.Generic.List[string]]::new()
            }
        }
        if (-not $reportGroups[$key].Addresses.Contains([string]$row.Address)) {
            $reportGroups[$key].Addresses.Add([string]$row.Address)
        }
    }
    foreach ($group in @($reportGroups.Values | Sort-Object Protocol,Port)) {
        $first = $group.First
        $addressText = (@($group.Addresses | Sort-Object -Unique) -join ', ')
        $pathText = if ($first.Path) { $first.Path } elseif ([int]$first.PID -eq 4) { 'kernel' } else { 'path unavailable' }
        $serviceText = if ($first.Service) { " service=$($first.Service)" } else { '' }
        $signatureText = if ($first.Signature) { $first.Signature } else { 'unavailable' }
        $label = "$($first.Protocol)/$($first.Port) on $addressText PID=$($first.PID) $($first.Process)$serviceText path=$pathText signature=$signatureText | $($first.Reason)"
        if (-not $Apply) {
            Add-Result Ports "Port/$($first.Protocol)-$($first.Port)" REVIEW $label 'AuditOnly does not block. Confirm the owner and the README, then run with -Apply and answer Y to add a Block rule for this port.'
            continue
        }
        if ($WhatIfPreference -or $NonInteractive) {
            Add-Result Ports "Port/$($first.Protocol)-$($first.Port)" SKIPPED "$label — no interactive approval available." 'Re-run interactively, or add the Block rule manually.'
            continue
        }
        $script:PendingPortDecisions.Add([pscustomobject]@{
            Kind='Block'; Protocol=$first.Protocol; Port=[int]$first.Port
            OwnerKey=$group.OwnerKey
            Label=$label; Reason=$first.Reason; Rules=$null
        })
    }
}

function ConvertTo-PortTokens {
    param([string]$LocalPort)
    if ([string]::IsNullOrWhiteSpace($LocalPort)) { return @() }
    $tokens = [System.Collections.Generic.List[int]]::new()
    foreach ($part in ($LocalPort -split ',')) {
        $value = $part.Trim()
        if (-not $value -or $value -eq 'Any') { continue }
        if ($value -match '^(\d+)\s*-\s*(\d+)$') {
            $start = [int]$Matches[1]; $end = [int]$Matches[2]
            if ($end - $start -le 64) { for ($i = $start; $i -le $end; $i++) { $tokens.Add($i) } }
            continue
        }
        $number = 0
        if ([int]::TryParse($value,[ref]$number)) { $tokens.Add($number) }
    }
    return @($tokens)
}

function Invoke-InboundExposureAudit {
    if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        Add-Result Firewall 'Inbound port exposure' SKIPPED 'The NetSecurity module is unavailable.' 'Review inbound allow rules in wf.msc and record the evidence before disabling anything.'
        return
    }
    try { $rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop) }
    catch {
        Add-Result Firewall 'Inbound port exposure' REVIEW "Inbound allow rules could not be enumerated: $($_.Exception.Message)" 'Review the rules in wf.msc. A GPO-managed firewall may hide local rules from the cmdlets.'
        return
    }
    $grouped = @{}
    $gpoManaged = 0
    foreach ($rule in $rules) {
        $filter = $null
        try { $filter = $rule | Get-NetFirewallPortFilter -ErrorAction Stop } catch { continue }
        if ($null -eq $filter) { continue }
        $protocol = [string]$filter.Protocol
        if ($protocol -notin @('TCP','UDP')) { continue }
        if ([string](Get-OptionalProperty $rule 'PolicyStoreSourceType' '') -eq 'GroupPolicy') { $gpoManaged++ }
        foreach ($port in (ConvertTo-PortTokens ([string]$filter.LocalPort))) {
            $catalog = Get-PortCatalogEntry $port
            if ($null -eq $catalog -or $catalog.Risk -ne 'Risky') { continue }
            if ($AllowedPorts -contains $port) { continue }
            if (Test-RequiredLogicalPort $port) { continue }
            $key = "$protocol/$port"
            if (-not $grouped.ContainsKey($key)) {
                $grouped[$key] = [pscustomobject]@{ Protocol=$protocol; Port=$port; Name=$catalog.Name; Reason=$catalog.Reason; Rules=[System.Collections.Generic.List[object]]::new() }
            }
            $grouped[$key].Rules.Add($rule)
        }
    }
    $allowedCount = @($AllowedPorts).Count
    $scope = "Reviewed $($rules.Count) enabled inbound allow rule(s); $gpoManaged are Group Policy store rules."
    if ($allowedCount) { $scope += " $allowedCount port(s) are allowed by -AllowedPorts." }
    if (-not $grouped.Count) {
        Add-Result Firewall 'Inbound risky ports' PASS "$scope No enabled inbound allow rule exposed a port on the risky table (FTP, Telnet, NetBIOS, SMB, mDNS, LLMNR, VNC, TeamViewer, Delivery Optimization, and similar)." ''
        return
    }
    $script:Inventory.InboundRiskyPorts = @($grouped.Keys | Sort-Object)
    foreach ($key in ($grouped.Keys | Sort-Object)) {
        $entry = $grouped[$key]
        $ruleNames = @($entry.Rules | ForEach-Object { [string](Get-OptionalProperty $_ 'DisplayName' 'unnamed rule') } | Select-Object -Unique)
        $label = "$($entry.Name) $key exposed by $($ruleNames.Count) rule(s): $(($ruleNames | Select-Object -First 6) -join ', ')"
        if (@($entry.Rules | Where-Object { [string](Get-OptionalProperty $_ 'PolicyStoreSourceType' '') -eq 'GroupPolicy' }).Count) {
            Add-Result Firewall "Inbound/$key" REVIEW "$label; at least one rule comes from Group Policy, so a local disable may not take effect." 'Change the governing GPO, or use a local Block rule. Confirm the README before removing a required service rule.'
            continue
        }
        if (-not $Apply) {
            Add-Result Firewall "Inbound/$key" REVIEW $label 'AuditOnly does not disable rules. Confirm the README, then run with -Apply and answer Y to disable the rule or add a Block rule.'
            continue
        }
        if ($WhatIfPreference -or $NonInteractive) {
            Add-Result Firewall "Inbound/$key" SKIPPED "$label — no interactive approval available." 'Disable the rule in wf.msc, or re-run interactively.'
            continue
        }
        # Group by listener owner when one exists. With no listener, group all rules
        # for the same protocol/port instead of asking once per rule name.
        $ownerKey = "port/$($entry.Protocol)/$($entry.Port)"
        $listener = @($script:Inventory.ListenerAttribution | Where-Object { $_.Protocol -eq $entry.Protocol -and [int]$_.Port -eq [int]$entry.Port } | Select-Object -First 1)
        if ($listener.Count) {
            $ownerKey = Get-PortOwnerKey -Service $listener[0].Service -Process $listener[0].Process -Path $listener[0].Path -ProcessId $listener[0].PID
        }
        $script:PendingPortDecisions.Add([pscustomobject]@{
            Kind='Disable'; Protocol=$entry.Protocol; Port=[int]$entry.Port; OwnerKey=$ownerKey
            Label=$label; Reason=$entry.Reason; Rules=@($entry.Rules)
        })
    }
}

function Invoke-ProfileHygieneAudit {
    try { $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop) }
    catch {
        Add-Result Profiles 'Local profile hygiene' SKIPPED "Win32_UserProfile could not be read: $($_.Exception.Message)" 'Review C:\Users manually and map each folder to an account.'
        return
    }
    $users = @(Get-LocalUser -ErrorAction SilentlyContinue)
    $bySid = @{}
    foreach ($user in $users) { if ($user.SID) { $bySid[([string]$user.SID).ToUpperInvariant()] = $user } }
    $script:Inventory.UserProfiles = @($profiles | Select-Object LocalPath,SID,Loaded,Special)
    $orphans = [System.Collections.Generic.List[string]]::new()
    $mismatched = [System.Collections.Generic.List[string]]::new()
    $disabled = [System.Collections.Generic.List[string]]::new()
    $protectedProfiles = [System.Collections.Generic.List[string]]::new()
    $loaded = 0
    foreach ($profile in $profiles) {
        $sid = ([string]$profile.SID).ToUpperInvariant()
        $path = [string]$profile.LocalPath
        if ($profile.Loaded) { $loaded++ }
        if (Test-ProtectedPath $path) { $protectedProfiles.Add("$path ($sid)"); continue }
        $label = "$path ($sid)"
        if (-not $bySid.ContainsKey($sid)) {
            $orphans.Add($label)
            continue
        }
        $user = $bySid[$sid]
        $folder = Split-Path -Leaf $path
        if ($folder -and $folder -ne [string]$user.Name) { $mismatched.Add("$path belongs to account '$($user.Name)' (SID $sid)") }
        if (-not $user.Enabled) { $disabled.Add("$($user.Name) -> $path") }
    }
    # A profile folder with no Win32_UserProfile entry is the classic decoy folder.
    $usersRoot = Join-DrivePath $env:SystemDrive 'Users'
    $strayFolders = [System.Collections.Generic.List[string]]::new()
    if (Test-Path -LiteralPath $usersRoot) {
        $known = @{}
        foreach ($profile in $profiles) { if ($profile.LocalPath) { $known[([string]$profile.LocalPath).TrimEnd('\').ToLowerInvariant()] = $true } }
        foreach ($folder in @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($folder.Name -in @('Public','Default','Default User','All Users')) { continue }
            if (Test-ProtectedPath $folder.FullName) { continue }
            if (-not $known.ContainsKey($folder.FullName.ToLowerInvariant())) { $strayFolders.Add($folder.FullName) }
        }
    }
    $summary = "$($profiles.Count) profile(s), $loaded loaded, $($users.Count) local account(s)."
    if (-not $orphans.Count -and -not $mismatched.Count -and -not $strayFolders.Count -and -not $disabled.Count) {
        Add-Result Profiles 'Local profile hygiene' PASS "$summary Every profile maps to a local account and the folder name matches the account name." ''
        return
    }
    if ($orphans.Count) { Add-Result Profiles 'Profiles with no local account' REVIEW ($orphans -join '; ') 'A profile with no matching local account is usually a decoy or a removed account. Keep it for forensics: never delete C:\Users\*. Record the SID, path, and last-write time first.' }
    if ($mismatched.Count) { Add-Result Profiles 'Profile folder name does not match the account' REVIEW ($mismatched -join '; ') 'A profile folder name that differs from its account name is a decoy lead. Report it in the forensics answer; never rename or delete the folder.' }
    if ($strayFolders.Count) { Add-Result Profiles 'Profile folders with no profile record' REVIEW ($strayFolders -join '; ') 'These folders exist under C:\Users but have no Win32_UserProfile entry. They are evidence and a likely forensics question. Do not delete them.' }
    if ($disabled.Count) { Add-Result Profiles 'Profiles belonging to disabled accounts' REVIEW ($disabled -join '; ') 'A disabled account keeps its profile. That is expected; the README may still require the profile to stay.' }
    if ($protectedProfiles.Count) { Add-Result Profiles 'Protected profile paths' SKIPPED ($protectedProfiles -join '; ') 'Skipped because the path is a protected scoring component.' }
}

function Invoke-DefenderDepthAudit {
    $tamper = Get-RegistryState 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' 'TamperProtection'
    $tamperSource = Get-RegistryState 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' 'TamperProtectionSource'
    $tamperOn = $tamper.Exists -and ([int]$tamper.Value -ne 0)
    if ($tamperOn) {
        Add-Result Defender 'Tamper protection' PASS "TamperProtection=$($tamper.Value) source=$($tamperSource.Value)." ''
    } else {
        Add-Result Defender 'Tamper protection' REVIEW "TamperProtection=$($tamper.Value) source=$($tamperSource.Value)." 'Tamper protection cannot be turned on by a script or a registry write; it is a cloud-managed setting. Turn it on in Windows Security > Virus & threat protection > Manage settings, or in the Defender portal, then re-run the audit.'
    }
    $sac = Get-RegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
    if ($sac.Exists -and ([int]$sac.Value -eq 1 -or [int]$sac.Value -eq 2)) {
        $state = if ([int]$sac.Value -eq 1) { 'enforced' } else { 'evaluation' }
        Add-Result Defender 'Smart App Control' PASS "VerifiedAndReputablePolicyState=$($sac.Value) ($state)." ''
    } else {
        $value = if ($sac.Exists) { $sac.Value } else { 'not present' }
        Add-Result Defender 'Smart App Control' REVIEW "VerifiedAndReputablePolicyState=$value." 'Smart App Control can only be turned on by resetting or reinstalling Windows, or by a clean image with the setting on. Report it; do not attempt a registry change.'
    }
    if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
        Add-Result Defender 'Defender policy depth' SKIPPED 'Get-MpPreference is unavailable.' 'Read the values in Windows Security or with Get-MpComputerStatus on a host that has the Defender module.'
        return
    }
    try {
        $preference = Get-MpPreference -ErrorAction Stop
    } catch {
        Add-Result Defender 'Defender policy depth' REVIEW "Get-MpPreference failed: $($_.Exception.Message)" 'A third-party antivirus may have disabled Defender. Report it and check the README.'
        return
    }
    $asr = @()
    $asrProperty = $preference.PSObject.Properties['AsrRules']
    if ($null -ne $asrProperty -and $null -ne $asrProperty.Value) { $asr = @($asrProperty.Value) }
    if ($asr.Count) {
        $block = @($asr | Where-Object { $_ -match '=1$' }).Count
        $audit = @($asr | Where-Object { $_ -match '=2$' }).Count
        $off = @($asr | Where-Object { $_ -match '=0$' }).Count
        Add-Result Defender 'Attack surface reduction rules' REVIEW "$($asr.Count) rule(s): block=$block audit=$audit off=$off." 'Confirm each rule against the README. A rule in audit mode only logs. Do not add rules that break a required application.'
    } else {
        Add-Result Defender 'Attack surface reduction rules' REVIEW 'No ASR rule is configured.' 'Enable the standard block set only when the README has no application that depends on the blocked behavior.'
    }
    $network = Get-OptionalProperty $preference 'EnableNetworkProtection' $null
    if ($null -ne $network -and [int]$network -eq 1) { Add-Result Defender 'Network protection' PASS 'EnableNetworkProtection=1 (block).' '' }
    else { Add-Result Defender 'Network protection' REVIEW "EnableNetworkProtection=$network." 'Set it to block mode when the README allows it; it can interfere with a required download.' }
    $pua = Get-OptionalProperty $preference 'PUAProtection' $null
    if ($null -ne $pua -and [int]$pua -eq 1) { Add-Result Defender 'Potentially unwanted applications' PASS 'PUAProtection=1 (block).' '' }
    else { Add-Result Defender 'Potentially unwanted applications' REVIEW "PUAProtection=$pua." 'Set PUA protection to block unless the README requires a product that Defender classifies as unwanted.' }
    $cloud = Get-OptionalProperty $preference 'CloudBlockLevel' $null
    $consent = Get-OptionalProperty $preference 'SubmitSamplesConsent' $null
    Add-Result Defender 'Cloud protection' REVIEW "CloudBlockLevel=$cloud SubmitSamplesConsent=$consent." 'Use a high cloud block level and safe sample submission only when the competition rules allow cloud lookup.'
    $scanEmail = Get-OptionalProperty $preference 'DisableEmailScanning' $null
    $scanRemovable = Get-OptionalProperty $preference 'DisableRemovableDriveScanning' $null
    Add-Result Defender 'Email and removable-drive scanning' REVIEW "DisableEmailScanning=$scanEmail DisableRemovableDriveScanning=$scanRemovable." 'Both should be 0 unless the README documents an exception.'
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $status = Get-MpComputerStatus -ErrorAction Stop
            $full = Get-OptionalProperty $status 'FullScanEndTime' $null
            $quick = Get-OptionalProperty $status 'QuickScanEndTime' $null
            $signature = Get-OptionalProperty $status 'AntivirusSignatureLastUpdated' $null
            $age = Get-OptionalProperty $status 'AntivirusSignatureAge' $null
            $text = "FullScanEndTime=$full QuickScanEndTime=$quick SignatureUpdated=$signature SignatureAge=$age day(s)"
            if ($null -eq $full -and $null -eq $quick) {
                Add-Result Defender 'Scan history' REVIEW $text 'No completed scan is recorded. Run a quick scan, then a full scan when time allows.'
            } else {
                Add-Result Defender 'Scan history' PASS $text ''
            }
            if ($null -ne $age -and [int]$age -gt 3) {
                Add-Result Defender 'Signature age' REVIEW "Signatures are $age day(s) old." 'Update Defender signatures from the configured source; never install a feature update to satisfy this.'
            }
        } catch {
            Add-Result Defender 'Scan history' REVIEW "Get-MpComputerStatus failed: $($_.Exception.Message)" 'Read the scan history in Windows Security.'
        }
    }
}

function Invoke-OptionalFeatureAudit {
    if (-not (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)) {
        Add-Result Features 'Optional features' SKIPPED 'The DISM module is unavailable.' 'Run dism /online /get-features /format:table and review the list manually.'
        return
    }
    $plan = @(
        @{ Name='MicrosoftWindowsPowerShellV2'; Label='PowerShell 2.0 engine'; Remove=$true;  Why='PowerShell 2.0 bypasses script-block logging and AMSI. The README asked for it to be removed.' }
        @{ Name='MicrosoftWindowsPowerShellV2Root'; Label='PowerShell 2.0 root'; Remove=$true;  Why='Companion feature for the PowerShell 2.0 engine.' }
        @{ Name='SimpleTCP'; Label='Simple TCP/IP services'; Remove=$true;  Why='Echo, discard, daytime, and chargen listeners are not needed on a competition image. Disabling this feature also stops the simptcp service, so the service question is not repeated.' }
        @{ Name='WorkFolders-Client'; Label='Work Folders client'; Remove=$true;  Why='Client-side Work Folders sync component; not needed unless the README requires Work Folders.' }
        @{ Name='Printing-Foundation-InternetPrinting-Client'; Label='Internet Printing Client'; Remove=$true;  Why='IPP/HTTP printing is an unnecessary network client.' }
        @{ Name='MediaPlayback'; Label='Media Playback (Media Foundation)'; Remove=$false; Why='Report only: removing it can break a required media application.' }
        @{ Name='WindowsMediaPlayer'; Label='Windows Media Player'; Remove=$false; Why='Report only: removing it can break a required media application.' }
    )
    $disabled = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $plan) {
        $feature = $null
        try { $feature = Get-WindowsOptionalFeature -Online -FeatureName $entry.Name -ErrorAction Stop }
        catch { continue }
        if ($null -eq $feature) { continue }
        $state = [string]$feature.State
        if ($state -eq 'Disabled' -or $state -eq 'DisabledWithPayloadRemoved') {
            Add-Result Features $entry.Label PASS "State=$state." ''
            continue
        }
        if ($entry.Name -eq 'Printing-Foundation-InternetPrinting-Client' -and $script:NetworkRequested['Spooler'] -ne 'N') {
            Add-Result Features $entry.Label REVIEW 'The printing client feature was preserved.' ''
            continue
        }
        if (-not $entry.Remove) {
            Add-Result Features $entry.Label REVIEW "State=$state. $($entry.Why)" 'Confirm the README before removing a media feature.'
            continue
        }
        if (-not $Apply) {
            Add-Result Features $entry.Label REVIEW "State=$state. $($entry.Why)" "Run with -Apply interactively and answer Y to disable $($entry.Name)."
            continue
        }
        if ($WhatIfPreference -or $NonInteractive) {
            Add-Result Features $entry.Label SKIPPED "State=$state — no interactive approval available." "Disable $($entry.Name) with Disable-WindowsOptionalFeature, or re-run interactively."
            continue
        }
        $answer = Read-YesNo "Disable the optional feature $($entry.Name) ($($entry.Label))?"
        if ($answer -eq 'N') {
            Add-Result Features $entry.Label SKIPPED "State=$state — left enabled by operator decision." 'Record why the feature is required.'
            continue
        }
        if ($answer -ne 'Y') {
            Add-Result Features $entry.Label REVIEW "State=$state — no valid Y/N answer; feature left enabled." 'Re-run and answer Y or N.'
            continue
        }
        try {
            $result = Disable-WindowsOptionalFeature -Online -FeatureName $entry.Name -NoRestart -ErrorAction Stop
            $restartNote = ''
            $restartProperty = $result.PSObject.Properties['RestartNeeded']
            if ($null -ne $restartProperty -and [bool]$restartProperty.Value) { $restartNote = ' A restart is pending; the script does not reboot.' }
            $after = Get-WindowsOptionalFeature -Online -FeatureName $entry.Name -ErrorAction Stop
            if ([string]$after.State -notin @('Disabled','DisablePending','DisabledWithPayloadRemoved')) { throw "Readback state is $($after.State)." }
            Add-Result Features $entry.Label CHANGED "State=$state -> $($after.State).$restartNote" ''
            Add-Ledger 'FEATURE' "OptionalFeature/$($entry.Name)" "State $state -> $($after.State)"
            $disabled.Add($entry.Name)
        } catch {
            Add-Result Features $entry.Label FAILED $_.Exception.Message 'Disable the feature from Optional Features or DISM manually. A pending servicing operation can block the change.'
        }
    }
}

function Invoke-DefaultBrowserAudit {
    $results = [System.Collections.Generic.List[string]]::new()
    $current = Get-RegistryState 'HKCU:\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice' 'ProgId'
    if ($current.Exists) { $results.Add("current user https=$($current.Value)") } else { $results.Add('current user https=no UserChoice') }
    $machine = Get-RegistryState 'HKLM:\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice' 'ProgId'
    if ($machine.Exists) { $results.Add("machine https=$($machine.Value)") }
    $installed = @(Get-BrowserInstallations)
    $browserText = @($installed | ForEach-Object {
        $exe = @($_.Executables) | Select-Object -First 1
        $version = ''
        if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
            try { $version = [string](Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.ProductVersion } catch { $version = '' }
        }
        $state = if ($_.Detected) { 'installed' } else { 'not found' }
        if ($version) { "$($_.Name)=$state $version [$exe]" } else { "$($_.Name)=$state" }
    })
    $results.Add("browsers: $($browserText -join ', ')")
    $progId = if ($current.Exists) { [string]$current.Value } else { '' }
    if ($progId -match '(?i)chrome') {
        Add-Result Browsers 'Default browser association' PASS ($results -join '; ') ''
    } else {
        Add-Result Browsers 'Default browser association' REVIEW ($results -join '; ') 'The README may require Chrome as the default browser. Windows blocks a scripted UserChoice change, so set it from Settings > Apps > Default apps and confirm with the https association.'
    }
    foreach ($browser in $installed) {
        if (-not $browser.Detected) { continue }
        if ($browser.Name -match '(?i)chrome|firefox|edge') {
            Add-Result Browsers "Installed browser/$($browser.Name)" PASS ($browserText -join '; ') 'Confirm the version is current; a browser that is present but stale can still be a scored finding.'
        }
    }
}

function Invoke-RequiredGroupAudit {
    if (-not $RequiredGroups -or $RequiredGroups.Count -eq 0) { return }
    if (-not (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue)) {
        Add-Result Groups 'Required groups' SKIPPED 'The LocalAccounts module is unavailable.' 'Create the group and add the members with lusrmgr.msc or net localgroup.'
        return
    }
    foreach ($groupName in @($RequiredGroups.Keys)) {
        $members = @($RequiredGroups[$groupName] | Where-Object { $_ })
        $group = Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue
        if ($null -eq $group) {
            if (-not $Apply) {
                Add-Result Groups "Required group/$groupName" REVIEW "Group does not exist. It would be created with members: $($members -join ', ')." 'Run with -Apply to create the group. The script never removes existing members.'
                continue
            }
            if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess($groupName,'Create the local group and add only the listed members')) {
                Add-Result Groups "Required group/$groupName" SKIPPED 'Change not approved by ShouldProcess.' ''
                continue
            }
            try {
                New-LocalGroup -Name $groupName -Description 'Created by CYPat Manifest Enforcer V5 from the README requirement' -ErrorAction Stop | Out-Null
                $group = Get-LocalGroup -Name $groupName -ErrorAction Stop
                Add-Result Groups "Required group/$groupName" CHANGED 'Group created.' ''
                Add-Ledger 'GROUP' "Group/$groupName" 'Created from -RequiredGroups.'
            } catch {
                Add-Result Groups "Required group/$groupName" FAILED $_.Exception.Message 'Create the group manually in lusrmgr.msc.'
                continue
            }
        }
        foreach ($member in $members) {
            $existing = @(Get-LocalGroupMember -Group $groupName -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split '\\')[-1] })
            if ($existing -contains $member) {
                Add-Result Groups "Required group/$groupName member/$member" PASS 'Already a member.' ''
                continue
            }
            $account = Get-LocalUser -Name $member -ErrorAction SilentlyContinue
            if ($null -eq $account) {
                Add-Result Groups "Required group/$groupName member/$member" REVIEW 'No local account has this name.' 'Confirm the exact account name from the README; domain accounts need the DOMAIN\name form.'
                continue
            }
            if (-not $Apply) {
                Add-Result Groups "Required group/$groupName member/$member" REVIEW 'Account exists but is not a member.' 'Run with -Apply to add the member. Existing members are never removed.'
                continue
            }
            if ($WhatIfPreference -or -not $script:CallerCmdlet.ShouldProcess("$groupName/$member",'Add the account to the group')) {
                Add-Result Groups "Required group/$groupName member/$member" SKIPPED 'Change not approved by ShouldProcess.' ''
                continue
            }
            try {
                Add-LocalGroupMember -Group $groupName -Member $member -ErrorAction Stop
                $after = @(Get-LocalGroupMember -Group $groupName -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] })
                if ($after -notcontains $member) { throw 'Readback does not list the new member.' }
                Add-Result Groups "Required group/$groupName member/$member" CHANGED 'Member added and read back.' ''
                Add-Ledger 'GROUP' "Group/$groupName" "Added member $member."
            } catch {
                Add-Result Groups "Required group/$groupName member/$member" FAILED $_.Exception.Message 'Add the member manually in lusrmgr.msc.'
            }
        }
    }
}

# ===========================================================================
# V5 additions - part C: scoring-component guard.
# ===========================================================================
function Invoke-ScoringComponentGuard {
    $found = [System.Collections.Generic.List[string]]::new()
    $missing = [System.Collections.Generic.List[string]]::new()
    $details = [System.Collections.Generic.List[string]]::new()
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($root in $script:ScoringComponentRoots) { $roots.Add($root) }
    foreach ($root in $script:ExtraProtectedPaths) { $roots.Add($root) }
    foreach ($root in ($roots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root)) { $missing.Add($root); continue }
        $found.Add($root)
        $items = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue)
        $details.Add("$root ($($items.Count) top-level item(s))")
        $client = @($items | Where-Object { $_.Name -match '(?i)^ccs.*client|ccsclient' })
        foreach ($file in $client) {
            $details.Add("$($file.FullName) size=$($file.Length) signature=$(Get-FileSignatureStatus $file.FullName)")
        }
    }
    if ($found.Count) {
        Add-Result 'Protected components' 'Protected scoring roots' SKIPPED ($details -join '; ') 'Excluded from every service, process, driver, task, startup, backdoor, firewall, share, software, and file-hunt audit. The README forbids stopping, disabling, deleting, moving, or quarantining these.'
    } else {
        Add-Result 'Protected components' 'Protected scoring roots' PASS "No scoring root is present on this image. Checked: $($roots -join ', ')." ''
    }

    # The CCS client service. Reported, never changed.
    $serviceNames = @(Get-ScoringComponentServiceNames)
    $services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $serviceNames -contains [string]$_.Name -or (Test-ScoringComponentText ([string]$_.DisplayName)) -or (Test-ScoringComponentText ([string]$_.PathName)) })
    if ($services.Count) {
        $text = ($services | ForEach-Object { "$($_.Name) [$($_.State)/$($_.StartMode)] -> $($_.PathName)" }) -join '; '
        Add-Result 'Protected components' 'Scoring service' SKIPPED $text 'A required scoring service. It is never stopped, disabled, or reconfigured by this script.'
    } else {
        Add-Result 'Protected components' 'Scoring service' PASS 'No scoring service is installed on this image.' ''
    }

    # A running scoring client is expected. Report it, do not treat it as an anomaly.
    $processes = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { Test-ScoringComponentText ([string]$_.Name) -or (Test-ScoringComponentText ([string]$_.ExecutablePath)) })
    if ($processes.Count) {
        Add-Result 'Protected components' 'Running scoring process' SKIPPED (($processes | ForEach-Object { "$($_.Name) PID=$($_.ProcessId) $($_.ExecutablePath)" }) -join '; ') 'Expected while the image is being scored. Never stop it.'
    }

    # Defender exclusions: a CyberPatriot exclusion is expected per the README, not a finding.
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        try {
            $preference = Get-MpPreference -ErrorAction Stop
            $paths = @(Get-OptionalProperty $preference 'ExclusionPath' @() | Where-Object { $_ })
            $scoringExclusions = @($paths | Where-Object { Test-ScoringComponentText ([string]$_) })
            $otherExclusions = @($paths | Where-Object { -not (Test-ScoringComponentText ([string]$_)) })
            if ($scoringExclusions.Count) {
                Add-Result 'Protected components' 'Defender exclusion for the scoring client' PASS ($scoringExclusions -join ', ') 'Expected: the README warns that Defender or Malwarebytes can falsely detect the scoring client. Do not remove this exclusion.'
            } elseif ($found.Count) {
                Add-Result 'Protected components' 'Defender exclusion for the scoring client' REVIEW 'The scoring root exists but no Defender exclusion covers it.' 'If Defender or the installed AV quarantines CCSClient.exe, add a path exclusion for the scoring folder in Windows Security, then restart the client. Never quarantine the client itself.'
            }
            if ($otherExclusions.Count) {
                Add-Result Defender 'Other Defender path exclusions' REVIEW ($otherExclusions -join ', ') 'An exclusion outside the scoring component removes malware protection for that path. Confirm each one against the README; do not clear a vendor-required exclusion blindly.'
            }
        } catch { Write-Verbose "Defender exclusion read failed: $($_.Exception.Message)" }
    }
}

$mode=if ($Apply) {'APPLY'} else {'AUDIT'}
Write-Host "CYPat Manifest Enforcer V5 | $($os.Caption) | $mode" -ForegroundColor Cyan
Write-Host 'Read the image README and answer forensics before applying changes. Service answers use that README.' -ForegroundColor Yellow
if ($os.ProductType -eq 1) { Add-Result Platform 'Windows client detected' REVIEW $os.Caption 'This is a Windows client image. Server-only roles (SMB file shares, DNS, DHCP, IIS) may not exist; those checks report SKIPPED or FAILED for the missing role rather than changing it.' }
if ($script:IsDomainJoined) { Add-Result 'Group Policy' 'Domain policy' REVIEW "Domain=$($computer.Domain); controller=$script:IsDomainController" 'Use gpresult /r and the governing GPO to verify effective settings. Domain password policy is never changed automatically.' }
if (-not $WhatIfPreference) {
    Invoke-Check 'Private run folder' {
        $run = Initialize-PrivateRun -Root $RunRoot
        Write-Host "Private plain-text run folder: $run" -ForegroundColor Cyan
    }
}

Write-Host 'Collecting processes, listening ports, and software before any changes...' -ForegroundColor Cyan
Invoke-Check 'Initial inventory' { Get-ServerInventory }
Write-Host 'V5 rapid check: installed software.' -ForegroundColor Cyan
Invoke-Check 'Installed software' { Invoke-InstalledSoftwareAudit }
$serverBeforeShares=Get-Service -Name LanmanServer -ErrorAction SilentlyContinue
$script:ShareReviewInitialStatus=if ($null -ne $serverBeforeShares) { [string]$serverBeforeShares.Status } else { '' }
$script:ShareReviewInitialStartMode=if ($null -ne $serverBeforeShares) { Get-ServiceStartMode $serverBeforeShares } else { '' }
$script:ShareReviewAttemptedServerStart=$false
$requiredDisplay = if ($RequiredServices.Count) { $RequiredServices -join ', ' } else { 'none selected; use -RequiredServices after reading README' }
Write-Host "Required services (protected): $requiredDisplay" -ForegroundColor Cyan
Invoke-Check 'Required service protection' { Initialize-RequiredServices }
Write-Host 'V5 rapid checks: scoring-component guard and listening ports.' -ForegroundColor Cyan
Invoke-Check 'Scoring components' { Invoke-ScoringComponentGuard }

Invoke-Check Accounts { Invoke-AccountAudit }
Invoke-Check 'User profiles' { Invoke-ProfileHygieneAudit }
Invoke-Check 'Static tool hunt' { Invoke-StaticToolHunt }
Invoke-Check 'Required groups' { Invoke-RequiredGroupAudit }
if ($script:NetworkRightRemovalSelected) {
    Invoke-Check 'Network logon right' { Invoke-NetworkLogonRightDecision }
} else {
    Invoke-Check 'Network logon right' {
        $principals=@(Get-NetworkLogonPrincipals)
        if (@($principals | Where-Object { $_ -match '^(\*?S-1-1-0|Everyone)$' }).Count -eq 0) {
            Add-Result 'User rights' 'SeNetworkLogonRight without Everyone' PASS 'Everyone is not assigned this right.' ''
        } else {
            Add-Result 'User rights' 'SeNetworkLogonRight without Everyone' SKIPPED 'Everyone is assigned this right; removal was explicitly disabled with -KeepEveryoneNetworkLogonRight.' 'Remove that switch only when the README does not require Everyone network access.'
        }
    }
}
Invoke-Check 'Security policy and rights' { Invoke-SecurityPolicyAudit }
Invoke-Check 'Registry security' { Invoke-RegistryAudit }
Invoke-Check 'Effective auditing' { Invoke-AuditPolicyAudit }
Invoke-Check Defender { Invoke-DefenderAudit }
Invoke-Check 'Defender depth' { Invoke-DefenderDepthAudit }
Invoke-Check 'SMB share readiness' { Invoke-ShareServicePreparation }
try {
    if (Test-ShareServiceRunning) {
        Invoke-Check SMB { Invoke-SmbAudit }
        # Disabling SMB1 can stop LanmanServer. Restart it before enumerating shares,
        # otherwise Get-SmbShare fails and the per-share Y/N removal prompt is skipped.
        if (Ensure-ShareServiceRunning -Quiet) {
            Invoke-Check 'Required and selected shares' { Invoke-ShareDecisions }
            Invoke-Check 'Share and NTFS permissions' { Invoke-SharePermissionAudit }
        } else {
            Add-Result Shares 'Share review unavailable' REVIEW 'LanmanServer stopped after the SMB audit and could not be restarted.' 'Start the Server service, then inspect and remove selected shares before optional service decisions.'
        }
    } else {
        Add-Result Shares 'Share review unavailable' REVIEW 'LanmanServer is stopped; Windows cannot enumerate SMB shares.' 'Start the Server service, then inspect and remove selected shares before optional service decisions.'
    }
} finally {
    Restore-ShareServiceState
}

Write-Host 'Optional service decisions: Y enables; N disables. Required services stay protected; missing services are skipped.' -ForegroundColor Cyan
Invoke-Check 'RDP decision' { Invoke-RdpDecision }
Invoke-Check 'Inbound printer decision' { Invoke-CYPatPrintDecision }
Invoke-Check 'SMB file server decision' { Invoke-CYPatSmbDecision }
Invoke-Check 'RDP security' {
    if ($Apply -and $script:NetworkOutcome['RDP'] -ne 'Keep') { return }
    Set-RegistryBaseline RDP 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 1
    Set-RegistryBaseline RDP 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' MinEncryptionLevel 3
    Set-RegistryBaseline RDP 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' SecurityLayer 2
    Set-RegistryBaseline RDP 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' fPromptForPassword 1
    Set-RegistryBaseline RDP 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' fEncryptRPCTraffic 1
    $rdpPolicy='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    foreach ($name in 'UserAuthentication','MinEncryptionLevel','SecurityLayer','fPromptForPassword','fDenyTSConnections') {
        $state=Get-RegistryState $rdpPolicy $name
        if ($state.Exists) { Add-Result RDP "GPO/$name" REVIEW "Policy value=$($state.Value)" 'Verify effective RDP behavior and the governing GPO; local listener settings may be overridden.' }
    }
}
Invoke-Check 'Remote Assistance decision' { Invoke-RemoteAssistanceDecision }
$serviceChoices=@(

    @{Label='WinRM';Names=@('WinRM');Warning='Needed for PowerShell remoting and many management tools. Disabling can disconnect remote management.'},
    @{Label='FTP';Names=@('FTPSVC');Warning='Keep only if the scenario requires FTP; verify authentication and data access separately.'},
    @{Label='SMTP';Names=@('SMTPSVC');Warning='May be needed for mail relay. No SMTP feature is uninstalled.'},
    @{Label='IIS web server';Names=@('W3SVC');Warning='Preserve if hosting a required website. Dependent running services block disable.'},
    @{Label='DNS';Names=@('DNS');Warning='Critical on domain controllers and DNS servers. Domain-controller disable is blocked.'},
    @{Label='DHCP';Names=@('DHCPServer');Warning='Preserve if this server supplies required addresses.'},

    @{Label='Remote Registry';Names=@('RemoteRegistry');Warning='May support approved remote administration.'},
    @{Label='Telnet';Names=@('TlntSvr');Warning='Legacy unencrypted remote administration; preserve only if required.'},
    @{Label='SNMP';Names=@('SNMP','SNMPTRAP');Warning='May support required monitoring; check authorized managers and community strings.'},
    @{Label='Routing and Remote Access';Names=@('RemoteAccess');Warning='May support a required VPN or routing role.'},
    @{Label='Gaming and retail demo services';Names=@('XblAuthManager','XblGameSave','XboxGipSvc','XboxNetApiSvc','GamingServices','GamingServicesNet','RetailDemo');Warning='Usually unnecessary on server images; keep only if the README explicitly requires them.'}
)
foreach ($choice in $serviceChoices) { Invoke-Check $choice.Label { Invoke-ServiceDecision -Label $choice.Label -Names $choice.Names -Warning $choice.Warning } }
Invoke-Check SSH { Invoke-SshAudit }
Invoke-Check 'Windows Update' { Invoke-WindowsUpdateDecision }
Invoke-Check 'Baseline services' { Invoke-BaselineServiceStartup }
Invoke-Check 'Optional features' { Invoke-OptionalFeatureAudit }
Invoke-Check 'Server roles' {
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        $script:Inventory.Roles=@(Get-WindowsFeature -ErrorAction Stop | Where-Object Installed | Select-Object Name,DisplayName)
    }
}
Invoke-Check 'Required-service firewall rules' { Invoke-RequiredServiceFirewall }
Invoke-Check Firewall { Invoke-FirewallAudit }
try {
    $script:PracticeRangeSnapshot = @(Get-CYPatProtectedRanges)
} catch {
    $script:PracticeRangeSnapshot = @([pscustomobject]@{Lo=1; Hi=65535})
}
try {
    Invoke-Check 'Listening ports' { Invoke-PortAttribution }
    Invoke-Check 'Inbound port exposure' { Invoke-InboundExposureAudit }
} finally {
    $script:PracticeRangeSnapshot = $null
}
Invoke-Check 'WinRM authentication' {
    $winrm=Get-Service WinRM -ErrorAction SilentlyContinue
    if ($winrm -and $winrm.StartType -ne 'Disabled') {
        Add-Result WinRM 'Listeners and authentication' REVIEW "Service=$($winrm.Status)/$($winrm.StartType)" 'Review listener addresses, Basic authentication, AllowUnencrypted, and TrustedHosts locally. Read operations that might start WinRM are deliberately left manual.'
    }
}
Invoke-Check 'Persistence, network, updates, certificates' { Invoke-OtherAudits }
Invoke-Check 'Event log forensics' { Invoke-EventLogForensics }
Invoke-Check 'Netcat/backdoor decision' { Invoke-BackdoorDecision }
Invoke-Check 'Service binary audit' { Invoke-ServiceBinaryAudit }
Invoke-Check 'Process anomaly audit' { Invoke-ProcessAnomalyAudit }
Invoke-Check 'Startup folder audit' { Invoke-StartupFolderAudit }
Invoke-Check 'WMI persistence audit' { Invoke-WmiPersistenceAudit }
Invoke-Check 'LOLBin argument audit' { Invoke-LolbinAudit }
Invoke-Check 'Driver baseline audit' { Invoke-DriverBaselineAudit }
Invoke-Check Browsers { Invoke-BrowserAudit }
Invoke-Check 'Default browser' { Invoke-DefaultBrowserAudit }
Invoke-Check 'Port decisions (bundled, end of run)' { Invoke-PortDecisionApply }
Invoke-Check 'Final required-service verification' { Invoke-RequiredServicesVerification }
Invoke-Check 'SQL instance status' { Invoke-PracticeSqlReport }
Invoke-Check 'Service firewall protection' {
    $ranges=@(Get-CYPatProtectedRanges)
    foreach ($name in 'SMB','RDP','Print') {
        $answer = if ($script:NetworkRequested[$name]) { $script:NetworkRequested[$name] } else { 'none' }
        $status = if ($script:NetworkOutcome[$name] -in @('Keep','OffVerified')) { 'PASS' } else { 'REVIEW' }
        Add-Result 'Service firewall' $name $status "Requested=$answer; local outcome=$($script:NetworkOutcome[$name])." 'Local readback does not prove client connectivity.'
    }
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -PolicyStore ActiveStore -ErrorAction Stop)) {
        if (Test-CYPatRuleOverlap $r $ranges) {
            Add-Result 'Service firewall' ([string]$r.Name) REVIEW 'Explicit block may overlap a protected service port, including blocks left by previous runs.' 'Review protocol, profile, address and app/service scope. No existing block was removed.'
        }
    }
}

$report=[pscustomobject]@{
    Version='5';Time=(Get-Date).ToString('o');Mode=$mode
    Computer=$script:Inventory.Computer;RequiredServices=$RequiredServices;RequiredShares=$RequiredShares;KeepShares=$KeepShares;RemoveShares=$RemoveShares
    RemoveEveryoneNetworkLogonRight=$script:NetworkRightRemovalSelected;ProtectedServices=$script:ProtectedServices;ServiceDecisions=$script:ServiceDecisions
    Results=@($script:Results);Inventory=$script:Inventory
}
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    try {
        $resolvedReportPath=Resolve-TextReportPath $ReportPath
        Export-CYPatReportText -Path $resolvedReportPath -Mode $mode -Report $report
        Write-Host "Text report: $resolvedReportPath" -ForegroundColor Cyan
    } catch { Add-Result Reporting 'Text report' FAILED $_.Exception.Message 'Use an existing writable folder and a .txt report filename.' }
}
if ($script:RunDirectory) {
    try {
        $report.Results=@($script:Results)
        $runReport=Join-Path $script:RunDirectory 'Report.txt'
        Export-CYPatReportText -Path $runReport -Mode $mode -Report $report
        Write-Host "Private plain-text report: $runReport" -ForegroundColor Cyan
    } catch { Add-Result Reporting 'Private report' FAILED $_.Exception.Message 'Inspect the private run folder permissions.' }
}
$passed=@($script:Results | Where-Object Status -eq PASS).Count
$changed=@($script:Results | Where-Object Status -eq CHANGED).Count
$failed=@($script:Results | Where-Object Status -eq FAILED).Count
$review=@($script:Results | Where-Object Status -eq REVIEW).Count
$skipped=@($script:Results | Where-Object Status -eq SKIPPED).Count
Write-Host "`nPASSED: $passed | CHANGED: $changed | FAILED: $failed | REVIEW: $review | SKIPPED: $skipped" -ForegroundColor Cyan
Write-Host 'ORANGE HUMAN REVIEW LIST' -ForegroundColor DarkYellow
$open=@($script:Results | Where-Object { $_.Status -in @('REVIEW','FAILED') })
if (-not $open.Count) { Write-Host 'No unresolved findings were recorded.' -ForegroundColor Green }
foreach ($entry in $open) {
    $evidence=[string]$entry.Evidence
    if (-not $Detailed -and $evidence.Length -gt 220) { $evidence=$evidence.Substring(0,220)+'... (use -Detailed or the private Report.txt for full evidence)' }
    Write-Host "[$($entry.Status)] $($entry.Category) / $($entry.Item): $evidence" -ForegroundColor DarkYellow
    if ($Detailed) { Write-Host "  $($entry.Recommendation)" -ForegroundColor DarkYellow }
}
if ($script:ServiceDecisions.Count) {
    Write-Host 'SERVICE DECISIONS' -ForegroundColor Cyan
    foreach ($name in $script:ServiceDecisions.Keys) { Write-Host "  ${name}: $($script:ServiceDecisions[$name])" }
}
Write-Host 'Configuration readback verifies these checks only; rerun audit and check scoring/required services after changes.' -ForegroundColor Cyan
if ($PassThru) { $report.Results=@($script:Results); Write-Output $report }
