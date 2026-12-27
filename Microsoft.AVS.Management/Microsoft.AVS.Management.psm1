<# Private Function Import #>
. $PSScriptRoot\AVSGenericUtils.ps1

function Get-AVSLoginEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server
    )

    $parts = $Server.Split(':', [System.StringSplitOptions]::RemoveEmptyEntries)
    if ($parts.Count -ne 1 -and $parts.Count -ne 2) {
        throw 'Missing VC address'
    }

    $port = 443
    $parsedPort = 0
    if ($parts.Count -eq 2 -and [int]::TryParse($parts[1], [ref]$parsedPort)) {
        $port = $parsedPort
    }

    [pscustomobject]@{ Server = $parts[0]; Port = $port }
}

function New-AVSVILogout {
    <#
    .SYNOPSIS
        Creates deferred VI logout without retaining login credentials.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates a deferred block without changing session state.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Both parameters are captured by the returned logout closure.')]
    param(
        [object]$Session,
        [System.Management.Automation.CommandInfo]$DisconnectCommand
    )

    $state = @{ Completed = $false }
    # Keep login credentials out of the closure's captured local scope.
    {
        if ($state.Completed) {
            return
        }
        if ($Session.IsConnected -eq $true) {
            & $DisconnectCommand -Server $Session -Confirm:$false -ErrorAction Stop | Out-Null
        }
        $state.Completed = $true
    }.GetNewClosure()
}

function Connect-VC {
    <#
    .SYNOPSIS
        Establishes the platform VI session unless the same target is already connected.
    .OUTPUTS
        System.Management.Automation.ScriptBlock
        Returns logout for a newly created VI session, or nothing when reusing an existing session.
    .PARAMETER Server
        vCenter host, optionally followed by a colon and port.
    .PARAMETER Credential
        Required only when a new VI connection is needed.
    .PARAMETER ApiToken
        Shared login input; unused by this handler.
    .PARAMETER IdentityBrokerHostname
        Shared login input; unused by this handler.
    .PARAMETER Tenant
        Shared login input; unused by this handler.
    .PARAMETER HostPassword
        Shared login input; unused by this handler.
    .PARAMETER Key
        Shared login input; unused by this handler.
    .EXAMPLE
        Connect-VC -Server 'vc.example:443' -Credential $credential
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server,
        [PSCredential]$Credential,
        [SecureString]$ApiToken,
        [string]$IdentityBrokerHostname,
        [string]$Tenant,
        [SecureString]$HostPassword,
        [AllowEmptyCollection()]
        [string[]]$Key
    )

    $endpoint = Get-AVSLoginEndpoint -Server $Server
    $session = Get-Variable -Name DefaultVIServer -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($null -ne $session -and $session.IsConnected -eq $true -and
        $session.Name -eq $endpoint.Server -and $session.Port -eq $endpoint.Port) {
        return
    }

    if ($null -eq $Credential) {
        throw 'Credential is required for Connect-VC.'
    }

    $disconnectCommand = Get-Command Disconnect-VIServer -ErrorAction Stop
    $session = Connect-VIServer -Server $endpoint.Server -Port $endpoint.Port -Credential $Credential -Force -ErrorAction Stop
    New-AVSVILogout -Session $session -DisconnectCommand $disconnectCommand
}

function Connect-SSOAdmin {
    <#
    .SYNOPSIS
        Establishes the platform SSO administration session independently of VI.
    .PARAMETER Server
        Original vCenter address, passed unchanged to the SSO provider.
    .PARAMETER Credential
        Required SSO administration credential.
    .PARAMETER ApiToken
        Shared login input; unused by this handler.
    .PARAMETER IdentityBrokerHostname
        Shared login input; unused by this handler.
    .PARAMETER Tenant
        Shared login input; unused by this handler.
    .PARAMETER HostPassword
        Shared login input; unused by this handler.
    .PARAMETER Key
        Shared login input; unused by this handler.
    .EXAMPLE
        Connect-SSOAdmin -Server 'vc.example:443' -Credential $credential
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server,
        [PSCredential]$Credential,
        [SecureString]$ApiToken,
        [string]$IdentityBrokerHostname,
        [string]$Tenant,
        [SecureString]$HostPassword,
        [AllowEmptyCollection()]
        [string[]]$Key
    )

    if ($null -eq $Credential) {
        throw 'Credential is required for Connect-SSOAdmin.'
    }

    Connect-SsoAdminServer -Server $Server -User $Credential.UserName `
        -Password $Credential.GetNetworkCredential().Password -SkipCertificateCheck | Out-Null
}

function Connect-MOB {
    <#
    .SYNOPSIS
        Establishes the platform MOB session when the supported provider is available.
    .PARAMETER Server
        vCenter host, optionally followed by a colon and port.
    .PARAMETER Credential
        Required vCenter MOB credential.
    .PARAMETER ApiToken
        Shared login input; unused by this handler.
    .PARAMETER IdentityBrokerHostname
        Shared login input; unused by this handler.
    .PARAMETER Tenant
        Shared login input; unused by this handler.
    .PARAMETER HostPassword
        Shared login input; unused by this handler.
    .PARAMETER Key
        Shared login input; unused by this handler.
    .EXAMPLE
        Connect-MOB -Server 'vc.example:443' -Credential $credential
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server,
        [PSCredential]$Credential,
        [SecureString]$ApiToken,
        [string]$IdentityBrokerHostname,
        [string]$Tenant,
        [SecureString]$HostPassword,
        [AllowEmptyCollection()]
        [string[]]$Key
    )

    if ($null -eq $Credential) {
        throw 'Credential is required for Connect-MOB.'
    }

    $endpoint = Get-AVSLoginEndpoint -Server $Server
    $command = Get-Command Connect-VcenterServerMOB -ErrorAction SilentlyContinue
    if ($command -and $command.Source -eq 'VMware.vSphere.SsoAdmin') {
        $mob = Connect-VcenterServerMOB -Server $endpoint.Server -Credential $Credential -SkipCertificateCheck
        Set-Variable -Name MOB_Connection -Value $mob -Scope Global
    }
    else {
        Write-Warning 'Developer note: Connect-VcenterServerMOB is not available, please upgrade your Microsoft.AVS.Management dependency'
    }
}

function Initialize-SSH {
    <#
    .SYNOPSIS
        Prepares lazy platform SSH and SFTP sessions after ensuring the VI prerequisite.
    .OUTPUTS
        System.Management.Automation.ScriptBlock
        Forwards logout when Connect-VC creates the prerequisite VI session.
    .PARAMETER Server
        vCenter host, optionally followed by a colon and port.
    .PARAMETER Credential
        Required only when Key is supplied and the VI prerequisite needs a new connection.
    .PARAMETER ApiToken
        Shared login input; unused by this handler.
    .PARAMETER IdentityBrokerHostname
        Shared login input; unused by this handler.
    .PARAMETER Tenant
        Shared login input; unused by this handler.
    .PARAMETER HostPassword
        Optional ESXi password. A nonempty value selects password authentication for hosts.
    .PARAMETER Key
        SSH key lines. Omission is a no-op; an explicitly supplied empty array initializes sessions.
    .EXAMPLE
        Initialize-SSH -Server 'vc.example:443' -Credential $credential -Key $keyLines
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server,
        [PSCredential]$Credential,
        [SecureString]$ApiToken,
        [string]$IdentityBrokerHostname,
        [string]$Tenant,
        [SecureString]$HostPassword,
        [AllowEmptyCollection()]
        [string[]]$Key
    )

    if (-not $PSBoundParameters.ContainsKey('Key')) {
        return
    }
    Connect-VC @PSBoundParameters
    $endpoint = Get-AVSLoginEndpoint -Server $Server
    $hostParameters = if ($null -ne $HostPassword -and $HostPassword.Length -gt 0) {
        @{
            Credential = [PSCredential]::new([System.Environment]::UserName, $HostPassword)
            AcceptKey = $true
        }
    }
    else {
        @{
            KeyString = $Key
            Credential = [PSCredential]::new([System.Environment]::UserName, [SecureString]::new())
            AcceptKey = $true
        }
    }

    # Retain module-imported commands when GetNewClosure creates its dynamic module.
    $sshCommand = Get-Command New-SSHSession -ErrorAction Stop
    $sftpCommand = Get-Command New-SFTPSession -ErrorAction Stop
    $sshs = [System.Collections.Generic.Dictionary[string, object]]::new()
    $sftps = [System.Collections.Generic.Dictionary[string, object]]::new()
    $sessionParameters = @{
        ComputerName = $endpoint.Server
        KeyString = $Key
        Credential = $hostParameters.Credential
        AcceptKey = $true
    }
    $sshs['VC'] = [Lazy[object]]::new([System.Func[object]]{
        & $sshCommand @sessionParameters
    }.GetNewClosure())
    $sftps['VC'] = [Lazy[object]]::new([System.Func[object]]{
        & $sftpCommand @sessionParameters
    }.GetNewClosure())

    foreach ($vmHost in Get-VMHost | Where-Object Name -Match 'esx') {
        $sessionParameters = $hostParameters.Clone()
        $sessionParameters.ComputerName = $vmHost.Name
        $sshs[$vmHost.Name] = [Lazy[object]]::new([System.Func[object]]{
            & $sshCommand @sessionParameters
        }.GetNewClosure())
        $sftps[$vmHost.Name] = [Lazy[object]]::new([System.Func[object]]{
            & $sftpCommand @sessionParameters
        }.GetNewClosure())
    }

    Set-Variable -Name SSH_Sessions -Value $sshs -Scope Global
    Set-Variable -Name SFTP_Sessions -Value $sftps -Scope Global
}

# Checks that the upload details and ZIP file path are valid.
function Test-ToolsRepoUploadInput {
    param(
        [string]$SourceDatastoreName,
        [string]$ToolsZipPath,
        [string]$ExpectedHash
    )

    if ([string]::IsNullOrWhiteSpace($SourceDatastoreName) -or
        [string]::IsNullOrWhiteSpace($ToolsZipPath) -or
        [string]::IsNullOrWhiteSpace($ExpectedHash)) {
        throw "SourceDatastoreName, ToolsZipPath, and ExpectedHash are required when -Validate is not specified."
    }

    if ($ExpectedHash -notmatch '^[A-Fa-f0-9]{64}$') {
        throw "ExpectedHash must be a valid SHA-256 hash containing exactly 64 hexadecimal characters."
    }

    $toolsZipPathSegments = $ToolsZipPath -split '/'
    $containsUnsafePathSegment = @($toolsZipPathSegments | Where-Object {
            [string]::IsNullOrWhiteSpace($_) -or $_ -eq '.' -or $_ -eq '..'
        }).Count -gt 0

    if ($toolsZipPathSegments[0] -eq 'GuestStore') {
        throw "ToolsZipPath must not be inside the managed GuestStore folder. Upload the zip file to a separate staging folder."
    }

    if ([System.IO.Path]::IsPathRooted($ToolsZipPath) -or
        $ToolsZipPath.StartsWith('/') -or
        $ToolsZipPath -match '[\\:*?\[\]]' -or
        $ToolsZipPath -notmatch '(?i)\.zip$' -or
        $containsUnsafePathSegment) {
        throw "ToolsZipPath must be a safe relative path to a zip file on the source datastore."
    }
}

# Gets all vSAN datastores in the environment.
function Get-ToolsRepoVsanDatastore {
    try {
        $datastores = @(Get-Datastore -ErrorAction Stop | Where-Object { $_.ExtensionData.Summary.Type -eq 'vsan' })

        if ($datastores.Count -eq 0) {
            throw "No vSAN datastores found in the environment"
        }

        Write-Information "Found $($datastores.Count) vSAN datastore(s)" -InformationAction Continue
        return $datastores
    } catch {
        throw "Failed to retrieve vSAN datastores: $_"
    }
}

# Parse a VMware Tools name or path into version parts, or return $null if the format is invalid.
function ConvertTo-ToolsRepoVersionInfo {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    $versionIdentifierPattern = '\d+(?:\.\d+){1,3}(?:-\d+(?:\.\d+)*)?'
    $plainVersionPattern = "^(?<Identifier>$versionIdentifierPattern)$"
    $namedVersionPattern = "(?i)^(?:gueststore-vmtools|vmware-tools|vmtools)-(?<Identifier>$versionIdentifierPattern)(?:\.(?:tar\.gz|zip|tgz|tar|gz|exe|msi|vib))?$"
    $candidate = [System.IO.Path]::GetFileName(($Value -replace '\\', '/'))

    if ($candidate -match $plainVersionPattern -or $candidate -match $namedVersionPattern) {
        $identifier = $Matches.Identifier
        $identifierParts = $identifier -split '-', 2
        $buildParts = @()

        if ($identifierParts.Count -eq 2) {
            $buildParts = @($identifierParts[1] -split '\.' | ForEach-Object { [long]$_ })
        }

        return [pscustomobject]@{
            Identifier = $identifier
            ReleaseParts = @($identifierParts[0] -split '\.' | ForEach-Object { [long]$_ })
            BuildParts = $buildParts
        }
    }

    return $null
}

# Compares two VMware Tools versions and shows which one is newer.
function Compare-ToolsRepoVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Left,
        [Parameter(Mandatory = $true)]
        [string]$Right
    )

    $leftVersion = ConvertTo-ToolsRepoVersionInfo -Value $Left
    $rightVersion = ConvertTo-ToolsRepoVersionInfo -Value $Right

    if ($null -eq $leftVersion -or $null -eq $rightVersion) {
        throw "Cannot compare invalid VMware Tools versions '$Left' and '$Right'."
    }

    $releasePartCount = [Math]::Max($leftVersion.ReleaseParts.Count, $rightVersion.ReleaseParts.Count)
    for ($index = 0; $index -lt $releasePartCount; $index++) {
        $leftPart = if ($index -lt $leftVersion.ReleaseParts.Count) { $leftVersion.ReleaseParts[$index] } else { 0 }
        $rightPart = if ($index -lt $rightVersion.ReleaseParts.Count) { $rightVersion.ReleaseParts[$index] } else { 0 }

        if ($leftPart -lt $rightPart) {
            return -1
        }
        if ($leftPart -gt $rightPart) {
            return 1
        }
    }

    # A build is compared only when both values include one.
    if ($leftVersion.BuildParts.Count -eq 0 -or $rightVersion.BuildParts.Count -eq 0) {
        return 0
    }

    $partCount = [Math]::Max($leftVersion.BuildParts.Count, $rightVersion.BuildParts.Count)
    for ($index = 0; $index -lt $partCount; $index++) {
        $leftPart = if ($index -lt $leftVersion.BuildParts.Count) { $leftVersion.BuildParts[$index] } else { 0 }
        $rightPart = if ($index -lt $rightVersion.BuildParts.Count) { $rightVersion.BuildParts[$index] } else { 0 }

        if ($leftPart -lt $rightPart) {
            return -1
        }
        if ($leftPart -gt $rightPart) {
            return 1
        }
    }

    return 0
}

# Return the expected version only when every recognized metadata version matches it.
function Get-ToolsRepoMetadataVersion {
    param(
        [Parameter(Mandatory = $true)]
        $MetadataObject,

        [Parameter(Mandatory = $true)]
        [string]$LatestVersion
    )

    if ($null -eq $MetadataObject) {
        return $null
    }

    $candidateVersions = @()

    # Leaf metadata stores the active VMware Tools version in installer.version.
    if ($MetadataObject.PSObject.Properties.Name -contains 'installer' -and $null -ne $MetadataObject.installer) {
        $installerObject = $MetadataObject.installer

        if ($installerObject.PSObject.Properties.Name -contains 'version') {
            $installerVersion = ConvertTo-ToolsRepoVersionInfo -Value ([string]$installerObject.version)
            if ($null -ne $installerVersion) {
                $candidateVersions += $installerVersion.Identifier
            }
        }
    }

    # Collection metadata stores the active folder in vmtools. Ignore its
    # schema version and historical vmtools-* entries.
    if ($MetadataObject.PSObject.Properties.Name -contains 'vmtools') {
        $activeVmtoolsFolder = ([string]$MetadataObject.vmtools) -replace '[\\/]+$', ''
        $vmtoolsField = ConvertTo-ToolsRepoVersionInfo -Value $activeVmtoolsFolder
        if ($null -ne $vmtoolsField) {
            $candidateVersions += $vmtoolsField.Identifier
        }
    }

    if ($candidateVersions.Count -gt 0) {
        $uniqueCandidates = @($candidateVersions | Select-Object -Unique)
        foreach ($candidateVersion in $uniqueCandidates) {
            if ((Compare-ToolsRepoVersion -Left $candidateVersion -Right $LatestVersion) -ne 0) {
                return $null
            }
        }

        # Return the selected folder version only when all metadata indicators agree.
        return $LatestVersion
    }

    return $null
}

# Finds the folder with the highest VMware Tools version.
function Get-ToolsRepoHighestVersionFolder {
    param(
        [Parameter(Mandatory = $true)]
        [array]$Directories
    )

    $highestVersionFolder = $null
    $highestVersionIdentifier = $null

    foreach ($directory in $Directories) {
        $versionInformation = ConvertTo-ToolsRepoVersionInfo -Value ([string]$directory.Name)
        if ($null -eq $versionInformation -or $directory.Name -notmatch '^vmtools-') {
            continue
        }

        if ($null -eq $highestVersionIdentifier -or
            (Compare-ToolsRepoVersion -Left $versionInformation.Identifier -Right $highestVersionIdentifier) -gt 0) {
            $highestVersionIdentifier = $versionInformation.Identifier
            $highestVersionFolder = $directory
        }
    }

    return $highestVersionFolder
}

# Builds the destination path for the VMware Tools repository.
function Get-ToolsRepoDestinationPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$GuestStoreFolder,
        [Parameter(Mandatory = $true)]
        [string]$ArchivePath,
        [Parameter(Mandatory = $true)]
        [string]$DriveName
    )

    return Join-Path -Path "${DriveName}:/$GuestStoreFolder" -ChildPath $ArchivePath
}

# Removes the temporary PSDrive and confirms it was removed.
function Remove-ToolsRepoPSDrive {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    # If the temporary datastore PSDrive exists, remove it and verify it was removed; otherwise, cleanup is already complete.
    if (-not (Get-PSDrive -Name $Name -ErrorAction SilentlyContinue)) {
        return
    }

    Remove-PSDrive -Name $Name -Force -ErrorAction SilentlyContinue
    if (Get-PSDrive -Name $Name -ErrorAction SilentlyContinue) {
        throw "Failed to remove temporary PSDrive '$Name'."
    }
}

# Combine operation and cleanup errors into one message without losing either failure.
function Get-ToolsRepoCombinedFailureMessage {
    param(
        [AllowNull()]
        [string]$OperationFailure,
        [AllowNull()]
        [string]$CleanupFailure
    )

    if (-not [string]::IsNullOrWhiteSpace($OperationFailure) -and
        -not [string]::IsNullOrWhiteSpace($CleanupFailure)) {
        return "$OperationFailure Additionally, cleanup failed: $CleanupFailure"
    }

    if (-not [string]::IsNullOrWhiteSpace($OperationFailure)) {
        return $OperationFailure
    }

    if (-not [string]::IsNullOrWhiteSpace($CleanupFailure)) {
        return "Cleanup failed: $CleanupFailure"
    }

    return $null
}

# Copy the archive through a temporary PSDrive, verify its SHA-256 hash, and report cleanup failures.
function Copy-ToolsRepoArchive {
    param(
        [Parameter(Mandatory = $true)]
        $SourceDatastore,
        [Parameter(Mandatory = $true)]
        [string]$ToolsZipPath,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedHash,
        [Parameter(Mandatory = $true)]
        [string]$LocalToolsFile,
        [Parameter(Mandatory = $true)]
        [string]$SourceDriveName
    )

    $sourceDriveCreated = $false
    $operationFailure = $null
    $cleanupFailure = $null

    try {
        if (Get-PSDrive -Name $SourceDriveName -ErrorAction SilentlyContinue) {
            throw "Temporary source PSDrive name '$SourceDriveName' is already in use."
        }

        New-PSDrive -Location $SourceDatastore -Name $SourceDriveName -PSProvider VimDatastore -Root '\' -ErrorAction Stop | Out-Null
        $sourceDriveCreated = $true

        $sourceItemPath = "${SourceDriveName}:/$ToolsZipPath"
        if (-not (Test-Path -Path $sourceItemPath -PathType Leaf)) {
            throw "Tools zip file was not found on datastore '$($SourceDatastore.Name)' at path '$ToolsZipPath'."
        }

        Write-Information "Copying tools zip from datastore '$($SourceDatastore.Name)'..." -InformationAction Continue
        Copy-DatastoreItem -Item $sourceItemPath -Destination $LocalToolsFile -Force -ErrorAction Stop | Out-Null

        if (-not (Test-Path -LiteralPath $LocalToolsFile -PathType Leaf)) {
            throw "Tools zip file was not copied to the local temporary directory."
        }

        $fileSize = (Get-Item -LiteralPath $LocalToolsFile -ErrorAction Stop).Length
        if ($fileSize -eq 0) {
            throw "Tools zip file is empty."
        }

        Write-Verbose "Copied tools file size: $($fileSize / 1MB) MB"
        Write-Information "Verifying tools zip SHA-256 hash..." -InformationAction Continue

        $actualHash = (Get-FileHash -LiteralPath $LocalToolsFile -Algorithm SHA256 -ErrorAction Stop).Hash
        if (-not [string]::Equals($actualHash, $ExpectedHash, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "SHA-256 hash mismatch. Expected: $ExpectedHash. Actual: $actualHash."
        }

        Write-Information "Tools zip SHA-256 hash verified successfully." -InformationAction Continue
    } catch {
        $operationFailure = "Failed to prepare tools zip from source datastore: $($_.Exception.Message)"
    } finally {
        if ($sourceDriveCreated) {
            try {
                Remove-ToolsRepoPSDrive -Name $SourceDriveName
            } catch {
                $cleanupFailure = $_.Exception.Message
            }
        }
    }

    # Combine archive preparation and PSDrive cleanup errors so any failures are included in the final error message.
    $failureMessage = Get-ToolsRepoCombinedFailureMessage -OperationFailure $operationFailure -CleanupFailure $cleanupFailure
    if (-not [string]::IsNullOrWhiteSpace($failureMessage)) {
        throw $failureMessage
    }
}

# Extract the archive, validate its GuestStore structure and metadata, and return the upload details.
function Expand-ToolsRepoArchive {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LocalToolsFile,
        [Parameter(Mandatory = $true)]
        [string]$TemporaryDirectory,
        [Parameter(Mandatory = $true)]
        [string]$ArchivePath
    )

    try {
        Write-Information "Extracting tools archive..." -InformationAction Continue
        Expand-Archive -LiteralPath $LocalToolsFile -DestinationPath $TemporaryDirectory -Force -ErrorAction Stop
    } catch {
        throw "Failed to extract tools archive: $_"
    }

    $windows64Path = Join-Path -Path $TemporaryDirectory -ChildPath $ArchivePath
    if (-not (Test-Path -Path $windows64Path)) {
        throw "windows64 directory not found in extracted archive at: $windows64Path"
    }

    Write-Information "windows64 directory located - will validate metadata.json files next" -InformationAction Continue

    $topLevelMetadataPath = Join-Path -Path $windows64Path -ChildPath 'metadata.json'
    if (-not (Test-Path -Path $topLevelMetadataPath)) {
        throw "metadata.json not found in windows64 directory at: $topLevelMetadataPath"
    }

    Write-Information "metadata.json found in windows64 directory: $topLevelMetadataPath" -InformationAction Continue

    $vmtoolsFolders = @(Get-ChildItem -Path $windows64Path -Directory | Where-Object {
            $_.Name -match '^vmtools-\d+(?:\.\d+){1,3}(?:-\d+(?:\.\d+)*)?$'
        })
    if ($vmtoolsFolders.Count -eq 0) {
        throw "No vmtools folder found inside windows64 at: $windows64Path"
    }

    $vmtoolsFolder = Get-ToolsRepoHighestVersionFolder -Directories $vmtoolsFolders
    $vmtoolsFolderPath = $vmtoolsFolder.FullName
    Write-Information "Found vmtools folder: $($vmtoolsFolder.Name) at $vmtoolsFolderPath" -InformationAction Continue

    $versionMetadataPath = Join-Path -Path $vmtoolsFolderPath -ChildPath 'metadata.json'
    if (-not (Test-Path -Path $versionMetadataPath)) {
        throw "metadata.json not found inside vmtools folder at: $versionMetadataPath"
    }

    Write-Information "metadata.json found inside vmtools folder: $versionMetadataPath" -InformationAction Continue
    Write-Information "Archive structure validation passed: required folders and metadata files were found. Proceeding to datastore operations." -InformationAction Continue

    $toolsVersion = Split-Path -Path $vmtoolsFolderPath -Leaf
    if ([string]::IsNullOrEmpty($toolsVersion) -or
        $toolsVersion -notmatch '^vmtools-\d+(?:\.\d+){1,3}(?:-\d+(?:\.\d+)*)?$') {
        throw "Invalid vmtools folder name detected at: $vmtoolsFolderPath"
    }

    Write-Information "Found tools version: $toolsVersion" -InformationAction Continue

    try {
        $topLevelMetadataObject = Get-Content -LiteralPath $topLevelMetadataPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop
        $versionMetadataObject = Get-Content -LiteralPath $versionMetadataPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Failed to parse metadata.json in extracted archive: $($_.Exception.Message)"
    }

    $toolsShortVersion = $toolsVersion -replace 'vmtools-', ''
    $topLevelMetadataVersion = Get-ToolsRepoMetadataVersion -MetadataObject $topLevelMetadataObject -LatestVersion $toolsShortVersion
    $versionMetadataVersion = Get-ToolsRepoMetadataVersion -MetadataObject $versionMetadataObject -LatestVersion $toolsShortVersion

    if ($topLevelMetadataVersion -ne $toolsShortVersion -or $versionMetadataVersion -ne $toolsShortVersion) {
        throw "Archive metadata versions must match extracted VMware Tools version '$toolsShortVersion'. Top-level metadata version: '$topLevelMetadataVersion'. Version-folder metadata version: '$versionMetadataVersion'."
    }

    Write-Information "Archive metadata versions match extracted VMware Tools version: $toolsShortVersion" -InformationAction Continue

    return @{
        TopLevelMetadataPath = $topLevelMetadataPath
        VmtoolsFolderPath = $vmtoolsFolderPath
        ToolsVersion = $toolsVersion
        ToolsShortVersion = $toolsShortVersion
    }
}

# Configure every host for the datastore and report all host failures together.
function Invoke-ToolsRepoHostRepositoryConfiguration {
    param(
        [Parameter(Mandatory = $true)]
        $Datastore,
        [Parameter(Mandatory = $true)]
        [string]$GuestStoreFolder
    )

    $datastoreName = $Datastore.Name
    $repositoryUrl = $Datastore.ExtensionData.Summary.Url + $GuestStoreFolder

    try {
        $datastoreId = $Datastore.Id
        $vmHosts = @(Get-VMHost -ErrorAction Stop | Where-Object {
                $_.ExtensionData.Datastore.value -contains ($datastoreId.Split('-', 2)[1])
            })

        if ($vmHosts.Count -eq 0) {
            throw "No hosts found for datastore $datastoreName"
        }

        Write-Information "Configuring $($vmHosts.Count) host(s) for datastore $datastoreName" -InformationAction Continue
    } catch {
        throw "Failed to retrieve hosts for datastore $datastoreName : $_"
    }

    $failedHosts = @()
    $failedHostReasons = @()
    foreach ($vmHost in $vmHosts) {
        try {
            $esxCli = Get-EsxCli -V2 -VMHost $vmHost -ErrorAction Stop
            Write-Verbose "Setting GuestStore repository for host: $vmHost"

            $arguments = $esxCli.system.settings.gueststore.repository.set.CreateArgs()
            $arguments.url = $repositoryUrl
            $result = $esxCli.system.settings.gueststore.repository.set.invoke($arguments)

            if ($result -ne $true) {
                throw "ESXCLI failed to configure the GuestStore repository"
            }

            Write-Information "Successfully configured host: $vmHost" -InformationAction Continue
        } catch {
            $hostFailure = $_.Exception.Message
            if ([string]::IsNullOrWhiteSpace($hostFailure)) {
                $hostFailure = [string]$_
            }

            Write-Warning "Failed to configure host $vmHost : $hostFailure"
            $failedHosts += $vmHost.Name
            $failedHostReasons += "'$($vmHost.Name)': $hostFailure"
        }
    }

    if ($failedHosts.Count -gt 0) {
        throw "Failed to configure hosts for datastore $datastoreName : $($failedHosts -join ', '). Failure details: $($failedHostReasons -join '; '). Check the failed hosts for connectivity or ESXCLI issues, then rerun Set-ToolsRepo with the same parameters. Run Command will retry configuring the GuestStore repository on all hosts."
    }
}

<#
    .SYNOPSIS
    Manages the Tools Repository on vSAN datastores for VMware Tools deployment.

    .DESCRIPTION
    This function creates a GuestStore folder on each cluster's vSAN datastore and configures
    hosts to pull VMware Tools from their respective vSAN datastore. The GuestStore version of the VMware Tools ZIP package is required.

    When -Validate is specified, only reads and validates metadata.json files without making changes.
    When -Validate is NOT specified, first upload the VMware Tools GuestStore zip file to a
    staging folder on one vSAN datastore by using the vCenter datastore browser. The function
    copies the zip file to an isolated temporary directory and verifies its SHA-256 hash before
    extraction. If the hash does not match, no GuestStore datastore or host configuration changes
    are made. After successful verification, the function uploads the extracted tools to the
    GuestStore repository on each vSAN datastore and configures the associated hosts.

    .PARAMETER SourceDatastoreName
    vSAN datastore containing the staged Tools ZIP.

    .PARAMETER ToolsZipPath
    Relative datastore path to the staged Tools ZIP. Do not upload the zip file inside the managed GuestStore folder.
    For example: AVS-ToolsRepo-Staging/gueststore-vmtools-13.0.5-0.24916190.zip.

    .PARAMETER ExpectedHash
    SHA-256 hash of the staged Tools ZIP. The value must contain exactly 64 hexadecimal characters.

    .PARAMETER Validate
    Validates existing metadata without making changes.

    .EXAMPLE
    # Upload tools to repositories
    Set-ToolsRepo -SourceDatastoreName "vsanDatastore" -ToolsZipPath "AVS-ToolsRepo-Staging/gueststore-vmtools-13.0.5-0.24916190.zip" -ExpectedHash "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"

    .EXAMPLE
    # Validate existing repositories (no upload)
    Set-ToolsRepo -Validate
#>
function Set-ToolsRepo {
    [CmdletBinding()]
    [AVSAttribute(30, UpdatesSDDC = $true)]
    param(
        [Parameter(Mandatory = $false,
            HelpMessage = 'vSAN datastore containing the staged Tools ZIP. Example: vsanDatastore.')]
        [ValidateNotNullOrEmpty()]
        [string]
        $SourceDatastoreName,

        [Parameter(Mandatory = $false,
            HelpMessage = 'Relative datastore path to the staged Tools ZIP. Example: AVS-ToolsRepo-Staging/gueststore-vmtools-13.0.5-0.24916190.zip.')]
        [ValidateNotNullOrEmpty()]
        [string]
        $ToolsZipPath,

        [Parameter(Mandatory = $false,
            HelpMessage = 'The 64-character SHA-256 hash of the staged Tools ZIP found on the Broadcom Support Portal.')]
        [ValidateNotNullOrEmpty()]
        [string]
        $ExpectedHash,

        [Parameter(Mandatory = $false,
            HelpMessage = 'Validates existing metadata without making changes.')]
        [switch]
        $Validate
    )

    # Initialize variables
    $new_folder = 'GuestStore'
    $normalizedArchivePath = 'vmware/apps/vmtools/windows64'
    $successfulDatastores = @()
    $failedDatastores = @()
    $tempWorkDir = $null
    $driveNameSuffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $srcPSDriveName = "AVSToolsSrc_$driveNameSuffix"
    $destPSDriveName = "AVSToolsDs_$driveNameSuffix"
    $destinationDriveCreated = $false

    # Main execution wrapped in try-catch-finally
    try {
        Write-Verbose "Starting Set-ToolsRepo"

        # Source datastore details and a trusted hash are required for upload mode.
        if (-not $Validate) {
            Test-ToolsRepoUploadInput -SourceDatastoreName $SourceDatastoreName -ToolsZipPath $ToolsZipPath -ExpectedHash $ExpectedHash
        }

        # Exit after validating existing repositories so archive upload and host configuration are skipped.
        if ($Validate) {
            Write-Information "Running in validation-only mode. No upload or configuration changes will be made." -InformationAction Continue

            # Get vSAN datastores with error handling
            $datastores = @(Get-ToolsRepoVsanDatastore)
            $validationFailureReasons = @{}

            foreach ($datastore in $datastores) {
                $ds_name = $datastore.Name
                $localMetadataTempDir = $null
                $destinationDriveCreated = $false
                $operationFailure = $null
                $cleanupFailure = $null
                Write-Information "Validating datastore: $ds_name" -InformationAction Continue

                try {
                    if (Get-PSDrive -Name $destPSDriveName -ErrorAction SilentlyContinue) {
                        throw "Temporary destination PSDrive name '$destPSDriveName' is already in use."
                    }

                    try {
                        New-PSDrive -Location $datastore -Name $destPSDriveName -PSProvider VimDatastore -Root '\' -ErrorAction Stop | Out-Null
                        $destinationDriveCreated = $true
                    } catch {
                        throw "Failed to create PSDrive for datastore $ds_name : $_"
                    }

                    $destPath = Get-ToolsRepoDestinationPath -GuestStoreFolder $new_folder -ArchivePath $normalizedArchivePath -DriveName $destPSDriveName

                    if (-not (Test-Path -Path $destPath)) {
                        throw "GuestStore tools path not found on $ds_name : $destPath"
                    }

                    $existing_dirs = Get-ChildItem -Path $destPath -ErrorAction Stop |
                        Where-Object {
                            $_.PSIsContainer -and
                            $_.Name -match '^vmtools-\d+(?:\.\d+){1,3}(?:-\d+(?:\.\d+)*)?$'
                        }

                    if ($null -eq $existing_dirs -or $existing_dirs.Count -eq 0) {
                        throw "No vmtools-* version folders found on $ds_name under $destPath"
                    }

                    $highestVersionFolder = Get-ToolsRepoHighestVersionFolder -Directories @($existing_dirs)

                    if ($null -eq $highestVersionFolder) {
                        throw "No valid vmtools version folders could be parsed on $ds_name"
                    }

                    $latestDetectedVersionFolder = $highestVersionFolder.Name
                    $latestDetectedVersion = $latestDetectedVersionFolder -replace 'vmtools-', ''
                    Write-Host "Datastore $ds_name latest detected tools version: $latestDetectedVersionFolder"

                    $topLevelMetadataPath = Join-Path $destPath 'metadata.json'
                    $versionMetadataPath = Join-Path (Join-Path $destPath $latestDetectedVersionFolder) 'metadata.json'

                    if (-not (Test-Path -Path $topLevelMetadataPath)) {
                        throw "Top-level metadata.json not found on $ds_name at $topLevelMetadataPath"
                    }

                    if (-not (Test-Path -Path $versionMetadataPath)) {
                        throw "Version metadata.json not found on $ds_name at $versionMetadataPath"
                    }

                    # Copy metadata files locally because VimDatastore does not support Get-Content.
                    $localMetadataTempDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("avs-validate-metadata-{0}-{1}" -f (Get-Date -Format 'yyyyMMddHHmmssfff'), [guid]::NewGuid().ToString('N'))
                    New-Item -Path $localMetadataTempDir -ItemType Directory -ErrorAction Stop | Out-Null

                    $localTopLevelMetadataPath = Join-Path -Path $localMetadataTempDir -ChildPath 'top-level-metadata.json'
                    $localVersionMetadataPath = Join-Path -Path $localMetadataTempDir -ChildPath 'version-metadata.json'

                    try {
                        Copy-DatastoreItem -Item $topLevelMetadataPath -Destination $localTopLevelMetadataPath -Force -ErrorAction Stop | Out-Null
                    } catch {
                        throw "Failed to copy top-level metadata.json from $ds_name : $($_.Exception.Message)"
                    }

                    try {
                        Copy-DatastoreItem -Item $versionMetadataPath -Destination $localVersionMetadataPath -Force -ErrorAction Stop | Out-Null
                    } catch {
                        throw "Failed to copy version metadata.json from $ds_name : $($_.Exception.Message)"
                    }

                    try {
                        $topLevelMetadataObj = Get-Content -Path $localTopLevelMetadataPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        $versionMetadataObj = Get-Content -Path $localVersionMetadataPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                    } catch {
                        throw "Failed to parse metadata.json content on $ds_name : $($_.Exception.Message)"
                    }

                    $topLevelMetadataVersion = Get-ToolsRepoMetadataVersion -MetadataObject $topLevelMetadataObj -LatestVersion $latestDetectedVersion
                    $versionFolderMetadataVersion = Get-ToolsRepoMetadataVersion -MetadataObject $versionMetadataObj -LatestVersion $latestDetectedVersion

                    Write-Host "Datastore $ds_name top-level metadata version: $topLevelMetadataVersion"
                    Write-Host "Datastore $ds_name version-folder metadata version: $versionFolderMetadataVersion"

                    $topLevelInSync = (-not [string]::IsNullOrEmpty($topLevelMetadataVersion)) -and ($topLevelMetadataVersion -eq $latestDetectedVersion)
                    $versionFolderInSync = (-not [string]::IsNullOrEmpty($versionFolderMetadataVersion)) -and ($versionFolderMetadataVersion -eq $latestDetectedVersion)

                    if (-not ($topLevelInSync -and $versionFolderInSync)) {
                        Write-Host "Datastore $ds_name validation result: FAILURE - metadata is not in sync."
                        if ([string]::IsNullOrEmpty($topLevelMetadataVersion)) {
                            Write-Warning "Unable to determine version from top-level metadata.json on $ds_name"
                        } elseif (-not $topLevelInSync) {
                            Write-Warning "top-level metadata.json version ($topLevelMetadataVersion) does not match latest detected version ($latestDetectedVersionFolder) on $ds_name"
                        }
                        if ([string]::IsNullOrEmpty($versionFolderMetadataVersion)) {
                            Write-Warning "Unable to determine version from version-folder metadata.json on $ds_name"
                        } elseif (-not $versionFolderInSync) {
                            Write-Warning "version-folder metadata.json version ($versionFolderMetadataVersion) does not match latest detected version ($latestDetectedVersionFolder) on $ds_name"
                        }
                        $operationFailure = "Metadata validation failed because the metadata files are not in sync with version '$latestDetectedVersion'."
                    }
                } catch {
                    $operationFailure = $_.Exception.Message
                    if ([string]::IsNullOrWhiteSpace($operationFailure)) {
                        $operationFailure = [string]$_
                    }
                } finally {
                    if (-not [string]::IsNullOrEmpty($localMetadataTempDir) -and (Test-Path -Path $localMetadataTempDir)) {
                        Remove-Item -Path $localMetadataTempDir -Recurse -Force -ErrorAction SilentlyContinue
                    }
                    if ($destinationDriveCreated) {
                        try {
                            Remove-ToolsRepoPSDrive -Name $destPSDriveName
                        } catch {
                            $cleanupFailure = $_.Exception.Message
                        } finally {
                            $destinationDriveCreated = $false
                        }
                    }
                }

                $failureMessage = Get-ToolsRepoCombinedFailureMessage -OperationFailure $operationFailure -CleanupFailure $cleanupFailure
                if (-not [string]::IsNullOrWhiteSpace($failureMessage)) {
                    $failedDatastores += $ds_name
                    $validationFailureReasons[$ds_name] = $failureMessage
                } else {
                    Write-Host "Datastore $ds_name validation result: SUCCESS - metadata is in sync."
                    $successfulDatastores += $ds_name
                }
            }

            Write-Information "`n=== Validation Summary ===" -InformationAction Continue
            if ($successfulDatastores.Count -gt 0) {
                Write-Information "List of Datastores with metadata in sync: $($successfulDatastores -join ', ')" -InformationAction Continue
            }
            if ($failedDatastores.Count -gt 0) {
                Write-Warning "List of Datastores with metadata out of sync or validation failure: $($failedDatastores -join ', ')"
            }

            if ($failedDatastores.Count -gt 0) {
                $validationFailureDetails = @($failedDatastores | ForEach-Object {
                        $reason = $validationFailureReasons[$_]
                        if ([string]::IsNullOrWhiteSpace($reason)) {
                            $reason = 'No detailed failure reason captured.'
                        }

                        "'$_': $reason"
                    }) -join '; '

                if ($failedDatastores.Count -eq @($datastores).Count) {
                    throw "Validation failed for all datastores. Failure details: $validationFailureDetails"
                }

                throw "Validation failed for some datastores. Failure details: $validationFailureDetails"
            }

            return
        }

        $failedDatastoreReasons = @{}

        # Retrieve vSAN datastores once for source lookup and destination processing.
        $datastores = @(Get-ToolsRepoVsanDatastore)

        # Select one exact source datastore without wildcard matching.
        $sourceDatastores = @($datastores | Where-Object {
                [string]::Equals($_.Name, $SourceDatastoreName, [System.StringComparison]::OrdinalIgnoreCase)
            })

        if ($sourceDatastores.Count -eq 0) {
            throw "Source vSAN datastore '$SourceDatastoreName' was not found."
        }

        if ($sourceDatastores.Count -gt 1) {
            throw "Multiple vSAN datastores matched source name '$SourceDatastoreName'. Provide one unique datastore name."
        }

        $sourceDatastore = $sourceDatastores[0]

        # Use an isolated local directory for the copied archive.
        try {
            $tempWorkDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("avs-toolsrepo-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -Path $tempWorkDir -ItemType Directory -ErrorAction Stop | Out-Null
            $tools_file = Join-Path -Path $tempWorkDir -ChildPath 'tools.zip'
        } catch {
            throw "Failed to create temporary work directory: $_"
        }

        # Copy the archive from the source datastore and verify its integrity.
        Copy-ToolsRepoArchive -SourceDatastore $sourceDatastore -ToolsZipPath $ToolsZipPath -ExpectedHash $ExpectedHash -LocalToolsFile $tools_file -SourceDriveName $srcPSDriveName

        # Extract the archive and get the paths needed for datastore processing.
        $archiveInformation = Expand-ToolsRepoArchive -LocalToolsFile $tools_file -TemporaryDirectory $tempWorkDir -ArchivePath $normalizedArchivePath
        $windows64_top_metadata_path = $archiveInformation.TopLevelMetadataPath
        $vmtools_folder_path = $archiveInformation.VmtoolsFolderPath
        $tools_version = $archiveInformation.ToolsVersion
        $tools_short_version = $archiveInformation.ToolsShortVersion

        # Process each datastore
        foreach ($datastore in $datastores) {
            $ds_name = $datastore.Name
            $destinationDriveCreated = $false
            $operationFailure = $null
            $cleanupFailure = $null
            Write-Information "Processing datastore: $ds_name" -InformationAction Continue

            try {
                if (Get-PSDrive -Name $destPSDriveName -ErrorAction SilentlyContinue) {
                    throw "Temporary destination PSDrive name '$destPSDriveName' is already in use."
                }

                # Create PS drive with error handling
                try {
                    New-PSDrive -Location $datastore -Name $destPSDriveName -PSProvider VimDatastore -Root '\' -ErrorAction Stop | Out-Null
                    $destinationDriveCreated = $true
                } catch {
                    throw "Failed to create PSDrive for datastore $ds_name : $_"
                }

                # Check if repo folder exists
                try {
                    $Dsbrowser = Get-View -Id $Datastore.Extensiondata.Browser -ErrorAction Stop
                    $spec = New-Object VMware.Vim.HostDatastoreBrowserSearchSpec
                    $spec.Query += New-Object VMware.Vim.FolderFileQuery
                    $datastoreRoot = "[{0}]" -f $ds_name
                    $searchResult = $dsBrowser.SearchDatastore($datastoreRoot, $spec)
                    $folderObj = $searchResult.File | Where-Object { $_.FriendlyName -eq $new_folder }
                } catch {
                    throw "Failed to browse datastore $ds_name : $_"
                }

                # Create folder if it doesn't exist
                if ($null -eq $folderObj) {
                    try {
                        New-Item -ItemType Directory -Path "${destPSDriveName}:/$new_folder" -ErrorAction Stop | Out-Null
                        Write-Information "Created $new_folder directory on $ds_name" -InformationAction Continue
                    } catch {
                        throw "Failed to create $new_folder directory on $ds_name : $_"
                    }

                    # Verify folder creation
                    $searchResult = $dsBrowser.SearchDatastore($datastoreRoot, $spec)
                    $folderObj = $searchResult.File | Where-Object { $_.FriendlyName -eq $new_folder }

                    if ($null -eq $folderObj) {
                        throw "Folder verification failed after creation on $ds_name"
                    }
                }

                # Check existing tools versions to determine highest version
                $destPath = Get-ToolsRepoDestinationPath -GuestStoreFolder $new_folder -ArchivePath $normalizedArchivePath -DriveName $destPSDriveName
                $highestExistingVersion = $null
                $shouldUpdateTopLevelMetadata = $false

                if (Test-Path -Path $destPath) {
                    try {
                        $existing_dirs = Get-ChildItem -Path $destPath -ErrorAction Stop |
                            Where-Object {
                                $_.PSIsContainer -and
                                $_.Name -match '^vmtools-\d+(?:\.\d+){1,3}(?:-\d+(?:\.\d+)*)?$'
                            }

                        $highestExistingVersionFolder = Get-ToolsRepoHighestVersionFolder -Directories @($existing_dirs)
                        if ($null -ne $highestExistingVersionFolder) {
                            $highestExistingVersion = $highestExistingVersionFolder.Name -replace 'vmtools-', ''
                        }

                        if ($highestExistingVersion) {
                            Write-Information "Current highest version on $ds_name is $highestExistingVersion" -InformationAction Continue
                        }
                    } catch {
                        throw "Failed to check existing versions on $ds_name : $($_.Exception.Message)"
                    }
                }

                # Make the uploaded version active only if it is newer; older versions are stored without changing the active version.
                if ($null -eq $highestExistingVersion -or
                    (Compare-ToolsRepoVersion -Left $tools_short_version -Right $highestExistingVersion) -gt 0) {
                    $shouldUpdateTopLevelMetadata = $true
                    Write-Information "New version ($tools_short_version) is greater than existing ($highestExistingVersion). Top-level metadata.json will be updated." -InformationAction Continue
                } else {
                    Write-Information "New version ($tools_short_version) is not greater than existing ($highestExistingVersion). Top-level metadata.json will be preserved." -InformationAction Continue
                }

                # Always copy the new version (older versions are allowed)
                try {
                    Write-Information "Copying $tools_version to $ds_name..." -InformationAction Continue

                    # Use the discovered vmtools directory from the extracted archive as the source
                    $sourceDir = $vmtools_folder_path

                    # Ensure destination folder exists on the datastore
                    if (-not (Test-Path -Path $destPath)) {
                        New-Item -ItemType Directory -Path $destPath -Force -ErrorAction Stop | Out-Null
                    }

                    # Check if this version already exists on the datastore
                    $versionDestPath = Join-Path $destPath $tools_version
                    if (Test-Path -Path $versionDestPath) {
                        # Stop if an existing version folder is missing metadata.json because the previous upload may be incomplete.
                        $versionMetadataPath = Join-Path -Path $versionDestPath -ChildPath 'metadata.json'
                        if (-not (Test-Path -Path $versionMetadataPath -PathType Leaf)) {
                            throw "Version folder '$tools_version' already exists on datastore '$ds_name', but its required metadata.json is missing. Inspect the folder and, if it is incomplete, remove it and rerun Set-ToolsRepo."
                        }

                        Write-Information "Version $tools_version already exists on $ds_name. Skipping copy." -InformationAction Continue
                    } else {
                        # Copy the vmtools-{version} folder itself (preserves folder structure)
                        Copy-DatastoreItem -Item $sourceDir -Destination $destPath -Recurse -Force -ErrorAction Stop | Out-Null

                        # Verify metadata.json exists in the copied version folder
                        $versionMeta = Get-ChildItem -Path $versionDestPath -Filter metadata.json -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                        if (-not $versionMeta) { throw "metadata.json not found in copied version folder on $ds_name" }

                        Write-Information "Successfully copied $tools_version to $ds_name" -InformationAction Continue
                    }

                    # Update top-level files only when the uploaded version becomes the active version.
                    if ($shouldUpdateTopLevelMetadata) {
                        # Copy any additional top-level files from windows64, if present.
                        # Handle metadata.json separately below.
                        $topLevelSourceDir = Split-Path -Path $sourceDir -Parent
                        if (-not [string]::IsNullOrEmpty($topLevelSourceDir) -and (Test-Path -Path $topLevelSourceDir)) {
                            $topLevelFiles = Get-ChildItem -Path $topLevelSourceDir -File -ErrorAction SilentlyContinue |
                                Where-Object { $_.Name -ne 'metadata.json' }
                            foreach ($file in $topLevelFiles) {
                                $destFilePath = Join-Path -Path $destPath -ChildPath $file.Name
                                Copy-DatastoreItem -Item $file.FullName -Destination $destFilePath -Force -ErrorAction Stop | Out-Null
                            }
                            if ($topLevelFiles) {
                                Write-Information "Copied additional top-level files from windows64 to $ds_name" -InformationAction Continue
                            }
                        }

                        $topLevelMetadataPath = Join-Path $destPath "metadata.json"
                        Copy-DatastoreItem -Item $windows64_top_metadata_path -Destination $topLevelMetadataPath -Force -ErrorAction Stop | Out-Null
                        Write-Information "Updated top-level metadata.json on $ds_name to version $tools_short_version" -InformationAction Continue
                    } else {
                        Write-Information "Top-level files on $ds_name preserved (not overwritten)" -InformationAction Continue
                    }
                } catch {
                    throw "Failed to copy tools to $ds_name : $_"
                }

                # Configure all hosts associated with this datastore.
                Invoke-ToolsRepoHostRepositoryConfiguration -Datastore $datastore -GuestStoreFolder $new_folder
            } catch {
                $operationFailure = $_.Exception.Message
                if ([string]::IsNullOrWhiteSpace($operationFailure)) {
                    $operationFailure = [string]$_
                }
            } finally {
                # Remove only the destination drive created by this invocation.
                if ($destinationDriveCreated) {
                    try {
                        Remove-ToolsRepoPSDrive -Name $destPSDriveName
                    } catch {
                        $cleanupFailure = $_.Exception.Message
                    } finally {
                        $destinationDriveCreated = $false
                    }
                }
            }

            # Include both datastore processing and PSDrive cleanup errors in the final summary.
            $failureMessage = Get-ToolsRepoCombinedFailureMessage -OperationFailure $operationFailure -CleanupFailure $cleanupFailure
            if (-not [string]::IsNullOrWhiteSpace($failureMessage)) {
                Write-Warning "Error processing datastore $ds_name : $failureMessage"
                $failedDatastores += $ds_name
                $failedDatastoreReasons[$ds_name] = $failureMessage
            } else {
                $successfulDatastores += $ds_name
            }
        }

        # Process all datastores before reporting successes and failures.
        Write-Information "`n=== Summary ===" -InformationAction Continue
        if ($successfulDatastores.Count -gt 0) {
            Write-Information "List of Successfully processed datastores: $($successfulDatastores -join ', ')" -InformationAction Continue
        }
        $failureDetails = @()
        if ($failedDatastores.Count -gt 0) {
            Write-Warning "List of Failed datastores: $($failedDatastores -join ', ')"

            foreach ($failedDs in $failedDatastores) {
                $reason = $failedDatastoreReasons[$failedDs]
                if ([string]::IsNullOrWhiteSpace($reason)) {
                    $reason = "No detailed failure reason captured."
                }

                Write-Warning "Failure reason for datastore $failedDs : $reason"
                $failureDetails += "'$failedDs': $reason"
            }
        }

        if ($failedDatastores.Count -gt 0) {
            $failureDetailsMessage = $failureDetails -join '; '
            if ($failedDatastores.Count -eq @($datastores).Count) {
                throw "All datastores failed to process. Failure details: $failureDetailsMessage"
            }

            throw "Some datastores failed to process. Failure details: $failureDetailsMessage"
        }
    } catch {
        throw "Set-ToolsRepo failed: $($_.Exception.Message)"
    } finally {
        # Remove the temporary PSDrive and local working directory before exiting.
        if ($destinationDriveCreated) {
            try {
                Remove-ToolsRepoPSDrive -Name $destPSDriveName
            } catch {
                Write-Warning "Final cleanup failed for temporary PSDrive '$destPSDriveName': $($_.Exception.Message)"
            } finally {
                $destinationDriveCreated = $false
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($tempWorkDir) -and (Test-Path -LiteralPath $tempWorkDir -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $tempWorkDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

<#
    .Synopsis
        This allows the customer to change DRS from the default setting to 1-4 with 4 being the least conservative.
    .PARAMETER Drs
        The DRS setting to apply to the cluster.  3 is the default setting, 2 is one step more conservative (meaning less agressive in moving VMs).
    .PARAMETER ClustersToChange
        The clusters to apply the DRS setting to.  This can be a single cluster or a comma separated list of clusters or a wildcard.
    .EXAMPLE
        Set-CustomDRS -ClustersToChange "Cluster-1, Cluster-2" -Drs 2
        Set-CustomDRS -ClustersToChange "*" -Drs 3  # This returns it to the default setting
#>
function Set-CustomDRS {

    [AVSAttribute(15, UpdatesSDDC = $false)]
    param(
        [Parameter(Mandatory = $true)]
        [String]$ClustersToChange,
        [Parameter(Mandatory = $true,
            HelpMessage = "The DRS setting. Default of 3 or more conservative of 2 or less conservative 4.")]
        [ValidateRange(1, 4)]
        [int] $Drs
    )

    switch ($Drs) {
        4 { $drsChange = 2 }
        3 { $drsChange = 3 }
        2 { $drsChange = 4 }
        1 { $drsChange = 5 }
        Default { $drsChange = 3 }
    }

    # Settings for DRS
    $spec = New-Object VMware.Vim.ClusterConfigSpecEx
    $spec.DrsConfig = New-Object VMware.Vim.ClusterDrsConfigInfo
    $spec.DrsConfig.VmotionRate = $drsChange
    $spec.DrsConfig.Enabled = $true
    $modify = $true
    # End DRS settings

    # $cluster is an array of cluster names or "*""
    foreach ($cluster_each in ($ClustersToChange.split(",", [System.StringSplitOptions]::RemoveEmptyEntries)).Trim()) {
        $Clusters += Get-Cluster -Name $cluster_each
    }

    foreach ($cluster in $clusters) {
        try {
            $_this = Get-View -Id $cluster.Id
            $_this.ReconfigureComputeResource_Task($spec, $modify)
            Write-Host "Successfully set DRS for cluster $($cluster.Name)."
        }
        catch {
            Write-Error "Failed to set DRS for cluster $($cluster.Name)."
        }
    }
}

function Remove-CustomRole {
    <#
    .DESCRIPTION
        This function allows customer to remove a custom role from the SDDC.
        Useful in case of roles created with greater privileges than Cloudadmin that can no longer be removed from the UI.
    #>

    [CmdletBinding()]
    [AVSAttribute(10, UpdatesSDDC = $false)]
    param (
        [Parameter(Mandatory = $true,
            HelpMessage = "The name of the role to remove, as displayed in the vCenter UI (case insensitive). This must be a custom role.")]
        [string]
        $roleInput
    )
    # Check if the role exists before attempting removal
    $roleToRemove = Get-VIRole | Where-Object { $_.Name -eq $roleInput}

    # Check if the role is in the protected names list or is a System role
    if ($roleToRemove.Count -eq 1) {
        if ((Test-AVSProtectedObjectName -Name $roleToRemove.Name) -or $roleToRemove.IsSystem -eq $true) {
            Write-Error "'$roleInput' is either System or Built-in. Removal not allowed."
        }
        else {
            try {
                Remove-VIRole -Role $roleToRemove -Confirm:$false -Force:$false
                Write-Host "The role '$roleInput' has been removed."
            }
            catch {
                Write-Error "Failed to remove the role '$roleInput'."
                Write-Error $_.Exception.Message
            }
        }
    }
    else {
        Write-Host "The role '$roleInput' was not found or can refer to several roles. No removal performed. Below the list of roles found:"
        foreach ($roleItem in $roleToRemove) {
            Write-Host "Role Name: $($roleItem.Name)"
            Write-Host "Role Description: $($roleItem.Description)"
        }
    }
}

function ConvertTo-EsxiFilePath {
    <#
    .SYNOPSIS
        Converts a vCenter datastore path to an absolute ESXi file path.
    .PARAMETER DatastorePath
        A path in the form '[datastore] relative/path'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$DatastorePath
    )

    if ($DatastorePath -notmatch '^\[(?<Datastore>[^\]]+)\]\s+(?<Path>.+)$') {
        throw "Unsupported datastore path '$DatastorePath'. Expected '[datastore] relative/path'."
    }

    $datastore = $Matches.Datastore
    $relativePath = $Matches.Path.Trim()
    if ([string]::IsNullOrWhiteSpace($datastore) -or [string]::IsNullOrWhiteSpace($relativePath) -or
        $datastore -match '[/\\\x00\r\n]' -or $datastore -in '.', '..' -or
        $relativePath -match '^/|(^|/)\.\.?(/|$)|[\\\x00\r\n]') {
        throw "Unsafe datastore path '$DatastorePath'."
    }

    return "/vmfs/volumes/$datastore/$relativePath"
}

function ConvertTo-EsxiShellArgument {
    <#
    .SYNOPSIS
        Quotes a literal argument for the ESXi shell.
    .PARAMETER Value
        The value to pass without shell expansion.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Value
    )

    return "'" + $Value.Replace("'", "'\''") + "'"
}

function Invoke-EsxiLockRead {
    <#
    .SYNOPSIS
        Executes a bounded, noninteractive read through an existing ESXi SSH session.
    .PARAMETER Session
        Platform-provided registered-host SSH session.
    .PARAMETER Command
        Read-only command with its file arguments already shell-quoted.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Session,
        [Parameter(Mandatory = $true)][string]$Command
    )

    $result = Invoke-SSHCommand -SSHSession $Session -Command (
        'timeout -s KILL -t 20 sh -c ' + (ConvertTo-EsxiShellArgument -Value ($Command + ' </dev/null'))
    ) -TimeOut 30 -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null
    if (@($result).Count -ne 1) {
        throw 'Expected one ESXi SSH command result.'
    }
    [PSCustomObject]@{
        ExitStatus = $result.ExitStatus
        Text       = (@($result.Output) + @($result.Error)) -join "`n"
    }
}

function ConvertFrom-EsxiLockDump {
    <#
    .SYNOPSIS
        Parses a completed vmkfstools lock dump without confusing file permissions with lock mode.
    .PARAMETER Text
        Combined command output and error text.
    .PARAMETER ExitStatus
        Native command exit status.
    #>
    [CmdletBinding()]
    param([string]$Text, [int]$ExitStatus)

    if ($ExitStatus -ne 0 -or $Text -match '(?i)Traceback|ValueError|CheckFirewallRule|Segmentation fault|not found|No such file') {
        return $null
    }
    $header = [regex]::Match($Text, '(?i)\bgen\s+\d+,\s*mode\s+([0-3]),\s*owner\s+([0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{12})\b')
    if (-not $header.Success) {
        return $null
    }
    $mode = [int]$header.Groups[1].Value
    $owners = @()
    if ($mode -eq 1) {
        $owners = @($header.Groups[2].Value)
    }
    elseif ($mode -in 2, 3) {
        $prefix = if ($mode -eq 2) { 'RO' } else { 'MW' }
        $owners = @([regex]::Matches($Text, "(?im)^\s*$prefix Owner\[\d+\][^\r\n]*\b([0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{12})\s*$") |
                ForEach-Object { $_.Groups[1].Value })
        $count = [regex]::Match($Text, '(?im)^\s*num\s+(\d+)\b')
        if (-not $count.Success -or $owners.Count -ne [int]$count.Groups[1].Value) {
            return $null
        }
    }
    $macs = @($owners | ForEach-Object {
            $hex = ($_ -replace '-', '').ToLowerInvariant()
            if ($hex -notmatch '^0+$') {
                $hex.Substring($hex.Length - 12) -replace '(.{2})(?=.)', '$1:'
            }
        } | Select-Object -Unique)
    if ($mode -ne 0 -and $macs.Count -eq 0) {
        return $null
    }
    [PSCustomObject]@{
        Status    = if ($mode -eq 0) { 'Free' } else { 'Locked' }
        LockMode  = @('Free', 'Exclusive', 'Read-Only', 'Multi-Writer')[$mode]
        OwnerMacs = $macs
        Source    = 'vmkfstools -D'
    }
}

function ConvertFrom-EsxiLockInfo {
    <#
    .SYNOPSIS
        Parses completed vmfsfilelockinfo output, rejecting crashes even with exit status zero.
    .PARAMETER Text
        Combined command output and error text.
    .PARAMETER ExitStatus
        Native command exit status.
    #>
    [CmdletBinding()]
    param([string]$Text, [int]$ExitStatus)

    if ($ExitStatus -ne 0 -or $Text -match '(?i)Traceback|ValueError|CheckFirewallRule|Segmentation fault|not found|No such file') {
        return $null
    }
    $lines = @($Text -split '\r?\n' | Where-Object { $_ -match 'is locked in .+? mode by host having mac address' })
    if ($lines.Count -gt 0) {
        $mode = $null
        $macs = @()
        foreach ($line in $lines) {
            $null = $line -match 'is locked in (?<Mode>.+?) mode by host having mac address'
            $lineMode = switch -Regex ($Matches.Mode) {
                '^Exclusive$' { 'Exclusive' }
                '^Read[- ]?Only$' { 'Read-Only' }
                '^Multi[- ]?Writer$' { 'Multi-Writer' }
            }
            if (-not $lineMode -or ($mode -and $mode -ne $lineMode)) {
                return $null
            }
            $mode = $lineMode
            $lineMacs = @([regex]::Matches($line, '(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b') |
                    ForEach-Object { $_.Value.ToLowerInvariant() })
            if ($lineMacs.Count -eq 0) {
                return $null
            }
            $macs += $lineMacs
        }
        $macs = @($macs | Select-Object -Unique)
        return [PSCustomObject]@{ Status = 'Locked'; LockMode = $mode; OwnerMacs = $macs; Source = 'vmfsfilelockinfo' }
    }
    if ($Text -match '(?im)is not locked(?: by any ESX host)?(?: and is Free)?\s*$') {
        return [PSCustomObject]@{ Status = 'Free'; LockMode = 'Free'; OwnerMacs = @(); Source = 'vmfsfilelockinfo' }
    }
    return $null
}

function Resolve-EsxiExtentPath {
    <#
    .SYNOPSIS
        Resolves a descriptor extent to its backing file or vSAN object lock file.
    .PARAMETER Descriptor
        Absolute ESXi path of the disk descriptor.
    .PARAMETER Extent
        Literal extent path read from the descriptor.
    #>
    [CmdletBinding()]
    param([string]$Descriptor, [string]$Extent)

    if ($Extent -match '^vsan://[0-9a-f-]+/(?<Object>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$') {
        return ($Descriptor -replace '[^/]+$', ".$($Matches.Object).lck")
    }
    if ($Extent.StartsWith('/vmfs/volumes/')) {
        if ($Extent -match '(^|/)\.\.?(/|$)|[\\\x00\r\n]') {
            throw 'Unsafe backing extent path.'
        }
        return $Extent
    }
    if ($Extent -match '^/|:|(^|/)\.\.?(/|$)|[\\\x00\r\n]') {
        throw 'Unsupported or unsafe backing extent path.'
    }
    ($Descriptor -replace '[^/]+$', '') + $Extent
}

function Get-NfsOpenFileEvidence {
    <#
    .SYNOPSIS
        Collects bounded possible open-file matches from available host sessions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$VmxPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Descriptors,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Hosts,
        [Parameter(Mandatory = $true)][bool]$HostInventoryAvailable,
        [Parameter(Mandatory = $true)][string]$RegisteredHost,
        [Parameter(Mandatory = $true)]$Sessions
    )

    $files = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $files.Add($VmxPath) | Out-Null
    $openFiles = [System.Collections.Generic.List[object]]::new()
    $checks = [System.Collections.Generic.List[object]]::new()
    $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $deadline = [DateTime]::UtcNow.AddMinutes(5)
    $hostNames = @($Hosts | ForEach-Object { [string]$_.Name } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $HostInventoryAvailable -or $hostNames.Count -ne $Hosts.Count -or
        $hostNames.Count -eq 0 -or $hostNames.Count -gt 32 -or $Descriptors.Count -gt 128) {
        $checks.Add([PSCustomObject]@{ Host = 'Unavailable'; Status = 'Unknown'; Detail = 'Host inventory or target limits prevented the open-file lookup.' })
        return @{ Files = $openFiles.ToArray(); Checks = $checks.ToArray() }
    }

    foreach ($descriptor in $Descriptors) {
        try { $files.Add((ConvertTo-EsxiFilePath -DatastorePath $descriptor)) | Out-Null }
        catch { }
    }
    $registeredSession = $null
    try {
        if ($RegisteredHost -notin $hostNames -or -not $Sessions.ContainsKey($RegisteredHost)) { throw 'Session unavailable.' }
        $registeredSession = & {
            $ErrorActionPreference = 'Stop'
            $Sessions[$RegisteredHost].Value
        } 3>$null 4>$null 5>$null 6>$null
        if ($null -eq $registeredSession) { throw 'Session unavailable.' }
    }
    catch {
        $checks.Add([PSCustomObject]@{ Host = $RegisteredHost; Status = 'Unknown'; Detail = 'Descriptor extent discovery could not use the registered-host session.' })
    }
    if ($null -ne $registeredSession) {
        foreach ($descriptor in $Descriptors) {
            try {
                if ([DateTime]::UtcNow -gt $deadline) { throw 'Time limit reached.' }
                $path = ConvertTo-EsxiFilePath -DatastorePath $descriptor
                $read = Invoke-EsxiLockRead -Session $registeredSession -Command ('head -c 262146 ' + (ConvertTo-EsxiShellArgument -Value $path))
                if ($read.ExitStatus -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($read.Text) -gt 262144) { throw 'Descriptor unavailable.' }
                $extentCount = 0
                foreach ($line in @($read.Text -split '\r?\n')) {
                    if ($line -notmatch '^\s*(RW|RDONLY|NOACCESS)\s+\d+\s+') { continue }
                    if ($line -notmatch '^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+(?:VMFS|VMFSSPARSE|VSANSPARSE|SESPARSE|SPARSE|FLAT)\s+"(?<Extent>[^"]+)"(?:\s+\d+)?\s*$') {
                        throw 'Unsupported extent.'
                    }
                    $extent = Resolve-EsxiExtentPath -Descriptor $path -Extent $Matches.Extent
                    if ($extent -notlike '/vmfs/volumes/*') { throw 'Unsupported extent.' }
                    $files.Add($extent) | Out-Null
                    if ($files.Count -gt 257) { throw 'Extent limit exceeded.' }
                    $extentCount++
                }
                if ($extentCount -eq 0) { throw 'No supported extent.' }
            }
            catch {
                $checks.Add([PSCustomObject]@{ Host = $RegisteredHost; Status = 'Unknown'; Detail = 'Some disk extents could not be discovered; open files may be missed.' })
                break
            }
        }
    }

    foreach ($hostName in $hostNames) {
        try {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Time limit reached.' }
            if (-not $Sessions.ContainsKey($hostName)) { throw 'Session unavailable.' }
            $session = if ($hostName -eq $RegisteredHost) {
                $registeredSession
            }
            else {
                & {
                    $ErrorActionPreference = 'Stop'
                    $Sessions[$hostName].Value
                } 3>$null 4>$null 5>$null 6>$null
            }
            if ($null -eq $session) { throw 'Session unavailable.' }
            $marker = '__AVS_LSOF_' + [guid]::NewGuid().ToString('N') + '__'
            $filters = foreach ($file in $files) {
                $slash = $file.IndexOf('/', '/vmfs/volumes/'.Length)
                if ($slash -ge 0) { '-e ' + (ConvertTo-EsxiShellArgument -Value $file.Substring($slash)) }
            }
            $command = '{ lsof 2>&1; code=$?; printf ' + (ConvertTo-EsxiShellArgument -Value ('\n' + $marker + ':%s\n')) +
                ' "$code"; } | grep -F ' + ($filters -join ' ') + ' -e ' +
                (ConvertTo-EsxiShellArgument -Value $marker) + ' | head -c 262145'
            $command = '(' + $command + ')'
            if ($command.Length -gt 65536) { throw 'Open-file command limit exceeded.' }
            $result = Invoke-EsxiLockRead -Session $session -Command $command
            $trailer = [regex]::Match($result.Text, '(?m)^' + [regex]::Escape($marker) + ':(\d+)\s*\z')
            if ($result.ExitStatus -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($result.Text) -gt 262144 -or
                -not $trailer.Success -or $trailer.Groups[1].Value -ne '0') {
                throw 'Open-file command failed or was truncated.'
            }
            $observed = 0
            foreach ($line in @($result.Text.Substring(0, $trailer.Index) -split '\r?\n')) {
                if ($line -notmatch '^\s*\d+\s+') { continue }
                $match = [regex]::Match($line, '(/vmfs/volumes/[^/\r\n]+/[^\r\n]+?)\s*$')
                if (-not $match.Success) { continue }
                $seenPath = $match.Groups[1].Value
                $slash = $seenPath.IndexOf('/', '/vmfs/volumes/'.Length)
                if ($slash -lt 0) { continue }
                $relative = $seenPath.Substring($slash + 1)
                foreach ($file in $files) {
                    $fileSlash = $file.IndexOf('/', '/vmfs/volumes/'.Length)
                    if ($fileSlash -lt 0 -or $file.Substring($fileSlash + 1) -cne $relative) { continue }
                    $key = $hostName + "`n" + $file
                    if ($keys.Add($key)) {
                        if ($openFiles.Count -ge 128) { throw 'Open-file result limit exceeded.' }
                        $openFiles.Add([PSCustomObject]@{
                                Host = $hostName; FilePath = $file
                                Match = if ($seenPath -ceq $file) { 'ExactPath' } else { 'RelativePathOnly' }
                                Evidence = 'Possible open file; not proof of lock ownership.'
                            })
                        $observed++
                    }
                }
            }
            $checks.Add([PSCustomObject]@{
                    Host = $hostName; Status = if ($observed -gt 0) { 'PossibleMatch' } else { 'NoMatchObserved' }
                    Detail = 'Open-file evidence does not establish lock ownership or absence.'
                })
        }
        catch {
            $checks.Add([PSCustomObject]@{ Host = $hostName; Status = 'Unknown'; Detail = 'The open-file lookup was unavailable, incomplete, or exceeded a limit.' })
        }
    }
    @{ Files = $openFiles.ToArray(); Checks = $checks.ToArray() }
}

function Get-NfsVmFileLockEvidence {
    <#
    .SYNOPSIS
        Finds visible VM disk attachments that may be relevant to an NFS lock.
    .PARAMETER Vm
        The uniquely identified target VM.
    .PARAMETER HardDisks
        The target VM's disks and API-exposed backing chains.
    .PARAMETER Server
        The existing vCenter connection.
    .PARAMETER Datastores
        Datastores associated with the target VM.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Vm,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$HardDisks,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Datastores,
        [Parameter(Mandatory = $true)]$Server
    )

    $paths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $inspections = [System.Collections.Generic.List[object]]::new()
    $candidates = [System.Collections.Generic.List[object]]::new()
    $candidateKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $vmxPath = ConvertTo-EsxiFilePath -DatastorePath $Vm.ExtensionData.Config.Files.VmPathName
    $inspections.Add([PSCustomObject]@{
            FilePath = $vmxPath; Kind = 'Configuration'; Status = 'Unknown'
            Source = 'NFS'; Detail = 'NFS lock ownership is not determined by the inventory check.'
        })

    foreach ($disk in $HardDisks) {
        $backing = $disk.ExtensionData.Backing
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $depth = 0
        if ($null -eq $backing) {
            $inspections.Add([PSCustomObject]@{
                    FilePath = [string]$disk.Filename; Kind = 'Discovery'; Status = 'Unknown'
                    Source = 'API'; Detail = 'Disk backing is unavailable.'
                })
        }
        while ($null -ne $backing) {
            $depth++
            $descriptor = [string]$backing.FileName
            if ($depth -gt 32 -or -not $seen.Add($descriptor)) {
                $inspections.Add([PSCustomObject]@{
                        FilePath = $descriptor; Kind = 'Discovery'; Status = 'Unknown'
                        Source = 'API'; Detail = 'Cyclic or excessive backing chain.'
                    })
                break
            }
            try {
                $path = ConvertTo-EsxiFilePath -DatastorePath $descriptor
                if ($paths.Add($descriptor)) {
                    if ($paths.Count -gt 128) {
                        throw 'Too many paths.'
                    }
                    $inspections.Add([PSCustomObject]@{
                            FilePath = $path; Kind = 'Descriptor'; Status = 'Unknown'
                            Source = 'NFS'; Detail = 'An attachment does not establish NFS lock ownership.'
                        })
                }
            }
            catch {
                $inspections.Add([PSCustomObject]@{
                        FilePath = $descriptor; Kind = 'Discovery'; Status = 'Unknown'
                        Source = 'API'; Detail = 'Disk backing path is unsupported, unsafe, or exceeds the target limit.'
                    })
                break
            }
            $backing = $backing.Parent
        }
    }

    $hostInventoryAvailable = $false
    $vmHosts = @()
    try {
        $vmHosts = @(Get-VMHost -Datastore $Datastores -Server $Server -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null)
        $hostInventoryAvailable = $true
    }
    catch { }
    $inventoryDetail = 'Visible vCenter disk attachments are possible holders, not proof of a lock. Inventory visibility and backing chains can be incomplete.'
    $targetId = [string]$Vm.ExtensionData.MoRef.Value
    if ([string]::IsNullOrWhiteSpace($targetId)) {
        $inventoryDetail = 'The target VM identity is unavailable; attachment lookup was not performed.'
    }
    elseif ($paths.Count -gt 128) {
        $inventoryDetail = 'The target path limit was exceeded; attachment lookup was not performed.'
    }
    else {
        try {
            $views = @(Get-View -ViewType VirtualMachine -Property Name, Runtime.Host, Config.Hardware.Device -Server $Server -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null)
            if ($views.Count -gt 4096) {
                throw 'Inventory limit exceeded.'
            }
            $hostNames = @{}
            try {
                if (-not $hostInventoryAvailable) { throw 'Host inventory unavailable.' }
                foreach ($vmHost in $vmHosts) {
                    $hostId = [string]$vmHost.ExtensionData.MoRef.Value
                    if ($hostId) { $hostNames[$hostId] = [string]$vmHost.Name }
                }
            }
            catch {
                $inventoryDetail += ' Some host names could not be resolved.'
            }
            foreach ($view in $views) {
                if ([string]$view.MoRef.Value -eq $targetId -or [string]::IsNullOrWhiteSpace([string]$view.MoRef.Value)) {
                    continue
                }
                foreach ($device in @($view.Config.Hardware.Device)) {
                    if ($null -eq $device -or $device.PSObject.TypeNames -notcontains 'VMware.Vim.VirtualDisk') {
                        continue
                    }
                    $backing = $device.Backing
                    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                    $depth = 0
                    while ($null -ne $backing) {
                        $depth++
                        $descriptor = [string]$backing.FileName
                        if ($depth -gt 32 -or -not $seen.Add($descriptor)) { break }
                        try { $path = ConvertTo-EsxiFilePath -DatastorePath $descriptor }
                        catch { break }
                        if ($paths.Contains($descriptor)) {
                            $key = [string]$view.MoRef.Value + "`n" + $path
                            if ($candidateKeys.Add($key)) {
                                if ($candidates.Count -ge 128) { throw 'Candidate limit exceeded.' }
                                $hostId = [string]$view.Runtime.Host.Value
                                $hostName = if ($hostNames.ContainsKey($hostId)) { $hostNames[$hostId] } else { 'Unresolved' }
                                $candidates.Add([PSCustomObject]@{
                                        VmName = [string]$view.Name; Host = $hostName; FilePath = $path
                                        Evidence = 'vCenter disk attachment; possible holder only'
                                    })
                            }
                        }
                        $backing = $backing.Parent
                    }
                }
            }
        }
        catch {
            $candidates.Clear()
            $inventoryDetail = 'The visible VM attachment lookup failed or exceeded its limit; no absence of holders can be inferred.'
        }
    }
    $inspections.Add([PSCustomObject]@{
            FilePath = $vmxPath; Kind = 'Inventory'; Status = 'Unknown'
            Source = 'vCenter'; Detail = $inventoryDetail
        })
    $openEvidence = Get-NfsOpenFileEvidence -VmxPath $vmxPath -Descriptors @($paths) -Hosts $vmHosts `
        -HostInventoryAvailable $hostInventoryAvailable -RegisteredHost $Vm.VMHost.Name -Sessions $global:SSH_Sessions
    $inspections.Add([PSCustomObject]@{
            FilePath = $vmxPath; Kind = 'OpenFile'; Status = 'Unknown'
            Source = 'lsof'; Detail = 'Open files are possible indicators only; check OpenFileChecks for coverage.'
        })
    $summary = "VM '$($Vm.Name)': NFS lock ownership is Unknown. Found $($candidates.Count) possible holder attachment(s); absence of a match does not mean the disk is free."
    @{
        Locks = '[]'
        PotentialHolders = ConvertTo-Json -InputObject $candidates.ToArray() -Depth 4 -Compress
        OpenFiles = ConvertTo-Json -InputObject @($openEvidence.Files) -Depth 4 -Compress
        OpenFileChecks = ConvertTo-Json -InputObject @($openEvidence.Checks) -Depth 4 -Compress
        Inspections = ConvertTo-Json -InputObject $inspections.ToArray() -Depth 4 -Compress
        InspectedFileCount = 0
        FailedFileCount = $inspections.Count
        ReportStatus = 'Incomplete'
        Summary = $summary
        NextStep = 'Contact Microsoft support with this report. Do not detach disks, clear locks, or delete files based only on these candidates.'
    }
}

function Get-VmFileLock {
    <#
    .SYNOPSIS
        Reports configuration, disk-chain and backing-object file lock evidence for a VM.
    .DESCRIPTION
        Uses the platform's pre-established vCenter and registered-host ESXi SSH
        sessions. Discovers current disk descriptors and API-exposed parents,
        follows their backing extents, and inspects actual vSAN object lock files
        or VMFS backing files as well as the registered VMX and descriptors.
        Uses vmfsfilelockinfo, with vmkfstools -D as a fallback, and maps owner
        MAC addresses to both physical and VMkernel NICs visible in vCenter.

        A lock on a powered-on VM can be expected. This command does not identify
        the lock-holding VM, clear locks, change power state, detach disks, restart
        services, or reboot hosts. Missing files, incomplete discovery, tool crashes
        and unrecognized results are Unknown, not Free. For NFS, visible vCenter
        disk attachments and host open-file matches are possible indicators only;
        lock ownership remains Unknown. Other datastore types are unsupported.
        An empty lock list or candidate list is not proof of no lock.
    .PARAMETER VmName
        Exact, unique vCenter VM name. Wildcard and code-injection characters are rejected.
    .EXAMPLE
        Get-VmFileLock -VmName 'application-vm'
    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Reported locks with VmName, PowerState, RegisteredHost, FilePath, FileKind,
        LockMode, OwnerMac and OwnerHost. Unknown or duplicate host mappings are
        reported as Unresolved or Ambiguous. NamedOutputs contains Locks and
        Inspections as JSON, plus InspectedFileCount, FailedFileCount,
        ReportStatus, Summary and NextStep. For NFS, NamedOutputs also contains
        PotentialHolders, OpenFiles and OpenFileChecks as JSON; no confirmed lock
        records are returned. NFS open-file lookup may initialize existing
        platform-provided lazy SSH sessions on visible hosts.
        ReportStatus is Incomplete when
        discovery, inspection or owner identification is incomplete; otherwise
        it is LocksObserved or NoLocksObserved. Customer messages do not include
        raw tool output, session objects or exception details.
    .NOTES
        Requires platform-provided ESXi SSH sessions; customers do not need ESXi credentials.
        Failed inspections/discovery emit warnings and increment FailedFileCount.
        Requires ESXi timeout with -t seconds; each SSH command is noninteractive
        and bounded. At most 128 unique files and 32 backing levels are inspected.
        No lock or disk file is modified or deleted. vSAN DOM ownership is not
        used as a substitute for file-lock ownership.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'AVS supplies the vCenter and SSH sessions as runtime globals.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Run Command captures user-facing diagnostics from the information stream.')]
    [CmdletBinding(PositionalBinding = $false)]
    [AVSAttribute(30, UpdatesSDDC = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, HelpMessage = 'Exact, unique vCenter VM name.')]
        [ValidateNotNullOrEmpty()]
        [string]$VmName
    )

    Set-Variable -Name NamedOutputs -Value @{} -Scope Global
    $sanitizedVmName = Limit-WildcardsandCodeInjectionCharacters -String $VmName
    if ([string]::IsNullOrWhiteSpace($VmName) -or $sanitizedVmName -cne $VmName) {
        throw 'VmName must be an exact name without wildcard or code-injection characters. Use the VM name from the vCenter inventory, not an Azure jumpbox name.'
    }
    if ($null -eq $global:DefaultVIServer) {
        throw 'No pre-established vCenter connection is available. Contact Microsoft support with the Run Command execution ID.'
    }
    if (-not $global:SSH_Sessions) {
        throw 'No pre-established ESXi SSH sessions are available. Contact Microsoft support with the Run Command execution ID.'
    }

    try {
        $vmMatches = @(Get-VM -Name $VmName -Server $global:DefaultVIServer -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null |
                Where-Object { $_.Name -eq $VmName })
    }
    catch {
        throw "Unable to look up VM '$VmName' in vCenter. Check the exact vCenter inventory name; if the problem persists, contact Microsoft support with the Run Command execution ID."
    }
    if ($vmMatches.Count -ne 1) {
        throw "Expected one VM named '$VmName' in the connected vCenter; found $($vmMatches.Count). Use an exact, unique vCenter inventory name."
    }

    $vm = $vmMatches[0]
    $registeredHost = $vm.VMHost.Name
    if ([string]::IsNullOrWhiteSpace($registeredHost)) {
        throw "The registered ESXi host for VM '$VmName' could not be determined. Contact Microsoft support with the Run Command execution ID."
    }
    if (-not $global:SSH_Sessions.ContainsKey($registeredHost)) {
        throw "No pre-established SSH session found for ESXi host '$registeredHost'. Contact Microsoft support with the Run Command execution ID."
    }
    $vmxPath = $vm.ExtensionData.Config.Files.VmPathName
    if ([string]::IsNullOrWhiteSpace($vmxPath)) {
        throw "The VMX path for VM '$VmName' could not be determined. Contact Microsoft support with the Run Command execution ID."
    }
    $targets = [ordered]@{}
    try {
        $targets[(ConvertTo-EsxiFilePath -DatastorePath $vmxPath)] = 'Configuration'
    }
    catch {
        throw "The VMX datastore path for VM '$VmName' is unsupported or unsafe. Contact Microsoft support."
    }
    try {
        $datastores = @(Get-Datastore -RelatedObject $vm -Server $global:DefaultVIServer -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null)
    }
    catch {
        throw "Unable to retrieve datastores for VM '$VmName'. Contact Microsoft support with the Run Command execution ID."
    }
    if ($datastores.Count -eq 0 -or @($datastores | Where-Object { $_.Type -notin 'VMFS', 'vsan', 'NFS', 'NFS41' }).Count -gt 0) {
        throw "The datastore type for VM '$VmName' is unsupported or unavailable. This is not an unlocked result. Contact Microsoft support."
    }
    try {
        $hardDisks = @(Get-HardDisk -VM $vm -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null)
    }
    catch {
        throw "Unable to retrieve virtual disks for VM '$VmName'. Contact Microsoft support with the Run Command execution ID."
    }
    if (@($datastores | Where-Object { $_.Type -in 'NFS', 'NFS41' }).Count -gt 0) {
        $namedOutputs = Get-NfsVmFileLockEvidence -Vm $vm -HardDisks $hardDisks -Datastores $datastores -Server $global:DefaultVIServer
        if ([System.Text.Encoding]::UTF8.GetByteCount(($namedOutputs | ConvertTo-Json -Compress)) -gt 32KB) {
            throw "File lock results for VM '$VmName' exceed the 32 KB NamedOutputs limit. Contact Microsoft support with the Run Command execution ID."
        }
        Set-Variable -Name NamedOutputs -Value $namedOutputs -Scope Global
        Write-Host $namedOutputs.Summary
        Write-Host $namedOutputs.NextStep
        return
    }
    try {
        $sshSession = $global:SSH_Sessions[$registeredHost].Value
        if ($null -eq $sshSession) {
            throw 'The session is unavailable.'
        }
    }
    catch {
        throw "Unable to initialize the pre-established SSH session for ESXi host '$registeredHost'. Contact Microsoft support with the Run Command execution ID."
    }
    try {
        $vmHosts = @(Get-VMHost -Server $global:DefaultVIServer -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null)
    }
    catch {
        throw "Unable to retrieve hosts for lock-owner identification. Contact Microsoft support with the Run Command execution ID."
    }
    $hostMacOwners = @{}
    foreach ($vmHost in $vmHosts) {
        foreach ($kind in 'VMKernel', 'Physical') {
            try {
                $arguments = @{ VMHost = $vmHost; Server = $global:DefaultVIServer; ErrorAction = 'Stop' }
                $arguments[$kind] = $true
                foreach ($adapter in @(Get-VMHostNetworkAdapter @arguments 3>$null 4>$null 5>$null 6>$null)) {
                    $adapterMac = if ($adapter.Mac) { $adapter.Mac } else { $adapter.MacAddress }
                    $normalizedMac = ([string]$adapterMac -replace '[:-]', '').ToLowerInvariant()
                    if ($normalizedMac -notmatch '^[0-9a-f]{12}$') {
                        continue
                    }
                    $hostMacOwners[$normalizedMac] = @(@($hostMacOwners[$normalizedMac]) + $vmHost.Name |
                            Where-Object { $_ } | Select-Object -Unique)
                }
            }
            catch {
                Write-Warning 'Some host network information could not be read. Lock owners may be unresolved.'
            }
        }
    }

    $inspections = [System.Collections.Generic.List[object]]::new()
    $descriptors = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $deadline = [DateTime]::UtcNow.AddMinutes(25)
    foreach ($hardDisk in $hardDisks) {
        $backing = $hardDisk.ExtensionData.Backing
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $depth = 0
        if ($null -eq $backing) {
            $inspections.Add([PSCustomObject]@{
                    FilePath = $hardDisk.Filename; Kind = 'Discovery'; Status = 'Unknown'
                    Source = 'API'; Detail = 'Disk backing is unavailable.'
                })
            Write-Warning "Disk backing unavailable for '$($hardDisk.Name)' on VM '$VmName'."
        }
        while ($null -ne $backing) {
            $depth++
            $descriptor = [string]$backing.FileName
            if ($depth -gt 32 -or -not $seen.Add($descriptor)) {
                $inspections.Add([PSCustomObject]@{
                        FilePath = $descriptor; Kind = 'Discovery'; Status = 'Unknown'
                        Source = 'API'; Detail = 'Cyclic or excessive backing chain.'
                    })
                Write-Warning "Cyclic or excessive backing chain for disk '$($hardDisk.Name)' on VM '$VmName'."
                break
            }
            $discoveryDetail = 'The disk backing path is unsupported or unsafe. Contact Microsoft support.'
            try {
                $path = ConvertTo-EsxiFilePath -DatastorePath $descriptor
                if ($descriptors.Add($path)) {
                    $targets[$path] = 'Descriptor'
                    if ($targets.Count -gt 128) {
                        $discoveryDetail = 'More than 128 file lock targets were discovered.'
                        throw $discoveryDetail
                    }
                    if ([DateTime]::UtcNow -gt $deadline) {
                        $discoveryDetail = 'The lock-inspection time limit was reached. Contact Microsoft support.'
                        throw $discoveryDetail
                    }
                    $discoveryDetail = 'The disk descriptor could not be read. Discovery is incomplete; contact Microsoft support.'
                    $read = Invoke-EsxiLockRead -Session $sshSession -Command ('head -c 262145 ' + (ConvertTo-EsxiShellArgument -Value $path))
                    if ($read.ExitStatus -ne 0) {
                        throw $discoveryDetail
                    }
                    if ($read.Text.Length -gt 262144) {
                        $discoveryDetail = 'Descriptor exceeds the 256 KB read limit. Discovery is incomplete; contact Microsoft support.'
                        throw $discoveryDetail
                    }
                    $extentCount = 0
                    foreach ($line in @($read.Text -split '\r?\n')) {
                        if ($line -notmatch '^\s*(RW|RDONLY|NOACCESS)\s+\d+\s+') {
                            continue
                        }
                        if ($line -notmatch '^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+(?:VMFS|VMFSSPARSE|VSANSPARSE|SESPARSE|SPARSE|FLAT)\s+"(?<Extent>[^"]+)"(?:\s+\d+)?\s*$') {
                            $discoveryDetail = 'Unsupported disk extent type; no unlocked conclusion is possible. Contact Microsoft support.'
                            throw $discoveryDetail
                        }
                        $discoveryDetail = 'A backing extent path is unsupported or unsafe. Contact Microsoft support.'
                        $extent = Resolve-EsxiExtentPath -Descriptor $path -Extent $Matches.Extent
                        $targets[$extent] = if ($extent.EndsWith('.lck')) { 'VsanObjectLock' } else { 'BackingExtent' }
                        if ($targets.Count -gt 128) {
                            $discoveryDetail = 'More than 128 file lock targets were discovered.'
                            throw $discoveryDetail
                        }
                        $extentCount++
                    }
                    if ($extentCount -eq 0) {
                        $discoveryDetail = 'No supported backing extents found in descriptor. Discovery is incomplete; contact Microsoft support.'
                        throw $discoveryDetail
                    }
                    if ($read.Text -match '(?im)^\s*parentFileNameHint\s*=' -and $null -eq $backing.Parent) {
                        $discoveryDetail = 'Descriptor has a parent hint but the API did not expose its parent. Discovery is incomplete; contact Microsoft support.'
                        throw $discoveryDetail
                    }
                }
            }
            catch {
                $inspections.Add([PSCustomObject]@{
                        FilePath = $descriptor; Kind = 'Discovery'; Status = 'Unknown'
                        Source = 'Descriptor/API'; Detail = $discoveryDetail
                    })
                Write-Warning "Backing discovery incomplete for '$descriptor' on VM '$VmName': $discoveryDetail"
            }
            $backing = $backing.Parent
        }
        if ($targets.Count -gt 128) {
            throw "More than 128 file lock targets were discovered for VM '$VmName'. Contact Microsoft support with the Run Command execution ID."
        }
    }

    $locks = [System.Collections.Generic.List[object]]::new()
    $inspectedFileCount = 0
    foreach ($filePath in $targets.Keys) {
        $details = [System.Collections.Generic.List[string]]::new()
        $parsed = $null
        try {
            if ([DateTime]::UtcNow -gt $deadline) {
                throw 'The bounded lock-inspection time budget was exhausted.'
            }
            $quoted = ConvertTo-EsxiShellArgument -Value $filePath
            $info = $null
            try {
                $info = Invoke-EsxiLockRead -Session $sshSession -Command ("test -f $quoted && vmfsfilelockinfo -p $quoted")
                $parsed = ConvertFrom-EsxiLockInfo -Text $info.Text -ExitStatus $info.ExitStatus
            }
            catch {
                $details.Add('The primary lock check could not complete.')
            }
            if (-not $parsed) {
                $details.Add('The primary lock check did not return usable evidence; the fallback tool was tried.')
                if ($info.Text -match 'Traceback|CheckFirewallRule|ValueError') {
                    Write-Warning "A lock-inspection tool did not complete for '$filePath'; partial output is not a completed inspection."
                }
                if ([DateTime]::UtcNow -gt $deadline) {
                    throw 'The bounded lock-inspection time budget was exhausted.'
                }
                $dump = Invoke-EsxiLockRead -Session $sshSession -Command ("test -f $quoted && vmkfstools -D $quoted")
                $parsed = ConvertFrom-EsxiLockDump -Text $dump.Text -ExitStatus $dump.ExitStatus
                if ($parsed -and $parsed.Status -eq 'Free' -and
                    $info.Text -match '(?i)is locked in .+? mode by host having mac address|\bgen\s+\d+,\s*mode\s+[1-3],') {
                    $parsed = $null
                    $details.Add('Conflicting evidence: incomplete primary lock ownership and a free fallback result.')
                }
                if (-not $parsed) {
                    $details.Add('The lock tools did not return a completed, recognized result. The file may be unavailable; contact Microsoft support.')
                }
            }
        }
        catch {
            $details.Add('The lock check could not complete. The file may be unavailable or the connection may have timed out. Contact Microsoft support.')
        }
        if ($parsed) {
            $inspectedFileCount++
            $inspections.Add([PSCustomObject]@{
                    FilePath = $filePath; Kind = $targets[$filePath]; Status = $parsed.Status
                    Source = $parsed.Source; Detail = ($details -join "`n")
                })
            foreach ($ownerMac in $parsed.OwnerMacs) {
                $ownerNames = @($hostMacOwners[$ownerMac -replace ':', ''] | Where-Object { $_ })
                $ownerHost = if ($ownerNames.Count -eq 1) {
                    $ownerNames[0]
                }
                elseif ($ownerNames.Count -gt 1) {
                    'Ambiguous: ' + ($ownerNames -join ', ')
                }
                else {
                    'Unresolved'
                }
                $locks.Add([PSCustomObject]@{
                        VmName = $vm.Name; PowerState = [string]$vm.PowerState; RegisteredHost = $registeredHost
                        FilePath = $filePath; FileKind = $targets[$filePath]; LockMode = $parsed.LockMode
                        OwnerMac = $ownerMac; OwnerHost = $ownerHost
                    })
            }
        }
        else {
            Write-Warning "Lock status Unknown for '$filePath' on VM '$VmName'. Missing files are not proof of no lock."
            $inspections.Add([PSCustomObject]@{
                    FilePath = $filePath; Kind = $targets[$filePath]; Status = 'Unknown'
                    Source = 'Unavailable'; Detail = ($details -join "`n")
                })
        }
    }

    if ($inspectedFileCount -eq 0) {
        throw "No file lock inspections completed for VM '$VmName'. Contact Microsoft support."
    }
    $failedFileCount = @($inspections | Where-Object Status -EQ 'Unknown').Count
    $lockedFileCount = @($inspections | Where-Object Status -EQ 'Locked').Count
    $unresolvedOwnerCount = @($locks | Where-Object { $_.OwnerHost -eq 'Unresolved' -or $_.OwnerHost.StartsWith('Ambiguous: ') }).Count
    $summary = "VM '$VmName' ($($vm.PowerState)), registered host '$registeredHost': inspected $inspectedFileCount file(s); locks observed on $lockedFileCount file(s); incomplete checks $failedFileCount."
    if ($failedFileCount -gt 0 -or $unresolvedOwnerCount -gt 0) {
        $reportStatus = 'Incomplete'
        $summary += " Inspection or owner identification is incomplete; $unresolvedOwnerCount owner record(s) are unresolved or ambiguous. Unknown is not Free."
        $nextStep = 'Contact Microsoft support with the Run Command execution ID and this report. Do not clear locks or delete disk files.'
    }
    elseif ($locks.Count -gt 0) {
        $reportStatus = 'LocksObserved'
        $summary += ' Locks on a running VM can be normal; this report does not identify the holding VM or process.'
        $nextStep = 'If a VM operation is blocked, contact Microsoft support with this report. Do not clear locks or delete disk files based only on this report.'
    }
    else {
        $reportStatus = 'NoLocksObserved'
        $summary += ' No locks were observed on the inspected targets. This does not prove that no lock exists.'
        $nextStep = 'If the operation is still failing, contact Microsoft support with the Run Command execution ID and this report. No remediation was performed.'
    }
    $namedOutputs = @{
        Locks              = ConvertTo-Json -InputObject $locks.ToArray() -Depth 4 -Compress
        Inspections        = ConvertTo-Json -InputObject $inspections.ToArray() -Depth 4 -Compress
        InspectedFileCount = $inspectedFileCount
        FailedFileCount    = $failedFileCount
        ReportStatus       = $reportStatus
        Summary            = $summary
        NextStep           = $nextStep
    }
    if ([System.Text.Encoding]::UTF8.GetByteCount(($namedOutputs | ConvertTo-Json -Compress)) -gt 32KB) {
        throw "File lock results for VM '$VmName' exceed the 32 KB NamedOutputs limit. Contact Microsoft support with the Run Command execution ID."
    }
    Set-Variable -Name NamedOutputs -Value $namedOutputs -Scope Global
    Write-Host $summary
    Write-Host $nextStep
    $locks.ToArray()
}

function Get-EsxtopData {
    <#
    .SYNOPSIS
        Collects esxtop performance data from an ESXi host via the vCenter Esxtop service API.

    .DESCRIPTION
        Collects batch-mode esxtop snapshots from a single ESXi host via the vCenter ServiceManager
        API (no SSH) and uploads the resulting CSV to the cluster's vSAN datastore (or a
        customer-specified datastore via OutputDatastoreName).

    .PARAMETER ClusterName
        The name of the vSphere cluster containing the target ESXi host.

    .PARAMETER EsxiHostName
        The ESXi host name or prefix. The first connected host matching this prefix is used.

    .PARAMETER Iterations
        Number of FetchStats snapshots. Combined with IntervalSeconds, total spacing between the
        first and last sample must not exceed 30 seconds: (Iterations - 1) * IntervalSeconds <= 30.

    .PARAMETER IntervalSeconds
        Seconds to wait after each sample before the next (not applied after the last sample).
        Range 2-30. The minimum of 2 seconds aligns with esxtop's minimum sampling interval.

    .PARAMETER OutputDatastoreName
        Name of the datastore to upload the CSV to. When omitted, defaults to the first vSAN
        datastore on the cluster. Specify this to use a non-vSAN datastore or when automatic
        vSAN discovery does not find the desired target.

    .NOTES
        Get-View emits a non-fatal "Invalid property" error for ServiceManager and Esxtop service
        objects but still returns a usable object. ErrorAction SilentlyContinue suppresses the noise.
        The returned object is validated via Get-Member before use.

        The Esxtop SimpleCommand API (CounterInfo, FetchStats, FreeStats) is not covered in the
        official vSphere API reference. The approach used here is based on:
        - https://williamlam.com/2017/02/using-the-vsphere-api-in-vcenter-server-to-collect-esxtop-vscsistats-metrics.html
        - https://github.com/lamw/vmware-scripts/blob/master/powershell/Get-EsxtopAPI.ps1
    #>

    [CmdletBinding()]
    [AVSAttribute(30, UpdatesSDDC = $false)]
    param(
        [Parameter(
            Mandatory = $true,
            HelpMessage = 'Name of the vSphere cluster containing the target ESXi host.')]
        [ValidateNotNullOrEmpty()]
        [string]$ClusterName,

        [Parameter(
            Mandatory = $true,
            HelpMessage = 'ESXi host name or name prefix. The first matching host will be used.')]
        [ValidateNotNullOrEmpty()]
        [string]$EsxiHostName,

        [Parameter(
            Mandatory = $false,
            HelpMessage = 'Number of FetchStats snapshots (spacing (Iterations-1)*IntervalSeconds must be <= 30s).')]
        [ValidateRange(1, 6)]
        [int]$Iterations = 6,

        [Parameter(
            Mandatory = $false,
            HelpMessage = 'Seconds between snapshots (2-30; with Iterations, total spacing <= 30s).')]
        [ValidateRange(2, 30)]
        [int]$IntervalSeconds = 5,

        [Parameter(
            Mandatory = $false,
            HelpMessage = 'Name of the datastore for CSV upload. Defaults to the first vSAN datastore on the cluster.')]
        [ValidateNotNullOrEmpty()]
        [string]$OutputDatastoreName
    )

    $EsxiHostName = Limit-WildcardsandCodeInjectionCharacters -String $EsxiHostName
    $ClusterName = Limit-WildcardsandCodeInjectionCharacters -String $ClusterName
    if ($PSBoundParameters.ContainsKey('OutputDatastoreName')) {
        $OutputDatastoreName = Limit-WildcardsandCodeInjectionCharacters -String $OutputDatastoreName
    }

    $samplingSpanSec = [Math]::Max(0, $Iterations - 1) * $IntervalSeconds
    if ($samplingSpanSec -gt 30) {
        throw ("Esxtop sampling is limited to 30 seconds between the first and last sample: " +
            "(Iterations-1)*IntervalSeconds must be <= 30. Current spacing is ${samplingSpanSec}s " +
            "(Iterations=$Iterations, IntervalSeconds=$IntervalSeconds).")
    }

    $cluster = Get-Cluster -Name $ClusterName -ErrorAction Stop
    $vmHost = $cluster | Get-VMHost |
        Where-Object { $_.Name -like "$EsxiHostName*" -and $_.ConnectionState -eq 'Connected' } |
        Select-Object -First 1

    if ($null -eq $vmHost) {
        throw "No connected ESXi host matching '$EsxiHostName' found in cluster '$ClusterName'."
    }

    Write-Host "Target host: $($vmHost.Name)"

    # Get ServiceManager via Get-View (emits non-fatal error but returns usable object)
    $serviceManager = Get-View ($global:DefaultVIServer.ExtensionData.Content.ServiceManager) -Property "" -ErrorAction SilentlyContinue
    if ($null -eq $serviceManager) {
        throw "Could not resolve ServiceManager via Get-View."
    }
    if (-not (Get-Member -InputObject $serviceManager -Name "QueryServiceList")) {
        throw "ServiceManager object is missing QueryServiceList method. MoRef may be invalid."
    }

    # Query services on the target host
    $locationString = "vmware.host." + $vmHost.Name
    $services = $serviceManager.QueryServiceList($null, $locationString)
    if (-not $services) {
        throw "No services found at location '$locationString'."
    }

    $esxtopService = $null
    foreach ($svc in $services) {
        if ($svc.ServiceName -eq "Esxtop") {
            $esxtopService = $svc
            break
        }
    }
    if ($null -eq $esxtopService) {
        $available = ($services | ForEach-Object { $_.ServiceName }) -join ', '
        throw "Esxtop service not found on host $($vmHost.Name). Available: $available"
    }

    $esxtopView = Get-View $esxtopService.Service -Property "" -ErrorAction SilentlyContinue
    if ($null -eq $esxtopView) {
        throw "Could not resolve Esxtop service view via Get-View."
    }
    if (-not (Get-Member -InputObject $esxtopView -Name "ExecuteSimpleCommand")) {
        throw "Esxtop service view is missing ExecuteSimpleCommand method. MoRef may be invalid."
    }

    # CounterInfo
    $esxtopView.ExecuteSimpleCommand("CounterInfo") | Out-Null

    # FetchStats loop — collect samples to local temp file, then upload to vSAN datastore
    $hostShort = $vmHost.Name.Split('.')[0]
    $runTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $csvFileName = "esxtop_${hostShort}_${runTimestamp}.csv"
    $tempCsv = Join-Path ([System.IO.Path]::GetTempPath()) $csvFileName

    Write-Host "Collecting $Iterations samples from $($vmHost.Name) (interval=${IntervalSeconds}s)..."
    '"Timestamp","SampleNumber","RawData"' | Out-File -FilePath $tempCsv -Encoding UTF8
    $totalBytes = 0

    for ($i = 1; $i -le $Iterations; $i++) {
        $stats = $esxtopView.ExecuteSimpleCommand("FetchStats")

        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $escaped = $stats -replace '"', '""'
        $csvRow = '"' + $timestamp + '",' + $i + ',"' + $escaped + '"'
        $csvRow | Out-File -FilePath $tempCsv -Encoding UTF8 -Append
        $totalBytes += $stats.Length

        $pct = [math]::Round(($i / $Iterations) * 100)
        $dataKB = [math]::Round($totalBytes / 1024, 1)
        Write-Host "Sample $i/$Iterations (${pct}%) - ${dataKB} KB collected"

        if ($i -lt $Iterations) {
            Start-Sleep -Seconds $IntervalSeconds
        }
    }

    # FreeStats
    try {
        $esxtopView.ExecuteSimpleCommand("FreeStats") | Out-Null
    }
    catch {
        Write-Warning "FreeStats call failed: $($_.Exception.Message)"
    }

    # Upload CSV to datastore
    try {
        if ($PSBoundParameters.ContainsKey('OutputDatastoreName')) {
            $datastore = Get-Datastore -Name $OutputDatastoreName -ErrorAction Stop
        }
        else {
            $datastore = Get-Datastore -RelatedObject $cluster -ErrorAction SilentlyContinue |
                Where-Object { $_.Type -eq 'vsan' -or $_.Name -like '*vsan*' -or $_.Name -like '*vsanDatastore*' } |
                Select-Object -First 1
        }

        if ($null -eq $datastore) {
            Write-Warning ("No vSAN datastore found on cluster '$ClusterName'. CSV saved locally at $tempCsv. " +
                "Use -OutputDatastoreName to specify an accessible datastore.")
        }
        else {
            $driveName = "esxtopUpload"
            if (Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue) {
                Remove-PSDrive -Name $driveName -Force -ErrorAction SilentlyContinue
            }
            New-PSDrive -Name $driveName -Location $datastore -PSProvider VimDatastore -Root "\" -ErrorAction Stop | Out-Null

            $destFolder = "${driveName}:\esxtop_output"
            if (-not (Test-Path $destFolder -ErrorAction SilentlyContinue)) {
                New-Item -Path $destFolder -ItemType Directory -ErrorAction Stop | Out-Null
                if (-not (Test-Path $destFolder -ErrorAction SilentlyContinue)) {
                    throw "Failed to create esxtop_output folder on datastore [$($datastore.Name)]."
                }
            }

            $destFile = "$destFolder\$csvFileName"
            Copy-DatastoreItem -Item $tempCsv -Destination $destFile -Force -ErrorAction Stop
            $fileSizeKB = [math]::Round((Get-Item $tempCsv).Length / 1024, 1)
            Write-Host "Uploaded ${fileSizeKB} KB to [$($datastore.Name)] esxtop_output/$csvFileName"
        }
    }
    catch {
        Write-Warning "Datastore upload failed: $($_.Exception.Message)"
    }

    Write-Host "Esxtop collection complete. $Iterations samples from $($vmHost.Name)."
}
