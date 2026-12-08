<#
.SYNOPSIS
    Install Bloatrail on Windows.

.DESCRIPTION
    irm https://raw.githubusercontent.com/Juuzoe/bloatrail/main/install.ps1 | iex

    Downloads the release archive for this machine, checks it against the
    published checksum and, for release 0.5.0 and later, against the signed
    build provenance using the GitHub CLI, then copies the binaries into place. Nothing is
    installed system-wide and no registry keys are written beyond the user's
    PATH.

    Piping to iex leaves no way to pass parameters, so the options are
    environment variables:

      $env:BLOATRAIL_VERSION      = 'v0.5.0'   # install a specific tag
      $env:BLOATRAIL_INSTALL_DIR  = 'C:\tools' # install somewhere else
      $env:BLOATRAIL_NO_VERIFY    = '1'        # proceed without a checksum or,
                                               # from 0.5.0 on, without provenance
#>

# Everything lives in a function so that `iex` does not leave StrictMode and
# ErrorActionPreference altered in the caller's session: both are scoped here.
function Install-Bloatrail {
    [CmdletBinding()]
    param(
        [string] $Version,
        [string] $InstallDir,
        [switch] $NoVerify
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $repo = 'Juuzoe/bloatrail'

    function Write-Info { param([string] $Message) Write-Host $Message }

    # TLS 1.2 is not the default on Windows PowerShell 5.1, and GitHub requires it.
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # --- what are we running on? --------------------------------------------

    # PROCESSOR_ARCHITECTURE describes the *process*, so a 64-bit x64
    # PowerShell emulated on an ARM64 machine reports AMD64. Ask the OS.
    $target = $null
    try {
        switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
            'Arm64' { $target = 'aarch64-pc-windows-msvc' }
            'X64'   { $target = 'x86_64-pc-windows-msvc' }
        }
    } catch {
        # Older hosts without RuntimeInformation fall through to the variables.
    }
    if (-not $target) {
        $arch = $env:PROCESSOR_ARCHITECTURE
        if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
        $target = switch ($arch) {
            'ARM64' { 'aarch64-pc-windows-msvc' }
            'AMD64' { 'x86_64-pc-windows-msvc' }
            default {
                throw "Unsupported processor architecture '$arch'. Build from source with: cargo install --git https://github.com/$repo"
            }
        }
    }

    # --- which release? ------------------------------------------------------

    if (-not $Version) { $Version = $env:BLOATRAIL_VERSION }
    if (-not $Version) {
        # releases/latest redirects to the newest tag. Reading the redirect
        # avoids the REST API, which answers 403 once a shared address has
        # spent its 60 unauthenticated requests an hour, so the API is only
        # the fallback.
        try {
            $request = [System.Net.WebRequest]::Create("https://github.com/$repo/releases/latest")
            $request.Method = 'HEAD'
            $request.AllowAutoRedirect = $false
            $response = $request.GetResponse()
            try { $location = $response.Headers['Location'] } finally { $response.Close() }
            if ($location -match '/releases/tag/([^/?]+)') { $Version = $Matches[1] }
        } catch {
            $Version = $null
        }
    }
    if (-not $Version) {
        try {
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -UseBasicParsing
            $Version = $release.tag_name
        } catch {
            throw "Could not determine the latest version. Set `$env:BLOATRAIL_VERSION to a tag, or see https://github.com/$repo/releases"
        }
    }

    if (-not $InstallDir) { $InstallDir = $env:BLOATRAIL_INSTALL_DIR }
    if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\Bloatrail' }
    if (-not $NoVerify) { $NoVerify = ($env:BLOATRAIL_NO_VERIFY -eq '1') }

    $archive = "bloatrail-$Version-$target.zip"
    $url = "https://github.com/$repo/releases/download/$Version/$archive"
    $temp = Join-Path ([IO.Path]::GetTempPath()) ("bloatrail-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp -Force | Out-Null

    try {
        Write-Info "Downloading Bloatrail $Version for $target"
        $zip = Join-Path $temp $archive
        try {
            Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        } catch {
            throw "Could not download $url`nCheck https://github.com/$repo/releases for the available builds."
        }

        # Fetching the checksum file is allowed to fail; comparing against it is
        # not. The two are separate so a mismatch can never be mistaken for a
        # network problem and swallowed. Windows PowerShell and PowerShell 7
        # raise different exception types, so the fetch catches everything.
        $sums = Join-Path $temp 'SHA256SUMS'
        $reason = $null
        try {
            Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/$Version/SHA256SUMS" -OutFile $sums -UseBasicParsing
        } catch {
            $reason = 'the checksum file could not be downloaded'
        }

        if (-not $reason) {
            $line = Select-String -Path $sums -Pattern ([regex]::Escape($archive)) | Select-Object -First 1
            if (-not $line) {
                $reason = "SHA256SUMS lists no entry for $archive"
            } else {
                $expected = (($line.Line -split '\s+') | Where-Object { $_ })[0]
                $actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
                if ($actual -ne $expected.ToLower()) {
                    throw "Checksum mismatch for $archive`n  expected $expected`n  got      $actual`nThe download does not match what the release publishes. Nothing was installed."
                }
                Write-Info 'Checksum verified'
            }
        }

        # Refuse rather than install something unchecked, unless told otherwise:
        # skipping quietly would make a tampered download look like a normal one.
        if ($reason) {
            if (-not $NoVerify) {
                throw "Cannot verify the download: $reason`nSet `$env:BLOATRAIL_NO_VERIFY = '1' to install anyway, or download the archive and check it by hand: https://github.com/$repo/releases"
            }
            Write-Warning "Installing without verifying the download: $reason"
        }

        # The checksum file comes from the same release as the archive, so it
        # catches corruption but not a deliberate swap of both. The provenance
        # bundle is signed by the release workflow itself, and the GitHub CLI
        # checks that signature. Native commands run with ErrorActionPreference
        # relaxed so that Windows PowerShell does not turn their stderr into a
        # terminating error; the exit code decides.
        #
        # Releases before 0.5.0 were published before provenance was signed, so
        # for them alone the checksum is all there is. A tag that cannot be read
        # as MAJOR.MINOR.PATCH is treated as new, so an odd name never relaxes
        # the check.
        $plain = ($Version -replace '^v', '') -replace '[-+].*$', ''
        $hasProvenance = $true
        if ($plain -match '^\d+\.\d+\.\d+$' -and [version]$plain -lt [version]'0.5.0') {
            $hasProvenance = $false
        }

        if (-not $hasProvenance) {
            Write-Warning "Build provenance not checked: $Version predates signed provenance (releases before 0.5.0 have none). Relying on the checksum alone."
        } else {
            # From here a missing check is treated like a missing checksum:
            # anyone able to replace the archive could also delete the bundle.
            $provenanceReason = $null
            $gh = Get-Command gh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            $ghReady = $false
            if ($gh) {
                $saved = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    & $gh.Source attestation verify --help *> $null
                    $ghReady = ($LASTEXITCODE -eq 0)
                } catch {
                    $ghReady = $false
                } finally {
                    $ErrorActionPreference = $saved
                }
            }

            $bundle = Join-Path $temp 'provenance.sigstore.jsonl'
            if (-not $ghReady) {
                $provenanceReason = 'checking the signed build provenance needs the GitHub CLI (gh 2.49 or newer), which is not installed. Install it from https://cli.github.com and re-run'
            } else {
                try {
                    Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/$Version/provenance.sigstore.jsonl" -OutFile $bundle -UseBasicParsing
                } catch {
                    $provenanceReason = 'the provenance bundle (provenance.sigstore.jsonl) is missing from the release or could not be downloaded'
                }
            }

            if ($provenanceReason) {
                if (-not $NoVerify) {
                    throw "Cannot verify the download: $provenanceReason`nSet `$env:BLOATRAIL_NO_VERIFY = '1' to install anyway, or check it by hand: https://github.com/$repo#verifying-a-release"
                }
                Write-Warning "Installing without verifying build provenance: $provenanceReason"
            } else {
                $saved = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    & $gh.Source attestation verify $zip --repo $repo --bundle $bundle --signer-workflow "$repo/.github/workflows/release.yml" | Out-Null
                    $verified = ($LASTEXITCODE -eq 0)
                } catch {
                    $verified = $false
                } finally {
                    $ErrorActionPreference = $saved
                }
                if (-not $verified) {
                    throw "Build provenance verification failed for $archive`ngh could not confirm that the archive was built by the $repo release workflow; its output above says why. Nothing was installed."
                }
                Write-Info 'Build provenance verified'
            }
        }

        Expand-Archive -Path $zip -DestinationPath $temp -Force
        $payload = Join-Path $temp "bloatrail-$Version-$target"
        if (-not (Test-Path $payload)) { throw 'The archive did not contain the expected folder.' }

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $installed = @()
        Get-ChildItem -Path $payload -Filter '*.exe' | ForEach-Object {
            Copy-Item $_.FullName -Destination $InstallDir -Force
            $installed += $_.Name
            Write-Info "Installed $($_.Name)"
        }
        if (-not $installed) { throw 'The archive contained no executables.' }

        Add-ToUserPath -Directory $InstallDir

        Write-Info ''
        Write-Info "Bloatrail $Version is installed in $InstallDir"
        Write-Info 'Try it:  bloatrail scan'
        if ($installed -contains 'bloatrail-gui.exe') {
            Write-Info 'Desktop app:  bloatrail-gui'
        }
    } finally {
        Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Add-ToUserPath {
    param([Parameter(Mandatory)] [string] $Directory)

    # [Environment]::GetEnvironmentVariable expands %VAR% references, and
    # writing the expanded result back would replace entries like
    # %JAVA_HOME%\bin with whatever they happen to point at today. Read and
    # write through the registry instead, preserving the value's kind.
    $written = $false
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $current = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $kind = if ($key.GetValueNames() -contains 'Path') { $key.GetValueKind('Path') } else { 'ExpandString' }

        $entries = @($current -split ';' | Where-Object { $_ })
        if ($entries -notcontains $Directory) {
            $key.SetValue('Path', (($entries + $Directory) -join ';'), $kind)
            $written = $true
            Write-Host "Added $Directory to your PATH"
        }
    } finally {
        if ($key) { $key.Dispose() }
    }

    # Tell running programs (Explorer, Terminal, VS Code) that the environment
    # changed, so new processes they start see the new PATH without a logout.
    # Best effort: a failure here must not fail the install.
    if ($written) {
        try {
            if (-not ('Bloatrail.NativeMethods' -as [type])) {
                Add-Type -Namespace Bloatrail -Name NativeMethods -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam,
    uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);
'@
            }
            $HWND_BROADCAST = [IntPtr]0xffff
            $WM_SETTINGCHANGE = 0x1A
            $SMTO_ABORTIFHUNG = 0x2
            $result = [UIntPtr]::Zero
            [void][Bloatrail.NativeMethods]::SendMessageTimeout(
                $HWND_BROADCAST, $WM_SETTINGCHANGE, [UIntPtr]::Zero, 'Environment',
                $SMTO_ABORTIFHUNG, 5000, [ref]$result)
        } catch {
            Write-Warning "Could not notify running programs of the PATH change; open a new terminal or sign out and in to pick it up. ($($_.Exception.Message))"
        }
    }

    # Make it usable in this session too, so the next line of advice works.
    if (($env:Path -split ';') -notcontains $Directory) {
        $env:Path = $env:Path.TrimEnd(';') + ';' + $Directory
    }
}

Install-Bloatrail
