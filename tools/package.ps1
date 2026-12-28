#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z')][string] $Version,
    [switch] $Development,
    [string] $NsisDirectory,
    [switch] $Bridge,
    [ValidateSet('amd64','arm64')][string[]] $Architecture = @('amd64','arm64'),
    [Parameter(Mandatory)][string] $OutputDirectory,
    # Build with an empty Go build cache instead of the local one. Slower; it
    # removes the local cache as an input.
    [switch] $CleanBuildCache
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$output = [IO.Path]::GetFullPath($OutputDirectory, (Get-Location).ProviderPath)
$root = Split-Path -Parent $PSScriptRoot
if ($NsisDirectory) {
    $NsisDirectory = (Resolve-Path -LiteralPath $NsisDirectory).ProviderPath
} elseif (!$Development -and !$Bridge) {
    throw 'Prepare the pinned NSIS compiler with tools/prepare-nsis.sh and pass -NsisDirectory for a release build.'
}
$relative = [IO.Path]::GetRelativePath($root, $output)
if (-not [IO.Path]::IsPathRooted($relative) -and $relative -ne '..' -and -not $relative.StartsWith('..' + [IO.Path]::DirectorySeparatorChar)) {
    throw 'OutputDirectory must be outside the source checkout.'
}
function Invoke-Native([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit $LASTEXITCODE." }
}

function Read-ReleaseBytes([string] $Path, [bool] $Text) {
    $source = Get-Item -LiteralPath $Path
    if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unexpected linked or non-file path: $Path" }
    $bytes = [IO.File]::ReadAllBytes($source.FullName)
    if ($Text) {
        # Latin1 round-trips bytes; change only CRLF, not BOM or encoding.
        $bytes = [Text.Encoding]::Latin1.GetBytes([Text.Encoding]::Latin1.GetString($bytes).Replace("`r`n", "`n"))
    }
    return ,$bytes
}

function Get-BlobHash([byte[]] $Bytes) {
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA1)
    try {
        $hash.AppendData([Text.Encoding]::ASCII.GetBytes("blob $($Bytes.Length)`0"))
        $hash.AppendData($Bytes)
        return [BitConverter]::ToString($hash.GetHashAndReset()).Replace('-', '').ToLowerInvariant()
    } finally { $hash.Dispose() }
}

function Get-Sha256([byte[]] $Bytes) {
    return [BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($Bytes)).Replace('-', '').ToLowerInvariant()
}

Push-Location $root
$original = @{}
$buildEnv = [ordered]@{ GOENV = 'off'; GOWORK = 'off'; GOFLAGS = ''; GOEXPERIMENT = ''; GOTOOLCHAIN = 'local'; GOPROXY = 'off'; GOSUMDB = 'off'; CGO_ENABLED = '0'; GOAMD64 = 'v1'; GOARM64 = 'v8.0'; GOOS = $null; GOARCH = $null }
foreach ($key in $buildEnv.Keys) { $original[$key] = [Environment]::GetEnvironmentVariable($key) }
$original['NSISDIR'] = [Environment]::GetEnvironmentVariable('NSISDIR')
$original['GOCACHE'] = [Environment]::GetEnvironmentVariable('GOCACHE')
try {
    $commit = Invoke-Native git @('rev-parse','HEAD')
    if ($commit -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Expected a full SHA-1 release commit.' }
    # The commit read here is the commit the build names. Every comparison below
    # is against this commit, never against whatever HEAD is later, and the build
    # is refused if HEAD moved while it ran.
    function Assert-HeadUnmoved {
        # The build itself runs in a snapshot outside the checkout; ask the checkout.
        $now = Invoke-Native git @('-C',$root,'rev-parse','HEAD')
        if ($now -cne $commit) { throw "HEAD moved from $commit to $now during the build. Nothing was packaged; start again from the commit you mean to build." }
    }
    $legalFiles = @('LICENSE','NOTICE','THIRD-PARTY-NOTICES')
    # The Linux agent embeds this systemd template. Only the build snapshot
    # needs its exact @-qualified name.
    $agentConfigTestUnit = 'deploy/vernimp-config-test@.service'
    $sourceOnlyDeploy = @('deploy/agent_linux.go', $agentConfigTestUnit, 'deploy/get-vernimp.sh')
    $bridgeOmissions = @('deploy/backup-hook.sh','deploy/vernimp-agent.service',
        'deploy/vernimp-agent-watchdog.service','deploy/vernimp-agent-watchdog.path')
    $assetRoots = @('web/static','web/brand','deploy') + $legalFiles
    # The web package embeds the supervised console, cause fragments and Windows tray identity.
    # These inputs are compiled in as sources and also shipped as assets.
    # legal.go embeds the license texts, which are therefore sources as well.
    # tools/winres writes the Windows agent's version and icon resources.
    $sourceRoots = @('cmd','internal','worker/windows','web','tools/winres','legal.go','go.mod','go.sum')
    $buildRoots = $sourceRoots + $assetRoots
    if (-not $Development) {
        $dirty = @(Invoke-Native git @('status','--porcelain=v1','--untracked-files=all'))
        $extra = @(Invoke-Native git (@('ls-files','--others','--') + $buildRoots))
        if ($dirty.Count -ne 0 -or $extra.Count -ne 0) { throw "Refusing to package $Version from a dirty checkout, including ignored untracked build inputs. Commit the changes first or use -Development." }
        Invoke-Native git @('diff','--cached','--quiet',$commit,'--')
        $flags = @(Invoke-Native git @('ls-files','-v'))
        if ($flags | Where-Object { $_ -cmatch '^[a-zS] ' }) { throw 'Refusing to package with assume-unchanged or skip-worktree files. Clear those index flags or use -Development.' }
    }

    # Every build input, from HEAD, the index and the working tree together. The
    # bytes used for the build are the working bytes read here, once; they are
    # compared with the committed blobs, not with Git's filtered view, so a
    # smudge or clean filter, an index flag or a hidden file cannot make a
    # changed input look committed. The scan covers the build and asset roots
    # only: files elsewhere in the repository never enter a release.
    $headBlobs = @{}
    foreach ($line in (Invoke-Native git (@('ls-tree','-r',$commit,'--') + $buildRoots))) {
        $meta, $file = $line -split "`t", 2
        if ($meta -cnotmatch '\A100(?:644|755) blob ([0-9a-f]{40})\z') { throw "Unexpected input type in commit $commit (link, submodule or non-regular file)." }
        $headBlobs[$file] = $Matches[1]
    }
    $indexMeta = @{}
    foreach ($line in (Invoke-Native git (@('ls-files','--stage','--eol','--') + $buildRoots))) {
        $index, $meta, $file = $line -split "`t", 3
        if ($index -cnotmatch '\A100(?:644|755) ([0-9a-f]{40}) 0\z') { throw 'Unexpected tracked input type or index stage.' }
        $indexMeta[$file] = $meta
    }
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($file in (@($headBlobs.Keys) + @($indexMeta.Keys) + @(Invoke-Native git (@('ls-files','--others','--') + $buildRoots)))) {
        if ($file -cne $agentConfigTestUnit -and $file -cnotmatch '\A[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*\z') { throw 'Unexpected non-portable build input.' }
        if ($file -cnotmatch '\Aweb/brand/_review/') { [void] $names.Add($file) }
    }
    $sorted = [string[]] $names
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $sources = [ordered]@{}
    $assets = [ordered]@{}
    $dirtyLines = [Collections.Generic.List[string]]::new()
    foreach ($file in $sorted) {
        $inHead = $headBlobs.ContainsKey($file)
        $present = Test-Path -LiteralPath $file -PathType Leaf
        $bytes = $null
        if ($present) {
            if ($indexMeta.ContainsKey($file)) {
                $meta = $indexMeta[$file]
                $text = $meta -notmatch 'attr/-text\b' -and ($meta -match 'attr/text(?:\s|$)' -or $meta -notmatch '^i/-text\s')
                $bytes = Read-ReleaseBytes $file $text
            } else {
                # Not tracked: text unless it holds a NUL byte.
                $bytes = Read-ReleaseBytes $file ([Array]::IndexOf((Read-ReleaseBytes $file $false), [byte] 0) -lt 0)
            }
        } elseif (-not $inHead) {
            continue
        }
        $state = $null
        if (-not $present) { $state = 'deleted' }
        elseif (-not $inHead) { $state = 'added' }
        elseif ((Get-BlobHash $bytes) -cne $headBlobs[$file]) { $state = 'modified' }
        if ($state) {
            $dirtyLines.Add("$state`t$file`t" + $(if ($present) { Get-Sha256 $bytes } else { '-' }))
        }
        if (-not $present) { continue }
        if ($file -ceq $agentConfigTestUnit -or $file -cmatch '^(cmd/|internal/|worker/windows/|tools/winres/[^/]+\.go$|web/[^/]+\.go$|web/static/(causes/[^/]+\.js|fonts/[^/]+\.ttf|index\.html|[^/]+\.(css|js))$|web/brand/(brand\.json|icon-(192|512)\.png|favicon\.svg|favicon-32\.png|apple-touch-icon\.png|sign-in-art\.jpg|site\.webmanifest)$|deploy/(agent_linux\.go|vernimp-agent[-.][^/]+)$|legal\.go$|go\.(mod|sum)$)' -or $legalFiles -ccontains $file) {
            # Prebuilt objects are linked unseen; the build writes its own.
            if ($file -cmatch '\.syso$') { throw "Refusing to build with a prebuilt object in the source tree: $file" }
            $sources[$file] = $bytes
        }
        if ($legalFiles -ccontains $file) {
            $target = if ($Bridge) { "web/static/legal/$file" } else { $file }
            if ($assets.Contains($target)) { throw "Duplicate legal package path: $target" }
            $assets[$target] = $bytes
        } elseif ($file -cmatch '^(web/static|web/brand|deploy)/' -and $sourceOnlyDeploy -cnotcontains $file -and
            (-not $Bridge -or $bridgeOmissions -cnotcontains $file)) {
            if ($assets.Contains($file)) { throw "Duplicate package asset path: $file" }
            $assets[$file] = $bytes
        }
    }
    foreach ($file in $legalFiles) {
        $target = if ($Bridge) { "web/static/legal/$file" } else { $file }
        if (-not $assets.Contains($target)) { throw "Missing release notice: $file" }
    }
    Assert-HeadUnmoved
    $isDirty = $dirtyLines.Count -ne 0
    if ($isDirty -and -not $Development) { throw "Refusing to package: working bytes differ from HEAD: $($dirtyLines[0])" }
    $dirtyDigest = $null
    $packageVersion = $Version
    $agentVersion = $Version
    if ($Development) {
        $packageVersion = "$Version-dev.$commit"
        $agentVersion = '0.0.0-dev.' + $commit.Substring(0, 12)
        if ($isDirty) {
            $dirtyDigest = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes((($dirtyLines -join "`n") + "`n")))
            $packageVersion += '+dirty'
            $agentVersion = '0.0.0-dev.' + $dirtyDigest.Substring(0, 12)
            Write-Warning "Development build with $($dirtyLines.Count) uncommitted build input path(s); the version ends in +dirty and the manifest records dirty_digest $dirtyDigest. Lab use only."
        }
    }
    if (-not $Development) {
        $tag = @(Invoke-Native git @('tag','--points-at',$commit,'--list',"v$Version"))
        if ($tag.Count -ne 1 -or $tag[0] -cne "v$Version") { throw "Version $Version requires tag v$Version at commit $commit. For an untagged commit build, use -Development." }
    }
    foreach ($key in $buildEnv.Keys) { [Environment]::SetEnvironmentVariable($key, $buildEnv[$key]) }
    $goVersion = Invoke-Native go @('env','GOVERSION')
    if ($goVersion -cnotmatch '\Ago[0-9]+\.[0-9]+(\.[0-9]+)?\z') { throw 'Use a stable Go toolchain.' }
    # The toolchain must be the one go.mod names: its toolchain line, else its go line.
    $goMod = [Text.Encoding]::UTF8.GetString($sources['go.mod'])
    if ($goMod -cmatch '(?m)^toolchain\s+(go[0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*$') { $wanted = $Matches[1] }
    elseif ($goMod -cmatch '(?m)^go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*$') { $wanted = "go$($Matches[1])" }
    else { throw 'go.mod names no go or toolchain version.' }
    if ($goVersion -cne $wanted -and -not ($wanted -cmatch '\Ago[0-9]+\.[0-9]+\z' -and $goVersion.StartsWith("$wanted."))) {
        throw "The local Go toolchain is $goVersion but go.mod requires $wanted. Install that toolchain; the packager does not select or download one."
    }
    [IO.Directory]::CreateDirectory($output) | Out-Null
    $stage = Join-Path $output ('.vernimp-build-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $usingSnapshot = $false
    try {
        # Compile exactly the bytes read above, without a second read of the checkout.
        $sourceTree = Join-Path $stage 'source'
        foreach ($file in $sources.Keys) {
            $target = Join-Path $sourceTree $file
            [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
            [IO.File]::WriteAllBytes($target, $sources[$file])
        }
        Push-Location $sourceTree
        $usingSnapshot = $true
        if ($CleanBuildCache) { [Environment]::SetEnvironmentVariable('GOCACHE', (Join-Path $stage 'gocache')) }
        # Re-hash the modules in the local cache against go.sum before they are compiled in.
        Invoke-Native go @('mod','verify')
        $agent = Join-Path $stage 'vernimp-agent.exe'
        # Version information and icon of the Windows agent, as a COFF object
        # linked from the snapshot only. It carries the agent version and no
        # timestamp, so the EXE stays reproducible; it is not a signature.
        $agentResources = Join-Path $sourceTree 'cmd/vernimp-agent/rsrc_windows_amd64.syso'
        Invoke-Native go @('run','-mod=readonly','-trimpath','-buildvcs=false','./tools/winres','-version',$agentVersion,'-icon','worker/windows/setup/installer.ico','-arch','amd64','-out',$agentResources)
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        Invoke-Native go @('build','-mod=readonly','-buildmode=exe','-buildvcs=false','-trimpath','-ldflags',"-X main.version=$agentVersion",'-o',$agent,'./cmd/vernimp-agent')
        # Embed the wizard built from this exact agent in vernimpd. The
        # on-disk release format stays compatible with existing updaters.
        $kit = Join-Path $sourceTree 'internal/httpapi/installers'
        if (@(Get-ChildItem -LiteralPath $kit -File -Filter '*.exe').Count) { throw 'Unexpected installer in source tree.' }
        if ($NsisDirectory -and !$Bridge) {
            $env:NSISDIR = Join-Path $NsisDirectory 'root/usr/share/nsis'
            $compiler = Join-Path $NsisDirectory 'root/usr/bin/makensis'
            $exe = Join-Path $stage 'vernimp-agent-setup.exe'
            Push-Location (Join-Path $sourceTree 'worker/windows/setup')
            try {
                Invoke-Native $compiler @('-NOCONFIG','-NOCD','-WX',"-DAGENT=$agent","-DOUTPUT=$exe","-DVERSION=$agentVersion",'setup.nsi')
            } finally { Pop-Location }
            $size = (Get-Item -LiteralPath $exe).Length
            if ($size -lt 1024 -or $size -gt 32MB) { throw 'Invalid installer size.' }
            $agentHash = (Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant()
            [IO.File]::Copy($exe, (Join-Path $kit "$agentHash.exe"))
            Write-Host "Windows setup SHA-256: $((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant())"
        }
        $linuxAgents = @(if (-not $Bridge) { 'vernimp-agent-linux-amd64', 'vernimp-agent-linux-arm64' })
        $env:GOOS = 'linux'
        foreach ($name in $linuxAgents) {
            $env:GOARCH = $name.Substring('vernimp-agent-linux-'.Length)
            Invoke-Native go @('build','-mod=readonly','-buildmode=exe','-buildvcs=false','-trimpath','-ldflags',"-X main.version=$agentVersion",'-o',(Join-Path $stage $name),'./cmd/vernimp-agent')
        }
        foreach ($arch in ($Architecture | Select-Object -Unique)) {
            $destination = Join-Path $output "linux-$arch"
            if (Test-Path -LiteralPath $destination) { throw "Output already exists at $destination." }
            $work = Join-Path $stage "linux-$arch"
            $name = "vernimp-$packageVersion"
            $release = Join-Path $work $name
            [IO.Directory]::CreateDirectory($release) | Out-Null
            $env:GOOS = 'linux'
            $env:GOARCH = $arch
            foreach ($binary in 'vernimpd','vernimp-installer','vernimp-updater') {
                $ld = "-X main.version=$packageVersion"
                if ($binary -eq 'vernimpd') { $ld += " -X main.commit=$commit" }
                Invoke-Native go @('build','-mod=readonly','-buildmode=exe','-buildvcs=false','-trimpath','-ldflags',$ld,'-o',(Join-Path $release $binary),"./cmd/$binary")
            }
            foreach ($asset in $assets.Keys) {
                $target = Join-Path $release $asset
                [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
                [IO.File]::WriteAllBytes($target, $assets[$asset])
            }
            [IO.File]::WriteAllText((Join-Path $release 'VERSION'), "$packageVersion`n")
            [IO.File]::Copy($agent, (Join-Path $release 'vernimp-agent.exe'))
            foreach ($binary in $linuxAgents) {
                [IO.File]::Copy((Join-Path $stage $binary), (Join-Path $release $binary))
            }
            $files = [ordered]@{}
            $names = [string[]](@($assets.Keys) + @('VERSION','vernimp-installer','vernimp-updater','vernimpd','vernimp-agent.exe') + $linuxAgents)
            [Array]::Sort($names, [StringComparer]::Ordinal)
            foreach ($file in $names) { $files[$file] = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $release $file)).Hash.ToLowerInvariant() }
            $manifest = [ordered]@{ version = $packageVersion; agent_version = $agentVersion; commit = $commit; go_version = $goVersion; os = 'linux'; arch = $arch; files = $files }
            if (-not $Bridge) { $manifest['schema'] = 1 }
            if ($dirtyDigest) { $manifest['dirty'] = $true; $manifest['dirty_digest'] = $dirtyDigest }
            [IO.File]::WriteAllText((Join-Path $release 'release-manifest.json'), (($manifest | ConvertTo-Json -Depth 4) + "`n").Replace("`r`n", "`n"))
            [Environment]::SetEnvironmentVariable('GOOS', $null)
            [Environment]::SetEnvironmentVariable('GOARCH', $null)
            $archive = Join-Path $work "$name.tar.gz"
            $archiveArgs = @('run','-mod=readonly','-trimpath','-buildvcs=false','./internal/installer/packaging',$release,$arch,$archive)
            if ($Bridge) { $archiveArgs += '--bridge' }
            Invoke-Native go $archiveArgs
            $archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
            $manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $release 'release-manifest.json')).Hash.ToLowerInvariant()
            # Keep .sha256 local. Released updaters reject unknown assets, so put the archive digest in the release notes.
            [IO.File]::WriteAllText("$archive.sha256", "$archiveHash  $name.tar.gz`n$manifestHash  $name/release-manifest.json`n")
            Assert-HeadUnmoved
            [IO.Directory]::Move($work,$destination)
            Write-Host "Packaged $destination/$name.tar.gz ($commit, $goVersion$(if ($dirtyDigest) { ', DIRTY ' + $dirtyDigest }))."
            Write-Host "Archive SHA-256:  $archiveHash"
            Write-Host "Manifest SHA-256: $manifestHash"
        }
    } finally {
        if ($usingSnapshot) { Pop-Location }
        [IO.Directory]::Delete($stage, $true)
    }
} finally {
    foreach ($key in $original.Keys) { [Environment]::SetEnvironmentVariable($key, $original[$key]) }
    Pop-Location
}
