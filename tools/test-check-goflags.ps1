# Exercise the real check entry point up to its first formatting call.
$ErrorActionPreference = 'Stop'
$previous = $env:GOFLAGS
$previousPath = $env:PATH
$local:LASTEXITCODE = 0
function go {
    if ($args[0] -eq 'version') { return }
    if ($args[0] -eq 'env' -and $args[1] -eq 'GOFLAGS') { return $env:GOFLAGS }
    throw 'Unexpected Go command.'
}
function gofmt {
    if ($env:GOFLAGS -cne "$initial -trimpath".Trim()) { throw 'Unexpected check flags.' }
    throw 'Synthetic formatting failure.'
}
Push-Location
try {
    foreach ($initial in '-p=2', $null) {
        if ($null -eq $initial) { Remove-Item Env:GOFLAGS -ErrorAction SilentlyContinue }
        else { $env:GOFLAGS = $initial }
        foreach ($attempt in 1..2) {
            try { & "$PSScriptRoot/check.ps1" -Preflight 6>$null }
            catch {
                if ($_.Exception.Message -cne 'Synthetic formatting failure.') { throw }
                if ($initial -cne $env:GOFLAGS) { throw 'check.ps1 changed GOFLAGS in its caller.' }
                continue
            }
            throw 'The formatting failure was lost.'
        }
    }
}
finally {
    Pop-Location
    $env:PATH = $previousPath
    if ($null -eq $previous) { Remove-Item Env:GOFLAGS -ErrorAction SilentlyContinue }
    else { $env:GOFLAGS = $previous }
}
