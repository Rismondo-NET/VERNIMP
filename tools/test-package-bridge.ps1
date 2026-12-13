#Requires -Version 7.0
$ErrorActionPreference = 'Stop'

# Execute the packager invocation from package.ps1 with its native command
# stubbed. The release tree and binaries are immaterial to argument forwarding.
$packageScript = Join-Path $PSScriptRoot 'package.ps1'
$tokens = $errors = $null
$script = [System.Management.Automation.Language.Parser]::ParseFile($packageScript, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw 'package.ps1 could not be parsed.' }
$start = $script.Find({
    param($node)
    $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $node.Left.VariablePath.UserPath -ceq 'archiveArgs'
}, $true)
if (!$start) { throw 'Could not find the archive invocation arguments.' }
$invoke = $start.Parent.Find({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -ceq 'Invoke-Native' -and
        $node.CommandElements[-1].Extent.Text -ceq '$archiveArgs'
}, $true)
if (!$invoke) { throw 'The packager does not receive archiveArgs.' }
$source = $script.Extent.Text
$first = $start.Extent.StartOffset
$last = $invoke.Extent.EndOffset
$invokeArchive = [ScriptBlock]::Create($source.Substring($first, $last - $first))

function Invoke-Native([string] $Program, [string[]] $Arguments) {
    if ($Program -cne 'go' -or 'run' -cne $Arguments[0] -or
        './internal/installer/packaging' -cnotin $Arguments) {
        throw 'package.ps1 did not invoke the Go release packager.'
    }
    return $Arguments
}

$release = 'fixture/release'
$arch = 'amd64'
$archive = 'fixture/release.tar.gz'
foreach ($Bridge in @($false, $true)) {
    $actual = @(& $invokeArchive)
    if ($Bridge -ne ('--bridge' -cin $actual)) {
        throw "The Go packager received the wrong bridge flag for Bridge=$Bridge."
    }
}
