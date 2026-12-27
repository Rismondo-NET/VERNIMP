# Runs the Intune script against a copy of Microsoft Graph in memory, or reads
# its values with the PowerShell parser. Nothing here opens a connection.
param([Parameter(Mandatory)][string] $Path)
$ErrorActionPreference = 'Stop'
$job = Get-Content -LiteralPath $Path -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable

if ($job.parse) {
    $all = @(foreach ($text in $job.parse) {
        $problems = $null
        $tree = [Management.Automation.Language.Parser]::ParseInput($text, [ref] $null, [ref] $problems)
        if ($problems) { throw "parser: $($problems[0].Message)" }
        $set = @($tree.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$v' }, $true))
        if ($set.Count -ne 1) { throw "$($set.Count) places set the values" }
        # SafeGetValue refuses everything except constants.
        $set[0].Right.Expression.SafeGetValue()
    })
    ConvertTo-Json -InputObject $all -Depth 10 -Compress -EscapeHandling EscapeNonAscii
    return
}

class GraphError : Exception {
    [object] $Response
    GraphError([int] $status, [string] $text) : base("$status $text") { $this.Response = [pscustomobject] @{ StatusCode = $status } }
}
$tenantId = '00000000-0000-4000-8000-0000000000aa'
$apis = @{ 'c161e42e-d4df-4a3d-9b42-e7a3c31f59d4' = 'sp-intune'; '00000003-0000-0000-c000-000000000000' = 'sp-graph' }
function Copy-Json($o) { ConvertTo-Json -InputObject $o -Depth 12 | ConvertFrom-Json }
function New-Number { $g.last++; '00000000-0000-4000-8000-{0:d12}' -f $g.last }

function Connect-MgGraph([string[]] $Scopes, [string] $ContextScope, [switch] $NoWelcome, [string] $TenantId) {
    if ($ContextScope -cne 'Process') { throw 'the sign-in must end with the process' }
    $g.scopes = $Scopes; $g.connected = $true
}
function Disconnect-MgGraph { $g.connected = $false }
# The module repeats a request by itself after 503 and 504, MaxRetry times. The setting holds for the process.
function Get-MgRequestContext { [pscustomobject] @{ MaxRetry = $g.maxRetry } }
function Set-MgRequestContext([int] $MaxRetry) { $g.maxRetry = $MaxRetry }
function Read-Host([string] $Prompt) { $g.asked++; $g.writesBeforeAnswer = $g.writes; $run.answer }
function Start-Sleep([int] $Seconds) {
    # Somebody else adds an entry to the list while the script waits.
    if ($g.waiting) { $a, $name = $g.waiting; $a[$name] = @($a[$name]) + $run.meanwhile[$name]; $g.waiting = $null }
    $g.slept += $Seconds; foreach ($o in @($g.apps) + @($g.principals) + @($g.profiles)) { $o.late-- }
}
function Write-Host([string] $Text) { $g.output.Add($Text) }

# An object that was just created cannot be found for a while.
function Get-Known($o, [int] $status = 404) {
    if (!$o) { throw [GraphError]::new($status, 'not found') }
    if ($o.late -gt 0) { $o.late--; throw [GraphError]::new($status, 'not found yet') }
    $o
}
function Get-Page($items, [string] $Uri, [int] $Size = 2) {
    $skip = 0
    if ($Uri -match 'skip=(\d+)') { $skip = [int] $Matches[1] }
    $page = @{ value = @($items | Select-Object -Skip $skip -First $Size) }
    $first = $Uri -replace '[?&]skip=\d+'
    if ($items.Count -gt $skip + $Size) { $page.'@odata.nextLink' = "$first$(if ($first.Contains('?')) { '&' } else { '?' })skip=$($skip + $Size)" }
    $page
}
function Select-App($a, [string] $Uri) {
    $names = ([regex]::Match($Uri, '\$select=([^&]+)').Groups[1].Value) -split ','
    $out = @{}
    foreach ($n in $names) { $out[$n] = $a[$n] }
    $out
}

function Invoke-MgGraphRequest([string] $Method, [string] $Uri, $Body, [string] $ContentType, [string] $OutputType, [hashtable] $Headers) {
    if (!$g.connected -or $OutputType -cne 'PSObject') { throw 'not signed in, or another kind of output' }
    $b = $null
    if ($Body) {
        if ($ContentType -cne 'application/json' -or $Body -cmatch '[^\x00-\x7f]') { throw 'the body is not plain JSON' }
        $b = ConvertFrom-Json $Body -AsHashtable
    }
    if ($run.refuse -and $Uri -match $run.refuse) { throw [GraphError]::new(403, 'refused') }
    $write = $Method -cne 'GET'
    # The connection is still down after a lost answer.
    if (!$write -and $g.down -gt 0) { $g.down--; throw [GraphError]::new(0, 'No such host is known') }
    if ($write) {
        $g.writes++; $g.runWrites++
        if ($g.runWrites -eq $run.stopBefore) { throw [GraphError]::new(500, 'stopped before the change') }
    }
    $answer = Invoke-Copy "$Method $Uri" $Uri $b
    if ($write -and $g.runWrites -eq $run.gatewayAfter) {
        # A gateway timeout after the change: the module sends the same request again.
        if ($g.maxRetry -le 0) { throw [GraphError]::new(504, 'gateway timeout') }
        $g.writes++; $g.repeated++
        $again = $null; if ($Body) { $again = ConvertFrom-Json $Body -AsHashtable }
        $answer = Invoke-Copy "$Method $Uri" $Uri $again
    }
    if ($write -and $g.runWrites -eq $run.stopAfter) { $g.down = [int] $run.down; throw [GraphError]::new(500, 'stopped after the change') }
    Copy-Json $answer
}
function Invoke-Copy([string] $Call, [string] $Uri, $b) {
    switch -Regex -CaseSensitive ($Call) {
        '^GET v1\.0/organization\?' { return @{ value = @(@{ id = $tenantId; displayName = 'Example Tenant' }) } }
        "^GET v1\.0/servicePrincipals\(appId='([^']+)'\)" {
            if ($run.noIntune -and $Matches[1] -ceq 'c161e42e-d4df-4a3d-9b42-e7a3c31f59d4') { throw [GraphError]::new(404, 'not found') }
            return @{ id = $apis[$Matches[1]] }
        }
        "^GET v1\.0/servicePrincipals\?\`$filter=appId eq '([^']+)'" { $id = $Matches[1]; return @{ value = @($g.principals | Where-Object { $_.appId -ceq $id -and $_.late -le 0 }) } }
        "^GET v1\.0/applications\((appId|uniqueName)='([^']+)'\)" { $key = $Matches[1]; $id = $Matches[2]; return Select-App (Get-Known ($g.apps | Where-Object { $_[$key] -ceq $id })) $Uri }
        '^GET v1\.0/applications/([^?]+)\?' { $id = $Matches[1]; return Select-App (Get-Known ($g.apps | Where-Object { $_.id -ceq $id })) $Uri }
        # A unique name exists once, even while Graph does not show the app yet.
        "^PATCH v1\.0/applications\(uniqueName='([^']+)'\)$" {
            if ($Headers.Prefer -cne 'create-if-missing') { throw [GraphError]::new(404, 'not found') }
            $name = $Matches[1]; $a = $g.apps | Where-Object { $_.uniqueName -ceq $name }
            if ($a) { foreach ($k in $b.Keys) { $a[$k] = $b[$k] }; return $null }
            $b.uniqueName = $name; $b.id = New-Number; $b.appId = New-Number; $b.keyCredentials = @(); $b.requiredResourceAccess = @(); $b.late = $g.late; $b.made = $true
            $g.apps.Add($b); return $b
        }
        '^PATCH v1\.0/applications/([^/(]+)$' {
            $id = $Matches[1]; $a = Get-Known ($g.apps | Where-Object { $_.id -ceq $id })
            $name = @($b.Keys)[0]
            if ($run.meanwhile -and !$g.edited[$name]) { $g.edited[$name] = $true; $g.waiting = $a, $name; throw [GraphError]::new(404, 'not found yet') }
            foreach ($k in $b.keyCredentials) {
                if (!$k.key -or $k.type -cne 'AsymmetricX509Cert' -or $k.usage -cne 'Verify') { throw [GraphError]::new(400, 'bad key') }
                if (!$k.endDateTime) { $k.endDateTime = '2100-01-01T00:00:00Z' }
            }
            foreach ($name in $b.Keys) { $a[$name] = $b[$name] }
            return $null
        }
        '^POST v1\.0/servicePrincipals$' {
            $id = $b.appId; $null = Get-Known ($g.apps | Where-Object { $_.appId -ceq $id }) 400
            if ($g.principals | Where-Object { $_.appId -ceq $id }) { throw [GraphError]::new(409, 'exists') }
            $b.id = New-Number; $b.late = $g.late; $g.principals.Add($b); return $b
        }
        '^(GET|POST) v1\.0/servicePrincipals/([^/]+)/appRoleAssignments(\?skip=\d+)?$' {
            $verb = $Matches[1]; $id = $Matches[2]; $null = Get-Known ($g.principals | Where-Object { $_.id -ceq $id })
            if ($verb -ceq 'GET') { return Get-Page @($g.grants | Where-Object { $_.principalId -ceq $id }) $Uri 1 }
            if ($b.principalId -cne $id -or ($g.grants | Where-Object { $_.appRoleId -ceq $b.appRoleId -and $_.principalId -ceq $id })) { throw [GraphError]::new(400, 'exists') }
            $g.grants.Add($b); return $b
        }
        # Intune lists a new profile only after a while.
        '^GET beta/deviceManagement/deviceConfigurations(\?skip=\d+)?$' { return Get-Page @($g.profiles | Where-Object { [int] $_.late -le 0 }) $Uri }
        '^POST beta/deviceManagement/deviceConfigurations$' {
            $bind = $b['rootCertificate@odata.bind']
            if ($b.'@odata.type' -clike '*SCEP*') {
                $root = $g.profiles | Where-Object { $bind -ceq "https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations('$($_.id)')" }
                if ($root.destinationStore -cne 'computerCertStoreRoot') { throw [GraphError]::new(400, 'no root certificate') }
            }
            $b.id = New-Number; $b.late = $g.profileLate; $g.profiles.Add($b); return $b
        }
    }
    throw "unexpected call: $Call"
}

$all = @(foreach ($scenario in $job.scenarios) {
    $g = @{ apps = [Collections.Generic.List[object]]::new(); principals = [Collections.Generic.List[object]]::new(); grants = [Collections.Generic.List[object]]::new()
        profiles = [Collections.Generic.List[object]]::new(); last = 0; late = [int] $scenario.late; profileLate = [int] $scenario.profileLate; maxRetry = 3; down = 0; repeated = 0; writes = 0; asked = 0; slept = 0; edited = @{} }
    # Objects of other people, some with the same name.
    foreach ($a in $scenario.apps) { $a.late = [int] $a.late; $g.apps.Add($a) }
    foreach ($p in $scenario.profiles) { $g.profiles.Add($p) }
    foreach ($p in $scenario.principals) { if ($p) { $p.late = [int] $p.late; $g.principals.Add($p) } }
    foreach ($p in $scenario.grants) { if ($p) { $g.grants.Add($p) } }
    $runs = @(foreach ($run in $scenario.runs) {
        $g.output = [Collections.Generic.List[string]]::new(); $g.runWrites = 0; $g.writesBeforeAnswer = 0; $problem = ''
        # Somebody changes the app registration of the script between two runs.
        if ($run.change) { foreach ($a in $g.apps) { if ($a.made) { foreach ($k in $run.change.Keys) { $a[$k] = $run.change[$k] } } } }
        try { $null = & ([scriptblock]::Create($scenario.script)) } catch { $problem = "$_" }
        @{ output = @($g.output); problem = $problem; writes = $g.runWrites; early = $g.writesBeforeAnswer -ne $g.writes - $g.runWrites -and $g.asked -gt 0; connected = $g.connected; scopes = $g.scopes }
    })
    @{ apps = @($g.apps); principals = @($g.principals); grants = @($g.grants); profiles = @($g.profiles); runs = $runs; asked = $g.asked; slept = $g.slept; maxRetry = $g.maxRetry; repeated = $g.repeated }
})
ConvertTo-Json -InputObject $all -Depth 12 -Compress -EscapeHandling EscapeNonAscii
