# The delivery to the mail services of Exchange. No real one exists for these tests. Get-Served stands in for it: what a
# client gets, written from what was measured on Exchange Server Subscription Edition and not from the code of the agent.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    foreach ($file in @('Clock.ps1','Wire.ps1','State.ps1','Windows.ps1','Agent.ps1')) { . "$base/$file" }
    Initialize-WorkerTls
    function New-ExchangeLeaf([byte] $Thumb, [string] $Issuer, [string] $Subject, [string[]] $Names, [string] $Since, [string] $Until = '2027-06-15') {
        $hash = [byte[]]::new(20); $hash[0] = $Thumb
        $leaf = [pscustomobject]@{ RawData = [byte[]]@($Thumb); HasPrivateKey = $true; Hash = $hash; Issuer = 'CN=' + $Issuer; Subject = 'CN=' + $Subject; Names = $Names; Archived = $false; Read = $false; Trusted = $true
            NotBefore = [DateTime]::Parse($Since + 'Z').ToUniversalTime(); NotAfter = [DateTime]::Parse($Until + 'Z').ToUniversalTime()
            Thumbprint = [BitConverter]::ToString($hash).Replace('-', ''); Extensions = @{} }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod GetNameInfo { param($Type, $Issuer) return $this.Subject.Substring(3) }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function Get-Name($Leaf) { return '<I>' + $Leaf.Issuer + '<S>' + $Leaf.Subject }
    function Get-Fingerprint($Leaf) { return Get-WorkerSha256 $Leaf.RawData }
    function Get-Served($Seen, [string] $Kind, [string] $Name, [string] $HostName, [bool] $Ended = $false) {
        # In a loop that looks for the better one, not in groups as the agent does it.
        $best = $null; $utc = [DateTime]::Parse('2026-12-10Z').ToUniversalTime()
        foreach ($leaf in $Seen) {
            if ($leaf.Archived -or !$leaf.Trusted -or ($Kind -ceq 'hub' -and !$leaf.Read) -or ($leaf.NotAfter -lt $utc -and !$Ended)) { continue }
            if ($Name) { if ((Get-Name $leaf) -eq $Name -and ($null -eq $best -or $leaf.Thumbprint -gt $best.Thumbprint)) { $best = $leaf }; continue }
            $names = $leaf.Names + $leaf.Subject.Substring(3)
            if ($names -notcontains $HostName -and ($Kind -cne 'mail' -or $names -notcontains ('*' + $HostName.Substring($HostName.IndexOf('.'))))) { continue }
            if ($null -eq $best) { $best = $leaf; continue }
            $self = $leaf.Issuer -eq $leaf.Subject; $bestSelf = $best.Issuer -eq $best.Subject
            if ($self -ne $bestSelf) { if ($bestSelf) { $best = $leaf } } elseif ($leaf.NotBefore -gt $best.NotBefore) { $best = $leaf }
        }
        return $best
    }
}

Describe 'The rule of the delivery to Exchange' {
    It 'never breaks a service in <count> made up servers (seed <seed>)' -ForEach @(@{ seed = 20261225; count = 1200 }) {
        $random = [Random]::new($seed); $faults = [Collections.Generic.List[string]]::new(); $tally = @{ delivered = 0; refused = 0; undone = 0 }
        $pick = { param($Values) $Values[$random.Next(@($Values).Count)] }
        $chance = { param([double] $Part) $random.NextDouble() -lt $Part }
        $hosts = @('ex1.example.test','mail.example.test','imap.example.test')
        for ($round = 0; $round -lt $count; $round++) {
            $ended = & $chance 0.5; $thumbs = @(1..250 | Sort-Object { $random.Next() })
            $leaves = [Collections.Generic.List[object]]::new()
            $leaves.Add((New-ExchangeLeaf $thumbs[0] 'EX1' 'EX1' @('ex1.example.test') '2024-01-01')); $leaves[0].Read = $true
            for ($i = 1; $i -lt 3 + $random.Next(3); $i++) {
                $names = @(@($hosts) + '*.example.test' | Where-Object { & $chance 0.45 }); if (!$names.Count) { $names = @('mail.example.test') }
                $leaf = New-ExchangeLeaf $thumbs[$i] (& $pick @('CA 1','CA 1','CA 2')) (& $pick @('mail','mail','other')) $names ('2026-0{0}-01' -f (1 + $random.Next(8))) $(if (& $chance 0.15) { '2026-11-01' } else { '2027-06-15' })
                $leaf.Read = & $chance 0.7; $leaf.Trusted = $i -eq 1 -or (& $chance 0.85); $leaf.Archived = $i -gt 1 -and (& $chance 0.4); $leaves.Add($leaf)
            }
            $old = $leaves[1]
            $new = New-ExchangeLeaf $thumbs[9] $(if (& $chance 0.5) { $old.Issuer.Substring(3) } else { 'CA 3' }) $old.Subject.Substring(3) $(if (& $chance 0.8) { $old.Names } else { @(& $pick $hosts) }) '2026-12-01'
            $new.Read = $true; $new.Archived = & $chance 0.9; $leaves.Add($new)
            $users = @(for ($i = 0; $i -lt 6; $i++) {
                $kind = @('front','front','hub','send','mail','mail')[$i]
                @{ id = "$i"; kind = $kind; label = $kind + $i; host = $(if ($kind -ceq 'hub') { $hosts[0] } else { & $pick $hosts })
                    name = $(if ($kind -ceq 'send' -or ($kind -ceq 'front' -and (& $chance 0.5))) { Get-Name $(if (& $chance 0.75) { $old } else { & $pick $leaves }) } else { '' }) }
            })
            $internal = if (& $chance 0.85) { $leaves[0].Thumbprint } else { $old.Thumbprint }
            $state = { @{ Users = $users; Internal = $internal; Leaves = @(foreach ($leaf in $leaves) { @{ id = $leaf.Thumbprint; key = $true; seen = !$leaf.Archived; name = Get-Name $leaf; names = $leaf.Names; since = $leaf.NotBefore.Ticks; ended = $leaf.NotAfter.Year -eq 2026
                self = $leaf.Issuer -ceq $leaf.Subject; trusted = $leaf.Trusted; reads = $leaf.Read } }) } }
            $served = { $have = @{}; foreach ($user in $users) { $one = Get-Served $leaves $user.kind $user.name $user.host $ended; $have[$user.id] = $(if ($null -ne $one) { $one.Thumbprint } else { '' }) }; $have }
            $try = {
                param($From, $To, $Before)
                $now = & $state; $first = & $served
                $plan = Get-WorkerExchangePlan $now ($now.Leaves | Where-Object { $_.id -ceq $From.Thumbprint }) ($now.Leaves | Where-Object { $_.id -ceq $To.Thumbprint }) $Before
                if ($plan.Refuse) { return $plan.Refuse }
                foreach ($step in 'show','hide') {
                    if ($step -ceq 'show') { $To.Archived = $false } elseif ($From.Thumbprint -cne $internal) { $From.Archived = $true }
                    $have = & $served
                    foreach ($user in $users) {
                        $was = $first[$user.id]; $is = $have[$user.id]
                        $goal = if ($was -cne $From.Thumbprint) { $was } elseif ($null -ne $Before -and $Before[$user.id] -cne $From.Thumbprint) { $Before[$user.id] } else { $To.Thumbprint }
                        # Both of them in sight with one start date: it can have either.
                        $may = $is -ceq $was -or $is -ceq $goal -or ($null -eq $Before -and $is -ceq $To.Thumbprint -and (!$was -or $user.kind -ceq 'hub')) -or ($was -ceq $From.Thumbprint -and $is -ceq $To.Thumbprint)
                        if (!$may) { $faults.Add("$round $step $($user.label): $was, then $is") }
                        if ($step -ceq 'hide' -and $was -ceq $From.Thumbprint -and $is -cne $goal) { $faults.Add("$round end $($user.label): $is") }
                        if ($step -ceq 'hide' -and $is -cnotin $plan.End[$user.id]) { $faults.Add("$round told another end for $($user.label)") }
                    }
                }
            }
            $sight = $leaves.Archived -join '|'; $before = & $served
            if (& $try $old $new $null) { $tally.refused++; continue }
            $tally.delivered++
            # It was in sight before, or the old one has ended: the agent does not go back to that one.
            if ($sight -clike '*False' -or $old.NotAfter.Year -eq 2026) { continue }
            if (& $try $new $old $before) { continue }
            $tally.undone++
            if (($leaves.Archived -join '|') -cne $sight) { $faults.Add("$round went back to another state") }
        }
        $faults -join "`n" | Should -BeNullOrEmpty
        # The generator still makes servers that say something.
        foreach ($what in 'delivered','refused','undone') { $tally[$what] | Should -BeGreaterThan ($count / 10) -Because $what }
    }
}

Describe 'The delivery to Exchange' {
    BeforeAll {
        function Get-Row([string] $Label) { return (@($script:receive) + @($script:send) | Where-Object { $_.label -ceq $Label }) }
        function Get-Thumb([string] $What) {
            if ($What -cin @('IMAP','POP')) { $leaf = Get-Served $script:all 'mail' '' $script:mail[$What] }
            else { $row = Get-Row $What; $leaf = Get-Served $script:all $(if ($row['front']) { 'front' } elseif ($row.id -clike '*9') { 'send' } else { 'hub' }) $row.name $row['host'] }
            return $(if ($null -ne $leaf) { $leaf.Thumbprint.Substring(0, 2) } else { 'none' })
        }
        function Get-Everyone { return (@(foreach ($what in @(@($script:receive) + @($script:send) | ForEach-Object { $_.label }) + 'IMAP' + 'POP') { $what + ' ' + (Get-Thumb $what) }) -join ', ') }
        function Get-Exchange { return (@(foreach ($row in @($script:receive) + @($script:send)) { $row.label + '=' + $row.name }) + @($script:all | ForEach-Object { $_.Thumbprint.Substring(0, 2) + '=' + $_.Archived })) -join "`n" }
        function Add-Step([string] $Name) {
            $script:steps.Add($Name)
            foreach ($what in @($script:had.Keys)) { if ((Get-Thumb $what) -ceq 'none') { $script:gaps.Add($Name + ': ' + $what) } }
            if ($script:steps.Count -eq $script:dieAt) { $script:dead = $true; throw [OperationCanceledException]::new() }
            . $script:onStep $Name
        }
        function Use-Host { if ($script:dead) { throw [OperationCanceledException]::new() } }
        function Answer-Exchange {
            Use-Host
            if ($script:broken) { throw 'binding_exchange_shell' }
            $script:reads++
            return (ConvertFrom-Json (ConvertTo-Json -Compress -Depth 6 @{ internal = $script:internal
                    imap = @{ host = $script:mail.IMAP; bindings = @('[::]:993','0.0.0.0:993') }; pop = @{ host = $script:mail.POP; bindings = @('0.0.0.0:995') }; receive = @($script:receive | Where-Object { $_.label -cne $script:unnamed }); send = @($script:send) }))
        }
        function Answer-Port($At) {
            Use-Host
            $script:asked++; $script:elapsed += $script:slow
            if ($At.Port -in $script:silent -or ($At.Port -eq 993 -and 'MSExchangeIMAP4' -cin $script:down) -or ($At.Port -eq 995 -and 'MSExchangePOP3' -cin $script:down)) { throw [TimeoutException]::new() }
            $what = switch ($At.Port) { 993 { 'IMAP' }; 995 { 'POP' }; default { ($script:receive | Where-Object { $_.ports -contains $At.Port }).label } }
            $thumb = if ($script:lies.ContainsKey("$($At.Port)")) { $script:lies["$($At.Port)"] } elseif ($script:lies.ContainsKey($what)) { $script:lies[$what] } else { Get-Thumb $what }
            if ($thumb -cne 'none') { return [pscustomobject]@{ Thumbprint = $thumb + '0' * 38; RawData = [byte[]]@([Convert]::ToByte($thumb, 16)); NotAfter = [DateTime]::Parse('2027-06-15Z').ToUniversalTime() } | Add-Member ScriptMethod Dispose {} -PassThru }
        }
        function New-Connector([string] $Label, [int] $Number, [int[]] $Ports, [string] $Name = '', [bool] $Front = $true) {
            return @{ id = '00000000-0000-0000-0000-{0:d12}' -f $Number; label = $Label; name = $Name; host = 'ex1.example.test'; tls = $true; front = $Front
                ports = $Ports; bindings = @(foreach ($port in $Ports) { "[::]:$port"; "0.0.0.0:$port" }); ranges = @('::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff','0.0.0.0-255.255.255.255') }
        }
        function Invoke-ExchangeLease([string] $Id, $Operation) {
            $lease = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes((ConvertTo-Json -Compress -Depth 8 @{ id = $Id; lease = 'lease_test'; lease_seconds = 120; operation = $Operation })))
            Assert-WorkerLease $lease
            return New-WorkerLeaseReport $ctx $script:journal $lease ($script:elapsed + 120 - $script:lost)
        }
        function Get-Binding { return @{ kind = 'exchange'; params = $(if ($script:replaces) { @{ 'option.replaces' = Get-Fingerprint $script:replaces } } else { @{} }) } }
        function Read-Exchange {
            $report = Invoke-ExchangeLease ('op_read_' + [Guid]::NewGuid().ToString('N')) @{ kind = 'read_binding'; binding = Get-Binding }
            if ($report.status -cne 'ok') { return $report.result.reason }
            $found = $script:all | Where-Object { (Get-Fingerprint $_) -ceq $report.result.fingerprint }
            return $(if ($null -ne $found) { $found.Thumbprint.Substring(0, 2) } else { 'nothing' })
        }
        function Invoke-ExchangeBind([string] $Id, $Before, $After) {
            $script:had = @{}; foreach ($pair in (Get-Everyone) -split ', ') { if ($pair -cnotlike '* none') { $script:had[$pair.Substring(0, $pair.Length - 3)] = $true } }
            $report = Invoke-ExchangeLease $Id @{ kind = 'bind'; binding = Get-Binding; previous = $(if ($Before) { Get-Fingerprint $Before } else { '' }); fingerprint = Get-Fingerprint $After }
            return ($report.status + $(if ($report.result['reason']) { ' ' + $report.result.reason }) + $(if ($report.result['detail']) { ': ' + $report.result.detail })).Replace('failed ', '')
        }
        function Add-Port([int] $Port) { $script:receive[0].ports += $Port; $script:receive[0].bindings += @("[::]:$Port", "0.0.0.0:$Port") }
        function Restart-Agent { $script:dead = $false; $script:dieAt = 0; $kept = $script:journal.Imported; $script:journal = Open-WorkerJournal $directory; $script:journal.Imported = $kept; Repair-WorkerServiceChanges $script:journal $ctx.Clock }
        function Get-Open { return @((Open-WorkerJournal $directory).RoleBindIntents.Values) }
        function Get-Log { return (@([IO.File]::ReadAllLines((Join-Path $directory 'worker.log')) | ForEach-Object { $_.Substring($_.IndexOf(' ') + 1) }) -join "`n") }
    }
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($directory)
        # 20: the one between the servers. 80: in use, selected by an administrator. 90 and 70: its renewals, delivered by
        # VERNIMP and out of sight. 60: the same from another authority.
        $script:own = New-ExchangeLeaf 0x20 'EX1' 'EX1' @('EX1','ex1.example.test') '2024-01-01'
        $script:old = New-ExchangeLeaf 0x80 'Example CA 1' 'mail.example.test' @('mail.example.test') '2026-01-01'
        $script:new = New-ExchangeLeaf 0x90 'Example CA 1' 'mail.example.test' @('mail.example.test') '2026-12-01'
        $script:other = New-ExchangeLeaf 0x70 'Example CA 1' 'mail.example.test' @('mail.example.test') '2026-12-02'
        $script:foreign = New-ExchangeLeaf 0x60 'Example CA 2' 'mail.example.test' @('mail.example.test') '2026-12-03'
        $script:own.Read = $true; $script:old.Read = $true; $script:new.Archived = $true; $script:other.Archived = $true; $script:foreign.Archived = $true
        $script:all = @($script:own, $script:old, $script:new, $script:other, $script:foreign)
        $script:internal = $script:own.Thumbprint; $script:replaces = $script:old
        $script:receive = @((New-Connector 'Frontend' 1 25 (Get-Name $script:old)), (New-Connector 'Client' 2 587), (New-Connector 'Default' 3 2525 '' $false))
        $script:send = @(@{ id = '00000000-0000-0000-0000-000000000009'; label = 'Outbound'; name = Get-Name $script:old; host = '' })
        $script:mail = @{ IMAP = 'mail.example.test'; POP = 'mail.example.test' }
        $script:gaps = [Collections.Generic.List[string]]::new(); $script:had = @{}; $script:steps = [Collections.Generic.List[string]]::new(); $script:onStep = {}
        $script:dieAt = 0; $script:dead = $false; $script:elapsed = 0.0; $script:lost = 0; $script:silent = @(); $script:lies = @{}; $script:stuck = @(); $script:unread = $false; $script:noRights = $false; $script:asked = 0; $script:down = @(); $script:broken = $false; $script:unnamed = ''; $script:slow = 0; $script:reads = 0
        Mock New-WorkerClock { @{ Elapsed = { $script:elapsed }; Utc = { [DateTime]::Parse('2026-12-10Z').ToUniversalTime() }; Wait = { param([double] $Seconds) $script:elapsed += $Seconds } } }
        Mock Get-WorkerCertificates { if ($script:unread) { throw 'operation_failed' }; $script:all }
        Mock Get-WorkerLoggingPolicy { @{} }
        Mock Get-WorkerLoggingRefusal { '' }
        Mock Get-WorkerLocalFqdn { 'ex1.example.test' }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerKeyMatch {}
        Mock Get-WorkerSanDnsNames { $Certificate.Names }
        Mock Test-WorkerExchange { $true }
        $script:disabled = @()
        Mock Get-WorkerLocalService { @{ Status = $(if ($Name -cin $script:down) { 'Stopped' } else { 'Running' }); StartType = $(if ($Name -cin $script:disabled) { 'Disabled' } else { 'Automatic' }) } }
        Mock Get-WorkerExchangeTrust { if ($Certificate.Trusted) { '' } else { 'Example Root / 1' } }
        Mock Test-WorkerNetworkServiceRead { if (!$script:noRights) { $Certificate.Read } }
        Mock Grant-WorkerServiceKeyRead { Use-Host; $Sid | Should -BeExactly 'S-1-5-20'; if ('refuse grant' -cin $script:stuck) { throw 'binding_service_key' }; if ('grant' -cnotin $script:stuck) { $Certificate.Read = $true }; Add-Step 'grant' }
        Mock Set-WorkerExchangeSight { Use-Host; $step = $(if ($Seen) { 'show ' } else { 'hide ' }) + $Thumbprint.Substring(0, 2); if ($step -cnotin $script:stuck) { ($script:all | Where-Object { $_.Thumbprint -ieq $Thumbprint }).Archived = !$Seen }; Add-Step $step }
        Mock Read-WorkerExchange { Answer-Exchange }
        Mock Read-WorkerMailPort { Answer-Port $At }
        # Nothing is written any more when the process is gone.
        Mock Add-WorkerServiceEvent { throw 'journal_fault' } -ParameterFilter { $script:dead }
        $ctx = New-WorkerContext $directory $null $null (New-WorkerClock)
        $ctx.ReadOnly = $false; $ctx.FailureReason = $true; $ctx.FailureDetail = $true; $ctx.ConsoleRoles = 'exchange'
        $script:journal = Open-WorkerJournal $directory
        foreach ($leaf in @($script:new, $script:other, $script:foreign)) { $script:journal.Imported[(Get-Fingerprint $leaf)] = @{ Key = 'test-key' } }
        $script:first = Get-Exchange
    }
    AfterEach { $script:gaps -join '; ' | Should -BeNullOrEmpty; $script:own.Archived | Should -BeFalse }

    It 'replaces the certificate of every service that uses it, and takes it back (<what>)' -ForEach @(
        @{ what = 'the same authority, higher thumbprint'; take = 'new'; thumb = 0x90; steps = 'grant, show 90, hide 80' }
        @{ what = 'the same authority, lower thumbprint'; take = 'new'; thumb = 0x30; steps = 'grant, show 30, hide 80' }
        @{ what = 'another authority, no connector names one'; take = 'foreign'; thumb = 0x60; steps = 'grant, show 60, hide 80' }
    ) {
        if ($take -ceq 'foreign') { $script:receive[0].name = ''; $script:receive[0].host = 'mail.example.test'; $script:send[0].name = Get-Name $script:own }
        $to = Get-Variable -Scope Script -Name $take -ValueOnly; $to.Hash[0] = $thumb; $to.Thumbprint = [BitConverter]::ToString($to.Hash).Replace('-', ''); $script:first = Get-Exchange; $short = '{0:X2}' -f $thumb
        Read-Exchange | Should -BeExactly '80'
        $sends = if ($take -ceq 'foreign') { '20','20' } else { '80',$short }
        Get-Everyone | Should -BeExactly "Frontend 80, Client 20, Default 20, Outbound $($sends[0]), IMAP 80, POP 80"
        Invoke-ExchangeBind 'op_deliver' $script:old $to | Should -BeExactly 'ok'
        $script:steps -join ', ' | Should -BeExactly $steps
        Get-Everyone | Should -BeExactly "Frontend $short, Client 20, Default 20, Outbound $($sends[1]), IMAP $short, POP $short"
        Read-Exchange | Should -BeExactly $short
        # The same order again changes nothing.
        $script:steps.Clear()
        Invoke-ExchangeBind 'op_again' $to $to | Should -BeExactly 'ok'
        $script:steps -join ', ' | Should -BeExactly ''
        # Back, also after the agent has started again. The certificate of the administrator gets no new right.
        Restart-Agent; $script:steps.Clear()
        Invoke-ExchangeBind 'op_back' $to $script:old | Should -BeExactly 'ok'
        $script:steps -cnotcontains 'grant' | Should -BeTrue
        Get-Exchange | Should -BeExactly $script:first
        Read-Exchange | Should -BeExactly '80'
        # And forward once more.
        Invoke-ExchangeBind 'op_once_more' $script:old $to | Should -BeExactly 'ok'
        Read-Exchange | Should -BeExactly $short
        @(Get-Open).Count | Should -Be 0
    }
    It 'replaces its own certificate at the next renewal' {
        Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
        Invoke-ExchangeBind 'op_second' $script:new $script:other | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 70, Client 20, Default 20, Outbound 70, IMAP 70, POP 70'
        Read-Exchange | Should -BeExactly '70'
        $script:old.Archived | Should -BeTrue
    }
    It 'does nothing before the first write when <what>' -ForEach @(
        @{ what = 'a service would not get it'; why = 'binding_exchange_loses: IMAP'; change = { $script:mail.IMAP = 'imap.example.test'; $script:old.Names += 'imap.example.test' } }
        @{ what = 'another service would change to it'; why = 'binding_exchange_moves: Client (port 587)'; change = { $script:other.Names += 'ex1.example.test' } }
        @{ what = 'connectors name another issuer'; why = 'binding_exchange_named: Frontend (port 25), send connector Outbound'; change = { $script:other.Issuer = 'CN=Example CA 2' } }
        @{ what = 'connectors name another subject'; why = 'binding_exchange_named: Frontend (port 25), send connector Outbound'; change = { $script:other.Subject = 'CN=other.example.test' } }
        @{ what = 'nobody knows which one is between the servers (High 6 of review 2)'; why = 'binding_exchange_internal'; change = { $script:internal = '' } }
        @{ what = 'two with the name began on the same day'; why = 'binding_exchange_unclear: IMAP'; change = { $script:all += New-ExchangeLeaf 0x50 'Example CA 3' 'mail.example.test' @('mail.example.test') '2026-01-01' } }
        @{ what = 'the server does not trust it'; why = 'binding_exchange_untrusted: Example Root _ 1'; change = { $script:other.Trusted = $false } }
        @{ what = 'a port shows another certificate than the settings say'; why = 'binding_exchange_unexpected: IMAP'; change = { $script:lies.IMAP = '20' } }
        @{ what = 'nobody uses the chosen one'; why = 'binding_exchange_not_used'; change = { $script:replaces = New-ExchangeLeaf 0x10 'Example CA 9' 'x' @('x') '2026-01-01' } }
        @{ what = 'the lease is almost over'; why = 'lease_expired'; change = { $script:lost = 40 } }
    ) {
        . $change
        $script:first = Get-Exchange
        Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly $why
        $script:steps.Count | Should -Be 0
        Get-Exchange | Should -BeExactly $script:first
        @(Get-Open).Count | Should -Be 0
    }
    It 'comes to an end after a cut at step <at>, <how>' -ForEach @(foreach ($at in 1..3) { foreach ($how in 'deliver again','go back','only start') { @{ at = $at; how = $how } } }) {
        # grant, show, hide. The agent starts again before the console has said anything, so it only looks.
        $script:dieAt = $at
        { Invoke-ExchangeBind 'op_cut' $script:old $script:other } | Should -Throw
        $left = Get-Exchange
        Restart-Agent
        Get-Exchange | Should -BeExactly $left
        if ($at -eq 1) { @(Get-Open).Count | Should -Be 0; $left | Should -BeExactly $script:first }
        elseif ($at -eq 3) { @(Get-Open).Count | Should -Be 0; Read-Exchange | Should -BeExactly '70' }
        else { (Get-Open).held | Should -BeExactly 'binding_service_blocked'; Read-Exchange | Should -BeExactly 'binding_service_blocked' }
        if ($how -ceq 'only start') {
            # Now the console has said that the agent may write.
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-Open).Count | Should -Be 0
            if ($at -lt 3) { Get-Exchange | Should -BeExactly $script:first; Read-Exchange | Should -BeExactly '80'; $script:other.Read | Should -BeTrue }
            return
        }
        $done = $at -eq 3
        if ($how -ceq 'deliver again') { Invoke-ExchangeBind 'op_again' $(if ($done) { $script:other } else { $script:old }) $script:other | Should -BeExactly 'ok'; Get-Everyone | Should -BeExactly 'Frontend 70, Client 20, Default 20, Outbound 70, IMAP 70, POP 70' }
        elseif ($done) { Invoke-ExchangeBind 'op_back' $script:other $script:old | Should -BeExactly 'ok'; Get-Exchange | Should -BeExactly $script:first }
        else {
            # The server asks for the certificate from before. The open change is taken back first, and then nothing is left to do.
            $script:journal.Imported[(Get-Fingerprint $script:old)] = @{ Key = 'test-key' }
            Invoke-ExchangeBind 'op_back' $script:old $script:old | Should -BeExactly 'ok'; Get-Exchange | Should -BeExactly $script:first
        }
        @(Get-Open).Count | Should -Be 0
    }
    It 'keeps the record of the last delivery while a later one is held' {
        Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
        $script:onStep = { param($Name) if ($Name -ceq 'show 70') { $script:broken = $true } }
        Invoke-ExchangeBind 'op_second' $script:new $script:other | Should -BeExactly 'binding_exchange_unreadable: settings of Exchange'
        (Open-WorkerJournal $directory).ExchangeLast.id | Should -BeExactly 'op_first'
    }
    It 'puts everything back when <what>' -ForEach @(
        @{ what = 'the key cannot be opened for the services'; why = 'binding_service_key'; change = { $script:stuck = @('refuse grant') } }
        @{ what = 'the access to the key has no effect'; why = 'binding_service_key'; change = { $script:stuck = @('grant') } }
        @{ what = 'the new one does not come in sight'; why = 'binding_exchange_not_taken'; change = { $script:stuck = @('show 70') } }
        @{ what = 'the old one stays in sight'; why = 'binding_exchange_not_taken'; change = { $script:stuck = @('hide 80') } }
        @{ what = 'a service gets another name meanwhile'; why = 'binding_exchange_not_taken: IMAP'; change = { $script:onStep = { param($Name) if ($Name -ceq 'show 70') { $script:mail.IMAP = 'imap.example.test'; $script:old.Names += 'imap.example.test' } } } }
        @{ what = 'a port does not show the new one'; why = 'binding_exchange_not_taken: POP'; change = { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear() } } } }
        @{ what = 'a port no longer answers'; why = 'binding_exchange_not_taken: IMAP'; change = { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:silent = @(993) } elseif ($Name -ceq 'show 80') { $script:silent = @() } } } }
        @{ what = 'the lease ends between two steps'; why = 'lease_expired'; change = { $script:onStep = { param($Name) if ($Name -ceq 'show 70') { $script:elapsed += 105 } } } }
    ) {
        . $change
        Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly $why
        Get-Exchange | Should -BeExactly $script:first
        @(Get-Open).Count | Should -Be 0
        # Hidden, and NETWORK SERVICE goes on reading its key. Nothing in the record says who gave that.
        $script:other.Read | Should -Be ($why -cne 'binding_service_key'); $script:journal.ServiceRights.Count | Should -Be 0
        Get-Log | Should -BeLike ('*' + $why.Replace(': ', ':') + '*')
    }
    It 'holds a change that it cannot put back, and goes on when it can' {
        $script:onStep = { param($Name) if ($Name -ceq 'show 70') { $script:broken = $true } }
        Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'binding_exchange_unreadable: settings of Exchange'
        (Get-Open).held | Should -BeExactly 'binding_exchange_unreadable'
        # The computer starts again, and Exchange does not run yet.
        $script:onStep = {}; $script:down = @('MSExchangeFrontEndTransport'); Restart-Agent
        @(Get-WorkerBlockedChanges $script:journal $ctx).Count | Should -Be 0
        $script:down = @(); $script:broken = $false
        @(Get-WorkerBlockedChanges $script:journal $ctx).Count | Should -Be 1
        Resume-WorkerServiceChanges $script:journal $ctx
        Get-Exchange | Should -BeExactly $script:first
        @(Get-Open).Count | Should -Be 0
    }
    It 'refuses to go back while an older certificate would come first (High 1 of review 5)' {
        $script:old.Names += 'imap.example.test'; $script:new.Names += 'imap.example.test'; $script:mail.IMAP = 'imap.example.test'
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'ok'
        $script:all += New-ExchangeLeaf 0x40 'Example CA 1' 'mail.example.test' @('mail.example.test') '2026-04-01'; $left = Get-Exchange
        Invoke-ExchangeBind 'op_back' $script:new $script:old | Should -BeExactly 'binding_exchange_loses: POP'
        Get-Exchange | Should -BeExactly $left
    }
    It 'leaves a name alone that an administrator chose for another certificate (High 2 of review 5)' {
        $script:receive[0].name = Get-Name $script:foreign
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'ok'
        $script:receive[0].name | Should -BeExactly (Get-Name $script:foreign)
    }
    It 'takes a send connector along although the new one no longer has all names (High 3 of review 5)' {
        $script:old.Names += 'out.example.test'
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 90, Client 20, Default 20, Outbound 90, IMAP 90, POP 90'
    }
    It 'goes on when the certificate was in sight already, for example for IIS' {
        # IMAP and POP moved by themselves. The two names still take the old one, with the higher thumbprint.
        $script:other.Archived = $false; $script:other.Read = $true
        Get-Everyone | Should -BeExactly 'Frontend 80, Client 20, Default 20, Outbound 80, IMAP 70, POP 70'
        Read-Exchange | Should -BeExactly '80'
        Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 70, Client 20, Default 20, Outbound 70, IMAP 70, POP 70'
        $script:old.Archived | Should -BeTrue
        Invoke-ExchangeBind 'op_back' $script:other $script:old | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 80, Client 20, Default 20, Outbound 80, IMAP 80, POP 80'
    }
    It 'hides the old one also when every service moved by itself' {
        $script:new.Archived = $false; $script:new.Read = $true
        Read-Exchange | Should -BeExactly 'nothing'
        Invoke-ExchangeBind 'op_deliver' $null $script:new | Should -BeExactly 'ok'
        $script:old.Archived | Should -BeTrue
        Read-Exchange | Should -BeExactly '90'
        Invoke-ExchangeBind 'op_next' $script:new $script:other | Should -BeExactly 'ok'
        Read-Exchange | Should -BeExactly '70'
    }
    It 'takes over the new one that is in use already, also when the old one is gone from the store' {
        $script:new.Archived = $false; $script:all = @($script:own, $script:new, $script:other); $script:gaps.Clear()
        Invoke-ExchangeBind 'op_deliver' $null $script:new | Should -BeExactly 'ok'
        Read-Exchange | Should -BeExactly '90'
        @(Get-Open).Count | Should -Be 0
    }
    It 'never hides the certificate between the servers' {
        $script:internal = $script:old.Thumbprint
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'ok'
        $script:old.Archived | Should -BeFalse
        Get-Everyone | Should -BeExactly 'Frontend 90, Client 20, Default 20, Outbound 90, IMAP 90, POP 90'
    }
    It 'refuses when a named connector would keep the certificate between the servers' {
        $script:internal = $script:old.Thumbprint; $script:new.Hash[0] = 0x30; $script:new.Thumbprint = '30' + '0' * 38
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'binding_exchange_loses: Frontend (port 25)'
        $script:steps.Count | Should -Be 0
    }
    It 'gives the connector between servers the new one if it has the name of the server' {
        $script:other.Names += 'ex1.example.test'; $script:receive[1].name = Get-Name $script:own
        Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 70, Client 20, Default 70, Outbound 70, IMAP 70, POP 70'
        Invoke-ExchangeBind 'op_back' $script:other $script:old | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 80, Client 20, Default 20, Outbound 80, IMAP 80, POP 80'
    }
    It 'replaces one that has ended' {
        $script:old.NotAfter = [DateTime]::Parse('2026-12-09Z').ToUniversalTime()
        Read-Exchange | Should -BeExactly '80'
        Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'ok'
        Get-Everyone | Should -BeExactly 'Frontend 70, Client 20, Default 20, Outbound 70, IMAP 70, POP 70'
    }
    It 'leaves a service out that is switched off, and does not ask a port that several connectors share' {
        $script:down = @('MSExchangePOP3'); $script:silent = @(995)
        $script:receive += New-Connector 'Scanner' 4 587; $script:receive[3].ranges = @('127.0.0.1','::1')
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'ok'
        $facts = [IO.File]::ReadAllText((Join-Path $directory 'service-changes-4.jsonl'))
        $facts | Should -Not -BeLike '*port of POP*'
        $facts | Should -BeLike '*port of Scanner (port 587) *0* assumed*'
    }
    Context 'What the review of the delivery found' {
        BeforeAll {
            function Get-Sent([switch] $Plan) {
                # What the server gets of Exchange in an inspection.
                Mock Read-WorkerCatalogueService { } -ParameterFilter { $Scan.service -cne 'exchange' }
                $result = @{ certificates = @(); bindings = @(); discovery = @{ coverage = @{}; uses = @() } }
                Add-WorkerInventoryServices @{ id = 'a' * 32; lease = 'b' * 64 } $result (Read-WorkerServiceCatalogue @() (New-WorkerClock) 120 -Exchange -ExchangePlan:$Plan)
                return $result.discovery.services[0]
            }
            function Get-Planned($Sent) {
                return @($Sent.plan | ForEach-Object { $row = $_; $leaf = $script:all | Where-Object { (Get-Fingerprint $_) -cin $row.certificates }; $row.name + ' ' + $(if ($null -ne $leaf) { $leaf.Thumbprint.Substring(0, 2) } else { 'none' }) }) -join ', '
            }
        }
        It 'High 7: tells the server which certificate the settings mean, also for a send connector alone and for port 2600' {
            $script:receive[2].bindings = @('[::]:2600','0.0.0.0:2600'); $script:receive[2].ports = @(2600)
            $script:send[0].name = Get-Name $script:own
            $sent = Get-Sent -Plan
            # The same as what a client gets, by the test's own rule.
            Get-Planned $sent | Should -BeExactly (Get-Everyone)
            @($sent.plan | ForEach-Object { $_.kind + ' ' + ($_.ports -join '+') + ' ' + $_.named + ' ' + $_.moves }) -join ', ' | Should -BeExactly 'front 25 True False, front 587 False False, hub 2600 False True, send  True False, mail  False False, mail  False False'
            @($sent.plan | ForEach-Object { $_.id }) -join ',' | Should -BeExactly '00000000-0000-0000-0000-000000000001,00000000-0000-0000-0000-000000000002,00000000-0000-0000-0000-000000000003,00000000-0000-0000-0000-000000000009,IMAP,POP'
            # An older server refuses a report with a field that it does not know.
            (Get-Sent).Contains('plan') | Should -BeFalse
        }
        It 'High 7: changes nothing that the server was not told before' {
            $script:other.Names = @('mail.example.test','ex1.example.test'); $script:own.Read = $false
            $before = @((Get-Sent -Plan).plan)
            Invoke-ExchangeBind 'op_first' $script:old $script:other | Should -BeExactly 'binding_exchange_moves: Client (port 587)'
            $script:receive = @($script:receive[0], $script:receive[2])
            Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'ok'
            $after = @((Get-Sent -Plan).plan)
            $changed = @($after | Where-Object { $row = $_; ($before | Where-Object { $_.id -ceq $row.id }).certificates -join ',' -cne ($row.certificates -join ',') } | ForEach-Object { $_.id })
            $told = @($before | Where-Object { $_.moves -or (Get-Fingerprint $script:old) -cin $_.certificates } | ForEach-Object { $_.id })
            $changed.Count | Should -BeGreaterThan 3
            @($changed | Where-Object { $_ -cnotin $told }).Count | Should -Be 0
        }
        It 'High 7: names a 25th service, and none at all when it cannot name every one' {
            $script:receive = @(1..25 | ForEach-Object { New-Connector ('Relay {0:00}' -f $_) $_ (3000 + $_) (Get-Name $script:old) })
            $sent = Get-Sent -Plan
            $sent.uses.Count | Should -Be 24
            @($sent.plan | Where-Object { (Get-Fingerprint $script:old) -cin $_.certificates }).Count | Should -Be 28
            # Too many for the delivery as well: one limit for both. The rest of the inspection stays.
            $script:receive = @(1..60 | ForEach-Object { New-Connector ('Relay {0:00}' -f $_) $_ (3000 + $_) (Get-Name $script:old) })
            $sent = Get-Sent -Plan
            $sent.uses.Count | Should -Be 24
            $sent.Contains('plan') | Should -BeFalse
            Invoke-ExchangeBind 'op_many' $script:old $script:new | Should -BeExactly 'binding_service_too_many'
            $script:steps.Count | Should -Be 0
            # As many as are allowed, with names that take too much space.
            $script:receive = @($script:receive | Select-Object -First 59); foreach ($row in $script:receive) { $row.label += 'x' * 200 }
            $sent = Get-Sent -Plan
            $sent.uses.Count | Should -Be 24
            $sent.Contains('plan') | Should -BeFalse
        }
        It 'keeps the record while <what> at the first look after a start (High 1)' -ForEach @(
            @{ what = 'IMAP does not run'; before = { $script:down = @('MSExchangeIMAP4') }; after = { $script:down = @() }; why = 'IMAP' }
            @{ what = 'Exchange does not name every connector'; before = { $script:unnamed = 'Client' }; after = { $script:unnamed = '' }; why = 'Client (port 587)' }
            @{ what = 'Exchange does not say which one is between the servers'; before = { $script:internal = '' }; after = { $script:internal = $script:own.Thumbprint }; why = 'certificate between the servers' }
        ) {
            $script:dieAt = 2
            { Invoke-ExchangeBind 'op_cut' $script:old $script:other } | Should -Throw
            . $before
            Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            Read-Exchange | Should -BeExactly 'binding_exchange_unreadable'; (Get-Open).down | Should -BeExactly $why
            . $after
            $script:elapsed += 120
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-Open).Count | Should -Be 0
            [IO.File]::ReadAllText((Join-Path $directory 'service-changes-4.jsonl')) | Should -Not -BeLike '*cleared*'
            Get-Exchange | Should -BeExactly $script:first
            Get-Everyone | Should -BeExactly 'Frontend 80, Client 20, Default 20, Outbound 80, IMAP 80, POP 80'
        }
        It 'does not take the place of a certificate that nobody chose (High 2)' {
            # 80 was chosen. Before the delivery everything went to 60, which VERNIMP delivered for IIS.
            $script:foreign.Archived = $false; $script:receive[0].name = $script:send[0].name = Get-Name $script:foreign; $script:first = Get-Exchange
            Get-Everyone | Should -BeExactly 'Frontend 60, Client 20, Default 20, Outbound 60, IMAP 60, POP 60'
            Read-Exchange | Should -BeExactly 'nothing'
            foreach ($seen in @($null, $script:foreign, $script:old)) { Invoke-ExchangeBind ('op_' + [Guid]::NewGuid().ToString('N')) $seen $script:new | Should -BeExactly 'binding_exchange_not_used' }
            $script:steps.Count | Should -Be 0
            Get-Exchange | Should -BeExactly $script:first
        }
        It 'refuses before the first write when a port does not answer, and goes on when it does (High 4)' {
            $script:silent = @(587)
            Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'binding_exchange_no_answer: Client (port 587)'
            $script:steps.Count | Should -Be 0; @(Get-Open).Count | Should -Be 0
            $script:silent = @()
            Invoke-ExchangeBind 'op_again' $script:old $script:new | Should -BeExactly 'ok'
        }
        It 'checks every port of a connector (High 4)' {
            $script:receive[0] = New-Connector 'Frontend' 1 @(25, 26) (Get-Name $script:old); $script:first = Get-Exchange
            $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies['26'] = '80' } }
            Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'binding_exchange_not_taken: Frontend (port 26)'
            Get-Exchange | Should -BeExactly $script:first
            $script:onStep = {}; $script:lies['26'] = '20'; $script:steps.Clear()
            Invoke-ExchangeBind 'op_again' $script:old $script:new | Should -BeExactly 'binding_exchange_unexpected: Frontend (port 26)'
            $script:steps.Count | Should -Be 0
        }
        It 'does not ask longer than its time (High 4)' {
            $script:slow = 10; $script:silent = 1..10
            $state = @{ Users = @(1..10 | ForEach-Object { @{ id = "$_"; ports = @(@{ id = "$_/$_"; label = "$_"; at = @{ Port = $_ } }) } }) }
            $want = @{}; foreach ($user in $state.Users) { $want[$user.ports[0].id] = @('') }
            (Read-WorkerExchangePorts $state $want 15 $ctx.Clock).Shown.Count | Should -Be 0
            $script:asked | Should -Be 3
        }
        It 'stays open until every port shows the certificate from before (High 5)' {
            $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.POP = '70' } }
            Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'binding_exchange_not_back: POP'
            Get-Exchange | Should -BeExactly $script:first
            (Get-Open).held | Should -BeExactly 'binding_exchange_not_back'
            Read-Exchange | Should -BeExactly 'binding_exchange_not_back'
            # The agent asks again by itself, but not at every poll.
            @(Get-WorkerBlockedChanges $script:journal $ctx).Count | Should -Be 1
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-WorkerBlockedChanges $script:journal $ctx).Count | Should -Be 0
            $script:lies.Clear(); $script:elapsed += 120
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-Open).Count | Should -Be 0; Read-Exchange | Should -BeExactly '80'
        }
        It 'asks the ports also after a start directly behind the last step back (High 5)' {
            $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '70'; $script:silent = @(993); $script:dieAt = 5 } }
            { Invoke-ExchangeBind 'op_cut' $script:old $script:other } | Should -Throw
            Get-Exchange | Should -BeExactly $script:first
            $script:onStep = {}; $script:silent = @()
            Restart-Agent
            (Get-Open).held | Should -BeExactly 'binding_exchange_not_back'
            $script:lies.Clear()
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-Open).Count | Should -Be 0
        }
        It 'does not hide one that Exchange took for the servers meanwhile, <way> (High 6)' -ForEach @(@{ way = 'forward' }, @{ way = 'back' }) {
            $back = $way -ceq 'back'
            if ($back) { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear(); $script:internal = $script:new.Thumbprint } } }
            else { $script:onStep = { param($Name) if ($Name -ceq 'show 90') { $script:internal = $script:old.Thumbprint } } }
            Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly $(if ($back) { 'binding_exchange_not_back: Frontend (port 25)' } else { 'ok' })
            $script:old.Archived | Should -BeFalse; $script:new.Archived | Should -BeFalse
            @(Get-Open).Count | Should -Be ([int]$back)
        }
        It 'knows that the access to the key alone can move a port between servers (<what>, Medium 1)' -ForEach @(
            @{ what = 'delivered'; do = {}; result = 'ok' }
            @{ what = 'taken back'; do = { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear() } } }; result = 'binding_exchange_not_taken: POP' }
            @{ what = 'cut directly behind it'; do = { $script:dieAt = 1 }; result = '' }
        ) {
            # IIS got it first, so it is in sight, and it has the name of the server. Between the servers nobody can read its key.
            $script:other.Archived = $false; $script:other.Names += 'ex1.example.test'; $script:first = Get-Exchange
            Get-Everyone | Should -BeExactly 'Frontend 80, Client 70, Default 20, Outbound 80, IMAP 70, POP 70'
            . $do
            if ($result) { Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly $result }
            else { { Invoke-ExchangeBind 'op_deliver' $script:old $script:other } | Should -Throw; Restart-Agent }
            # It goes on being in sight for IIS, and the access stays. So the port between the servers keeps it.
            if ($result -ceq 'ok') { Get-Everyone | Should -BeExactly 'Frontend 70, Client 70, Default 70, Outbound 70, IMAP 70, POP 70' }
            else { Get-Everyone | Should -BeExactly 'Frontend 80, Client 70, Default 70, Outbound 80, IMAP 70, POP 70'; Get-Exchange | Should -BeExactly $script:first }
            $script:other.Read | Should -BeTrue; @(Get-Open).Count | Should -Be 0
        }
    }
    Context 'What the second review found' {
        It 'does not end the way back while the new one is still in sight (recovery)' {
            # 70 is older than 80, so every port shows 80 again although 70 is there too.
            $script:other.NotBefore = [DateTime]::Parse('2025-12-01Z').ToUniversalTime()
            $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear() } }; $script:stuck = @('hide 70')
            Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'binding_service_not_restored'
            Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            (Get-Open).held | Should -BeExactly 'binding_service_not_restored'
            $script:stuck = @(); $script:elapsed += 120
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-Open).Count | Should -Be 0; Get-Exchange | Should -BeExactly $script:first
        }
        It 'does not take over one whose key the services cannot read (<what>)' -ForEach @(@{ what = 'the access fails'; cut = $false }, @{ what = 'cut directly before it'; cut = $true }) {
            # IIS got it first, and the old one stays in sight between the servers. So nothing else is left to do.
            $script:new.Archived = $false; $script:internal = $script:old.Thumbprint; $script:first = Get-Exchange; $script:stuck = @('refuse grant')
            if ($cut) { Mock Grant-WorkerServiceKeyRead { $script:dead = $true; throw [OperationCanceledException]::new() }; { Invoke-ExchangeBind 'op_deliver' $null $script:new } | Should -Throw; @(Get-Open).Count | Should -Be 1; Restart-Agent }
            else { Invoke-ExchangeBind 'op_deliver' $null $script:new | Should -BeExactly 'binding_service_key' }
            $script:new.Read | Should -BeFalse; @(Get-Open).Count | Should -Be 0; Get-Exchange | Should -BeExactly $script:first
            $script:journal.Written.ContainsKey('exchange') | Should -BeFalse
        }
        It 'imports nothing when a connector names another issuer or subject' {
            $rsa = [Security.Cryptography.RSA]::Create(2048)
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mail.example.test', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $cert = $request.CreateSelfSigned([DateTimeOffset]::Parse('2026-12-01Z'), [DateTimeOffset]::Parse('2027-06-01Z'))
            $script:pfx = $cert.Export('Pfx', 'A' * 43); $fingerprint = Get-WorkerSha256 $cert.RawData; $cert.Dispose(); $rsa.Dispose()
            Mock Invoke-WorkerRequest { @{ Status = 200; Value = [byte[]]$script:pfx.Clone() } }
            Mock Open-WorkerStore { throw 'opened' }
            $import = { param([string] $Id) $report = Invoke-ExchangeLease $Id @{ kind = 'import_pfx'; fingerprint = $fingerprint; password = 'A' * 43; artifact_token = 'A' * 43; replaces = Get-Fingerprint $script:old }; $report.result.reason + ': ' + $report.result['detail'] }
            & $import 'op_import' | Should -BeExactly 'binding_exchange_named: Frontend (port 25), send connector Outbound'
            $script:internal = ''
            & $import 'op_unknown' | Should -BeExactly 'binding_exchange_internal: '
            Should -Invoke Open-WorkerStore -Times 0 -Exactly
            [IO.File]::ReadAllText((Join-Path $directory 'journal.jsonl')) | Should -Not -BeLike '*import_intent*'
            Get-Exchange | Should -BeExactly $script:first
            # The same issuer and subject, or no connector that names the old one: nothing speaks against the import.
            $script:internal = $script:own.Thumbprint
            { Assert-WorkerExchangeImport (Get-Fingerprint $script:old) $script:new $ctx.Clock } | Should -Not -Throw
            $script:receive[0].name = $script:send[0].name = Get-Name $script:own
            { Assert-WorkerExchangeImport (Get-Fingerprint $script:old) $script:foreign $ctx.Clock } | Should -Not -Throw
        }
        It 'names every connector that keeps its certificate, as far as the reason has room' {
            $script:receive = @(1..20 | ForEach-Object { New-Connector ('Relay {0:00}' -f $_) $_ (3000 + $_) (Get-Name $script:old) })
            $why = Invoke-ExchangeBind 'op_deliver' $script:old $script:foreign
            $why | Should -BeLike 'binding_exchange_named: Relay 01 (port 3001), Relay 02 (port 3002), *, Relay 11 (port 3011) and 10 more'
        }
        It 'ends a change only when all of it holds: <what> is <is>, <use>' -ForEach @(foreach ($one in @(
            @{ what = 'the needed one in sight'; is = 'no'; bend = { $script:needed.Archived = $true; $script:stuck += 'show ' + $script:needed.Thumbprint.Substring(0, 2) } }
            @{ what = 'its key there'; is = 'no'; bend = { $script:needed.HasPrivateKey = $false } }
            @{ what = 'the certificate store'; is = 'unknown'; bend = { $script:unread = $true } }
            @{ what = 'the access to its key'; is = 'no'; bend = { $script:needed.Read = $false; $script:stuck += 'grant' } }
            @{ what = 'the access to its key'; is = 'unknown'; bend = { $script:noRights = $true } }
            @{ what = 'the other one out of sight'; is = 'no'; bend = { $script:gone.Archived = $false; $script:stuck += 'hide ' + $script:gone.Thumbprint.Substring(0, 2) } }
            @{ what = 'the one between the servers'; is = 'unknown'; bend = { $script:internal = '' } }
            @{ what = 'the whole thumbprint of that one'; is = 'unknown'; bend = { $script:internal = $script:gone.Thumbprint + ' ' } }
            @{ what = 'the other one, without its key, out of sight'; is = 'no'; bend = { $script:gone.Archived = $script:gone.HasPrivateKey = $false; $script:stuck += 'hide ' + $script:gone.Thumbprint.Substring(0, 2) } }
            @{ what = 'the certificate of a new port'; is = 'no'; bend = { Add-Port 26; $script:lies['26'] = $script:gone.Thumbprint.Substring(0, 2) } }
            @{ what = 'the certificate of a new port'; is = 'unknown'; bend = { Add-Port 26; $script:silent = @(26) } }
            @{ what = 'the settings of Exchange'; is = 'unknown'; bend = { $script:broken = $true } }
            @{ what = 'the certificate of a port'; is = 'no'; bend = { $script:lies.IMAP = '20' } }
            @{ what = 'the certificate of a port'; is = 'unknown'; bend = { $script:silent = @(993) } }
        )) { foreach ($use in 'forward','back','after a start','in use already') { $one + @{ use = $use } } }) {
            $script:bend = $bend; $script:needed, $script:gone = if ($use -ceq 'back') { $script:old, $script:other } else { $script:other, $script:old }
            $ends = { @([IO.File]::ReadAllLines((Join-Path $directory 'service-changes-4.jsonl')) | Where-Object { $_ -clike '*service_closed*' } | ForEach-Object { (ConvertFrom-Json $_).outcome }) -join ',' }
            switch ($use) {
                'forward' { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { . $script:bend } }; Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -Not -BeExactly 'ok'; & $ends | Should -Not -BeLike '*,applied*' }
                'back' {
                    $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear() } elseif ($Name -ceq 'hide 70') { . $script:bend } }
                    Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -Not -BeExactly 'ok'
                    Resume-WorkerServiceChanges $script:journal $ctx
                    @(Get-Open).Count | Should -Be 1; & $ends | Should -BeExactly ''
                }
                'after a start' {
                    $script:dieAt = 3; { Invoke-ExchangeBind 'op_cut' $script:old $script:other } | Should -Throw
                    . $bend; Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
                    & $ends | Should -BeIn @('','unapplied')
                    if ($is -ceq 'unknown' -and $what -cnotlike 'the certificate of a*port') { (Get-Open).held | Should -BeExactly 'binding_exchange_unreadable'; $script:steps.Count | Should -Be 3 -Because 'nothing is written while something is not known' }
                }
                'in use already' {
                    Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'ok'
                    . $bend; Invoke-ExchangeBind 'op_again' $script:other $script:other | Should -Not -BeExactly 'ok'
                    & $ends | Should -BeIn @('applied','applied,unapplied')
                }
            }
            $script:gaps.Clear()
        }
    }
    Context 'What the review of the smaller design found' {
        BeforeAll { function Get-Ends { @([IO.File]::ReadAllLines((Join-Path $directory 'service-changes-4.jsonl')) | Where-Object { $_ -clike '*service_closed*' } | ForEach-Object { (ConvertFrom-Json $_).outcome }) -join ',' } }
        It 'does not end while <what> shows the old one (High 1)' -ForEach @(
            @{ what = 'IMAP, which started meanwhile,'; before = { $script:down = @('MSExchangeIMAP4') }; then = { $script:down = @(); $script:lies.IMAP = '80' }; port = 'IMAP' }
            @{ what = 'a new port of a connector'; before = {}; then = { Add-Port 26; $script:lies['26'] = '80' }; port = 'Frontend (port 26)' }
        ) {
            . $before; $script:then = $then
            $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { . $script:then } }
            Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly "binding_exchange_not_taken: $port"
            $script:old.Archived | Should -BeFalse; $script:new.Archived | Should -BeTrue
        }
        It 'waits for IMAP after a start, and then finds the old one there (High 1)' {
            $script:dieAt = 3
            { Invoke-ExchangeBind 'op_cut' $script:old $script:new } | Should -Throw
            $script:down = @('MSExchangeIMAP4'); $script:steps.Clear()
            Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            Read-Exchange | Should -BeExactly 'binding_exchange_unreadable'; (Get-Open).down | Should -BeExactly 'IMAP'
            $script:steps.Count | Should -Be 0; $script:gaps.Clear()
            $script:down = @(); $script:lies.IMAP = '80'; $script:elapsed += 120
            Resume-WorkerServiceChanges $script:journal $ctx
            Get-Ends | Should -BeExactly 'unapplied'; Get-Exchange | Should -BeExactly $script:first
        }
        It 'waits for the recorded ports after a cut at <step> (F136)' -ForEach @(
            @{ at = 1; step = 'grant'; down = @('MSExchangeIMAP4') }
            @{ at = 2; step = 'show 90'; down = @('MSExchangeIMAP4','MSExchangePOP3') }
            @{ at = 3; step = 'hide 80'; down = @('MSExchangePOP3') }
            @{ at = 4; step = 'show 80'; down = @('MSExchangePOP3') }
            @{ at = 5; step = 'hide 90'; down = @('MSExchangeIMAP4') }
        ) {
            # A wrong answer after the hide starts the way back. Cut after either write on that path too.
            if ($at -gt 3) { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } } }
            $script:dieAt = $at
            { Invoke-ExchangeBind 'op_cut' $script:old $script:new } | Should -Throw
            $script:steps[-1] | Should -BeExactly $step
            $script:steps.Clear(); $script:onStep = {}; $script:lies.Clear(); $script:down = $down
            Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            $script:steps.Count | Should -Be 0
            $intent = Get-Open
            $intent.held | Should -BeExactly 'binding_exchange_unreadable'
            # A hidden required certificate rules that state out even while the port is down.
            (Test-WorkerExchangeHolds $intent $intent.from $ctx.Clock @{}).Is | Should -BeExactly $(if ($at -eq 3) { 'no' } else { 'unknown' })
            (Test-WorkerExchangeHolds $intent $intent.to $ctx.Clock @{}).Is | Should -BeExactly $(if ($at -in 1,5) { 'no' } else { 'unknown' })
            if ($down.Count -eq 2) {
                $script:down = @('MSExchangePOP3'); $script:elapsed += 120
                Resume-WorkerServiceChanges $script:journal $ctx
                (Get-Open).down | Should -BeExactly 'POP'
                $script:steps.Count | Should -Be 0
                $script:down = @(); $script:silent = @(995); $script:elapsed += 120
                Mock Get-WorkerLocalService { @{ Status = 'StartPending'; StartType = 'Automatic' } } -ParameterFilter { $Name -ceq 'MSExchangePOP3' -and $script:starting }
                $script:starting = $true
                Resume-WorkerServiceChanges $script:journal $ctx
                (Get-Open).held | Should -BeExactly 'binding_exchange_unreadable'
                $script:steps.Count | Should -Be 0
                # Windows says Running. Roll back now, but keep the record until POP answers.
                $script:starting = $false; $script:elapsed += 120
                Resume-WorkerServiceChanges $script:journal $ctx
                $script:steps -join ', ' | Should -BeExactly 'hide 90'
                (Get-Open).held | Should -BeExactly 'binding_exchange_not_back'
                (Get-Open).down | Should -BeExactly 'POP'
            }
            $script:down = @(); $script:silent = @(); $script:elapsed += 120
            Resume-WorkerServiceChanges $script:journal $ctx
            @(Get-Open).Count | Should -Be 0
            if ($at -eq 3) { Get-Ends | Should -BeExactly 'applied'; Read-Exchange | Should -BeExactly '90' }
            else { Get-Ends | Should -BeExactly 'unapplied'; Get-Exchange | Should -BeExactly $script:first }
            $script:steps -join ', ' | Should -BeExactly $(if ($at -in 2,4) { 'hide 90' } else { '' })
        }
        It 'restores mail when POP cannot use 90 and <what> (H1)' -ForEach @(
            @{ what = 'interrupted after show 90'; at = 2 }
            @{ what = 'interrupted after hide 80'; at = 3 }
            @{ what = 'interrupted on return after show 80'; at = 4 }
            @{ what = 'the lease expires before hide 80'; at = 0 }
        ) {
            # POP is running. TLS fails only while Exchange chooses the new certificate.
            Mock Read-WorkerMailPort { throw [TimeoutException]::new() } -ParameterFilter { $At.Port -eq 995 -and (Get-Thumb 'POP') -ceq '90' }
            if ($at) {
                $script:dieAt = $at
                { Invoke-ExchangeBind 'op_cut' $script:old $script:new } | Should -Throw
                $script:steps.Count | Should -Be $at
                Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            } else {
                $script:onStep = { param($Name) if ($Name -ceq 'show 90') { $script:elapsed += 105 } }
                Invoke-ExchangeBind 'op_expired' $script:old $script:new | Should -BeExactly 'lease_expired'
            }
            $script:steps[-1] | Should -BeExactly 'hide 90'
            Get-Thumb 'POP' | Should -BeExactly '80'
            Get-Exchange | Should -BeExactly $script:first
            Get-Ends | Should -BeExactly 'unapplied'
            @(Get-Open).Count | Should -Be 0
        }
        It 'restores the old certificate before waiting for IMAP when the new key is gone (M2)' {
            $script:dieAt = 3
            { Invoke-ExchangeBind 'op_cut' $script:old $script:new } | Should -Throw
            $script:new.HasPrivateKey = $false; $script:down = @('MSExchangeIMAP4')
            Restart-Agent
            $intent = Get-Open; $script:asked = 0
            (Test-WorkerExchangeHolds $intent $intent.to $ctx.Clock @{}).Is | Should -BeExactly 'no'
            $script:asked | Should -Be 0
            Resume-WorkerServiceChanges $script:journal $ctx
            Get-Thumb 'Frontend' | Should -BeExactly '80'
            (Get-Open).down | Should -BeExactly 'IMAP'
            $script:down = @(); $script:elapsed += 120
            Resume-WorkerServiceChanges $script:journal $ctx
            Get-Ends | Should -BeExactly 'unapplied'
            Get-Exchange | Should -BeExactly $script:first
        }
        It 'omits disabled IMAP on a repeat but still requires stopped POP (M1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $script:steps.Clear(); $script:disabled = @('MSExchangeIMAP4'); $script:down = @('MSExchangeIMAP4','MSExchangePOP3')
            Invoke-ExchangeBind 'op_wait' $script:new $script:new | Should -BeExactly 'binding_exchange_unreadable: POP'
            Restart-Agent; $script:down = $script:disabled
            Invoke-ExchangeBind 'op_repeat' $script:new $script:new | Should -BeExactly 'ok'
            Should -Invoke Read-WorkerMailPort -ParameterFilter { $At.Port -eq 993 } -Exactly -Times 2
            $script:disabled = @()
            Invoke-ExchangeBind 'op_enabled' $script:new $script:new | Should -BeExactly 'binding_exchange_unreadable: IMAP'
            $script:steps.Count | Should -Be 0
            Get-Ends | Should -BeExactly 'applied'
        }
        It 'still asks a disabled service that runs on a repeat (N1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $script:disabled = @('MSExchangeIMAP4'); $script:lies.IMAP = '80'
            Invoke-ExchangeBind 'op_repeat' $script:new $script:new | Should -BeLike 'binding_exchange_*IMAP*'
        }
        It 'explains the automatic check only for an unfinished change in the event log (S4)' {
            Get-WorkerEventText 'binding_exchange_unreadable:IMAP' | Should -BeLike '*An unfinished change stays on hold. The agent checks it again automatically.*nothing to release*Not read: IMAP*'
        }
        It 'does not try to repair key access when it cannot read the permissions (S1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $script:steps.Clear(); $script:noRights = $true
            Invoke-ExchangeBind 'op_repeat' $script:new $script:new | Should -BeExactly 'binding_exchange_unreadable: access to the key'
            $script:steps.Count | Should -Be 0
        }
        It 'refuses a different certificate even with the recorded thumbprint on a repeat (S1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $script:steps.Clear(); $script:other.Thumbprint = $script:new.Thumbprint
            $change = @{ Written = Get-Fingerprint $script:new; Certificate = $script:other; Rollback = $false }
            { Confirm-WorkerExchangeSelection $script:journal $change {} { 110 } $ctx } | Should -Throw 'binding_certificate_not_delivered'
            $script:steps.Count | Should -Be 0
            $script:other.Read | Should -BeFalse
        }
        It 'restores only the delivered key read access before reporting a removed connector (S1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $record = Join-Path $directory 'service-changes-4.jsonl'
            $before = [IO.File]::ReadAllText($record)
            $script:receive = @($script:receive | Where-Object { $_.label -cne 'Client' })
            $script:steps.Clear(); $script:new.Read = $false
            Invoke-ExchangeBind 'op_repeat' $script:new $script:new | Should -BeExactly 'binding_exchange_unreadable: Client (port 587)'
            $script:new.Read | Should -BeTrue
            $script:steps -join ', ' | Should -BeExactly 'grant'
            [IO.File]::ReadAllText($record) | Should -BeExactly $before
        }
        It 'does not grant access again when a connector is gone but the key is still readable (S1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $script:receive = @($script:receive | Where-Object { $_.label -cne 'Client' })
            $script:steps.Clear()
            Invoke-ExchangeBind 'op_repeat' $script:new $script:new | Should -BeExactly 'binding_exchange_unreadable: Client (port 587)'
            $script:steps.Count | Should -Be 0
            Get-Ends | Should -BeExactly 'applied'
        }
        It 'preserves the cause when a repeat cannot restore key access because <what> (S1)' -ForEach @(
            @{ what = 'the grant is refused'; stuck = 'refuse grant'; lost = 0; why = 'binding_service_key' }
            @{ what = 'the grant has no effect'; stuck = 'grant'; lost = 0; why = 'binding_service_key' }
            @{ what = 'the lease is too short'; stuck = ''; lost = 40; why = 'lease_expired' }
        ) {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $script:steps.Clear(); $script:new.Read = $false; $script:stuck = @($stuck); $script:lost = $lost
            Invoke-ExchangeBind 'op_repeat' $script:new $script:new | Should -BeExactly $why
            $script:new.Read | Should -BeFalse
            if ($lost) { $script:steps.Count | Should -Be 0 }
            Get-Ends | Should -BeExactly 'applied'
        }
        It 'does not give a new right to the previous certificate on a repeated rollback (S1)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            Invoke-ExchangeBind 'op_back' $script:new $script:old | Should -BeExactly 'ok'
            $script:receive = @($script:receive | Where-Object { $_.label -cne 'Client' })
            $script:steps.Clear(); $script:old.Read = $false
            Invoke-ExchangeBind 'op_repeat' $script:old $script:old | Should -BeExactly 'binding_exchange_unreadable: Client (port 587)'
            $script:old.Read | Should -BeFalse
            $script:steps.Count | Should -Be 0
        }
        It 'keeps IMAP on a repeat when NETWORK SERVICE also lost key access (N2)' {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            $record = Join-Path $directory 'service-changes-4.jsonl'
            $before = [IO.File]::ReadAllText($record)
            $script:steps.Clear(); $script:down = @('MSExchangeIMAP4'); $script:new.Read = $false
            Invoke-ExchangeBind 'op_wait' $script:new $script:new | Should -BeExactly 'binding_exchange_unreadable: IMAP'
            $script:steps -join ', ' | Should -BeExactly 'grant'
            $script:new.Read | Should -BeTrue
            [IO.File]::ReadAllText($record) | Should -BeExactly $before
            Restart-Agent; $script:down = @()
            Invoke-ExchangeBind 'op_retry' $script:new $script:new | Should -BeExactly 'ok'
            $script:new.Read | Should -BeTrue
            $script:steps -join ', ' | Should -BeExactly 'grant'
        }
        It 'keeps the last record on a repeat while <what> (F137)' -ForEach @(
            @{ what = 'IMAP is down'; wait = { $script:down = @('MSExchangeIMAP4') }; why = 'binding_exchange_unreadable: IMAP'; back = $false }
            @{ what = 'POP is down after a rollback'; wait = { $script:down = @('MSExchangePOP3') }; why = 'binding_exchange_unreadable: POP'; back = $true }
            @{ what = 'a connector is missing'; wait = { $script:unnamed = 'Client' }; why = 'binding_exchange_unreadable: Client (port 587)'; back = $false }
            @{ what = 'IMAP is silent and POP shows the old one'; wait = { $script:silent = @(993); $script:lies.POP = '80' }; why = 'binding_exchange_no_answer: IMAP'; back = $false }
        ) {
            Invoke-ExchangeBind 'op_first' $script:old $script:new | Should -BeExactly 'ok'
            if ($back) { Invoke-ExchangeBind 'op_back' $script:new $script:old | Should -BeExactly 'ok' }
            $target = if ($back) { $script:old } else { $script:new }
            $record = Join-Path $directory 'service-changes-4.jsonl'
            $before = [IO.File]::ReadAllText($record)
            $script:steps.Clear(); . $wait
            Invoke-ExchangeBind 'op_repeat' $target $target | Should -BeExactly $why
            $last = $script:journal.ExchangeLast
            # A wrong POP certificate is a definite mismatch. The new plan still needs IMAP before any write.
            (Test-WorkerExchangeHolds $last $last.to $ctx.Clock @{}).Is | Should -BeExactly $(if ($script:lies.Count) { 'no' } else { 'unknown' })
            Restart-Agent
            Invoke-ExchangeBind 'op_still_waiting' $target $target | Should -BeExactly $why
            $missing = $script:unnamed
            $script:down = @(); $script:unnamed = ''; $script:silent = @(); $script:lies.Clear()
            Invoke-ExchangeBind 'op_retry' $target $target | Should -BeExactly 'ok'
            $script:steps.Count | Should -Be 0
            [IO.File]::ReadAllText($record) | Should -BeExactly $before
            if ($missing) {
                # The same incomplete read can also mean permanent removal. A different version uses the current list.
                $script:receive = @($script:receive | Where-Object { $_.label -cne $missing })
                Invoke-ExchangeBind 'op_removed' $target $target | Should -BeExactly $why
                @(Get-Open).Count | Should -Be 0
                Invoke-ExchangeBind 'op_next' $target $script:other | Should -BeExactly 'ok'
                Read-Exchange | Should -BeExactly '70'
            }
        }
        It 'leaves the access to the key when Exchange took the certificate for the servers meanwhile (High 2)' {
            $script:other.NotBefore = [DateTime]::Parse('2025-12-01Z').ToUniversalTime()
            $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear(); $script:internal = $script:other.Thumbprint } }
            Invoke-ExchangeBind 'op_deliver' $script:old $script:other | Should -BeExactly 'binding_exchange_not_taken: POP'
            $script:other.Archived | Should -BeFalse; $script:other.Read | Should -BeTrue
        }
        It 'needs no record of who gave the access, also after a cut directly before the end (High 3)' {
            Mock Add-WorkerServiceEvent { $script:dead = $true; throw 'journal_fault' } -ParameterFilter { !$script:dead -and $Row.phase -ceq 'service_closed' -and $Row.id -ceq 'op_cut' -and !$script:lies.Count }
            { Invoke-ExchangeBind 'op_cut' $script:old $script:new } | Should -Throw
            $script:lies.IMAP = '80'; Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            Get-Ends | Should -BeExactly 'unapplied'; Get-Exchange | Should -BeExactly $script:first
            [IO.File]::ReadAllText((Join-Path $directory 'service-changes-4.jsonl')) | Should -Not -BeLike '*service_right*'
            $script:journal.ServiceRights.Count | Should -Be 0; $script:new.Read | Should -BeTrue
        }
        It 'does nothing when Exchange gives no whole thumbprint for the one between the servers: <what> (High 4)' -ForEach @(
            @{ what = 'a space'; value = { ' ' } }, @{ what = 'a space behind it'; value = { $script:old.Thumbprint + ' ' } }, @{ what = 'a part of it'; value = { $script:old.Thumbprint.Substring(1) } }
        ) {
            $script:internal = & $value
            Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'binding_exchange_internal'
            { Assert-WorkerExchangeImport (Get-Fingerprint $script:old) $script:new $ctx.Clock } | Should -Throw 'binding_exchange_internal'
            # The same directly before the old one goes out of sight, and at the end.
            foreach ($at in 'show 90','hide 80') {
                $script:internal = $script:own.Thumbprint; $script:steps.Clear(); $script:bad = & $value; $script:at = $at
                $script:onStep = { param($Name) if ($Name -ceq $script:at) { $script:internal = $script:bad } }
                Invoke-ExchangeBind ('op_' + $at.Replace(' ', '')) $script:old $script:new | Should -BeExactly 'binding_exchange_unreadable: certificate between the servers'
                $script:steps[-1] | Should -BeExactly $at; @(Get-Open).Count | Should -Be 1
                $script:onStep = {}; $script:internal = $script:own.Thumbprint; $script:lies.POP = '80'; $script:elapsed += 120
                Resume-WorkerServiceChanges $script:journal $ctx; $script:lies.Clear()
                @(Get-Open).Count | Should -Be 0; Get-Exchange | Should -BeExactly $script:first
            }
        }
        It 'hides the one that has to go also when it lost its key, <way> (High 5)' -ForEach @(@{ way = 'forward' }, @{ way = 'back' }) {
            $script:other.NotBefore = [DateTime]::Parse('2025-12-01Z').ToUniversalTime()
            if ($way -ceq 'back') { $script:onStep = { param($Name) if ($Name -ceq 'hide 80') { $script:lies.POP = '20' } elseif ($Name -ceq 'show 80') { $script:lies.Clear(); $script:other.HasPrivateKey = $false } }; $to = $script:other; $why = 'binding_exchange_not_taken: POP' }
            else { $script:onStep = { param($Name) if ($Name -ceq 'show 90') { $script:old.HasPrivateKey = $false } }; $to = $script:new; $why = 'ok' }
            Invoke-ExchangeBind 'op_deliver' $script:old $to | Should -BeExactly $why
            $(if ($way -ceq 'back') { $script:other } else { $script:old }).Archived | Should -BeTrue
        }
        It 'hides an old one without a key that it finds beside the new one (High 5)' {
            $script:new.Archived = $false; $script:old.HasPrivateKey = $false; $script:receive[0].name = $script:send[0].name = Get-Name $script:own
            Invoke-ExchangeBind 'op_deliver' $null $script:new | Should -BeExactly 'ok'
            $script:old.Archived | Should -BeTrue
        }
        It 'writes nothing while the access to the key cannot be read, and says so (Medium)' {
            $script:dieAt = 2
            { Invoke-ExchangeBind 'op_cut' $script:old $script:new } | Should -Throw
            $left = Get-Exchange; $script:noRights = $true; $script:steps.Clear()
            Restart-Agent; Resume-WorkerServiceChanges $script:journal $ctx
            Invoke-ExchangeBind 'op_again' $script:old $script:new | Should -BeExactly 'binding_exchange_unreadable: access to the key'
            $script:steps.Count | Should -Be 0; Get-Exchange | Should -BeExactly $left
            Get-Log | Should -BeLike '*binding_exchange_unreadable:access to the key*'
        }
    }
    It 'says that nothing of it is there when the record is lost, and writes nothing' {
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'ok'
        [IO.File]::Delete((Join-Path $directory 'service-changes-4.jsonl')); $script:steps.Clear()
        Read-Exchange | Should -BeExactly 'binding_exchange_record_missing'
        Invoke-ExchangeBind 'op_next' $script:new $script:other | Should -BeExactly 'binding_exchange_record_missing'
        $script:steps.Count | Should -Be 0
    }
    It 'writes nothing without the role' {
        $ctx.ConsoleRoles = 'iis'
        Invoke-ExchangeBind 'op_deliver' $script:old $script:new | Should -BeExactly 'worker_role_consent_required'
        Get-Exchange | Should -BeExactly $script:first
    }
    It 'takes only a fingerprint as the certificate to replace' {
        { Assert-WorkerBinding @{ kind = 'exchange'; params = @{ 'option.replaces' = 'x' } } } | Should -Throw
        { Assert-WorkerBinding @{ kind = 'exchange'; params = @{ connector = 'x' } } } | Should -Throw
    }
}
