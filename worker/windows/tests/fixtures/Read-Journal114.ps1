# The 1.1.14 journal validation from 20245f7, with shared wire helpers supplied
# by the test. Read all lines up front so a validation failure releases the fixture file.
# Run in its own script scope to keep the validator names private.
param([string] $Directory)
$script:WorkerUtf8 = [Text.UTF8Encoding]::new($false, $true)

function Set-WorkerJournalEffect($Journal, [string] $Id, $Effect) {
    switch -CaseSensitive ($Effect.kind) {
        'import_pfx' {
            Assert-WorkerShape $Effect @('kind','fingerprint','at')
            Assert-WorkerFingerprint $Effect.fingerprint
            $null = ConvertFrom-WorkerUtc $Effect.at
            if ($null -eq $Journal.Import -or $Effect.fingerprint -cne $Journal.Import.fingerprint) { throw 'journal_invalid' }
            $Journal.Imported[$Effect.fingerprint] = @{ Id = $Id; At = $Effect.at; Key = $Journal.Import.key }
        }
        'bind' {
            # written: the fingerprint this agent wrote (absent in rows from before it was recorded).
            # http_sys: the HTTP.sys entry the write targets (the gateway's endpoint for rdgw) before
            # and after. http_sys_others: entries an iis write should have left alone, but changed or
            # could not be read back. commit_failed: the iis write threw; this row changes what
            # can be rolled back only if its readings do not show the target as it was.
            Assert-WorkerShape $Effect @('kind','binding','previous') @('written','http_sys','http_sys_others','commit_failed')
            Assert-WorkerBinding $Effect.binding
            Assert-WorkerFingerprint $Effect.previous -Optional
            $key = Get-WorkerBindingKey $Effect.binding
            if ($Effect.Contains('written')) { Assert-WorkerFingerprint $Effect.written }
            if ($Effect.Contains('http_sys')) {
                Assert-WorkerShape $Effect.http_sys @('before','after')
                foreach ($side in @($Effect.http_sys.before, $Effect.http_sys.after)) { Assert-WorkerPattern $side '\A(?:none|unreadable|[a-f0-9]{40})\z' }
            }
            if ($Effect.Contains('http_sys_others')) {
                if ($Effect.http_sys_others -isnot [array] -or $Effect.http_sys_others.Count -lt 1 -or $Effect.http_sys_others.Count -gt 2) { throw 'journal_invalid' }
                foreach ($other in $Effect.http_sys_others) {
                    Assert-WorkerShape $other @('entry','before','after')
                    Assert-WorkerPattern $other.entry '\A(?:0\.0\.0\.0|\[::\]):[0-9]{1,5}\z'
                    foreach ($side in @($other.before, $other.after)) { Assert-WorkerPattern $side '\A(?:none|unreadable|[a-f0-9]{40})\z' }
                }
            }
            if ($Effect.Contains('commit_failed')) {
                Assert-WorkerShape $Effect.commit_failed @('type','hresult') @('iis')
                Assert-WorkerPattern $Effect.commit_failed.type '\A[A-Za-z_][A-Za-z0-9_.+`]{0,199}\z'
                Assert-WorkerPattern $Effect.commit_failed.hresult '\A0x[0-9a-f]{8}\z'
                if ($Effect.commit_failed.Contains('iis')) { Assert-WorkerPattern $Effect.commit_failed.iis '\A(?:same|changed|unverified)\z' }
                if (!$Effect.Contains('http_sys') -or ($Effect.http_sys.after -cne 'unreadable' -and $Effect.http_sys.after -ceq $Effect.http_sys.before)) { return }
            }
            if ($Effect.binding.kind -ceq 'iis') { $Journal.IisEffects[$key] = $Id }
            if ($Effect.Contains('written')) { $Journal.Written[$key] = $Effect.written }
            else { [void]$Journal.Written.Remove($key) }
            $Journal.Previous[$key] = $Effect.previous
        }
        default { throw 'journal_invalid' }
    }
}

function Open-WorkerJournal([string] $Directory) {
    $journal = @{
        Path = Join-Path $Directory 'journal.jsonl'; Directory = $Directory
        Seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Imported = @{}; Previous = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        Written = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        IisEffects = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        Import = $null; Pending = $null
    }
    $pending = $null
    if ([IO.File]::Exists($journal.Path)) {
        $file = [IO.File]::OpenRead($journal.Path)
        try {
            if ($file.Length -gt 0) {
                [void]$file.Seek(-1, 'End')
                if ($file.ReadByte() -ne 10) { throw 'journal_incomplete' }
            }
        } finally { $file.Dispose() }
        foreach ($line in [IO.File]::ReadAllLines($journal.Path)) {
            if ($line.Length -gt 131072) { throw 'journal_invalid' }
            $row = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($line)) # journal rows never hold a secret
            Assert-WorkerId $row.id
            switch -CaseSensitive ($row.phase) {
                'intent' {
                    Assert-WorkerShape $row @('id','phase')
                    if ($null -ne $journal.Import -or !$journal.Seen.Add($row.id)) { throw 'journal_invalid' }
                    $pending = $row.id
                }
                'import_intent' {
                    Assert-WorkerShape $row @('id','phase','fingerprint','key','had_leaf','prior_key','intermediates')
                    if ($pending -cne $row.id -or $null -ne $journal.Import) { throw 'journal_invalid' }
                    Assert-WorkerFingerprint $row.fingerprint
                    Assert-WorkerPattern $row.key '\AVernimpDelivery-[a-f0-9]{32}\z'
                    if ($row.had_leaf -isnot [bool] -or (!$row.had_leaf -and $null -ne $row.prior_key)) { throw 'journal_invalid' }
                    if ($null -ne $row.prior_key) { Assert-WorkerProviderLink $row.prior_key }
                    if ($row.intermediates -isnot [array] -or $row.intermediates.Count -gt 32) { throw 'journal_invalid' }
                    foreach ($fp in $row.intermediates) { Assert-WorkerFingerprint $fp }
                    $journal.Import = $row
                }
                'effect' {
                    # A bind writes its effect as soon as the platform write returns, before the read-back.
                    Assert-WorkerShape $row @('id','phase','effect')
                    if ($pending -cne $row.id -or $row.effect.kind -cne 'bind') { throw 'journal_invalid' }
                    Set-WorkerJournalEffect $journal $row.id $row.effect
                }
                'import_recovered' {
                    Assert-WorkerShape $row @('id','phase')
                    if ($pending -cne $row.id -or $null -eq $journal.Import) { throw 'journal_invalid' }
                    $journal.Import = $null; $pending = $null
                }
                'result' {
                    Assert-WorkerShape $row @('id','phase','report') @('effect')
                    if ($pending -cne $row.id -or $row.report.id -cne $row.id) { throw 'journal_invalid' }
                    if ($row.Contains('effect')) {
                        if ($row.report.status -cne 'ok') { throw 'journal_invalid' }
                        Set-WorkerJournalEffect $journal $row.id $row.effect
                    }
                    $journal.Import = $null; $pending = $null
                }
                default { throw 'journal_invalid' }
            }
        }
    }
    # Even a valid intent without a result consumes its operation id forever.
    # A persisted lease has no meaning in a new process, so never replay it.
    $journal.Pending = $pending
    return $journal
}

function Assert-WorkerBinding($Binding) {
    Assert-WorkerShape $Binding @('kind','params')
    Assert-WorkerPattern $Binding.kind '\A(?:rdgw|rdp_listener|iis)\z'
    if ($Binding.kind -cne 'iis') { Assert-WorkerShape $Binding.params @(); return }
    $p = $Binding.params
    Assert-WorkerShape $p @('site','ip','port','hostname')
    Assert-WorkerPattern $p.site '\A[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}\z'
    Assert-WorkerPattern $p.port '\A[1-9][0-9]{0,4}\z'
    if ([int]$p.port -gt 65535) { throw 'protocol_port' }
    Assert-WorkerPattern $p.ip '\A(?:\*|[a-f0-9:.]{2,45})\z'
    if ($p.ip -cne '*' -and (ConvertTo-WorkerCanonicalIp $p.ip) -cne $p.ip) { throw 'protocol_ip' }
    if ($p.hostname -isnot [string] -or $p.hostname -cne '') { Assert-WorkerDNS $p.hostname }
}

Open-WorkerJournal $Directory
