. "$PSScriptRoot/Adcs.ps1"

function New-WorkerContext([string] $Directory, $Origin, $Root, $Clock) {
    return @{ Directory = $Directory; Origin = $Origin; Root = $Root; Clock = $Clock; Client = $null; ClockOff = 0; OwnKey = ''; NextRenew = 0; OnHold = $false; Authenticated = $false; ReadOnly = $true; ModeFromDisk = $false; SharedBinding = $false; BindingInitialization = $false; FailureReason = $false; FailureDetail = $false; AgentVersion = $script:WorkerV1.Agent }
}
# A local administrator can read the same inventory while the console is
# unavailable. No server, worker lease, request code, journal or write path.
function Get-WorkerLocalDiagnostics($Directory, $Clock, [string] $OwnKey) {
    $context = New-WorkerContext $Directory $null $null $Clock
    $context.OwnKey = $OwnKey
    $context.BindingDiscovery = $true
    $context.ExtendedDiscovery = $true
    $context.CertificateDetails = $true
    $context.CertificateLabels = $true
    $context.ServiceCatalogue = $true
    $context.PolicyNames = $true
    $context.Exchange = $true
    $context.ExchangePlan = $true
    $local = @{ id = ''; lease = ''; operation = @{ kind = 'inventory' } }
    return Invoke-WorkerOperation $context $local 90 @{} @{}
}

function Get-WorkerIdleDelay {
    return ($script:WorkerV1.Idle + (Get-Random -Minimum 0 -Maximum ($script:WorkerV1.IdleJitter + 1)))
}
function Get-WorkerRetryDelay([int] $Failures, [int] $RetryAfter) {
    # The same waits as retryDelay of the service: twice as long each time, up to just under five minutes.
    # Three failures are 16 seconds, the longest wait for a report and for a server that does not answer.
    $high = [int][Math]::Min(290, [Math]::Pow(2, [Math]::Min(9, $Failures + 1)))
    $low = [int][Math]::Max(2, $high - [Math]::Min($high / 2, 60))
    return [Math]::Max([Math]::Min($RetryAfter, 600), (Get-Random -Minimum $low -Maximum ($high + 1)))
}
function Assert-WorkerLeaseTime($Clock, [double] $Deadline, [double] $Reserve = 0) {
    if ((& $Clock.Elapsed) + $Reserve -ge $Deadline) { throw 'lease_expired' }
}
function Test-WorkerManagedLeaf($Journal, $Certificate, [string] $Fingerprint) {
    if (!$Journal.Imported.ContainsKey($Fingerprint)) { return $false }
    if (!(Test-WorkerDeliveryKey $Certificate $Journal.Imported[$Fingerprint].Key $true)) { return $false }
    try { Assert-WorkerKeyMatch $Certificate; return $true } catch { return $false }
}
function Read-WorkerSelection($Binding, $Certificates, [ref] $Shared, $Journal = $null) {
    # An unfinished first setup decides what the NTDS store holds until it is resumed, or until a
    # complete read shows the store without its entry but with others' (Resolve-WorkerLdapsInitAbsence).
    if ($null -ne $Journal -and $Binding.kind -ceq 'ldaps' -and $null -ne $Journal['LdapsInit'] -and
        !(Resolve-WorkerLdapsInitAbsence $Journal)) { throw 'binding_ldaps_initialize_pending' }
    $intent = $null; $written = ''
    if ($null -ne $Journal -and (Test-WorkerRoleBindIntent $Binding)) {
        Assert-WorkerServiceRecord $Journal $Binding
        $key = Get-WorkerBindingKey $Binding
        $intent = $Journal.RoleBindIntents[$key]
        if ($null -ne $intent -and $Binding.kind -ceq 'http_sys_app') {
            Resolve-WorkerHttpSysAppIntent $Journal $intent $Certificates
            $intent = $null
        } elseif ($null -ne $intent -and (Test-WorkerServiceTarget $Binding.kind)) {
            Assert-WorkerServiceSettled $Journal $Binding
            $intent = $null
        }
        if ($Binding.kind -ceq 'exchange') { return (Read-WorkerExchangeSelection $Binding $Journal) }
        $written = $Journal.Written[$key]
    }
    $certificate = Find-WorkerThumbprint $Certificates (Get-WorkerBindingHash $Binding $Shared $Certificates $intent $written)
    if ($null -ne $intent) { Assert-WorkerRoleBindScope $Binding $certificate $intent }
    if ($null -eq $certificate) { return '' }
    return Get-WorkerSha256 $certificate.RawData
}
function Read-WorkerBindingResult($Context, $Binding, $Certificates, $Journal) {
    $shared = $false
    $result = if ($Context.SharedBinding -and $Binding.kind -ceq 'iis') {
        @{ fingerprint = Read-WorkerSelection $Binding $Certificates ([ref]$shared) }
    } else { @{ fingerprint = Read-WorkerSelection $Binding $Certificates -Journal $Journal } }
    if ($shared) { $result.shared = $true }
    return $result
}
function Read-WorkerInventoryBinding($Context, $Binding, $Certificates, $Journal) {
    # A service that holds a change or cannot be read keeps its place in the inventory, with the reason.
    # The other services of the same consumer go on. Only a server that asks for it gets such an answer.
    try { return (Read-WorkerBindingResult $Context $Binding $Certificates $Journal) }
    catch {
        $cause = if ($_.Exception.GetType() -eq [Management.Automation.RuntimeException] -and $_.TargetObject -is [string]) { $_.TargetObject } else { '' }
        if (!$Context['HeldBindings'] -or !(Test-WorkerServiceTarget $Binding.kind) -or $cause -cnotlike 'binding_*') { throw }
        $word = ConvertTo-WorkerFailure $cause 'read_binding'
        if ($word.Code -cnotlike 'binding_*') { throw }
        Write-WorkerLog $Context $word.Code $word.LogDetail
        $held = @{ reason = $word.Code }
        if ($word.Detail -cne '') { $held.detail = $word.Detail }
        return @{ fingerprint = ''; held = $held }
    }
}
# Two fixed limits hold a successful report, and neither moves. The server and Wire.ps1 take a body
# of at most 131072 UTF-8 bytes. The journal row that keeps it ({"phase":"result","id":..,"report":..})
# is read back as text, at most 131072 characters a line (Open-WorkerJournal). Both are measured
# exactly as New-WorkerLeaseReport and its callers serialize them.
function Get-WorkerReportSize($Lease, $Result) {
    $report = [ordered]@{ id = $Lease.id; lease = $Lease.lease; status = 'ok'; result = $Result }
    $body = ConvertTo-Json -InputObject $report -Compress -Depth 12
    $line = ConvertTo-Json -InputObject @{ phase = 'result'; id = $Lease.id; report = $report } -Compress -Depth 12
    return @{ Bytes = 131072 - $script:WorkerUtf8.GetByteCount($body); Chars = 131072 - $line.Length }
}
# Display names are the only optional part of an inventory. They are added last, in leaf order,
# into what both limits leave free and within 32768 bytes in all; the first that does not fit ends
# them. Fingerprints, expiry, bindings and discovery are never shed for them.
function Add-WorkerInventoryDetails($Lease, $Result, $Leaves, $Clock, [double] $Deadline, [switch] $IncludeLabels) {
    $free = Get-WorkerReportSize $Lease $Result
    $budget = 32768
    $added = [Collections.Generic.List[object]]::new()
    foreach ($entry in @($Result.certificates)) {
        if ((& $Clock.Elapsed) + 15 -ge $Deadline) { break }
        $details = Get-WorkerCertificateDetails $Leaves[$entry.fingerprint]
        if ($IncludeLabels) { Add-WorkerCertificateLabels $details $Leaves[$entry.fingerprint] }
        $json = ConvertTo-Json -InputObject $details -Compress
        $size = $script:WorkerUtf8.GetByteCount($json)
        # What the entry grows by, in the body and in the row alike: ,"details":{...}
        $text = ',"details":' + $json
        if ($size -gt $budget -or $script:WorkerUtf8.GetByteCount($text) -gt $free.Bytes -or $text.Length -gt $free.Chars) { break }
        $entry.details = $details
        $added.Add($entry)
        $budget -= $size
        $free.Bytes -= $script:WorkerUtf8.GetByteCount($text)
        $free.Chars -= $text.Length
    }
    # Read the sum back once. Should a serializer count differently, take names off from the end.
    while ($added.Count) {
        $free = Get-WorkerReportSize $Lease $Result
        if ($free.Bytes -ge 0 -and $free.Chars -ge 0) { return }
        if ((& $Clock.Elapsed) + 15 -ge $Deadline) { foreach ($entry in $added) { $entry.Remove('details') }; return }
        $added[$added.Count - 1].Remove('details')
        $added.RemoveAt($added.Count - 1)
    }
}
function Invoke-WorkerOperation($Context, $Lease, [double] $Deadline, $Journal, $Effect) {
    $op = $Lease.operation
    $clock = $Context.Clock
    $mayWrite = { if ((& $clock.Elapsed) + 10 -ge $Deadline) { throw 'lease_expired' } }.GetNewClosure()
    $timeLeft = { $Deadline - (& $clock.Elapsed) - 10 }.GetNewClosure()
    Assert-WorkerLeaseTime $clock $Deadline
    if ($op.kind -cin @('submit_csr','retrieve_request')) { return Invoke-WorkerEnrollment $Context $op $mayWrite }
    if ($op.kind -ceq 'adcs_directory') { return (Read-WorkerEnrollmentDirectory $Context $Lease $clock $Deadline) }
    if ($op.kind -ceq 'dns_challenge') {
        if ($Context.ReadOnly) { throw 'worker_read_only' }
        $mayRead = { if ((& $clock.Elapsed) -ge $Deadline) { throw 'lease_expired' } }.GetNewClosure()
        return (Invoke-WorkerDnsChallenge $op.dns $mayRead $mayWrite)
    }
    if ($op.kind -ceq 'read_root') {
        # A state is reported only once an interrupted change is finished.
        if (Test-WorkerRootsUnfinished $Context) { Complete-WorkerRootTrust $Context.Directory $mayWrite }
        return (Read-WorkerRootTrust $op.root.fingerprint $Context.Directory)
    }
    if ($op.kind -ceq 'trust_root') {
        if ($Context.ReadOnly) { throw 'worker_read_only' }
        if (Test-WorkerRoleBlock $Context.Directory) { throw 'trust_blocked' }
        return (Invoke-WorkerRootTrust $op.root (& $clock.Utc) $Context.Directory $mayWrite)
    }
    if ($op.kind -in @('create_request','import_pfx','bind','initialize_binding')) {
        if ($Context.ReadOnly) { throw 'worker_read_only' }
        # Re-read at each write: a policy can arrive after the worker started.
        $loggingRefusal = Get-WorkerLoggingRefusal (Get-WorkerLoggingPolicy)
        if ($loggingRefusal -cne '') { throw $loggingRefusal }
    }
    if ($op.kind -ceq 'create_request') {
        if (Test-WorkerRoleBlock $Context.Directory) { throw 'worker_role_consent_required' }
        return (New-WorkerLocalRequest $Journal $op.request (& $clock.Utc) $mayWrite -ServerUtc $Context['PollDate'])
    }
    if ($op.kind -eq 'import_pfx') {
        if ($op.Contains('local_key') -and (Test-WorkerRoleBlock $Context.Directory)) { throw 'worker_role_consent_required' }
        $installed = Get-WorkerCertificates
        try {
            $existing = Find-WorkerCertificate $installed $op.fingerprint
            $delivered = $null -ne $existing -and $Journal.Imported.ContainsKey($op.fingerprint) -and
                (Test-WorkerDeliveryKey $existing $Journal.Imported[$op.fingerprint].Key $true)
            if ($delivered) {
                $usable = try { Assert-WorkerKeyMatch $existing; $true }
                    catch { $false } # a stale provider link does not prove the private key still exists
                # Another service of this delivery can need the key in an older provider. Its own bind
                # refuses it then. That must not keep the certificate from the services that can use it.
                if ($usable) { return @{} }
            }
            # A leaf that is present with a key VERNIMP did not deliver stays as it is, for every
            # consumer: the fetch would link a new key under it, and the service using the old key
            # would lose it. The operator removes it or lets VERNIMP deliver a new certificate.
            if ($null -ne $existing -and !$delivered -and $existing.HasPrivateKey) { throw 'import_leaf_foreign_key' }
            # What remains is the refetch of the agent's own leaf whose key went missing or no longer
            # signs. The agent may have granted NETWORK SERVICE read on the old key (rdp_listener),
            # which a new key lacks, so do not replace the key of a leaf RDP-Tcp or RD Gateway uses.
            if ($null -ne $existing) {
                # The four newer roles can retain the original link in a
                # separate store or role configuration after a key fails.
                if (Test-WorkerRoleLeafRecorded $Journal $op.fingerprint) { throw 'import_leaf_selected' }
                Assert-WorkerLeafNotSelected $existing
            }
        } finally { foreach ($cert in $installed) { $cert.Dispose() } }
        & $mayWrite
        $budget = [int][Math]::Min(10000, 1000 * ($Deadline - (& $clock.Elapsed) - 10))
        if ($budget -le 0) { throw 'lease_expired' }
        $response = Invoke-WorkerRequest $Context 'artifact' @{ id = $Lease.id; lease = $Lease.lease; token = $op.artifact_token } -BudgetMs $budget
        if ($response.Status -ne 200) { throw 'artifact_unavailable' }
        try {
            & $mayWrite
            $aside = if ($op.Contains('replaces')) { { param($Leaf) Assert-WorkerExchangeImport $op.replaces $Leaf $clock } }
            if ($op.Contains('local_key')) {
                Install-WorkerPfx $response.Value $null $op.fingerprint $mayWrite $Journal $Lease.id -LocalKey
            } else {
                Install-WorkerPfx $response.Value $op.password $op.fingerprint $mayWrite $Journal $Lease.id -LegacyKey ($Context['LegacyKey'] -eq $true) -Aside $aside
            }
            $Effect.Value = @{ kind = 'import_pfx'; fingerprint = $op.fingerprint; at = ConvertTo-WorkerUtc (& $clock.Utc) }
        } finally { [Array]::Clear($response.Value, 0, $response.Value.Length) }
        return @{}
    }
    if ($op.kind -ceq 'preflight_binding') {
        # Read-only, and only for a server that said it asks for it on this lease.
        if (!$Context['BindingInitialization']) { throw 'operation_refused' }
        $mayRead = { if ((& $clock.Elapsed) -ge $Deadline) { throw 'lease_expired' } }.GetNewClosure()
        $target = if ($op.Contains('fingerprint')) { $op.fingerprint } else { '' }
        return (Read-WorkerLdapsPreflight $op.binding.params.dc_fqdn $target $Journal (& $clock.Utc) $Context.Directory $mayRead -IncludeNames:($Context['LdapsServedNames'] -eq $true) -SelectServed:($Context['LdapsSelectServed'] -eq $true) -ConsoleRoles $Context['ConsoleRoles'])
    }
    if ($op.kind -ceq 'initialize_binding') { return (Invoke-WorkerLdapsInitialization $Context $op $Journal $Lease.id $mayWrite) }
    $certs = Get-WorkerCertificates
    try {
        switch ($op.kind) {
            'inventory' {
                $selected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                Remove-WorkerUnusedRights $Journal $clock
                $bindings = @(foreach ($binding in $op['bindings']) {
                    Assert-WorkerLeaseTime $clock $Deadline
                    $selection = Read-WorkerInventoryBinding $Context $binding $certs $Journal
                    [void]$selected.Add($selection.fingerprint)
                    $selection.binding = $binding
                    $selection
                })
                $distinct = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                # Names only for an explicit inspection that offered them, added after discovery
                # into what the report and its journal row leave free (Add-WorkerInventoryDetails).
                $wantDetails = $Context['CertificateDetails'] -and !$op.Contains('fingerprint') -and !$bindings.Count
                $leaves = @{}
                $found = @(foreach ($cert in $certs) {
                    $fingerprint = Get-WorkerSha256 $cert.RawData
                    # Not the identity of this agent, nor of a former one that setup has set aside.
                    if ($Context.OwnKey -ne '' -and (Test-WorkerKeyOwner $cert $Context.OwnKey $true -AnyAgent)) { continue }
                    $report = $selected.Contains($fingerprint)
                    # Somebody else put this one out of sight in Windows.
                    if (!$report -and $cert.Archived -and !($Journal['Imported'] -and $Journal.Imported.ContainsKey($fingerprint))) { continue }
                    if (!$report -and $cert.HasPrivateKey) {
                        if (!$op.Contains('fingerprint')) { $report = $true }
                        # Asked for one leaf: it counts as installed only when it is managed and its key matches.
                        elseif ($fingerprint -ceq $op.fingerprint) { $report = Test-WorkerManagedLeaf $Journal $cert $fingerprint }
                    }
                    if ($report) {
                        if (!$distinct.Add($fingerprint)) { continue }
                        if ($cert.NotAfter.ToUniversalTime().Year -lt 1900) { throw 'inventory_certificate_expiry' }
                        if ($wantDetails) { $leaves[$fingerprint] = $cert }
                        @{ fingerprint = $fingerprint; not_after = ConvertTo-WorkerUtc $cert.NotAfter }
                    }
                })
                $result = @{ certificates = $found; bindings = $bindings }
                if ($Context['BindingDiscovery'] -and !$op.Contains('fingerprint') -and !$bindings.Count) {
                    $result.discovery = Read-WorkerBindingDiscovery $certs $clock $Deadline $Context
                    if ($found.Count -gt 256) {
                        $result.discovery.coverage.personal_store = 'truncated'
                        $result.certificates = $found[0..255]
                    }
                } elseif ($found.Count -gt 256) { throw 'inventory_limit' }
                if ($wantDetails -and $Context['ServiceCatalogue'] -and $result.Contains('discovery')) {
                    Add-WorkerInventoryServices $Lease $result (Read-WorkerServiceCatalogue $certs $clock $Deadline -PolicyNames:($Context['PolicyNames'] -eq $true) -Exchange:($Context['Exchange'] -eq $true) -ExchangePlan:($Context['ExchangePlan'] -eq $true))
                }
                if ($wantDetails) { Add-WorkerInventoryDetails $Lease $result $leaves $clock $Deadline -IncludeLabels:($Context['CertificateLabels'] -eq $true) }
                return $result
            }
            'read_binding' {
                $selection = Read-WorkerBindingResult $Context $op.binding $certs $Journal
                # The server takes this answer for a delivery that is done. The inventory reads a stopped service too.
                if ($op.binding.kind -ceq 'nps' -and !(Test-WorkerNpsRuns)) { throw 'binding_nps_not_running' }
                if ($op.Contains('fingerprint') -and $selection.fingerprint -cne $op.fingerprint) {
                    $leaf = Find-WorkerCertificate $certs $op.fingerprint
                    if ($null -eq $leaf) { throw 'binding_desired_key_missing' }
                    Confirm-WorkerFarmReady $op.binding (ConvertTo-WorkerHex $leaf.GetCertHash())
                }
                return $selection
            }
            'bind' {
                # A hold outlasts the operation that set it: no write, and no "already selected" answer.
                if ($op.binding.kind -ceq 'iis') {
                    $held = Find-WorkerIisHold $Context.Directory $op.binding.params
                    if ($null -ne $held) { throw ('binding_iis_write_held:' + (Format-WorkerEndpoint $held.ip $held.port)) }
                }
                $bindingKey = Get-WorkerBindingKey $op.binding
                # Only the same initialize_binding finishes an unfinished first setup. Only a complete read
                # showing the store without its entry but with others' closes it otherwise.
                if ($op.binding.kind -ceq 'ldaps' -and $null -ne $Journal['LdapsInit'] -and
                    !(Resolve-WorkerLdapsInitAbsence $Journal)) { throw 'binding_ldaps_initialize_pending' }
                $roleIntent = Test-WorkerRoleBindIntent $op.binding
                if ($roleIntent -or $Context['ConsoleRoles']) {
                    Assert-WorkerBindingRoles $Context.Directory $op.binding $Context['ConsoleRoles']
                } elseif (Test-WorkerRoleBlock $Context.Directory) { throw 'worker_role_consent_required' }
                if ($op.binding.kind -ceq 'http_sys_app') {
                    # An IIS hold leaves the entries of its port unchecked, on every address.
                    $held = Find-WorkerIisPortHold $Context.Directory $op.binding.params.port
                    if ($null -ne $held) { throw ('binding_iis_write_held:' + (Format-WorkerEndpoint $held.ip $held.port)) }
                }
                if ($op.binding.kind -cin @('iis','http_sys_app')) {
                    # A write changes the recorded state of every open change on the same port.
                    foreach ($open in @($Journal.RoleBindIntents.Values)) {
                        if ($open.binding.kind -ceq 'http_sys_app' -and $open.binding.params.port -ceq $op.binding.params.port) {
                            Resolve-WorkerHttpSysAppIntent $Journal $open $certs
                        }
                    }
                }
                $serviceTarget = Test-WorkerServiceTarget $op.binding.kind
                if ($serviceTarget) {
                    $mayRestart = Test-WorkerRestartGrant $Context.Directory $op.binding.kind $Context['ConsoleRoles']
                    Assert-WorkerServiceSettled $Journal $op.binding -Complete -MayStop ($mayRestart -and (& $timeLeft) -ge 75) -Context $Context
                }
                $priorOnHost = $Journal.Previous[$bindingKey]
                $writtenOnHost = $Journal.Written[$bindingKey]
                $current = $null
                $pendingBind = $null
                $ldaps = $op.binding.kind -ceq 'ldaps'
                $resumeLdaps = $false
                $resumeLdapsRollback = $false
                if ($roleIntent) {
                    $pendingBind = $Journal.RoleBindIntents[$bindingKey]
                    try { $current = Read-WorkerSelection $op.binding $certs -Journal $Journal }
                    catch {
                        if (!$ldaps -or $null -eq $pendingBind) { throw }
                    }
                    if ($op.binding.kind -ceq 'exchange' -and $current -ceq '') {
                        # Nobody uses the certificate that is to be replaced. It is over if the new one is in use already.
                        $current = Read-WorkerExchangeSelection $op.binding $Journal $op.fingerprint
                        if ($current -ceq '') { throw 'binding_exchange_not_used' }
                    }
                    if ($null -ne $pendingBind) {
                        if ($ldaps) {
                            $wasRollback = $pendingBind['rollback'] -eq $true
                            $forward = $op.fingerprint -ceq $pendingBind.written -and $op.previous -ceq $pendingBind.previous
                            $reverse = !$wasRollback -and $op.fingerprint -ceq $pendingBind.previous -and $op.previous -ceq $pendingBind.written
                            if ((!$forward -and !$reverse) -or $current -cnotin @($pendingBind.previous, $pendingBind.written)) {
                                try { $current = Read-WorkerStrictLdapsFingerprint $op.binding.params.dc_fqdn $certs }
                                catch { throw 'binding_ldaps_intent_unsettled' }
                                Add-WorkerRoleEvent $Journal @{
                                    phase = 'bind_observed'; id = $pendingBind.id; binding = $pendingBind.binding
                                    observed = $current; reason = 'store_and_ldaps_agree'
                                }
                                $pendingBind = $null
                                $priorOnHost = $null
                                $writtenOnHost = $null
                                # Keep only an exact reversal of the completed
                                # forward effect that the strict read proved.
                                if (!$Journal.LdapsWasRollback -and $current -ceq $Journal.Written[$bindingKey] -and
                                    $op.previous -ceq $current -and $op.fingerprint -ceq $Journal.Previous[$bindingKey]) {
                                    $priorOnHost = $Journal.Previous[$bindingKey]
                                    $writtenOnHost = $current
                                }
                            } else {
                                $resumeLdaps = $true
                                $resumeLdapsRollback = $reverse -or ($forward -and $wasRollback)
                            }
                        }
                        if ($resumeLdapsRollback) {
                            # The pending intent already authorized this pair. Its
                            # configured hash can be ahead of the live listener.
                            $priorOnHost = $op.fingerprint
                            $writtenOnHost = $op.previous
                        } elseif ($null -ne $pendingBind -and $current -ceq $pendingBind.written) {
                            $priorOnHost = $pendingBind.previous
                            $writtenOnHost = $pendingBind.written
                        }
                    }
                }
                if (!$resumeLdaps -and $null -ne $pendingBind -and
                    $current -ceq $op.fingerprint -and $current -ceq $pendingBind.written) {
                    Add-WorkerRoleEvent $Journal @{ phase = 'bind_effect'; id = $pendingBind.id; binding = $pendingBind.binding }
                    return @{}
                }
                $managed = $Journal.Imported.ContainsKey($op.fingerprint)
                $candidate = $op.fingerprint -cne '' -and $priorOnHost -ceq $op.fingerprint
                if ($ldaps -and !$resumeLdapsRollback -and ($resumeLdaps -or $Journal.LdapsWasRollback)) { $candidate = $false }
                if ($op.fingerprint -cne '' -and !$managed -and !$candidate) {
                    # A repeated rollback: the target is what the agent last wrote and is already
                    # selected, so there is nothing to do and nothing to refuse.
                    if ($writtenOnHost -ceq $op.fingerprint -and
                        (Read-WorkerSelection $op.binding $certs -Journal $Journal) -ceq $op.fingerprint) {
                        if ($op.binding.kind -ceq 'iis') { Assert-WorkerIisSelection $op.binding $certs $op.fingerprint }
                        if ($ldaps -and (Read-WorkerStrictLdapsFingerprint $op.binding.params.dc_fqdn $certs) -cne $op.fingerprint) {
                            throw 'binding_ldaps_selection_uncertain'
                        }
                        if ($op.binding.kind -ceq 'nps') { Confirm-WorkerNpsSelection $op.binding (Find-WorkerCertificate $certs $op.fingerprint) $clock }
                        if ($op.binding.kind -ceq 'exchange') { Confirm-WorkerExchangeSelection $Journal @{ Id = $Lease.id; Binding = $op.binding; Certificate = (Find-WorkerCertificate $certs $op.fingerprint); Written = $op.fingerprint; Rollback = $true } $mayWrite $timeLeft $Context }
                        return @{}
                    }
                    throw 'binding_certificate_not_delivered'
                }
                if (!$roleIntent) { $current = Read-WorkerSelection $op.binding $certs }
                # Rollback to the certificate this binding held before the agent's last change. It holds
                # only while the binding still has exactly what the agent wrote.
                $roleRollback = $roleIntent -and $candidate -and $op.previous -ceq $writtenOnHost
                $rollback = $candidate -and (!$managed -or ($roleRollback -and $op.binding.kind -ceq 'ldaps'))
                if ($rollback -and ($null -eq $writtenOnHost -or ($current -cne $writtenOnHost -and !$resumeLdaps))) { throw 'binding_certificate_not_delivered' }
                $desired = $null
                if ($op.fingerprint -cne '') {
                    $desired = Find-WorkerCertificate $certs $op.fingerprint
                    if ($null -eq $desired -or !$desired.HasPrivateKey) { throw 'binding_desired_key_missing' }
                    if ($rollback) { Assert-WorkerCertificateValidity $desired (& $clock.Utc) }
                    else {
                        if (!(Test-WorkerDeliveryKey $desired $Journal.Imported[$op.fingerprint].Key $true)) { throw 'binding_certificate_not_delivered' }
                        Assert-WorkerServingCertificate $desired (& $clock.Utc)
                        Assert-WorkerKeyMatch $desired
                    }
                }
                if ($current -ceq $op.fingerprint -and !$resumeLdaps) {
                    # Already selected. The RDP listener still needs its key readable by NETWORK SERVICE.
                    if ($op.binding.kind -ceq 'iis') { Assert-WorkerIisSelection $op.binding $certs $op.fingerprint }
                    if ($op.binding.kind -ceq 'rdp_listener' -and $op.fingerprint -cne '' -and !$rollback) { Grant-WorkerRdpKeyRead $desired $mayWrite }
                    if ($op.binding.kind -ceq 'exchange') {
                        Confirm-WorkerExchangeSelection $Journal @{ Id = $Lease.id; Binding = $op.binding; Certificate = $desired; Written = $op.fingerprint; Rollback = $rollback } $mayWrite $timeLeft $Context
                    } elseif ($serviceTarget) { Confirm-WorkerServiceSelection $Journal $Lease.id $op.binding $desired $op.fingerprint ($rollback -or $null -eq $desired) $mayWrite $clock }
                    if ($ldaps -and $null -ne $desired -and !$roleRollback) {
                        Assert-WorkerLdapsName $desired $op.binding.params.dc_fqdn
                        if ((Read-WorkerStrictLdapsFingerprint $op.binding.params.dc_fqdn $certs) -cne $op.fingerprint) { throw 'binding_ldaps_selection_uncertain' }
                    }
                    return @{}
                }
                if ($current -cne $op.previous -and !$resumeLdaps) { throw 'binding_previous_mismatch' }
                $createdIisPolicy = ''
                if ($op.fingerprint -ceq '') {
                    if ($op.binding.kind -cne 'iis' -or !$Journal.Written.ContainsKey($bindingKey) -or
                        $Journal.Written[$bindingKey] -cne $current -or $Journal.Previous[$bindingKey] -cne '') { throw 'binding_clear_requires_operator' }
                    $createdIisPolicy = Read-WorkerIisCreationPolicy $Journal $bindingKey
                    if ($createdIisPolicy -ceq '') { throw 'binding_clear_requires_operator' }
                }
                if ($serviceTarget) {
                    if ($null -eq $desired) { throw 'binding_clear_requires_operator' }
                    Invoke-WorkerServiceChange $Journal @{ Id = $Lease.id; Binding = $op.binding; Certificate = $desired; Certificates = $certs
                        Previous = $current; Written = $op.fingerprint; Rollback = $rollback; MayRestart = $mayRestart } $mayWrite $timeLeft $Context
                    return @{}
                }
                & $mayWrite
                # The callback reads this state by its own unique name: it runs two calls deeper, where
                # a closure could not resolve the worker functions and common names are shadowed.
                $effectState = @{ Done = $false; Journal = $Journal; Id = $Lease.id; Binding = $op.binding; Previous = $current; Written = $op.fingerprint }
                # Journal the effect as soon as the platform write has returned, before the read-back.
                $onWritten = {
                    param($Extra)
                    $row = @{ kind = 'bind'; binding = $effectState.Binding; previous = $effectState.Previous }
                    if ($row.binding.kind -ceq 'iis' -and $row.binding.params.Contains('option.iis_ssl_mode')) {
                        # The mode checks the live binding. Keep the existing journal selector readable on downgrade.
                        $p = $row.binding.params
                        $row.binding = @{ kind = 'iis'; params = @{ site = $p.site; ip = $p.ip; port = $p.port; hostname = $p.hostname } }
                    }
                    if ($effectState.Written -cne '') { $row.written = $effectState.Written }
                    if ($Extra.ContainsKey('http_sys_unread')) { $effectState.Journal['HttpSysUnread'] = Format-WorkerEndpoint $row.binding.params.ip $row.binding.params.port }
                    foreach ($name in @('http_sys','http_sys_others','commit_failed')) { if ($Extra.ContainsKey($name)) { $row[$name] = $Extra[$name] } }
                    try {
                        Add-WorkerJournal $effectState.Journal @{ phase = 'effect'; id = $effectState.Id; effect = $row }
                        Set-WorkerJournalEffect $effectState.Journal $effectState.Id $row
                        if ($Extra.ContainsKey('iis_created')) {
                            Save-WorkerIisCreation $effectState.Journal (Get-WorkerBindingKey $effectState.Binding) $effectState.Id $Extra.iis_created
                        }
                    } catch { throw 'journal_fault' }
                    $effectState.Done = $true
                }
                $holdState = @{ Context = $Context; Params = $op.binding.params; Id = $Lease.id }
                $onHold = {
                    param([string] $Step, [string] $Reason)
                    $context = $holdState.Context
                    if ($Step -ceq 'release') { Remove-WorkerIisHold $context.Directory $holdState.Params $holdState.Id; return }
                    if ($Step -ceq 'arm') { $Reason = 'check_not_completed' }
                    # Preserve the hold format across a software rollback. The failed
                    # operation report still carries the reason.
                    if ($Reason -cin @('binding_iis_not_applied','binding_http_sys_extended_changed')) { $Reason = 'check_not_completed' }
                    Set-WorkerIisHold $context.Directory $holdState.Params $Reason $holdState.Id (& $context.Clock.Utc)
                    if ($Step -ceq 'failed') { Write-WorkerLog $context 'iis_hold_set' (Format-WorkerEndpoint $holdState.Params.ip $holdState.Params.port) }
                }
                if ($roleIntent) {
                    if ($resumeLdaps) { $effectState.Previous = $op.previous }
                    $prepareRole = {
                        param([string] $Scope = '')
                        & $mayWrite
                        $row = @{ phase = 'bind_intent'; id = $effectState.Id; binding = $effectState.Binding
                            previous = $effectState.Previous; written = $effectState.Written; scope = $Scope }
                        if ($roleRollback -and $effectState.Binding.kind -ceq 'ldaps') { $row.rollback = $true }
                        Add-WorkerRoleEvent $effectState.Journal $row
                        try { & $mayWrite }
                        catch {
                            # Nothing was written yet.
                            if ($effectState.Binding.kind -ceq 'http_sys_app') {
                                Add-WorkerRoleEvent $effectState.Journal @{ phase = 'bind_unapplied'; id = $effectState.Id; binding = $effectState.Binding }
                            }
                            throw
                        }
                    }
                    $recordRestore = {
                        param([string] $Phase)
                        $intent = $effectState.Journal.RoleBindIntents[(Get-WorkerBindingKey $effectState.Binding)]
                        Add-WorkerRoleEvent $effectState.Journal @{ phase = $Phase; id = $intent.id; binding = $intent.binding }
                    }
                    Set-WorkerBindingHash $op.binding $desired $mayWrite $certs $effectState.Previous (!$rollback) -Prepare $prepareRole `
                        -Intent $pendingBind -RoleRollback $roleRollback -RecordRestore $recordRestore -TimeLeft $timeLeft
                    if ((Read-WorkerSelection $op.binding $certs -Journal $Journal) -cne $op.fingerprint) { throw 'binding_readback_mismatch' }
                    $completed = $Journal.RoleBindIntents[$bindingKey]
                    if ($null -ne $completed) { Add-WorkerRoleEvent $Journal @{ phase = 'bind_effect'; id = $completed.id; binding = $completed.binding } }
                    return @{}
                }
                Set-WorkerBindingHash $op.binding $desired $mayWrite $certs $current (!$rollback) $onWritten $onHold $createdIisPolicy
                if (!$effectState.Done) { & $onWritten @{} }
                if ($op.binding.kind -cne 'iis' -and (Read-WorkerSelection $op.binding $certs) -cne $op.fingerprint) { throw 'binding_readback_mismatch' }
                return @{}
            }
            default { throw 'operation_refused' }
        }
    } finally { foreach ($cert in $certs) { $cert.Dispose() } }
}
function ConvertTo-WorkerFailure([string] $Cause, [string] $Kind, [Exception] $Exception = $null) {
    # The log word of a failure: a code this agent knows, with its detail, else the operation's own.
    $detail = ''
    if ($Cause -cmatch '\Abinding_iis_tls_flags_unsupported:([a-z0-9_+]+)\z') { $detail = $Matches[1]; $Cause = 'binding_iis_tls_flags_unsupported' }
    elseif ($Cause -cmatch '\A(binding_http_sys_(?:foreign_owner|sni_shadows|absent_sni)):([a-z0-9.-]{1,253}:[0-9]{1,5})\z') { $detail = $Matches[2]; $Cause = $Matches[1] }
    elseif ($Cause -cmatch '\A(binding_http_sys_other_(?:changed|unverified)):((?:0\.0\.0\.0|\[::\]):[0-9]{1,5}(?:\+(?:0\.0\.0\.0|\[::\]):[0-9]{1,5})?)\z') { $detail = $Matches[2]; $Cause = $Matches[1] }
    elseif ($Cause -cmatch '\A(binding_ldaps_initialize_return_unproven):(changed|unknown)\z') { $detail = $Matches[2]; $Cause = $Matches[1] }
    elseif ($Cause -cmatch '\A(binding_iis_write_held):((?:\*|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|\[[0-9a-f:.]+\]):[0-9]{1,5})\z') { $detail = $Matches[2]; $Cause = $Matches[1] }
    elseif ($Cause -cmatch ('\A(binding_adfs_mode_unclear):(' + $script:WorkerPlaceNames + ')\z')) { $detail = $Matches[2]; $Cause = $Matches[1] }
    elseif ($Cause -cmatch ('\A(binding_(?:service|adfs)_[a-z_]+):(' + $script:WorkerServiceNames + ')\z')) { $detail = $Matches[2]; $Cause = $Matches[1] }
    elseif ($Cause -cmatch '\A(binding_nps_held):(.+)\z' -and (Test-WorkerPolicyName $Matches[2])) {
        # The name of a policy can have any character, so the log does not get it. Status-Worker.ps1 shows it.
        return @{ Code = $Matches[1]; Detail = $Matches[2]; LogDetail = '' }
    }
    elseif ($Cause -cmatch ('\A(binding_exchange_[a-z_]+):(' + $script:WorkerExchangeDetail + ')\z')) { $detail = $Matches[2]; $Cause = $Matches[1] }
    if ($Cause -cin $script:WorkerFailureCodes) {
        return @{ Code = $Cause; Detail = $detail; LogDetail = $detail }
    }
    $code = switch ($Kind) { 'bind' { 'binding_failed' }; 'import_pfx' { 'pfx_failed' }; default { 'operation_failed' } }
    # Inspect only the CLR type of the underlying exception.
    if ($null -ne $Exception) {
        $type = $Exception.GetBaseException().GetType().FullName
        if ($type -cmatch ('\A' + $script:WorkerExceptionType + '\z')) { $detail = $type }
    }
    # A bounded, code-shaped string is useful to the host administrator. Keep
    # it out of the report and journal. Other text is discarded altogether.
    $logDetail = $detail
    if ($null -eq $Exception -and $Cause -cmatch '\A[a-z0-9_]{1,80}\z') { $logDetail = $Cause }
    return @{ Code = $code; Detail = $detail; LogDetail = $logDetail }
}
function Send-WorkerReport($Context, [string] $Body, [double] $Deadline) {
    $failures = 0
    while (($left = $Deadline - (& $Context.Clock.Elapsed)) -gt 0.1) {
        $response = $null
        try { $response = Invoke-WorkerRequest $Context 'report' -ReportBody $Body -BudgetMs ([int][Math]::Min(10000, $left * 1000)) } catch { }
        if ($null -ne $response) {
            if ($response.Status -eq 204) { return $true }
            if ($response.Status -in @(401,403)) { throw 'worker_auth' }
            if ($response.Status -ne 429 -and $response.Status -lt 500) { break }
        }
        $retry = if ($null -ne $response) { $response.RetryAfter } else { 0 }
        $delay = Get-WorkerRetryDelay ([Math]::Min(++$failures, 3)) $retry # the lease ends soon
        if ((& $Context.Clock.Elapsed) + $delay -ge $Deadline) { break }
        & $Context.Clock.Wait $delay
    }
    Write-WorkerLog $Context 'report_unknown'
    return $false
}
function Invoke-WorkerLease($Context, $Journal, $Lease, [double] $Sent) {
    try { Invoke-WorkerLeaseUnguarded $Context $Journal $Lease $Sent }
    finally { Clear-WorkerSecrets $Lease }
}
function Invoke-WorkerLeaseUnguarded($Context, $Journal, $Lease, [double] $Sent) {
    Assert-WorkerLease $Lease
    $deadline = $Sent + $Lease.lease_seconds - 2
    if ($Journal.Seen.Contains($Lease.id)) { return }
    if ((& $Context.Clock.Elapsed) -ge $deadline) { Write-WorkerLog $Context 'lease_expired'; return }
    try { $operationLock = Open-WorkerOperationLock $Context.Directory } catch { throw 'worker_local_maintenance' }
    try {
        if ($Context.ModeFromDisk) { $Context.ReadOnly = Read-WorkerMode $Context.Directory }
        $report = New-WorkerLeaseReport $Context $Journal $Lease $deadline
        # The lock is held until the server has the report or the lease is over: an installer takes
        # it before it stops the task, and a stopped worker does not send the report again.
        $body = ConvertTo-Json -InputObject $report -Compress -Depth 12
        if (Send-WorkerReport $Context $body $deadline) { Remove-WorkerEnrollmentReceipt $Context $Lease $report }
    } finally { $operationLock.Dispose() }
}
function New-WorkerLeaseReport($Context, $Journal, $Lease, [double] $Deadline) {
    # Both entry points hold operation.lock from before intent through the last report attempt.
    if ($Lease.operation.kind -ceq 'bind') { Register-WorkerServiceRecord $Journal $Lease.operation.binding.kind }
    Add-WorkerJournal $Journal @{ phase = 'intent'; id = $Lease.id }
    [void]$Journal.Seen.Add($Lease.id)
    $report = [ordered]@{ id = $Lease.id; lease = $Lease.lease; status = 'failed'; result = @{} }
    $effect = @{ Value = $null }
    $Journal['HttpSysUnread'] = ''
    try {
        $result = Invoke-WorkerOperation $Context $Lease $deadline $Journal $effect
        # Without its optional names an inventory can still be too large to send or to journal. It is
        # not written as a row the next start could not read: the lease fails with inventory_limit.
        if ($Lease.operation.kind -ceq 'inventory') {
            $free = Get-WorkerReportSize $Lease $result
            if ($free.Bytes -lt 0 -or $free.Chars -lt 0) { throw 'inventory_limit' }
        }
        $report.result = $result
        $report.status = 'ok'
        # The certificate is in place, but some settings could not be compared. Say so on the host.
        if ($Journal['HttpSysUnread']) { try { Write-WorkerLog $Context 'http_sys_settings_unread' $Journal['HttpSysUnread'] } catch { } }
    } catch {
        $exception = $_.Exception
        $cause = ''
        # A PowerShell string throw puts that string in the error record's target. A platform
        # exception can have a message that looks like one of our codes, so do not read it here.
        if ($exception.GetType() -eq [Management.Automation.RuntimeException] -and $_.TargetObject -is [string]) {
            $cause = $_.TargetObject
            $exception = $null
        }
        if ($cause -ceq 'pfx_rollback_uncertain') {
            # Keep the import intent pending. A terminal result row would discard the
            # recovery information on restart, so this lease must expire for read-back.
            try { Write-WorkerLog $Context $cause } catch { }
            throw 'journal_fault'
        }
        if ($cause -ceq 'journal_fault') { throw 'journal_fault' }
        # A write that failed more than one check names them all, the worst first. Only those
        # codes are joined: the text of a platform error is one cause, whatever it contains.
        $parts = @($cause)
        if ($cause -cmatch '\Abinding_(?:(?:http_sys|iis)_other_|http_sys_extended_changed|iis_commit_failed|iis_not_applied)') { $parts = @($cause.Split(';')) }
        $words = @(foreach ($part in $parts) {
            $word = ConvertTo-WorkerFailure $part $Lease.operation.kind $exception
            Write-WorkerLog $Context $word.Code $word.LogDetail
            $word
        })
        $codes = @(foreach ($word in $words) { $word.Code })
        # Only a server that says it reads them is sent the codes; it refuses unknown fields.
        if ($Context.FailureReason) {
            $why = @{ reason = $codes[0] }
            # The detail is what the log line carries for it, and passed the log's own pattern.
            if ($Context.FailureDetail -and $words[0].Detail -cne '') { $why.detail = $words[0].Detail }
            if ($codes.Count -gt 1) { $why.also = @($codes[1..($codes.Count - 1)]) }
            if ($Lease.operation.kind -ceq 'bind' -and $Lease.operation.binding.kind -ceq 'iis' -and
                $null -ne (Find-WorkerIisHold $Context.Directory $Lease.operation.binding.params)) { $why.held = $true }
            $report.result = $why
        }
    } finally {
        Close-WorkerExchange
        if ($Lease.operation.kind -eq 'import_pfx') {
            foreach ($name in @('password','artifact_token')) {
                if ($Lease.operation.Contains($name)) { $Lease.operation[$name].Dispose(); $Lease.operation.Remove($name) }
            }
        }
    }
    # Persist the successful effect in the same row and flush as its report.
    $row = @{ phase = 'result'; id = $Lease.id; report = $report }
    if ($null -ne $effect.Value) { $row.effect = $effect.Value }
    Add-WorkerJournal $Journal $row
    if ($row.ContainsKey('effect')) {
        try { Set-WorkerJournalEffect $Journal $Lease.id $row.effect } catch { throw 'journal_fault' }
    }
    $Journal.Import = $null
    return $report
}
# AgentRoot is the root the identity belongs to when it is not the one the agent has. Both are stored in one write.
function Get-WorkerClientState($Context, $State, $Answer, [bool] $Machine = $true, [string] $Store = 'My', [string] $AgentRoot) {
    Assert-WorkerShape $Answer @('id','state','certificate','not_after')
    Assert-WorkerId $Answer.id
    if ($Answer.state -cne 'active' -or ($State.id -cne '' -and $State.id -cne $Answer.id)) { throw 'identity_answer' }
    Assert-WorkerPattern $Answer.certificate '\A[A-Za-z0-9+/]{1,10924}={0,2}\z'
    $raw = [Convert]::FromBase64String($Answer.certificate)
    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') { throw 'identity_certificate' }
    $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
    $key = $null
    try {
        $fp = Get-WorkerSha256 $leaf.RawData
        $ku = $leaf.Extensions['2.5.29.15']
        if ([Convert]::ToBase64String($raw) -cne $Answer.certificate -or $raw.Length -ne $leaf.RawData.Length -or $leaf.Subject -cne ('CN=' + $Answer.id) -or
            $null -eq $ku -or ([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($ku, $ku.Critical)).KeyUsages -ne 'DigitalSignature' -or
            $null -ne $leaf.Extensions['2.5.29.17'] -or ($leaf.NotAfter.ToUniversalTime() -ne (ConvertFrom-WorkerUtc $Answer.not_after))) { throw 'identity_certificate' }
        $off = [Vernimp.Windows.TlsValidation]::LeafClockOff($leaf, $Context.Root, (& $Context.Clock.Utc), '1.3.6.1.5.5.7.3.2', $true)
        if ($off -ne [TimeSpan]::Zero) {
            # It would not work here. The host keeps what it has and asks again.
            if ($Context['ClockOff'] -eq 0) { $Context.ClockOff = [long]$off.TotalSeconds }
            throw 'identity_clock'
        }
        if (![Vernimp.Windows.TlsValidation]::ValidateLeaf($leaf, $Context.Root, (& $Context.Clock.Utc), '1.3.6.1.5.5.7.3.2', $true)) { throw 'identity_certificate' }
        if ($Context.Client -and (Get-WorkerSha256 $Context.Client.RawData) -ceq $fp) { return }
        $key = Open-WorkerKey $State.key $Machine
        $attached = Save-WorkerClientCertificate $leaf $key $Machine $Store
        $prior = $Context.Client
        $State.client = $fp; $State.id = $Answer.id
        if ($AgentRoot) { $State.agent_root = $AgentRoot }
        $State.receipt.Dispose(); $State.receipt = [Vernimp.Windows.Secret]::None()
        Save-WorkerIdentityState $Context $State
        $Context.Client = $attached
        if ($null -ne $prior) {
            try { if ($Machine) { Remove-WorkerPriorClient $prior $State.key } }
            finally { $prior.Dispose() }
        }
    } finally { $leaf.Dispose(); if ($null -ne $key) { $key.Dispose() } }
}
# Moves the agent to the root of its host's tenant. The identity comes over a connection that trusts only the
# offered root. Everything short of storing both leaves the agent on the root it has.
function Switch-WorkerRoot($Context, $State, $Offer, [int] $BudgetMs, [bool] $Machine = $true, [string] $Store = 'My') {
    $result = @{ Status = 0; RetryAfter = 0; RootFailure = 'certificate' }
    try { $root = ConvertTo-WorkerAgentRoot $Offer } catch { return $result }
    $trial = $Context.Clone()
    $trial.Root = $root
    $answer = $null
    try {
        try { $answer = Invoke-WorkerRequest $trial 'renew' @{} -BudgetMs $BudgetMs }
        catch { $result.RootFailure = Get-WorkerRequestFailure $trial $_.Exception.Message; return $result }
        if ($answer.Status -eq 200) {
            try { Get-WorkerClientState $trial $State $answer.Value $Machine $Store $Offer }
            catch {
                # Before anything is stored. Every other failure ends the process, and the next one reads the file.
                if ($_.Exception.Message -ceq 'identity_clock') { $result.RootFailure = 'clock' }
                elseif ($_.Exception.Message -cnotmatch '\A(?:identity_answer|identity_certificate|protocol_[a-z_]+)\z') { throw }
                return $result
            }
            $Context.Root = $root; $Context.Client = $trial.Client; $root = $null
        }
        return @{ Status = $answer.Status; RetryAfter = $answer.RetryAfter; RootFailure = '' }
    } finally {
        $Context.ClockOff = $trial.ClockOff
        if ($null -ne $answer) { Clear-WorkerSecrets $answer.Value }
        if ($null -ne $root) { $root.Dispose() }
    }
}
function Save-WorkerPending($Context, $State, $Answer) {
    Assert-WorkerShape $Answer @('id','state')
    Assert-WorkerId $Answer.id
    if ($Answer.state -cne 'pending' -or ($State.id -cne '' -and $State.id -cne $Answer.id)) { throw 'identity_pending' }
    if ($State.id -eq '') { $State.id = $Answer.id; Save-WorkerIdentityState $Context $State }
}
function Get-WorkerFailureDelay($Context, $Loop, [string] $Cause) {
    if ($Cause -ceq 'journal_fault') { throw $Cause }
    if ($Cause -ceq 'worker_identity_expired') { Write-WorkerLog $Context 'identity_expired_reenrol'; return -1 }
    if ($Cause -ceq 'worker_mode_invalid') {
        # The local mode file is unreadable: say so, once, instead of blaming the network. The worker
        # does nothing until an administrator reruns the installer, and keeps checking meanwhile.
        if (!$Loop.ModeInvalid) { Write-WorkerLog $Context 'worker_mode_invalid'; $Loop.ModeInvalid = $true }
        $Loop.Failures++
        return (Get-WorkerRetryDelay $Loop.Failures 0)
    }
    if ($Cause -ceq 'worker_auth') {
        $Loop.Auth++
        if ($null -ne $Context.Client) {
            if (!$Loop.Suspended) { Write-WorkerLog $Context 'auth_suspended_reinstate_in_console'; $Loop.Suspended = $true }
            return $script:WorkerV1.Suspended
        }
        if ($Loop.Auth -ge $script:WorkerV1.AuthFailures) { Write-WorkerLog $Context 'auth_stopped'; return -1 }
        return $script:WorkerV1.Claim
    } else {
        $Loop.Auth = 0
        if (!$Loop.Suspended -and $Cause -cne 'worker_poll_limited') { Write-WorkerLog $Context 'transport_failed' }
    }
    $Loop.Failures++
    if ($Cause -cin @('worker_poll_limited','worker_poll_failed','worker_claim_failed','worker_renew_failed')) { return (Get-WorkerRetryDelay $Loop.Failures $Context.RetryAfter) }
    # No answer. The console calls a host silent after five minutes, so keep asking.
    $Loop.Failures = [Math]::Min($Loop.Failures, 3)
    return (Get-WorkerRetryDelay $Loop.Failures 0)
}
function Resume-WorkerRootTrust($Context) {
    # Finishes a change of the trusted roots that was interrupted, once the mode is known.
    # The caller holds the operation lock. The script worker never changes trusted roots.
    if (!(Test-WorkerRootsUnfinished $Context)) { return }
    try { Complete-WorkerRootTrust $Context.Directory { } } catch { Write-WorkerLog $Context 'trust_root_unfinished' }
}
function Invoke-WorkerCycle($Context, $Identity, $Journal) {
    if ($null -eq $Context.Client) {
        if ($Identity.receipt.IsEmpty) { throw 'worker_auth' }
        $claim = Invoke-WorkerRequest $Context 'claim' @{ receipt = $Identity.receipt }
        # Identity answers carry no secret. One that does is refused by its shape check, and its
        # holders are disposed all the same.
        if ($claim.Status -eq 200) { try { Get-WorkerClientState $Context $Identity $claim.Value } finally { Clear-WorkerSecrets $claim.Value }; Write-WorkerLog $Context 'ready'; return 0 }
        if ($claim.Status -eq 202) { try { Save-WorkerPending $Context $Identity $claim.Value } finally { Clear-WorkerSecrets $claim.Value }; return $script:WorkerV1.Claim }
        if ($claim.Status -in @(401,403)) { throw 'worker_auth' }
        if ($claim.Status -ge 500) { $Context.RetryAfter = $claim.RetryAfter; throw 'worker_claim_failed' }
        return [Math]::Max($script:WorkerV1.Claim, $claim.RetryAfter)
    }
    $Context.Authenticated = $false
    $utc = & $Context.Clock.Utc
    if ($Context.Client.NotAfter.ToUniversalTime() -le $utc) { throw 'worker_identity_expired' }
    $sent = & $Context.Clock.Elapsed
    $lease = Invoke-WorkerRequest $Context 'poll' @{ agent_version = $Context.AgentVersion }
    $Context.SharedBinding = $lease['SharedBinding'] -eq $true
    $Context.BindingDiscovery = $lease['BindingDiscovery'] -eq $true
    $Context.ExtendedDiscovery = $lease['ExtendedDiscovery'] -eq $true
    $Context.CertificateDetails = $lease['CertificateDetails'] -eq $true
    $Context.CertificateLabels = $lease['CertificateLabels'] -eq $true
    $Context.ServiceCatalogue = $lease['ServiceCatalogue'] -eq $true
    $Context.PolicyNames = $lease['PolicyNames'] -eq $true
    $Context.Exchange = $lease['Exchange'] -eq $true
    $Context.ExchangePlan = $lease['ExchangePlan'] -eq $true
    $Context.BindingInitialization = $lease['BindingInitialization'] -eq $true
    $Context.LdapsServedNames = $lease['LdapsServedNames'] -eq $true
    $Context.LdapsSelectServed = $lease['LdapsSelectServed'] -eq $true
    $Context.LegacyKey = $lease['LegacyKey'] -eq $true
    $Context.HeldBindings = $lease['HeldBindings'] -eq $true
    $Context.FailureReason = $lease['FailureReason'] -eq $true
    $Context.FailureDetail = $lease['FailureDetail'] -eq $true
    if ($lease.Status -in @(401,403)) { throw 'worker_auth' }
    $Context.RetryAfter = $lease.RetryAfter
    if ($lease.Status -eq 429) { throw 'worker_poll_limited' }
    if ($lease.Status -eq 409) {
        if (!$Context.OnHold) { Write-WorkerLog $Context 'poll_on_hold'; $Context.OnHold = $true }
        return (Get-WorkerIdleDelay)
    }
    if ($lease.Status -notin @(200,204)) { throw 'worker_poll_failed' }
    $Context.Authenticated = $true
    if ($Context.OnHold) { Write-WorkerLog $Context 'poll_resumed'; $Context.OnHold = $false }
    if ($lease.Status -eq 200) { Invoke-WorkerLease $Context $Journal $lease.Value $sent; return 0 }
    Invoke-WorkerKeyMaintenance $Context $Journal
    # Renew on an idle cycle so it cannot steal time from an active lease.
    if ($Context.Client.NotAfter.ToUniversalTime().AddDays(-$script:WorkerV1.RenewDays) -lt $utc -and $Context.NextRenew -le (& $Context.Clock.Elapsed)) {
        $Context.NextRenew = (& $Context.Clock.Elapsed) + $script:WorkerV1.RenewSpacing
        $renew = Invoke-WorkerRequest $Context 'renew' @{}
        if ($renew.Status -in @(401,403)) { throw 'worker_auth' }
        if ($renew.Status -eq 200) { try { Get-WorkerClientState $Context $Identity $renew.Value } finally { Clear-WorkerSecrets $renew.Value } }
        if ($renew.Status -ge 500) { $Context.RetryAfter = $renew.RetryAfter; throw 'worker_renew_failed' }
        if ($renew.Status -eq 429) { $Context.NextRenew = [Math]::Max($Context.NextRenew, ((& $Context.Clock.Elapsed) + $renew.RetryAfter)) }
    }
    return (Get-WorkerIdleDelay)
}
