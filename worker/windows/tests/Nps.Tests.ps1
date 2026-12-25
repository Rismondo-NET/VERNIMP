# Network Policy Server. No real one exists for these tests. Export-NpsConfiguration and Import-NpsConfiguration are
# stood in for by two commands that do what was measured on Windows Server 2025: a file with everything in clear text,
# taken over as it is, also when a policy then no longer works. All data is invented.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    foreach ($file in @('Clock.ps1','Wire.ps1','State.ps1','Windows.ps1','Agent.ps1')) { . "$base/$file" }
    Initialize-WorkerTls
    function New-NpsLeaf([byte] $Number) {
        $hash = [byte[]]@(1..20 | ForEach-Object { 160 + $Number })
        $leaf = [pscustomobject]@{ RawData = [byte[]]@($Number); HasPrivateKey = $true; Archived = $false; Hash = $hash; Subject = 'CN=radius.example.test'; Extensions = @{ '2.5.29.37' = 'server' }
            Thumbprint = [BitConverter]::ToString($hash).Replace('-', ''); NotAfter = [DateTime]::new(2027, $Number, 15, 0, 0, 0, [DateTimeKind]::Utc) }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function New-Eap([string] $Thumbprint) { return ('19' + '0' * 30 + '38000000' + '02000000' + '38000000' + '01000000' + '14000000' + $Thumbprint + '01000000' + '01000000' + '10000000' + '1A000000' + '00000000').ToLowerInvariant() }
    function New-Policy([string] $Name, [string[]] $Eap) {
        $element = $Name -creplace '[^A-Za-z0-9]', '_'
        return '<' + $element + ' name="' + [Net.WebUtility]::HtmlEncode($Name) + '"><Properties>' + (-join @($Eap | ForEach-Object { '<msEAPConfiguration xmlns:dt="urn:schemas-microsoft-com:datatypes" dt:dt="bin.hex">' + $_ + '</msEAPConfiguration>' })) +
            '<msNPAllowDialin xmlns:dt="urn:schemas-microsoft-com:datatypes" dt:dt="boolean">1</msNPAllowDialin></Properties></' + $element + '>'
    }
    function New-Configuration([string[]] $Network, [string[]] $Request = @()) {
        return '<?xml version="1.0"?>' + "`r`n" + '<Root><Children><Microsoft_Internet_Authentication_Service name="Microsoft Internet Authentication Service"><Children>' +
            '<Protocols name="Protocols"><Children><Microsoft_Radius_Protocol name="Microsoft Radius Protocol"><Children><Clients name="Clients"><Children>' +
            '<ap1 name="ap1"><Properties><Shared_Secret>do-not-tell-anybody</Shared_Secret></Properties></ap1></Children></Clients></Children></Microsoft_Radius_Protocol></Children></Protocols>' +
            '<ProxyProfiles name="ProxyProfiles"><Children>' + (-join $Request) + '</Children></ProxyProfiles>' +
            '<RadiusProfiles name="RadiusProfiles"><Children>' + (-join $Network) + '</Children></RadiusProfiles>' +
            '</Children></Microsoft_Internet_Authentication_Service></Children></Root>'
    }
    function Add-Step([string] $Name) {
        $script:steps.Add($Name)
        if ($script:steps.Count -eq $script:dieAt -or ($script:dieOn -and $Name -ceq $script:dieOn)) { $script:dead = $true; throw [OperationCanceledException]::new() }
    }
    function Use-Host { if ($script:dead) { throw [OperationCanceledException]::new() } }
    function Invoke-NpsLease([string] $Id, $Operation) {
        $journal = $script:journal
        $lease = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes((ConvertTo-Json -Compress -Depth 8 @{ id = $Id; lease = 'lease_test'; lease_seconds = 120; operation = $Operation })))
        Assert-WorkerLease $lease
        $before = Get-Imports
        # However it goes: one operation never imports twice.
        try { $report = New-WorkerLeaseReport $ctx $journal $lease ($script:elapsed + 120 - $script:lost) } finally { (Get-Imports) - $before | Should -BeLessOrEqual 1 }
        $script:said += ConvertTo-Json -InputObject $report -Depth 12
        return $report
    }
    function Invoke-NpsBind([string] $Id, $Before, $After) {
        return Invoke-NpsLease $Id @{ kind = 'bind'; binding = $binding; previous = Get-WorkerSha256 $Before.RawData; fingerprint = Get-WorkerSha256 $After.RawData }
    }
    function Read-Nps { return (Invoke-NpsLease ('op_read_' + [Guid]::NewGuid().ToString('N')) @{ kind = 'read_binding'; binding = $binding }) }
    function Get-Imports { return @($script:steps | Where-Object { $_ -ceq 'import' }).Count }
    function Get-Folders { return @([IO.Directory]::GetFileSystemEntries($script:parent)) }
    function New-Left([string] $File = 'configuration.xml') {
        $folder = [IO.Path]::Combine($script:parent, 'VERNIMP-Worker-NPS-' + [Guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($folder)
        [IO.File]::WriteAllText([IO.Path]::Combine($folder, $File), 'do-not-tell-anybody'); return $folder
    }
    # The agent after it was cut off: it starts, and later the console says the mode and the roles.
    # Neither imports anything.
    function Restart-Agent {
        $before = Get-Imports
        $script:dead = $false; $script:dieAt = 0; $script:dieOn = ''; $script:journal = Open-WorkerJournal $directory; Repair-WorkerJournal $script:journal
        Resume-WorkerServiceChanges $script:journal $ctx
        Get-Imports | Should -Be $before
    }
    # As the inventory reads it, which also works while the service is stopped.
    function Test-Has($Leaf) {
        $report = Invoke-NpsLease ('op_look_' + [Guid]::NewGuid().ToString('N')) @{ kind = 'inventory'; bindings = @($binding) }
        return ($report.result.bindings[0].fingerprint -ceq (Get-WorkerSha256 $Leaf.RawData))
    }
    function Get-Open { return @((Open-WorkerJournal $directory).RoleBindIntents.Values) }
    function Get-Catalogue([switch] $Plain) {
        $scan = @{ service = 'nps'; certs = $script:all; stores = @{}; budget = New-WorkerReadBudget { 80 }; PolicyNames = !$Plain; rows = [Collections.Generic.List[object]]::new(); state = 'read'; found = $false }
        Read-WorkerCatalogueService $scan
        return $scan
    }
}

Describe 'Network Policy Server' {
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($directory)
        $script:parent = Join-Path $TestDrive ('nps-' + [Guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($script:parent)
        $script:old = New-NpsLeaf 1; $script:new = New-NpsLeaf 2; $script:all = @($script:old, $script:new)
        $script:nps = New-Configuration @((New-Policy 'Wi-Fi & LAN' (New-Eap $script:old.Thumbprint)), (New-Policy 'VPN' (New-Eap $script:old.Thumbprint)))
        $script:encoding = [Text.UTF8Encoding]::new($false)
        $script:steps = [Collections.Generic.List[string]]::new(); $script:dieAt = 0; $script:dieOn = ''; $script:dead = $false; $script:elapsed = 0.0; $script:lost = 0; $script:said = ''
        $script:onExport = {}; $script:onExported = {}; $script:onImport = {}; $script:onWait = {}
        $script:ias = @{ State = 'Running'; Process = 100; Account = 'LocalSystem' }
        Mock New-WorkerClock { @{ Elapsed = { $script:elapsed }; Utc = { [datetime]'2026-12-10T00:00:00Z' }; Wait = { param([double] $Seconds) Use-Host; $script:elapsed += $Seconds; . $script:onWait $Seconds; if ($Seconds -eq 20) { Add-Step 'waited' } } } }
        Mock Get-WorkerCertificates { $script:all }
        Mock Get-WorkerLoggingPolicy { @{} }
        Mock Get-WorkerLoggingRefusal { '' }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerServingCertificate {}
        Mock Assert-WorkerCertificateValidity {}
        Mock Assert-WorkerKeyMatch {}
        Mock Get-WorkerLocalService { if ($Name -ceq 'IAS' -and $null -ne $script:ias) { @{ Status = 'Running' } } }
        Mock Get-WorkerServiceRun { Use-Host; if ($Name -ceq 'IAS') { $script:ias.Clone() } }
        Mock Request-WorkerServiceStop { throw 'never' }
        Mock Request-WorkerServiceStart { throw 'never' }
        Mock Get-WorkerNpsParent { $script:parent }
        Mock Get-WorkerNpsPolicies { Find-WorkerNpsPolicies (ConvertTo-WorkerNpsConfig ($script:encoding.GetPreamble() + $script:encoding.GetBytes($script:nps))) }
        Mock Get-WorkerSystemCommand {
            if ($ModuleName -cne 'NPS') { throw 'other module' }
            if ($Name -ceq 'Export-NpsConfiguration') {
                return { [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
                    Use-Host; . $script:onExport
                    if ([IO.File]::Exists($Path)) { throw 'exists' }
                    [IO.File]::WriteAllText($Path, $script:nps, $script:encoding); . $script:onExported; Add-Step 'export' }
            }
            return { [CmdletBinding()] param([Parameter(Mandatory)] [string] $Path)
                Use-Host; $script:nps = [IO.File]::ReadAllText($Path); $script:bytes = [IO.File]::ReadAllBytes($Path); try { . $script:onImport } finally { Add-Step 'import' } }
        }
        $ctx = New-WorkerContext $directory $null $null (New-WorkerClock)
        $ctx.ReadOnly = $false; $ctx.FailureReason = $true; $ctx.FailureDetail = $true; $ctx.ConsoleRoles = 'nps'
        $script:journal = Open-WorkerJournal $directory
        $script:journal.Imported[(Get-WorkerSha256 $script:new.RawData)] = @{ Key = 'test-key' }
        $binding = @{ kind = 'nps'; params = @{ policy = 'Wi-Fi & LAN' } }
    }
    AfterEach {
        # In every case: no file is left, and no secret is in a report, the journal, the log or any other file of the agent.
        Get-Folders | Should -BeNullOrEmpty
        $script:said + (-join @(Get-ChildItem -LiteralPath $directory -File | ForEach-Object { [IO.File]::ReadAllText($_.FullName) })) | Should -Not -Match 'do-not-tell|Shared_Secret|msEAPConfiguration'
        # The server continues a delivery that ended with one of these by itself. It never does that for a network policy.
        $script:said | Should -Not -Match 'binding_service_(?:changed|unreadable|unfinished)'
    }

    It 'changes one policy and nothing else, repeats without a change, and returns to the previous certificate' {
        $before = $script:nps
        (Read-Nps).result.fingerprint | Should -BeExactly (Get-WorkerSha256 $script:old.RawData)
        $script:steps.Count | Should -Be 0 -Because 'a plain read must not write the secrets to a file'
        $report = Invoke-NpsBind 'op_deliver' $script:old $script:new
        $report.result['reason'] | Should -BeNullOrEmpty
        $report.status | Should -BeExactly 'ok'
        $script:nps | Should -BeExactly (New-Configuration @((New-Policy 'Wi-Fi & LAN' (New-Eap $script:new.Thumbprint)), (New-Policy 'VPN' (New-Eap $script:old.Thumbprint))))
        $script:elapsed | Should -BeGreaterOrEqual 20
        (Read-Nps).result.fingerprint | Should -BeExactly (Get-WorkerSha256 $script:new.RawData)
        @($script:steps | Where-Object { $_ -ceq 'import' }).Count | Should -Be 1
        (Invoke-NpsBind 'op_again' $script:new $script:new).status | Should -BeExactly 'ok'
        @($script:steps | Where-Object { $_ -ceq 'import' }).Count | Should -Be 1
        [IO.File]::Exists((Join-Path $directory 'service-changes-3.jsonl')) | Should -BeTrue
        [IO.File]::Exists((Join-Path $directory 'service-changes.jsonl')) | Should -BeFalse
        @(Get-Open).Count | Should -Be 0
        (Invoke-NpsBind 'op_restore' $script:new $script:old).status | Should -BeExactly 'ok'
        $script:nps | Should -BeExactly $before
        @(Get-Open).Count | Should -Be 0
    }

    It 'keeps the encoding of the export (<name>) and the case of the hash' -ForEach @(
        @{ name = 'UTF-8'; make = { [Text.UTF8Encoding]::new($false) } }, @{ name = 'UTF-8 with a mark'; make = { [Text.UTF8Encoding]::new($true) } }, @{ name = 'UTF-16'; make = { [Text.UnicodeEncoding]::new() } }
    ) {
        $script:encoding = . $make
        $umlaut = 'B' + [char]0xfc + 'ro'
        $script:nps = New-Configuration @((New-Policy $umlaut (New-Eap $script:old.Thumbprint).ToUpperInvariant()))
        $binding.params.policy = $umlaut
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).status | Should -BeExactly 'ok'
        $script:nps | Should -BeExactly (New-Configuration @((New-Policy $umlaut (New-Eap $script:new.Thumbprint).ToUpperInvariant())))
        $script:bytes[0..3] -join ' ' | Should -BeExactly (($script:encoding.GetPreamble() + $script:encoding.GetBytes('<?xml'))[0..3] -join ' ')
    }

    It 'refuses an export that would not give the same bytes again (<what>)' -ForEach @(
        @{ what = 'half a character in UTF-16'; bytes = { $script:encoding = [Text.UnicodeEncoding]::new(); $all = $script:encoding.GetPreamble() + $script:encoding.GetBytes($script:nps); $at = 2 + 2 * $script:nps.IndexOf('anybody'); $all[$at] = 0; $all[$at + 1] = 0xD8; $all } }
        @{ what = 'a byte that is not UTF-8'; bytes = { $all = $script:encoding.GetBytes($script:nps); $all[$script:nps.IndexOf('anybody')] = 0xFC; $all } }
    ) {
        $script:wrong = [byte[]](. $bytes)
        $script:onExported = { [IO.File]::WriteAllBytes($Path, $script:wrong) }
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_unreadable'
        Get-Imports | Should -Be 0
    }
    It 'refuses a policy whose certificate stands beside <what> in the text' -ForEach @(
        @{ what = 'a comment'; with = { param($hash) $hash.Insert(10, '<!-- x -->') } }
        @{ what = 'a CDATA section'; with = { param($hash) '<![CDATA[' + $hash + ']]>' } }
        @{ what = 'a character that is written as an entity'; with = { param($hash) '&#97;' + $hash.Substring(1) } }
    ) {
        $hash = $script:old.Thumbprint.ToLowerInvariant()
        $script:nps = $script:nps.Remove($script:nps.IndexOf($hash), 40).Insert($script:nps.IndexOf($hash), (. $with $hash))
        $before = $script:nps
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_unsupported'
        $script:nps | Should -BeExactly $before
        # The other policy of the same text is not disturbed.
        $binding.params.policy = 'VPN'
        (Invoke-NpsBind 'op_other' $script:old $script:new).status | Should -BeExactly 'ok'
        $script:nps | Should -BeExactly ($before.Remove($before.LastIndexOf($hash), 40).Insert($before.LastIndexOf($hash), $script:new.Thumbprint.ToLowerInvariant()))
    }
    It 'leaves what an administrator chose after the certificate as it is' {
        # Fast reconnect, cryptobinding, several inner methods: other values, and another length.
        $eap = '19' + '0' * 30 + '44000000' + '02000000' + '44000000' + '01000000' + '14000000' + $script:old.Thumbprint.ToLowerInvariant() + '00000000' + '01000000' + '20000000' + '1a000000' + '02000000' + '0d000000' + '01000000' + 'aabbccdd'
        $script:nps = New-Configuration @((New-Policy 'Wi-Fi & LAN' $eap))
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).status | Should -BeExactly 'ok'
        $script:nps | Should -BeExactly (New-Configuration @((New-Policy 'Wi-Fi & LAN' $eap.Replace($script:old.Thumbprint.ToLowerInvariant(), $script:new.Thumbprint.ToLowerInvariant()))))
    }

    Context 'Names' {
        BeforeAll {
            $script:ue = [string][char]0xfc; $script:sharp = [string][char]0xdf
            $script:exact = @(
                @('VERNIMP lab B' + $script:ue + 'ro & Gast'), @('VERNIMP lab B_ro _ Gast'), @('Stra' + $script:sharp + 'e'), @('Strasse'), @('wi-fi'), @('Wi-Fi'), @('"a" <b> ''c'' | = % / \ # ?'),
                @([string][char]0x65e5 + [char]0x672c), @('Phone ' + [char]::ConvertFromUtf32(0x1f4f1)), @('u' + [char]0x308), @($script:ue), @('a' * 256),
                @('b' * 190 + 'x'), @('b' * 190 + 'y'), @('c;d'), @('c_d'), @('c_d (2)')) | ForEach-Object { $_ }
        }
        It 'changes exactly the policy that is named, among names that look the same elsewhere' {
            # The element names of several of these are the same, as in a real export.
            $all = { param($name) New-Configuration @($script:exact | ForEach-Object { New-Policy $_ (New-Eap $(if ([string]::Equals($_, $name, 'Ordinal')) { $script:new } else { $script:old }).Thumbprint) }) }
            for ($i = 0; $i -lt $script:exact.Count; $i++) {
                $script:nps = & $all ''
                $binding.params.policy = $script:exact[$i]
                (Invoke-NpsBind "op_deliver_$i" $script:old $script:new).status | Should -BeExactly 'ok' -Because $script:exact[$i]
                [string]::Equals($script:nps, (& $all $script:exact[$i]), 'Ordinal') | Should -BeTrue -Because $script:exact[$i]
            }
            $stored = Open-WorkerJournal $directory
            @($stored.Written.Keys).Count | Should -Be $script:exact.Count
            @($stored.Written.Keys | Where-Object { $_ -cmatch '[^ -~]' }).Count | Should -Be 0
        }
        It 'reports the exact name to a server that asked, and one label for each policy to every other server' {
            $script:nps = New-Configuration @(@($script:exact) | ForEach-Object { New-Policy $_ (New-Eap $script:old.Thumbprint) })
            $rows = (Get-Catalogue).rows
            for ($i = 0; $i -lt $script:exact.Count; $i++) { [string]::Equals($rows[$i].policy, $script:exact[$i], 'Ordinal') | Should -BeTrue; $rows[$i].Contains('manual') | Should -BeFalse }
            $plain = (Get-Catalogue -Plain).rows
            foreach ($row in $plain) { @($row.Keys) -join ' ' | Should -BeExactly 'place fingerprint not_after'; $row.place | Should -CMatch '\ANetwork policy [a-zA-Z0-9 ._:\[\]*()-]{1,210}\z' }
            $labels = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($row in $plain) { $labels.Add($row.place) | Should -BeTrue -Because $row.place; $row.place.Length | Should -BeLessOrEqual 200 }
            $plain[1].place | Should -BeExactly 'Network policy VERNIMP lab B_ro _ Gast (2)'
        }
        It 'reports a policy that has <what> with the reason, and refuses it' -ForEach @(
            @{ what = 'a line end in its name'; name = "a`nb" }, @{ what = 'a space at the end'; name = 'Wi-Fi ' }, @{ what = 'a space at the start'; name = [string][char]0xa0 + 'Wi-Fi' }
            @{ what = 'an invisible character'; name = 'Wi' + [char]0x200b + 'Fi' }, @{ what = 'too long a name'; name = 'a' * 257 }, @{ what = 'no name'; name = '' }
        ) {
            $script:nps = (New-Configuration @((New-Policy 'x' (New-Eap $script:old.Thumbprint)))).Replace('name="x"', 'name="' + [Net.WebUtility]::HtmlEncode($name).Replace("`n", '&#10;') + '"')
            $rows = (Get-Catalogue).rows
            $rows.Count | Should -Be 1
            $rows[0].manual | Should -BeExactly 'name'
            $rows[0].Contains('policy') | Should -BeFalse
            $rows[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:old.RawData)
            { Assert-WorkerBinding ([ordered]@{ kind = 'nps'; params = @{ policy = $name } }) } | Should -Throw
        }
    }

    Context 'The folder of the export' {
        It 'is new every time, belongs to the agent alone and is gone at once' {
            $script:seen = [Collections.Generic.List[string]]::new()
            $script:onExport = {
                $folder = [IO.Path]::GetDirectoryName($Path); $script:seen.Add($folder)
                Get-Folders | Should -Be @($folder)
                $acl = Get-Acl -LiteralPath $folder
                $acl.AreAccessRulesProtected | Should -BeTrue
                $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -BeExactly $me
                $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
                @($rules | Where-Object { $_.IdentityReference.Value -cne $me } | ForEach-Object { $_.IdentityReference.Value + ' ' + $_.InheritanceFlags }) -join ',' | Should -BeExactly 'S-1-5-32-544 None'
            }
            $script:onExported = {
                @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) | Should -Be @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
            }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).status | Should -BeExactly 'ok'
            $script:seen.Count | Should -Be 3
            @($script:seen | Select-Object -Unique).Count | Should -Be $script:seen.Count
        }
        It 'is refused when <what>' -ForEach @(
            @{ what = 'somebody else can read it'; change = { param($folder) $null = icacls.exe $folder /grant '*S-1-5-32-545:(RX)' } }
            @{ what = 'it takes over the rights of its parent'; change = { param($folder) $null = icacls.exe $folder /inheritance:e } }
            @{ what = 'it is not empty'; change = { param($folder) [IO.File]::WriteAllText([IO.Path]::Combine($folder, 'configuration.xml'), 'x') } }
            @{ what = 'it belongs to somebody else'; change = { $script:wanted.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18')) } }
        ) {
            $folder = New-WorkerNpsFolder
            $acl = Get-Acl -LiteralPath $folder
            $script:wanted = [Security.AccessControl.DirectorySecurity]::new(); $script:wanted.SetSecurityDescriptorSddlForm($acl.Sddl)
            { Assert-WorkerNpsFolder $folder $script:wanted } | Should -Not -Throw
            . $change $folder
            { Assert-WorkerNpsFolder $folder $script:wanted } | Should -Throw
            Remove-WorkerNpsFiles
        }
        It 'gets no export before its owner and rights were read back' {
            Mock Assert-WorkerNpsFolder { throw 'operation_failed' }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_files'
            $script:steps.Count | Should -Be 0
            Get-Folders | Should -Be @()
        }
        It 'loses only the file of the agent, and says what else is there (<what>)' -ForEach @(
            @{ what = 'a file of somebody else'; other = { param($folder) [IO.File]::WriteAllText([IO.Path]::Combine($folder, 'mine.txt'), 'x'); [IO.Path]::Combine($folder, 'mine.txt') } }
            @{ what = 'a folder with files'; other = { param($folder) $sub = [IO.Path]::Combine($folder, 'configuration'); [void][IO.Directory]::CreateDirectory($sub); [IO.File]::WriteAllText([IO.Path]::Combine($sub, 'configuration.xml'), 'x'); [IO.Path]::Combine($sub, 'configuration.xml') } }
        ) {
            $folder = New-Left
            $kept = . $other $folder
            Clear-WorkerNpsFiles $directory (New-WorkerClock)
            [IO.File]::Exists([IO.Path]::Combine($folder, 'configuration.xml')) | Should -BeFalse
            [IO.File]::Exists($kept) | Should -BeTrue
            [IO.File]::ReadAllText((Join-Path $directory 'worker.log')) | Should -Match 'binding_nps_files'
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_files'
            $script:steps.Count | Should -Be 0
            [IO.Directory]::Delete($folder, $true)
            (Invoke-NpsBind 'op_next' $script:old $script:new).status | Should -BeExactly 'ok'
        }
        It 'is not followed when it is a link, and other folders are not touched' {
            $target = Join-Path $directory 'target'; [void][IO.Directory]::CreateDirectory($target); [IO.File]::WriteAllText((Join-Path $target 'configuration.xml'), 'x')
            $link = Join-Path $script:parent ('VERNIMP-Worker-NPS-' + 'a' * 32)
            [void](New-Item -ItemType Junction -Path $link -Target $target)
            $other = Join-Path $script:parent 'VERNIMP-Worker-NPS-backup'; [void][IO.Directory]::CreateDirectory($other); [IO.File]::WriteAllText((Join-Path $other 'configuration.xml'), 'x')
            { Remove-WorkerNpsFiles } | Should -Throw 'binding_nps_files'
            [IO.File]::Exists((Join-Path $target 'configuration.xml')) | Should -BeTrue
            [IO.File]::Exists((Join-Path $other 'configuration.xml')) | Should -BeTrue
            [IO.Directory]::Delete($link); [IO.Directory]::Delete($other, $true); [IO.Directory]::Delete($target, $true)
        }
        It 'stops the next export while a file in it cannot be deleted' {
            $folder = New-Left
            $open = [IO.File]::Open([IO.Path]::Combine($folder, 'configuration.xml'), 'Open', 'ReadWrite', 'None')
            try {
                (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_files'
                $script:steps.Count | Should -Be 0
            } finally { $open.Dispose() }
            (Invoke-NpsBind 'op_next' $script:old $script:new).status | Should -BeExactly 'ok'
        }
        It 'is cleaned up in <file> before the identity and the journal are read' -ForEach @(
            @{ file = 'Start-Worker.ps1'; call = 'Clear-WorkerNpsFiles' }, @{ file = 'Binary-Worker.ps1'; call = 'Clear-WorkerNpsFiles' }, @{ file = 'Uninstall-Worker.ps1'; call = '& $clean' }
        ) {
            $text = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) $file))
            if ($file -ceq 'Binary-Worker.ps1') { $text = $text.Substring($text.IndexOf("'init' {")) }
            $at = $text.IndexOf($call)
            $at | Should -BeGreaterThan 0
            foreach ($read in @('    $state = Read-WorkerIdentityState', '    $identity = Read-WorkerIdentityState', '    $journal = Open-WorkerJournal $directory', '    $journal = & $read')) {
                $first = $text.IndexOf($read); if ($first -ge 0) { $at | Should -BeLessThan $first -Because $read }
            }
        }
    }

    Context 'Somebody works in the console' {
        It 'refuses when the configuration changes between the two looks' {
            $script:onExport = { if ($script:steps.Count -eq 1) { $script:nps = $script:nps.Replace('name="ap1"', 'name="ap2"') } }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_changed'
            Get-Imports | Should -Be 0
            $script:nps | Should -Match 'name="ap2"'
            @(Get-Open).Count | Should -Be 0
        }
        It 'does not say applied when the policy has <what> after the wait (<when>)' -ForEach @(
            foreach ($when in @('in the 20 seconds', 'while the service was starting')) {
                @{ when = $when; what = 'the previous certificate'; reason = 'binding_nps_not_applied'; open = 0; drift = { $script:nps = $script:start } }
                @{ when = $when; what = 'a third certificate'; reason = 'binding_nps_replaced'; open = 0; drift = { $script:nps = $script:nps.Replace($script:new.Thumbprint.ToLowerInvariant(), 'a3' * 20) } }
                @{ when = $when; what = 'no longer its name'; reason = 'binding_nps_differs'; open = 1; drift = { $script:nps = $script:nps.Replace('Wi-Fi &amp; LAN', 'Wi-Fi 2') } }
                @{ when = $when; what = 'our certificate beside another setting that somebody changed'; reason = 'binding_nps_differs'; open = 1; drift = { $script:nps = $script:nps.Replace('name="ap1"', 'name="ap2"') } }
            }
        ) {
            $script:start = $script:nps; $script:drift = $drift; $script:changed = ''
            $starting = $when -cne 'in the 20 seconds'
            if ($starting) { $script:onImport = { $script:ias.State = 'Start Pending' } }
            $script:at = if ($starting) { 1 } else { 20 }
            $script:onWait = { param($Seconds) if ($Seconds -eq $script:at -and (Get-Imports) -and !$script:changed) { . $script:drift; $script:changed = $script:nps; $script:ias.State = 'Running' } }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly $reason
            $script:nps | Should -BeExactly $script:changed
            Get-Imports | Should -Be 1
            @(Get-Open).Count | Should -Be $open
        }
    }

    Context 'The import goes wrong' {
        It 'holds the change and writes nothing more when <what>' -ForEach @(
            @{ what = 'a policy lost its settings'; damage = { $script:nps = $script:nps.Replace('<msNPAllowDialin', '<other').Replace('</msNPAllowDialin', '</other') } }
            @{ what = 'a shared secret changed'; damage = { $script:nps = $script:nps.Replace('anybody', 'somebody') } }
            @{ what = 'another policy got the certificate too'; damage = { $script:nps = $script:nps.Replace($script:old.Thumbprint.ToLowerInvariant(), $script:new.Thumbprint.ToLowerInvariant()) } }
            @{ what = 'the command fails in the middle'; damage = { $script:nps = $script:nps.Replace('name="VPN"', 'name="V"'); throw 'import failed' } }
            @{ what = 'the previous certificate is there with other settings'; damage = { $script:nps = $script:start.Replace('name="VPN"', 'name="V"') } }
            @{ what = 'a third certificate is there with other settings'; damage = { $script:nps = $script:nps.Replace($script:new.Thumbprint.ToLowerInvariant(), 'a3' * 20).Replace('name="VPN"', 'name="V"') } }
            @{ what = 'the policy is gone'; damage = { $script:nps = New-Configuration @((New-Policy 'VPN' (New-Eap $script:old.Thumbprint))) } }
            @{ what = 'a shared secret changed and the service stopped'; damage = { $script:nps = $script:nps.Replace('anybody', 'somebody'); $script:ias.State = 'Stopped' } }
        ) {
            $script:start = $script:nps; $script:damage = $damage
            $script:onImport = { . $script:damage }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_differs'
            $after = $script:nps
            Get-Imports | Should -Be 1
            @(Get-Open)[0].held | Should -BeExactly 'binding_nps_differs'
            # Not after a restart either, and not with the next delivery, also when the service runs again.
            $script:ias.State = 'Running'
            Restart-Agent
            (Invoke-NpsBind 'op_next' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_differs'
            $script:nps | Should -BeExactly $after
            Get-Imports | Should -Be 1
            $lines = @(Get-WorkerServiceHoldLines @(Get-Open)[0]) -join "`n"
            foreach ($word in @('Wi-Fi & LAN','nps.msc','RADIUS clients','Clear-WorkerHold.ps1" -ServiceChange')) { $lines.Contains($word) | Should -BeTrue -Because $word }
        }
        It 'lets no other policy change while one is held, names that one, and still reads the others' {
            $script:onImport = { $script:nps = $script:nps.Replace('anybody', 'somebody') }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_differs'
            $script:onImport = {}
            $before = $script:nps
            $binding.params.policy = 'VPN'
            foreach ($to in @($script:new, $script:old)) {
                $report = Invoke-NpsBind ('op_other_' + $to.NotAfter.Month) $script:old $to
                $report.result.reason | Should -BeExactly 'binding_nps_held'
                $report.result.detail | Should -BeExactly 'Wi-Fi & LAN'
            }
            Restart-Agent
            (Invoke-NpsBind 'op_other_again' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_held'
            $script:nps | Should -BeExactly $before
            Get-Imports | Should -Be 1
            (Read-Nps).result.fingerprint | Should -BeExactly (Get-WorkerSha256 $script:old.RawData)
            Mock Test-WorkerInputRedirected { $false }
            Mock Write-Host {}
            Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } -Service | Should -BeExactly 'Network Policy Server, policy Wi-Fi & LAN'
            $script:journal.Imported[(Get-WorkerSha256 $script:new.RawData)] = @{ Key = 'test-key' }
            (Invoke-NpsBind 'op_other_last' $script:old $script:new).status | Should -BeExactly 'ok'
            Get-Imports | Should -Be 2
        }
        It 'names the policy to a read of it while its change is neither closed nor held' {
            $script:dieOn = 'import'
            try { [void](Invoke-NpsBind 'op_deliver' $script:old $script:new) } catch { }
            $script:dead = $false; $script:dieOn = ''
            $report = Read-Nps
            $report.result.reason | Should -BeExactly 'binding_nps_held'
            $report.result.detail | Should -BeExactly 'Wi-Fi & LAN'
        }
        It 'says that nothing changed when the import did nothing' {
            $script:start = $script:nps
            $script:onImport = { $script:nps = $script:start; throw 'import failed' }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_not_applied'
            @(Get-Open).Count | Should -Be 0
        }
        It 'tries an export that fails after the import again' {
            $script:fails = 2
            $script:onExport = { if ((Get-Imports) -and $script:fails) { $script:fails--; throw 'busy' } }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).status | Should -BeExactly 'ok'
            $script:fails | Should -Be 0
        }
        It 'holds the change while the configuration cannot be read, and finishes when it can' {
            $script:onExport = { if (Get-Imports) { throw 'busy' } }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_unreadable'
            Get-Imports | Should -Be 1
            @(Get-Open)[0].held | Should -BeExactly 'binding_nps_unreadable'
            $script:onExport = {}
            Restart-Agent
            @(Get-Open).Count | Should -Be 0
            (Read-Nps).result.fingerprint | Should -BeExactly (Get-WorkerSha256 $script:new.RawData)
        }
    }

    Context 'The service stops' {
        AfterEach {
            Should -Invoke Request-WorkerServiceStart -Times 0 -Exactly
            Should -Invoke Request-WorkerServiceStop -Times 0 -Exactly
        }
        It 'leaves the new certificate, says so, and goes on when the service runs again (<what>)' -ForEach @(
            @{ what = 'with the import'; stop = { $script:onImport = { $script:ias.State = 'Stopped' } } }
            @{ what = 'in the 20 seconds'; stop = { $script:onWait = { param($Seconds) if ($Seconds -eq 20) { $script:ias.State = 'Stopped' } } } }
            @{ what = 'during the last export'; stop = { $script:onExport = { if (Get-Imports) { $script:ias.State = 'Stopped' } } } }
        ) {
            . $stop
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_stopped'
            Test-Has $script:new | Should -BeTrue
            @(Get-Open).Count | Should -Be 0
            $script:onImport = {}; $script:onWait = {}; $script:onExport = {}
            # The next delivery asks again. It has nothing left to import.
            (Invoke-NpsBind 'op_again' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_stopped'
            $script:ias.State = 'Running'
            (Invoke-NpsBind 'op_third' $script:old $script:new).status | Should -BeExactly 'ok'
            Get-Imports | Should -Be 1
        }
        It 'returns to the former certificate with a roll back, once the service runs' {
            $before = $script:nps
            $script:onImport = { $script:ias.State = 'Stopped' }
            (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_stopped'
            $script:onImport = {}
            (Invoke-NpsBind 'op_restore' $script:new $script:old).result.reason | Should -BeExactly 'binding_nps_not_running'
            Get-Imports | Should -Be 1
            $script:ias.State = 'Running'
            (Invoke-NpsBind 'op_restore_2' $script:new $script:old).status | Should -BeExactly 'ok'
            $script:nps | Should -BeExactly $before
            Get-Imports | Should -Be 2
        }
        It 'closes the change after a restart of the agent, and says it to whoever asks next' {
            $script:dieOn = 'import'
            try { [void](Invoke-NpsBind 'op_deliver' $script:old $script:new) } catch { }
            $script:ias.State = 'Stopped'
            Restart-Agent
            @(Get-Open).Count | Should -Be 0
            Test-Has $script:new | Should -BeTrue
            (Invoke-NpsBind 'op_again' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_stopped'
            $script:ias.State = 'Running'
            Restart-Agent
            (Invoke-NpsBind 'op_third' $script:old $script:new).status | Should -BeExactly 'ok'
            Get-Imports | Should -Be 1
        }
        It 'waits for a service that is only starting with Windows' {
            $script:dieOn = 'import'
            try { [void](Invoke-NpsBind 'op_deliver' $script:old $script:new) } catch { }
            $script:ias.State = 'Start Pending'
            $script:onWait = { param($Seconds) if ($script:elapsed -gt 60) { $script:ias.State = 'Running' } }
            Restart-Agent
            @(Get-Open).Count | Should -Be 0
            $script:elapsed | Should -BeGreaterThan 60
            Test-Has $script:new | Should -BeTrue
        }
    }

    It 'answers a read for a delivery only while the service runs, and the inventory always (<state>)' -ForEach @(@{ state = 'Stopped' }, @{ state = 'Start Pending' }, @{ state = 'Paused' }) {
        $script:ias.State = $state
        $report = Read-Nps
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'binding_nps_not_running'
        # One question, no wait and no export.
        Should -Invoke Get-WorkerServiceRun -Times 1 -Exactly
        $script:elapsed | Should -Be 0
        $script:steps.Count | Should -Be 0
        Test-Has $script:old | Should -BeTrue
        @((Get-Catalogue).rows).Count | Should -Be 2
        $script:ias.State = 'Running'
        (Read-Nps).result.fingerprint | Should -BeExactly (Get-WorkerSha256 $script:old.RawData)
    }
    It 'checks a policy that has the certificate already in the same way (<what>)' -ForEach @(
        @{ what = 'the service does not run'; reason = 'binding_nps_stopped'; change = { $script:ias.State = 'Stopped' } }
        @{ what = 'somebody selects another one meanwhile'; reason = 'binding_nps_replaced'; change = { $script:onWait = { param($Seconds) if ($Seconds -eq 20) { $script:nps = $script:nps.Replace($script:new.Thumbprint.ToLowerInvariant(), 'a3' * 20) } } } }
        @{ what = 'all is well'; reason = ''; change = {} }
    ) {
        $script:nps = $script:nps.Replace($script:old.Thumbprint.ToLowerInvariant(), $script:new.Thumbprint.ToLowerInvariant())
        . $change
        $report = Invoke-NpsBind 'op_deliver' $script:new $script:new
        [string]$report.result['reason'] | Should -BeExactly $reason
        $script:elapsed | Should -BeGreaterOrEqual 20
        Get-Imports | Should -Be 0
    }

    It 'refuses before the first change when <what>' -ForEach @(
        @{ what = 'NPS is not installed'; reason = 'binding_nps_missing'; change = { $script:ias = $null } }
        @{ what = 'the service does not run'; reason = 'binding_nps_not_running'; change = { $script:ias.State = 'Stopped' } }
        @{ what = 'the service has an account of its own'; reason = 'binding_service_key'; change = { $script:ias.Account = 'EXAMPLE\radius' } }
        @{ what = 'the policy is gone'; reason = 'binding_nps_policy_missing'; change = { $binding.params.policy = 'Guests' } }
        @{ what = 'the certificate has no subject'; reason = 'binding_nps_subject'; change = { $script:new.Subject = '' } }
        @{ what = 'the certificate names no use'; reason = 'binding_certificate_usage'; change = { $script:new.Extensions = @{} } }
        @{ what = 'the export fails'; reason = 'binding_nps_unreadable'; change = { $script:onExport = { throw 'C:\private\path do-not-tell-anybody' } } }
        @{ what = 'the export is no XML'; reason = 'binding_nps_unreadable'; change = { $script:nps = 'do-not-tell-anybody <' } }
        @{ what = 'the console did not choose NPS'; reason = 'worker_role_consent_required'; change = { $ctx.ConsoleRoles = 'iis' } }
        @{ what = 'too little time is left'; reason = 'lease_expired'; change = { $script:lost = 70 } }
        @{ what = 'another certificate is in use'; reason = 'binding_previous_mismatch'; change = { $script:all += New-NpsLeaf 3; $script:nps = $script:nps.Replace($script:old.Thumbprint.ToLowerInvariant(), 'a3' * 20) } }
    ) {
        . $change
        $before = $script:nps
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly $reason
        $script:nps | Should -BeExactly $before
        Get-Imports | Should -Be 0
        @(Get-Open).Count | Should -Be 0
    }

    It 'lists <what> but never changes it' -ForEach @(
        @{ what = 'smart card or other certificate (EAP-TLS)'; eap = { '0d' + (New-Eap $script:old.Thumbprint).Substring(2) } }
        @{ what = 'a length that does not fit'; eap = { (New-Eap $script:old.Thumbprint).Replace('38000000', '3c000000') } }
        @{ what = 'a block that is cut off'; eap = { (New-Eap $script:old.Thumbprint).Substring(0, 144) } }
        @{ what = 'a second certificate inside'; eap = { ('19' + '0' * 30 + '50000000' + '02000000' + '50000000' + '01000000' + '14000000' + $script:old.Thumbprint + '14000000' + $script:new.Thumbprint + '01000000' + '01000000' + '10000000' + '00000000' + '00000000') } }
        @{ what = 'two EAP types'; eap = { @((New-Eap $script:old.Thumbprint), ('0d' + (New-Eap $script:old.Thumbprint).Substring(2))) } }
    ) {
        $script:nps = New-Configuration @((New-Policy 'Wi-Fi' (. $eap)))
        $binding.params.policy = 'Wi-Fi'
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_unsupported'
        Get-Imports | Should -Be 0
        $rows = @((Get-Catalogue).rows)
        @($rows | ForEach-Object { $_.policy } | Select-Object -Unique) | Should -Be @('Wi-Fi')
        @($rows | ForEach-Object { $_.manual } | Select-Object -Unique) | Should -Be @('form')
    }
    It 'does not take a connection request policy for a network policy' {
        $script:nps = New-Configuration @((New-Policy 'Wi-Fi' (New-Eap $script:old.Thumbprint))) @((New-Policy 'All users' (New-Eap $script:old.Thumbprint)))
        @((Get-Catalogue).rows | ForEach-Object { $_.place + ' ' + $_['manual'] }) | Should -Be @('Policy All users form','Network policy Wi-Fi ')
        $binding.params.policy = 'All users'
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_policy_missing'
    }
    It 'refuses two policies that have exactly the same name' {
        $script:nps = New-Configuration @((New-Policy 'Wi-Fi & LAN' (New-Eap $script:old.Thumbprint)), (New-Policy 'Wi-Fi & LAN' (New-Eap $script:old.Thumbprint)))
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).result.reason | Should -BeExactly 'binding_nps_unsupported'
        @((Get-Catalogue).rows | ForEach-Object { $_.manual }) | Should -Be @('form','form')
    }

    It 'settles a change at the next start when the agent ended after step <step>' -ForEach @(1..6 | ForEach-Object { @{ step = $_ } }) {
        $before = $script:nps
        $script:dieAt = $step
        try { [void](Invoke-NpsBind 'op_deliver' $script:old $script:new) } catch { }
        $script:dead | Should -Be ($step -lt 6) -Because ($script:steps -join ' ')
        # A computer that lost its power has not deleted the file.
        $left = New-Left
        Clear-WorkerNpsFiles $directory (New-WorkerClock)
        [IO.Directory]::Exists($left) | Should -BeFalse
        Restart-Agent
        @(Get-Open).Count | Should -Be 0
        if ($step -lt 3) { $script:nps | Should -BeExactly $before } else { $script:nps | Should -BeExactly (New-Configuration @((New-Policy 'Wi-Fi & LAN' (New-Eap $script:new.Thumbprint)), (New-Policy 'VPN' (New-Eap $script:old.Thumbprint)))) }
    }
    It 'sees after a restart that the import changed another policy too' {
        $script:dieOn = 'import'
        $script:onImport = { $script:nps = $script:nps.Replace($script:old.Thumbprint.ToLowerInvariant(), $script:new.Thumbprint.ToLowerInvariant()) }
        try { [void](Invoke-NpsBind 'op_deliver' $script:old $script:new) } catch { }
        Restart-Agent
        @(Get-Open)[0].held | Should -BeExactly 'binding_nps_differs'
    }
    It 'repeats a roll back without an import, after the same check (<what>)' -ForEach @(
        @{ what = 'all is well'; reason = ''; change = {} }
        @{ what = 'the service does not run'; reason = 'binding_nps_stopped'; change = { $script:ias.State = 'Stopped' } }
        @{ what = 'somebody selects another one meanwhile'; reason = 'binding_nps_replaced'; change = { $script:onWait = { param($Seconds) if ($Seconds -eq 20) { $script:nps = $script:nps.Replace($script:old.Thumbprint.ToLowerInvariant(), 'a3' * 20) } } } }
    ) {
        # VERNIMP never delivered the former certificate.
        (Invoke-NpsBind 'op_deliver' $script:old $script:new).status | Should -BeExactly 'ok'
        (Invoke-NpsBind 'op_restore' $script:new $script:old).status | Should -BeExactly 'ok'
        . $change
        $before = $script:elapsed
        [string](Invoke-NpsBind 'op_restore_again' $script:new $script:old).result['reason'] | Should -BeExactly $reason
        $script:elapsed - $before | Should -BeGreaterOrEqual 20
        Get-Imports | Should -Be 2
        @(Get-Open).Count | Should -Be 0
    }

    Context 'The record of its changes' {
        It 'is a file of its own that has to exist from the first change on' {
            [void](Read-Nps)
            [IO.File]::Exists((Join-Path $directory 'service-changes-3.jsonl')) | Should -BeFalse
            (Invoke-NpsBind 'op_first' $script:old $script:new).status | Should -BeExactly 'ok'
            $rows = @([IO.File]::ReadAllLines((Join-Path $directory 'journal.jsonl')) | Where-Object { $_ -cmatch 'service_changes_3_started' } | ForEach-Object { ConvertFrom-Json $_ })
            $rows.Count | Should -Be 1
            @($rows[0].PSObject.Properties.Name | Sort-Object) -join ' ' | Should -BeExactly 'id phase'
            $path = Join-Path $directory 'service-changes-3.jsonl'
            [IO.File]::Delete($path)
            Restart-Agent
            (Read-Nps).result.reason | Should -BeExactly 'binding_nps_record_missing'
            foreach ($id in @('op_second','op_third')) {
                $script:journal.Imported[(Get-WorkerSha256 $script:old.RawData)] = @{ Key = 'test-key' }
                (Invoke-NpsBind $id $script:new $script:old).result.reason | Should -BeExactly 'binding_nps_record_missing'
                Restart-Agent
            }
            [IO.File]::Exists($path) | Should -BeFalse
            Get-Imports | Should -Be 1
            Test-WorkerAgentUpdateBlocked $script:journal | Should -BeTrue
            @(Get-WorkerUnsettled $directory $script:journal) -join "`n" | Should -Match 'service-changes-3\.jsonl.*nps\.msc'
            Mock Test-WorkerInputRedirected { $false }
            Mock Write-Host { $script:shown += "$Object`n" }
            $script:shown = ''
            Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } -Service | Should -BeExactly 'Network Policy Server'
            $script:shown | Should -Match 'service-changes-3\.jsonl'
            Test-WorkerAgentUpdateBlocked $script:journal | Should -BeFalse
            (Read-Nps).result.fingerprint | Should -BeExactly (Get-WorkerSha256 $script:new.RawData)
        }
        It 'keeps an older agent away while <what>' -ForEach @(
            @{ what = 'a change is open'; make = { $script:onImport = { $script:nps = $script:nps.Replace('anybody', 'somebody') }; [void](Invoke-NpsBind 'op_first' $script:old $script:new) } }
            @{ what = 'the record is missing'; make = { [void](Invoke-NpsBind 'op_first' $script:old $script:new); [IO.File]::Delete((Join-Path $directory 'service-changes-3.jsonl')) } }
        ) {
            . $make
            Mock Get-WorkerCodeRelease { $script:offered }
            foreach ($case in @(@('1.1.45', $false), @('1.1.46', $true), @('', $false))) { $script:offered = $case[0]; Test-WorkerReadsServiceBindings 'unused' (Open-WorkerJournal $directory) | Should -Be $case[1] -Because $case[0] }
        }
    }

    It 'refuses the parameters <params>' -ForEach @(
        @{ params = @{} }, @{ params = @{ policy = '' } }, @{ params = @{ policy = ' Wi-Fi' } }, @{ params = @{ policy = 'Wi-Fi ' } }, @{ params = @{ policy = "a`tb" } }, @{ params = @{ policy = 'a' * 257 } }, @{ params = @{ policy = 'a' + [char]0xD800 } }, @{ params = @{ policy = 5 } }, @{ params = @{ policy = 'Wi-Fi'; other = 'x' } }
    ) { { Assert-WorkerBinding ([ordered]@{ kind = 'nps'; params = $params }) } | Should -Throw }
}
