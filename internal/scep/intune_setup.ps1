# Connects one SCEP profile of VERNIMP to Microsoft Intune.
# Run it in PowerShell 7. It holds no secret, and it can be run again at any time.
& {
    $ErrorActionPreference = 'Stop'
    $v = @{} # values

    if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'This script needs PowerShell 7. Nothing was changed.' }
    if (!(Get-Command Connect-MgGraph -ErrorAction Ignore)) {
        throw 'The Microsoft Graph module is missing. Run this first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }

    $intuneService = 'c161e42e-d4df-4a3d-9b42-e7a3c31f59d4'
    $graphService = '00000003-0000-0000-c000-000000000000'
    $permissions = @(
        @{ Api = $intuneService; Role = '39d724e8-6a34-4930-9a36-364082c35716'; Name = 'scep_challenge_provider' }
        @{ Api = $graphService; Role = '9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30'; Name = 'Application.Read.All' }
    )
    # A VERNIMP profile without a list of device IDs checks the profiles of Intune itself.
    $reading = @{ Api = $graphService; Role = 'dc377aa6-52d8-4e23-b271-2a7ae04cedf3'; Name = 'DeviceManagementConfiguration.Read.All' }
    if ($v.ReadsProfiles) { $permissions += $reading }
    $profiles = 'beta/deviceManagement/deviceConfigurations'

    # Entra ID needs some seconds before it knows an object that was just
    # created. Until then it answers 404, or 400 to a request that names it.
    # Both mean that nothing was done, so -New repeats the request.
    function Graph([string] $Method, [string] $Uri, $Body, [switch] $New, [hashtable] $Headers = @{}) {
        $with = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject'; Headers = $Headers }
        if ($Body) {
            $with.Body = ConvertTo-Json $Body -Depth 10 -EscapeHandling EscapeNonAscii
            $with.ContentType = 'application/json'
        }
        for ($try = 1; ; $try++) {
            try { return Invoke-MgGraphRequest @with }
            catch {
                if (!$New -or $try -ge 12 -or [int] $_.Exception.Response.StatusCode -notin 400, 404) { throw }
                if ($try -eq 1) { Write-Host '  Waiting for Entra ID...' }
                Start-Sleep -Seconds 5
            }
        }
    }
    function GraphList([string] $Uri, [switch] $New) {
        while ($Uri) {
            $page = Graph GET $Uri -New:$New
            $page.value
            $Uri = $page.'@odata.nextLink'
        }
    }
    # A request without an answer, or with a server error, may still have been
    # done. After such a creation the script reads what is there and does not
    # send it again.
    function Unanswered($e) { [int] $e.Exception.Response.StatusCode -in 0, 408 -or [int] $e.Exception.Response.StatusCode -ge 500 }
    # The Graph module repeats a request by itself after 503 and 504, also one
    # that was done. For a creation that repeat is off, and the setting of the
    # session is back afterwards.
    function Once([scriptblock] $Send) {
        $before = (Get-MgRequestContext).MaxRetry
        $null = Set-MgRequestContext -MaxRetry 0
        try { & $Send } finally { $null = Set-MgRequestContext -MaxRetry $before }
    }
    # Reads after a creation whose answer was lost, until the object shows. A
    # read that fails too only costs a try.
    function AwaitMade([scriptblock] $Find, [string] $Unknown) {
        for ($try = 1; $try -le 12; $try++) {
            Start-Sleep -Seconds 5
            try { $made = & $Find }
            catch { if ("$_" -clike 'Intune has * profiles with *') { throw }; continue }
            if ($made) { return $made }
        }
        throw $Unknown
    }
    # The unique name belongs to this profile and exists only once, also when
    # somebody changed the name or the notes of the app registration.
    function FindApp([switch] $New) {
        $key = "uniqueName='$($v.AppUniqueName)'"
        if ($v.ClientId) { $key = "appId='$($v.ClientId)'" }
        try { Graph GET "v1.0/applications($key)?`$select=id,appId,displayName" -New:$New }
        catch { if ($New -or [int] $_.Exception.Response.StatusCode -ne 404) { throw } }
    }
    # Entra ID can already have the app registration of an interrupted run
    # without showing it yet. This request then changes that one, so it names
    # nothing that somebody could miss afterwards. Graph answers with the app
    # only when it made it.
    function NewApp {
        try { $made = Once { Graph PATCH "v1.0/applications(uniqueName='$($v.AppUniqueName)')" @{ displayName = $v.AppName; signInAudience = 'AzureADMyOrg' } -Headers @{ Prefer = 'create-if-missing' } } }
        catch {
            if (!(Unanswered $_)) { throw }
            Write-Host '  Entra ID did not answer. Looking for the app registration...'
            $made = AwaitMade { FindApp } "Entra ID did not answer whether it created the app registration $($v.AppUniqueName), and does not show it yet. Nothing more was sent. Run the script again in a few minutes: it uses that app registration if it is there."
            Write-Host "Entra ID has the app registration '$($made.displayName)'. If an earlier run had made it, its name and sign-in audience can be those of VERNIMP again. If you had changed either, check it in Entra ID."
            return $made
        }
        if ($made.appId) { Write-Host "Created the app registration '$($made.displayName)'."; return $made }
        $made = FindApp -New
        Write-Host "  Entra ID already had the app registration of an earlier run, which it did not show yet. Its name is '$($v.AppName)' and it is for this tenant only again. If you had changed either, change it back in Entra ID."
        $made
    }
    # Graph only replaces these lists as a whole. If Entra ID does not know a new
    # app registration yet, the list is read again too, because somebody can
    # have changed it in the meantime.
    function EditApp([string] $Id, [string] $List, [scriptblock] $Merge) {
        for ($try = 1; ; $try++) {
            $new = & $Merge @((Graph GET "v1.0/applications/${Id}?`$select=id,$List" -New).$List | Where-Object { $_ })
            if (!$new) { return $false }
            try { $null = Graph PATCH "v1.0/applications/$Id" @{ $List = @($new) }; return $true }
            catch {
                if ($try -ge 12 -or [int] $_.Exception.Response.StatusCode -notin 400, 404) { throw }
                if ($try -eq 1) { Write-Host '  Waiting for Entra ID...' }
                Start-Sleep -Seconds 5
            }
        }
    }
    # Intune profiles have no such name. The script knows its own by the text in
    # their description.
    function FindProfile([string] $Marker) {
        $found = @(GraphList $profiles | Where-Object { "$($_.description)".Contains($Marker) })
        if ($found.Count -gt 1) { throw "Intune has $($found.Count) profiles with $Marker in their description: $($found.displayName -join ', '). Delete those that are not in use and run the script again." }
        $found
    }
    # Intune lists a new profile only after a while. If the answer to its
    # creation got lost, the script waits for it instead of making a second one.
    function NewProfile([string] $Marker, [hashtable] $Settings) {
        try {
            $made = Once { Graph POST $profiles $Settings }
            Write-Host "Created the Intune profile '$($Settings.displayName)'."
            return $made
        }
        catch { if (!(Unanswered $_)) { throw } }
        Write-Host '  Intune did not answer. Looking for the profile...'
        $made = AwaitMade { FindProfile $Marker } ("Intune did not answer whether it created the profile '$($Settings.displayName)', and does not list it yet. Nothing more was sent. Run the script again in a few minutes: it uses the profile with $Marker in its description if Intune has it.")
        Write-Host "Intune has the profile '$($made.displayName)'."
        $made
    }

    # An existing SCEP profile is never changed. This names each setting whose
    # names or uses differ from this VERNIMP profile. Order, spaces, and an empty
    # value that is missing, make no difference.
    function Differences($found) {
        $sorted = { param($list) (@($list | Where-Object { $_ }) | Sort-Object) -join ', ' }
        $flags = { param($u) & $sorted ((@($u) -join ',') -split ',' | ForEach-Object { $_.Trim() }) }
        $oids = { param($list) & $sorted ($list | ForEach-Object { $_.objectIdentifier }) }
        $sans = & $sorted ($found.customSubjectAlternativeNames | Where-Object { $_ } | ForEach-Object { "$($_.sanType)=$($_.name)" })
        $want = ''; $modes = @('none')
        if ($v.Scep.DnsName) { $want = "domainNameService=$($v.Scep.DnsName)"; $modes += 'domainNameService' }
        if ($found.subjectNameFormat -and $found.subjectNameFormat -ne 'custom') { @{ Setting = 'subject name format'; Is = "of the kind '$($found.subjectNameFormat)' instead of 'custom'" } }
        if ("$($found.subjectNameFormatString)" -cne $v.Scep.Subject) { @{ Setting = 'subject name format'; Is = "'$($found.subjectNameFormatString)' instead of '$($v.Scep.Subject)'" } }
        if ((@($found.subjectAlternativeNameType) -join ',') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notin $modes }) { @{ Setting = 'subject alternative names'; Is = "of the kind '$($found.subjectAlternativeNameType)' instead of 'none'" } }
        if ($sans -ne $want) { @{ Setting = 'subject alternative names'; Is = "'$sans' instead of '$want'" } }
        if ($found.certificateStore -and $found.certificateStore -ne 'machine') { @{ Setting = 'certificate type'; Is = "'$($found.certificateStore)' instead of 'machine'" } }
        if ((& $flags $found.keyUsage) -ne (& $flags $v.Scep.KeyUsage)) { @{ Setting = 'key usage'; Is = "'$($found.keyUsage)' instead of '$($v.Scep.KeyUsage)'" } }
        if ((& $oids $found.extendedKeyUsages) -ne (& $oids $v.Scep.ExtendedKeyUsages)) { @{ Setting = 'extended key usages'; Is = "'$(& $oids $found.extendedKeyUsages)' instead of '$(& $oids $v.Scep.ExtendedKeyUsages)'" } }
    }
    # A profile that differs stops the run. The text of a profile with a mark
    # names only the settings, because their values can contain the mark. Without
    # a list of device IDs the run goes on: VERNIMP needs its permission before
    # the profile is corrected, and the script says at its end what to correct.
    function SameProfile($found) {
        $differ = @(Differences $found)
        if (!$differ -or $v.ReadsProfiles) { return }
        $text = @($differ | ForEach-Object { "$($_.Setting) $($_.Is)" }) -join '; '
        if ($v.Marked) { $text = @($differ.Setting | Select-Object -Unique) -join ', ' }
        throw "The Intune profile '$($found.displayName)' already exists with other values: $text. The script changed nothing in it. Correct it in Intune, or delete it and run the script again."
    }
    # What to choose in Intune, for a profile with a mark.
    $right = @{
        'subject name format' = 'Subject name format: the value that the profile page shows'
        'subject alternative names' = 'Subject alternative name: none'
        'certificate type' = 'Certificate type: Device'
        'key usage' = 'Key usage: Digital signature'
        'extended key usages' = 'Extended key usage: Client Authentication'
    }

    # The script for reading the profiles of Intune ends here. It gives the
    # connected app one permission, if that is missing, and writes nothing else.
    if ($v.ReadProfiles) {
        $role = $reading.Role
        Write-Host 'Sign in with an administrator of the tenant that manages the devices.'
        Write-Host 'Microsoft can ask you to let the Graph command line tools read apps and grant permissions in your name. The app of VERNIMP gets no additional rights to read apps and none to grant permissions.'
        $null = Connect-MgGraph -Scopes 'Application.Read.All', 'AppRoleAssignment.ReadWrite.All', 'User.Read' -ContextScope Process -NoWelcome -TenantId $v.TenantId
        try {
            $tenant = @((Graph GET 'v1.0/organization?$select=id,displayName').value)[0]
            if ($tenant.id -ne $v.TenantId) { throw "You are signed in to the tenant $($tenant.id). This profile belongs to $($v.TenantId). Nothing was changed." }
            $app = FindApp
            if (!$app) { throw "The tenant $($tenant.displayName) has no app registration with the client ID $($v.ClientId). Nothing was changed." }
            $principal = @((Graph GET "v1.0/servicePrincipals?`$filter=appId eq '$($v.ClientId)'&`$select=id").value)[0]
            if (!$principal) { throw "The app registration '$($app.displayName)' with the client ID $($v.ClientId) has no enterprise application in the tenant $($tenant.displayName). Set up the connection to Intune first, on the profile page in VERNIMP. Nothing was changed." }
            $graph = (Graph GET "v1.0/servicePrincipals(appId='$graphService')?`$select=id").id

            Write-Host ''
            Write-Host "Tenant: $($tenant.displayName) ($($tenant.id))"
            Write-Host "App registration: $($app.displayName)"
            Write-Host "Client ID: $($app.appId)"
            Write-Host ''
            if (GraphList "v1.0/servicePrincipals/$($principal.id)/appRoleAssignments" | Where-Object { $_.appRoleId -eq $role -and $_.resourceId -eq $graph }) {
                Write-Host 'This app already has the permission DeviceManagementConfiguration.Read.All. Nothing was changed.'
                Write-Host 'If VERNIMP still cannot read the profiles after a few minutes, check the Intune license and the policies of the tenant.'
                return
            }
            Write-Host 'The script gives this app one permission of Microsoft Graph and changes nothing else: DeviceManagementConfiguration.Read.All'
            Write-Host 'With it the app can read all device configuration and compliance policies of Intune with their assignments, at any time and without a signed-in user. It cannot change them.'
            Write-Host 'VERNIMP uses it only to read the device configurations and, for enrollment without a list of device IDs, the assignments of the SCEP profiles in this tenant that belong to VERNIMP. It keeps only what it needs of the SCEP profiles.'
            Write-Host ''
            if ("$(Read-Host 'Give this app the permission? Enter yes or no')".Trim() -notin 'yes', 'y') { Write-Host 'Nothing was changed.'; return }
            try { $null = Once { Graph POST "v1.0/servicePrincipals/$($principal.id)/appRoleAssignments" @{ principalId = $principal.id; resourceId = $graph; appRoleId = $role } } }
            catch {
                if (!(Unanswered $_)) { throw }
                throw 'Entra ID did not answer whether it granted the permission. Nothing more was sent. Run the script again in a few minutes: it looks first and grants the permission only if it is missing.'
            }
            Write-Host 'Granted DeviceManagementConfiguration.Read.All.'
            Write-Host 'Wait a few minutes, then go back to the profile page in VERNIMP.'
        }
        finally { $null = Disconnect-MgGraph }
        return
    }

    $scopes = @('Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'User.Read')
    if ($v.Scep) { $scopes += 'DeviceManagementConfiguration.ReadWrite.All' }
    $signIn = @{ Scopes = $scopes; ContextScope = 'Process'; NoWelcome = $true }
    if ($v.TenantId) { $signIn.TenantId = $v.TenantId }
    Write-Host 'Sign in with an administrator of the tenant that manages the devices.'
    $null = Connect-MgGraph @signIn
    $changing = $false
    try {
        # Read everything first, so that a missing right shows before any change.
        $tenant = @((Graph GET 'v1.0/organization?$select=id,displayName').value)[0]
        if ($v.TenantId -and $tenant.id -ne $v.TenantId) { throw "You are signed in to the tenant $($tenant.id). This profile belongs to $($v.TenantId). Nothing was changed." }
        foreach ($p in $permissions) {
            try { $p.Resource = (Graph GET "v1.0/servicePrincipals(appId='$($p.Api)')?`$select=id").id }
            catch {
                if ($p.Api -eq $intuneService -and [int] $_.Exception.Response.StatusCode -eq 404) { throw "The tenant $($tenant.displayName) does not have Microsoft Intune. Nothing was changed." }
                throw
            }
        }
        $app = FindApp
        if ($v.ClientId -and !$app) { throw "The tenant $($tenant.displayName) has no app registration with the client ID $($v.ClientId). If it was deleted, restore it in Entra ID under Deleted applications. Nothing was changed." }
        if ($v.Scep) {
            $scep = FindProfile $v.Scep.Marker
            if ($scep) { SameProfile $scep }
        }

        Write-Host ''
        Write-Host "Tenant: $($tenant.displayName) ($($tenant.id))"
        Write-Host 'The script makes sure that this tenant has:'
        if ($app) { Write-Host "  - the existing app registration '$($app.displayName)', with the certificate of VERNIMP" }
        else { Write-Host "  - a new app registration '$($v.AppName)', with the certificate of VERNIMP and without a password" }
        Write-Host "  - admin consent for this app to use $(@($permissions.Name[0..($permissions.Count - 2)]) -join ', ') and $($permissions[-1].Name)"
        if ($v.ReadsProfiles) { Write-Host "    With $($reading.Name) the app can read all device configuration and compliance policies of Intune with their assignments, at any time. It cannot change them. VERNIMP uses it to check that no other SCEP profile can ask for the certificates of this one." }
        if ($v.Scep) {
            foreach ($c in $v.Certificates) { Write-Host "  - the Intune profile '$($c.Name)'" }
            Write-Host "  - the Intune profile '$($v.Scep.Name)'"
            Write-Host 'It assigns new Intune profiles to nobody and does not change existing ones.'
        }
        Write-Host ''
        if ("$(Read-Host 'Continue in this tenant? Enter yes or no')".Trim() -notin 'yes', 'y') {
            Write-Host 'Nothing was changed. For another tenant, sign in with an account of that tenant, or enter its ID after TenantId at the top of the script.'
            return
        }
        $changing = $true

        if (!$app) {
            $app = NewApp
        }

        $uploaded = EditApp $app.id 'keyCredentials' {
            param([object[]] $keys)
            if (!($keys | Where-Object { $_.key -eq $v.Certificate })) {
                $keys + @(@{ type = 'AsymmetricX509Cert'; usage = 'Verify'; key = $v.Certificate; displayName = 'VERNIMP' })
            }
        }
        if ($uploaded) { Write-Host 'Uploaded the certificate.' }

        $null = EditApp $app.id 'requiredResourceAccess' {
            param([object[]] $access)
            $asked = $true
            foreach ($p in $permissions) {
                $api = $access | Where-Object { $_.resourceAppId -eq $p.Api } | Select-Object -First 1
                if (!$api) {
                    $api = [pscustomobject] @{ resourceAppId = $p.Api; resourceAccess = @() }
                    $access += $api
                }
                if (!($api.resourceAccess | Where-Object { $_.id -eq $p.Role })) {
                    $api.resourceAccess = @($api.resourceAccess) + @(@{ id = $p.Role; type = 'Role' })
                    $asked = $false
                }
            }
            if (!$asked) { $access }
        }

        $servicePrincipal = @((Graph GET "v1.0/servicePrincipals?`$filter=appId eq '$($app.appId)'&`$select=id").value)[0]
        if (!$servicePrincipal) { $servicePrincipal = Graph POST 'v1.0/servicePrincipals' @{ appId = $app.appId } -New }
        $granted = @(GraphList "v1.0/servicePrincipals/$($servicePrincipal.id)/appRoleAssignments" -New)
        foreach ($p in $permissions) {
            if ($granted | Where-Object { $_.appRoleId -eq $p.Role -and $_.resourceId -eq $p.Resource }) { continue }
            $null = Graph POST "v1.0/servicePrincipals/$($servicePrincipal.id)/appRoleAssignments" @{ principalId = $servicePrincipal.id; resourceId = $p.Resource; appRoleId = $p.Role } -New
            Write-Host "Granted $($p.Name)."
        }

        $wrong = @()
        if ($v.Scep) {
            $root = $null
            $names = @()
            foreach ($c in $v.Certificates) {
                $made = FindProfile $c.Marker
                if (!$made) {
                    $store = 'computerCertStoreIntermediate'
                    if ($c.Root) { $store = 'computerCertStoreRoot' }
                    $made = NewProfile $c.Marker @{
                        '@odata.type' = '#microsoft.graph.windows81TrustedRootCertificate'
                        displayName = $c.Name; description = "Created by the VERNIMP script. $($c.Marker)"
                        trustedRootCertificate = $c.Data; certFileName = $c.File; destinationStore = $store
                    }
                }
                if ($c.Root) { $root = $made }
                $names += "$($made.displayName) ($($made.id))"
            }
            $scep = FindProfile $v.Scep.Marker
            if ($scep) {
                SameProfile $scep
                $wrong = @((Differences $scep).Setting | Select-Object -Unique)
                Write-Host "The Intune profile '$($scep.displayName)' already exists and was not changed.$(if (!$wrong) { ' To get one with the current values, delete it and run the script again.' })"
            }
            else {
                $settings = @{
                    '@odata.type' = '#microsoft.graph.windows81SCEPCertificateProfile'
                    displayName = $v.Scep.Name; description = "Created by the VERNIMP script. $($v.Scep.Marker)"
                    certificateStore = 'machine'; keyStorageProvider = 'useTpmKspOtherwiseUseSoftwareKsp'; hashAlgorithm = 'sha2'
                    subjectNameFormat = 'custom'; subjectNameFormatString = $v.Scep.Subject; subjectAlternativeNameType = 'none'
                    certificateValidityPeriodScale = 'days'; certificateValidityPeriodValue = $v.Scep.ValidityDays
                    keyUsage = $v.Scep.KeyUsage; keySize = $v.Scep.KeySize; extendedKeyUsages = $v.Scep.ExtendedKeyUsages
                    renewalThresholdPercentage = $v.Scep.RenewalThreshold; scepServerUrls = @($v.Scep.Url)
                    'rootCertificate@odata.bind' = "https://graph.microsoft.com/$profiles('$($root.id)')"
                }
                if ($v.Scep.DnsName) { $settings.customSubjectAlternativeNames = @(@{ sanType = 'domainNameService'; name = $v.Scep.DnsName }) }
                $scep = NewProfile $v.Scep.Marker $settings
            }
            $names += "$($scep.displayName) ($($scep.id))"
        }

        Write-Host ''
        Write-Host 'Done. Next:'
        $next = @('Copy the last line into VERNIMP, field Result of the script.')
        if ($v.ClientId) { $next = @('Choose Check connection on the profile page in VERNIMP.') }
        if ($v.Approve) { $next += 'Approve the enrollment on the same page. Devices get no certificate before that.' }
        if ($wrong) {
            $first = ''
            # An old mark has to be gone from VERNIMP's view first. With the current one there is nothing to wait for.
            $mark = [regex]::Match($v.Scep.Subject, '[A-Z2-7]{26}').Value
            if ($wrong -contains 'subject name format' -and !"$($scep.subjectNameFormatString)".ToUpperInvariant().Contains($mark)) { $first = 'Wait until the profile page in VERNIMP says that no Intune profile has the mark. If you go on earlier, the new mark can be lost. Then: ' }
            $next += "${first}In Intune, correct the profile '$($scep.displayName)'.`n" + (@($wrong | ForEach-Object { "     - $($right[$_])" }) -join "`n")
        }
        elseif ($v.Scep -and $v.ReadsProfiles) { $next += 'Wait until the profile page in VERNIMP asks for it. Then assign these profiles in Intune to the same group of Windows devices. Start with one device.' }
        elseif ($v.Scep) { $next += 'In Intune, assign these profiles to the same group of Windows devices. Start with one device.' }
        for ($i = 0; $i -lt $next.Count; $i++) { Write-Host "  $($i + 1). $($next[$i])" }
        if ($v.Scep -and !$wrong) {
            foreach ($name in $names) { Write-Host "     - $name" }
            if ($v.Verify) { Write-Host "     $($v.Verify)" }
        }
        if (!$v.ClientId) {
            Write-Host ''
            Write-Host "VERNIMP-INTUNE:$($v.ProfileId):$($tenant.id):$($app.appId)"
        }
    }
    catch {
        if ($changing) { Write-Host 'The script stopped before it was done. Run it again after the problem below is solved. It continues with what is missing.' }
        throw
    }
    finally { $null = Disconnect-MgGraph }
}
