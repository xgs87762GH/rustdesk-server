param(
    [string]$Base = 'http://127.0.0.1:32114',
    [string]$AdminPassword = 'SmokeAdminPass123'
)
$ErrorActionPreference = 'Stop'
$script:Failures = 0
$script:Passed = 0

function Invoke-Api {
    param([string]$Method, [string]$Path, $Body = $null, [string]$Token = '', [int[]]$Expect = @(200))
    $params = @{ Uri = ($Base + $Path); Method = $Method; TimeoutSec = 20; UseBasicParsing = $true }
    if ($null -ne $Body) {
        if ($Body -is [byte[]]) { $bytes = $Body }
        elseif ($Body -is [string]) { $bytes = [Text.Encoding]::UTF8.GetBytes($Body) }
        else { $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 25 -Compress)) }
        $params.Body = $bytes
        $params.ContentType = 'application/json'
    }
    if ($Token) { $params.Headers = @{ Authorization = "Bearer $Token" } }
    $status = 0
    $content = ''
    try {
        $resp = Invoke-WebRequest @params
        $status = [int]$resp.StatusCode
        $content = [string]$resp.Content
    } catch {
        $webResp = $_.Exception.Response
        if ($null -eq $webResp) { throw }
        $status = [int]$webResp.StatusCode
        $stream = $webResp.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($stream, [Text.Encoding]::UTF8)
        $content = $reader.ReadToEnd()
        $reader.Dispose()
    }
    if ($Expect -notcontains $status) { throw "$Method $Path expected $($Expect -join ',') got $status body=$content" }
    $parsed = $null
    if ($content) { try { $parsed = $content | ConvertFrom-Json } catch { $parsed = $content } }
    return [pscustomobject]@{ Status = $status; Json = $parsed; Raw = $content }
}

function Get-Totp {
    param([string]$Secret)
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    $clean = ($Secret.ToUpper() -replace '[^A-Z2-7]', '').TrimEnd('=')
    $bits = New-Object System.Text.StringBuilder
    foreach ($ch in $clean.ToCharArray()) {
        $v = $alphabet.IndexOf($ch)
        if ($v -lt 0) { throw 'bad base32 secret' }
        [void]$bits.Append([Convert]::ToString($v, 2).PadLeft(5, '0'))
    }
    $bitString = $bits.ToString()
    $byteCount = [math]::Floor($bitString.Length / 8)
    $key = New-Object byte[] $byteCount
    for ($i = 0; $i -lt $byteCount; $i++) {
        $key[$i] = [Convert]::ToByte($bitString.Substring($i * 8, 8), 2)
    }
    $step = [long][math]::Floor(([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) / 30)
    $counter = [BitConverter]::GetBytes($step)
    [Array]::Reverse($counter)
    $hmac = New-Object System.Security.Cryptography.HMACSHA1(, $key)
    $hash = $hmac.ComputeHash($counter)
    $offset = $hash[$hash.Length - 1] -band 0x0F
    $binary = ((([int]$hash[$offset] -band 0x7F) -shl 24) -bor ([int]$hash[$offset + 1] -shl 16) -bor ([int]$hash[$offset + 2] -shl 8) -bor [int]$hash[$offset + 3])
    return ('{0:D6}' -f ($binary % 1000000))
}

function Check {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:Passed++; Write-Output "PASS $Name" }
    else { $script:Failures++; Write-Output "FAIL $Name $Detail" }
}

$runId = Get-Random -Minimum 100000 -Maximum 999999
$aliceName = "alice$runId"
$alicePass = 'AlicePass123'
$adminToken = ''
$aliceToken = ''

try {
    $r = Invoke-Api -Method GET -Path '/api/login-options'
    Check 'login-options public' ($r.Status -eq 200 -and @($r.Json).Count -ge 0)
    $r = Invoke-Api -Method POST -Path '/api/admin/login' -Body @{ username = 'admin'; password = 'wrong-password' } -Expect 401
    Check 'admin login rejects bad password' ($r.Status -eq 401)
    $r = Invoke-Api -Method POST -Path '/api/admin/login' -Body @{ username = 'admin'; password = $AdminPassword }
    $adminToken = [string]$r.Json.access_token
    Check 'admin login' ($adminToken.Length -gt 20 -and $r.Json.user.name -eq 'admin')
    $r = Invoke-Api -Method GET -Path '/api/admin/me' -Token $adminToken
    Check 'admin me' ($r.Json.name -eq 'admin' -and $r.Json.is_admin -eq 1)
    $r = Invoke-Api -Method GET -Path '/api/admin/overview' -Token $adminToken
    Check 'admin overview' ($null -ne $r.Json -and $r.Json.users -ge 1)
    $r = Invoke-Api -Method GET -Path '/api/admin/users' -Token $adminToken
    Check 'admin users list' ($r.Json.total -ge 1)

    $r = Invoke-Api -Method POST -Path '/api/admin/users' -Token $adminToken -Body @{ name = $aliceName; password = 'abc' } -Expect 400
    Check 'create user rejects short password' ($r.Status -eq 400)
    $r = Invoke-Api -Method POST -Path '/api/admin/users' -Token $adminToken -Body @{ name = $aliceName; password = $alicePass; display_name = 'Alice Smoke'; email = 'alice@example.test' }
    $aliceId = [int]$r.Json.id
    Check 'create user' ($aliceId -gt 1 -and $r.Json.name -eq $aliceName)
    $r = Invoke-Api -Method POST -Path '/api/admin/users' -Token $adminToken -Body @{ name = $aliceName; password = $alicePass } -Expect 409
    Check 'create duplicate user conflicts' ($r.Status -eq 409)

    $r = Invoke-Api -Method POST -Path '/api/login' -Body @{ username = $aliceName; password = $alicePass }
    $aliceToken = [string]$r.Json.access_token
    Check 'client login' ($r.Json.type -eq 'access_token' -and $aliceToken.Length -gt 20)
    $r = Invoke-Api -Method GET -Path '/api/admin/overview' -Token $aliceToken -Expect 403
    Check 'non-admin forbidden from admin API' ($r.Status -eq 403)
    $r = Invoke-Api -Method POST -Path '/api/currentUser' -Token $aliceToken -Body @{}
    Check 'currentUser' ($r.Json.name -eq $aliceName)

    $r = Invoke-Api -Method POST -Path '/api/ab/personal' -Token $aliceToken
    $aliceAb = [string]$r.Json.guid
    Check 'personal address book' ($aliceAb.Length -eq 36)
    $r = Invoke-Api -Method POST -Path ("/api/ab/peer/add/$aliceAb") -Token $aliceToken -Body @{ id = '555555555'; username = 'pcuser'; hostname = 'PC-ONE'; platform = 'Windows'; alias = 'Office PC'; tags = @('work'); password = 'secret-pw'; hash = 'peer-hash'; note = 'smoke note' }
    Check 'peer add' ($r.Status -eq 200)
    $r = Invoke-Api -Method GET -Path '/api/ab' -Token $aliceToken
    $abData = $r.Json.data | ConvertFrom-Json
    Check 'address book pull' (@($abData.peers).Count -eq 1 -and $abData.peers[0].id -eq '555555555' -and $abData.peers[0].alias -eq 'Office PC')
    $r = Invoke-Api -Method POST -Path ("/api/ab/peers?ab=$aliceAb&current=1&pageSize=10") -Body @{} -Token $aliceToken
    Check 'address book peers list' ($r.Json.total -eq 1 -and -not $r.Json.data[0].password -and $r.Json.data[0].hash -eq 'peer-hash')
    $push = @{ data = (@{ peers = @(@{ id = '555555555'; username = 'pcuser'; hostname = 'PC-ONE'; platform = 'Windows'; alias = ''; tags = @('work'); password = '' }, @{ id = '777777777'; username = 'b'; hostname = 'PC-TWO'; platform = 'Linux'; alias = 'New Linux'; tags = @(); password = 'p2' }) } | ConvertTo-Json -Depth 15 -Compress) }
    $r = Invoke-Api -Method POST -Path '/api/ab' -Token $aliceToken -Body $push
    Check 'legacy address book push' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path ("/api/ab/peers?ab=$aliceAb&current=1&pageSize=10") -Body @{} -Token $aliceToken
    $p555 = @($r.Json.data | Where-Object { $_.id -eq '555555555' })[0]
    Check 'push preserves existing alias and adds peer' ($r.Json.total -eq 2 -and $p555.alias -eq 'Office PC')
    $r = Invoke-Api -Method POST -Path ("/api/admin/address-books/$aliceAb/shares") -Token $adminToken -Body @{ subject_type = 'user'; subject_id = 1; rule = 1 }
    $r = Invoke-Api -Method POST -Path ("/api/ab/peers?ab=$aliceAb") -Body @{} -Token $adminToken
    $p555s = @($r.Json.data | Where-Object { $_.id -eq '555555555' })[0]
    Check 'push preserves existing password' ($p555s.password -eq 'secret-pw' -and -not $p555s.hash)
    $r = Invoke-Api -Method POST -Path ("/api/admin/address-books/$aliceAb/shares/remove") -Token $adminToken -Body @{ subject_type = 'user'; subject_id = 1 }

    $r = Invoke-Api -Method POST -Path '/api/admin/groups' -Token $adminToken -Body @{ name = "Team $runId"; user_ids = @($aliceId) }
    $groupId = [int]$r.Json.id
    Check 'admin create group' ($groupId -gt 0)
    $r = Invoke-Api -Method POST -Path '/api/admin/address-books' -Token $adminToken -Body @{ name = "Shared $runId" }
    $sharedAb = [string]$r.Json.guid
    Check 'admin create address book' ($sharedAb.Length -eq 36)
    $r = Invoke-Api -Method POST -Path ("/api/admin/address-books/$sharedAb/peers") -Token $adminToken -Body @{ id = '666666666'; username = 'shared'; hostname = 'SHARED'; password = 'shared-pw'; alias = 'Shared Peer' }
    Check 'admin add peer' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path ("/api/admin/address-books/$sharedAb/shares") -Token $adminToken -Body @{ subject_type = 'group'; subject_id = $groupId; rule = 1 }
    Check 'admin share address book with group' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/ab/shared/profiles' -Token $aliceToken -Body @{}
    Check 'alice sees group-shared profile' ($r.Json.total -ge 1 -and @($r.Json.data | Where-Object { $_.guid -eq $sharedAb }).Count -eq 1)
    $r = Invoke-Api -Method POST -Path ("/api/ab/peers?ab=$sharedAb") -Body @{} -Token $aliceToken
    Check 'shared read hides hash and exposes password' ($r.Json.total -eq 1 -and $r.Json.data[0].password -eq 'shared-pw' -and -not $r.Json.data[0].hash)
    $r = Invoke-Api -Method POST -Path ("/api/ab/peer/add/$sharedAb") -Token $aliceToken -Body @{ id = '888888888'; username = 'x' } -Expect 403
    Check 'read-only share rejects writes' ($r.Status -eq 403)
    $r = Invoke-Api -Method POST -Path ("/api/admin/address-books/$sharedAb/shares") -Token $adminToken -Body @{ subject_type = 'user'; subject_id = $aliceId; rule = 2 }
    Check 'share update to write rule' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path ("/api/ab/peer/add/$sharedAb") -Token $aliceToken -Body @{ id = '888888888'; username = 'x' }
    Check 'write share allows write' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path ("/api/ab/tag/add/$aliceAb") -Token $aliceToken -Body @{ name = 'work'; color = 2 }
    Check 'tag add' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path ("/api/ab/peers?ab=$sharedAb") -Body @{} -Token $aliceToken
    $sharedPeer = @($r.Json.data | Where-Object { $_.id -eq '666666666' })[0]
    $r2 = Invoke-Api -Method POST -Path "/api/ab/peer/update/$sharedAb" -Token $aliceToken -Body @{ id = '666666666'; alias = 'Updated Alias' }
    Check 'peer update via client API' ($r2.Status -eq 200)

    $r = Invoke-Api -Method POST -Path '/api/heartbeat' -Body @{ id = '222222222'; uuid = 'uuid-2222'; ver = '1.5.5' }
    Check 'heartbeat registers device' ($r.Status -eq 200 -and $null -ne $r.Json.disconnect)
    $r = Invoke-Api -Method POST -Path '/api/heartbeat' -Body @{ id = '222222222'; uuid = 'different-uuid'; ver = '1.5.5' } -Expect 400
    Check 'heartbeat rejects mismatched uuid' ($r.Status -eq 400)
    $r = Invoke-Api -Method POST -Path '/api/sysinfo' -Body @{ id = '222222222'; uuid = 'uuid-2222'; hostname = 'SmokeHost'; username = 'smoke'; os = 'Windows 11'; platform = 'Windows'; version = '1.5.5' }
    Check 'sysinfo update' ([string]$r.Json -eq 'SYSINFO_UPDATED')
    $r = Invoke-Api -Method POST -Path '/api/sysinfo' -Body @{ id = '222222222'; uuid = 'wrong'; hostname = 'x' }
    Check 'sysinfo rejects mismatched uuid' ([string]$r.Json -eq 'ID_NOT_FOUND')
    $r = Invoke-Api -Method GET -Path '/api/admin/devices?current=1&pageSize=50' -Token $adminToken
    $dev = @($r.Json.data | Where-Object { $_.id -eq '222222222' })[0]
    Check 'admin sees heartbeat device' ($null -ne $dev -and $dev.hostname -eq 'SmokeHost')
    $r = Invoke-Api -Method POST -Path '/api/admin/devices/222222222/strategy' -Token $adminToken -Body @{ strategy = @{ config_options = @{ 'enable-audio' = 'N' }; extra = @{ a = 1 } } }
    Check 'set device strategy' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/heartbeat' -Body @{ id = '222222222'; uuid = 'uuid-2222'; ver = '1.5.5'; modified_at = 0 }
    Check 'heartbeat returns strategy' ($r.Json.strategy.config_options.'enable-audio' -eq 'N')
    $r = Invoke-Api -Method PUT -Path '/api/admin/devices/222222222' -Token $adminToken -Body @{ note = 'smoke note'; disabled = $false }
    Check 'admin update device' ($r.Json.note -eq 'smoke note')

    $r = Invoke-Api -Method POST -Path '/api/admin/deploy-tokens' -Token $adminToken -Body @{ name = 'smoke'; expires_in_days = 7 }
    $deployToken = [string]$r.Json.token
    $deployId = [int]$r.Json.id
    Check 'create deploy token' ($deployToken.StartsWith('rdt_'))
    $r = Invoke-Api -Method POST -Path '/api/devices/deploy' -Token $deployToken -Body @{ id = '333333333'; uuid = 'uuid-3333'; pk = 'pubkey' }
    Check 'deploy device' ($r.Json.result -eq 'OK')
    $r = Invoke-Api -Method POST -Path '/api/devices/deploy' -Token $deployToken -Body @{ id = '333333333'; uuid = 'different'; pk = 'pubkey' }
    Check 'deploy rejects id reuse with other uuid' ($r.Json.result -eq 'ID_TAKEN')
    $r = Invoke-Api -Method POST -Path '/api/devices/cli' -Token $deployToken -Body @{ id = '222222222'; uuid = 'uuid-2222'; key = 'cli-key'; device_name = 'CLI Device' }
    Check 'device cli' ([string]$r.Json -eq 'Done')
    $ts = [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $r = Invoke-Api -Method POST -Path '/api/switch-grant' -Body @{ id = '333333333'; switch_code_verifier = 'verifier'; timestamp = $ts; signature = 'AAAA' }
    Check 'switch grant rejects bad signature' ($r.Status -eq 200 -and $r.Json.accepted -eq $false)
    $r = Invoke-Api -Method POST -Path '/api/switch-grant' -Body @{ id = '333333333'; switch_code_verifier = 'verifier'; timestamp = '1'; signature = 'AAAA' }
    Check 'switch grant rejects stale timestamp with server time' ($r.Json.accepted -eq $false -and $null -ne $r.Json.server_time)
    $r = Invoke-Api -Method POST -Path ("/api/admin/deploy-tokens/$deployId/revoke") -Token $adminToken
    Check 'revoke deploy token' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/devices/deploy' -Token $deployToken -Body @{ id = '444444444'; uuid = 'uuid-4444'; pk = 'pubkey' } -Expect 401
    Check 'revoked deploy token rejected' ($r.Status -eq 401)
    $r = Invoke-Api -Method GET -Path '/api/admin/deploy-tokens' -Token $adminToken
    Check 'list deploy tokens' ($r.Json.total -ge 1 -or @($r.Json.data).Count -ge 1)

    $r = Invoke-Api -Method POST -Path '/api/audit/login' -Body @{ id = '222222222'; uuid = 'uuid-2222'; action = 'login'; nonce = "nonce-$runId" }
    Check 'audit upload unauthenticated' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/audit/login' -Body @{ id = '222222222'; uuid = 'uuid-2222'; action = 'login'; nonce = "nonce-$runId" }
    Check 'audit nonce duplicate accepted' ($r.Status -eq 200)
    $r = Invoke-Api -Method GET -Path '/api/admin/audit?current=1&pageSize=50' -Token $adminToken
    Check 'admin sees audit log' ($r.Json.total -ge 1)

    $r = Invoke-Api -Method POST -Path '/api/record?file=smoke-rec.bin&type=new' -Body ([byte[]]@())
    Check 'record new' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/record?file=smoke-rec.bin&type=part' -Body ([Text.Encoding]::UTF8.GetBytes('hello-record'))
    Check 'record part' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/record?file=smoke-rec.bin&type=remove' -Body ([byte[]]@())
    Check 'record remove' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/record?file=..%2Fevil.bin&type=new' -Body ([byte[]]@()) -Expect 400
    Check 'record rejects traversal' ($r.Status -eq 400)

    $r = Invoke-Api -Method POST -Path '/api/admin/relays' -Token $adminToken -Body @{ host = 'relay1.example.test'; port = 21117; region = 'test' }
    $relayId = [int]$r.Json.id
    Check 'create relay' ($relayId -gt 0)
    $r = Invoke-Api -Method PUT -Path ("/api/admin/relays/$relayId") -Token $adminToken -Body @{ enabled = $false }
    Check 'update relay' ($r.Json.enabled -eq $false)
    $r = Invoke-Api -Method GET -Path '/api/admin/settings' -Token $adminToken
    Check 'relay synced to settings' (@($r.Json.relay_servers).Count -eq 0)
    $r = Invoke-Api -Method POST -Path '/api/admin/relays' -Token $adminToken -Body @{ host = ''; port = 21117 } -Expect 400
    Check 'relay rejects empty host' ($r.Status -eq 400)
    $r = Invoke-Api -Method DELETE -Path ("/api/admin/relays/$relayId") -Token $adminToken
    Check 'delete relay' ($r.Status -eq 200)

    $r = Invoke-Api -Method PUT -Path '/api/admin/settings' -Token $adminToken -Body @{ site_name = 'Smoke Site'; max_peer_one_ab = 500; oidc_providers = @(); relay_servers = @() }
    Check 'update settings' ($r.Json.site_name -eq 'Smoke Site')
    $r = Invoke-Api -Method PUT -Path '/api/admin/settings' -Token $adminToken -Body @{ max_peer_one_ab = 0 } -Expect 400
    Check 'settings reject invalid max_peer_one_ab' ($r.Status -eq 400)
    $r = Invoke-Api -Method PUT -Path '/api/admin/settings' -Token $adminToken -Body @{ oidc_providers = 'not-array' } -Expect 400
    Check 'settings reject invalid oidc_providers' ($r.Status -eq 400)

    $r = Invoke-Api -Method POST -Path '/api/admin/me/2fa/setup' -Token $adminToken
    $secret = [string]$r.Json.secret
    Check '2fa setup' ($secret.Length -ge 16 -and $r.Json.otpauth_url.StartsWith('otpauth://'))
    $r = Invoke-Api -Method POST -Path '/api/admin/me/2fa/enable' -Token $adminToken -Body @{ code = '000000' } -Expect 400
    Check '2fa enable rejects bad code' ($r.Status -eq 400)
    $r = Invoke-Api -Method POST -Path '/api/admin/me/2fa/enable' -Token $adminToken -Body @{ code = (Get-Totp -Secret $secret) }
    Check '2fa enable with valid code' ($r.Status -eq 200)
    $r = Invoke-Api -Method POST -Path '/api/admin/login' -Body @{ username = 'admin'; password = $AdminPassword }
    Check 'admin login requires totp when enabled' ($r.Status -eq 200 -and $r.Json.type -eq 'totp_required' -and -not $r.Json.access_token)
    $r = Invoke-Api -Method POST -Path '/api/admin/login' -Body @{ username = 'admin'; password = $AdminPassword; code = '000000' } -Expect 401
    Check 'admin login rejects bad totp code' ($r.Status -eq 401)
    $r = Invoke-Api -Method POST -Path '/api/admin/login' -Body @{ username = 'admin'; password = $AdminPassword; code = (Get-Totp -Secret $secret) }
    $adminToken = [string]$r.Json.access_token
    Check 'admin login with totp code' ($adminToken.Length -gt 20)
    $r = Invoke-Api -Method POST -Path '/api/admin/me/2fa/disable' -Token $adminToken -Body @{ password = 'wrong' } -Expect 401
    Check '2fa disable rejects bad password' ($r.Status -eq 401)
    $r = Invoke-Api -Method POST -Path '/api/admin/me/2fa/disable' -Token $adminToken -Body @{ code = (Get-Totp -Secret $secret) }
    Check '2fa disable with valid code' ($r.Status -eq 200)

    $r = Invoke-Api -Method GET -Path '/assets/console.js'
    Check 'console js served' ($r.Raw.Contains('api/admin/login'))
    $r = Invoke-Api -Method GET -Path '/assets/console.css'
    Check 'console css served' ($r.Status -eq 200)
    $r = Invoke-Api -Method GET -Path '/api/does-not-exist' -Expect 404
    Check 'unknown API returns JSON 404' ($r.Status -eq 404)
} catch {
    $script:Failures++
    Write-Output "FAIL (exception) $($_.Exception.Message)"
}
Write-Output "RESULT passed=$script:Passed failed=$script:Failures"
if ($script:Failures -gt 0) { exit 1 }