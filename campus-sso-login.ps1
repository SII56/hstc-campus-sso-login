# campus-sso-login.ps1  (ASCII-ONLY, curl.exe based)
# Headless campus-network login for Hanshan Normal University (hstc)
#   Dr.COM portal + school CAS unified identity (hscas.hstc.edu.cn)
#
# HTTP : curl.exe (built into Windows 10 1803+; no .NET web stack quirks)
# RSA  : .NET RSACryptoServiceProvider, PKCS#1 v1.5 (no openssl needed)
#
# Usage:
#   .\campus-sso-login.ps1 -Check      just report online state
#   .\campus-sso-login.ps1 -DryRun     parse the whole chain, do NOT submit password
#   .\campus-sso-login.ps1             login if not already online
#   .\campus-sso-login.ps1 -Force      ignore online state
#   .\campus-sso-login.ps1 -Redirect "<portal redirect url>"   skip auto-discovery
#
# Credentials: -User/-Pass, env CAMPUS_USER/CAMPUS_PASS, campus.conf.ps1,
#              otherwise prompt in the terminal (password is not echoed)

[CmdletBinding()]
param(
    [string]$User = $env:CAMPUS_USER,
    [string]$Pass = $env:CAMPUS_PASS,
    [string]$Redirect = $env:CAMPUS_REDIRECT,
    [switch]$Force,
    [switch]$DryRun,
    [switch]$Check,
    [switch]$Logout,
    [switch]$Sms,
    [string]$Mobile = '',
    [switch]$Menu,
    [switch]$Login,
    [switch]$Help,
    [switch]$Init,
    [switch]$Pc,
    [switch]$Mp
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# Any unhandled error: print the line number and the offending source line.
trap {
    Write-Host ''
    Write-Host ("UNHANDLED ERROR at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message) -ForegroundColor Red
    if ($_.InvocationInfo.Line) { Write-Host ("  >> " + $_.InvocationInfo.Line.Trim()) -ForegroundColor DarkGray }
    Remove-Item $Jar -ErrorAction SilentlyContinue
    exit 1
}

$Probe    = 'http://connect.rom.miui.com/generate_204'
$Portal   = 'https://rz.hstc.edu.cn'
$CasBase  = 'https://hscas.hstc.edu.cn/cas'
# Terminal type reported to the portal: 1 = phone, 0 = anything else.
# The page computes mac_type = (term.type == 2 ? 1 : 0), where term.type is
# 1 PC / 2 phone / 3 tablet, and the value is carried into the CAS "state"
# (second field), which is what the self-service backend displays.
$MacType  = 1
$EpPort   = 801
$EpHttpsPort = 802
$UA       = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
$WorkDir  = Join-Path $env:TEMP 'campus-sso'
$Jar      = Join-Path $WorkDir 'cookies.txt'
$Hdr      = Join-Path $WorkDir 'last.hdr'
$Body     = Join-Path $WorkDir 'last.body'

$ConfFile = Join-Path $PSScriptRoot 'campus.conf.ps1'
if (Test-Path $ConfFile) {
    . $ConfFile
    if (-not $User -and $CAMPUS_USER) { $User = $CAMPUS_USER }
    if (-not $Pass -and $CAMPUS_PASS) { $Pass = $CAMPUS_PASS }
    # Optional overrides; the defaults above are a desktop UA and a phone terminal.
    if ($CAMPUS_UA) { $UA = $CAMPUS_UA }
    if ($CAMPUS_MAC_TYPE) { $MacType = [int]$CAMPUS_MAC_TYPE }
}

# -Debug is a common parameter supplied by CmdletBinding.
$showDebug = [bool]$PSBoundParameters['Debug']
$DebugPreference = 'SilentlyContinue'
$logFile = Join-Path $env:TEMP 'campus-sso-login.log'
function Say([string]$m, [bool]$visible = $true) {
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
    if ($visible) { Write-Host ("{0} {1}" -f $stamp.Substring(11), $m) }
    try {
        [IO.File]::AppendAllText($logFile, "$stamp $m" + [Environment]::NewLine)
    } catch {
        if ($showDebug) { Write-Warning 'Could not append to the diagnostic log.' }
    }
}
function Show-Info([string]$m) { Say "  [info] $m" }
function Show-Detail([string]$m) { Say "  [debug] $m" $showDebug }
function Bye([int]$Code) { Remove-Item $Jar -ErrorAction SilentlyContinue; exit $Code }
function Die([string]$m) { Say "ERROR: $m"; Bye 1 }

if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    Die 'curl.exe not found (needs Windows 10 1803+)'
}
# Windows' bundled curl uses Schannel, which by default insists on a certificate
# revocation check. On a campus network that is not yet authenticated the CRL/OCSP
# endpoints are unreachable, so the TLS handshake fails with curl exit 35.
# --ssl-no-revoke disables that check. It only exists on Schannel builds.
$script:CurlVer     = ((& curl.exe --version 2>$null) -join ' ')
$script:SslNoRevoke = ($script:CurlVer -match 'Schannel')

# ---------------------------------------------------------------- HTTP helpers
function RunCurl {
    param([string]$Stage, [string[]]$Extra, [string]$Referer = '')
    Remove-Item $Hdr, $Body -ErrorAction SilentlyContinue
    $errFile = Join-Path $WorkDir 'curl.err'
    Remove-Item $errFile -ErrorAction SilentlyContinue
    $a = @('-sS','-D',$Hdr,'-o',$Body,'--max-time','25','-A',$UA)
    if ($script:SslNoRevoke) { $a += '--ssl-no-revoke' }
    if ($Referer) { $a += @('-H', "Referer: $Referer") }
    $a += $Extra
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & curl.exe @a 2>$errFile | Out-Null
    $script:CurExit = $LASTEXITCODE
    $timer.Stop()
    Show-Detail "[timing] $Stage $($timer.ElapsedMilliseconds)ms $script:CurExit"
    if (Test-Path $errFile) { $script:CurErr = ([IO.File]::ReadAllText($errFile)).Trim() } else { $script:CurErr = '' }
}
function Status {
    $l = Get-Content $Hdr -TotalCount 1 -ErrorAction SilentlyContinue
    if ($l -match 'HTTP/\S+\s+(\d{3})') { return [int]$Matches[1] }
    return 0
}
function HdrVal([string]$Name) {
    $m = Select-String -Path $Hdr -Pattern ("^" + $Name + ":") -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($m) { return ($m.Line -replace ("^" + $Name + ":\s*"), '').Trim() }
    return $null
}
# read bytes 1:1 (Latin-1) so ASCII patterns survive whatever charset the portal uses
function BodyText {
    if (Test-Path $Body) { return [IO.File]::ReadAllText($Body, [Text.Encoding]::GetEncoding(28591)) }
    return ''
}
function Test-Online {
    RunCurl -Stage 'probe' -Extra @($Probe)
    return ((Status) -eq 204)
}

function Wait-NetworkState([string]$Target, [string]$Phase) {
    $delays = @(500, 750, 1000)
    if ($Phase -eq 'logout') { $delays = @(500, 1000, 1500) }
    foreach ($ms in $delays) {
        Show-Detail "Waiting ${ms}ms ($Phase)."
        Start-Sleep -Milliseconds $ms
        RunCurl -Stage 'probe' -Extra @('--max-time', '3', $Probe)
        $state = 'unknown'
        if ($script:CurExit -eq 0) {
            $statusCode = Status
            if ($statusCode -eq 204) { $state = 'online' }
            elseif ($statusCode -in 200,301,302,303,307,308) {
                $response = (HdrVal 'Location') + ' ' + (BodyText)
                if ($response -match 'wlanuserip=' -and $response -match 'usermac=') {
                    $state = 'portal'
                }
            }
        }
        if ($state -eq $Target) { break }
        Show-Detail "Network check: $state."
    }
    return $state
}

# ---------------------------------------------------------------- logout
# This deployment's portal does not use /drcom/logout: with unBindMac=1 its page
# calls user.unbind_mac(), which posts to mac/unbind with unbind_type=1. Taken
# from the page's own traffic:
#   GET :802/eportal/portal/mac/unbind?user_account=..&wlan_user_mac=000000000000
#       &wlan_user_ip=..&wlan_user_ipv6=::&unbind_type=1&...
#   GET :802/eportal/portal/cas/logout?wlan_user_ip=..  -> follow the switch_uri
function Get-LocalIp {
    try {
        return (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notlike '127.*' } |
                Select-Object -First 1).IPAddress
    } catch { return '' }
}

$script:PageProgram = ''
$script:PageIndex   = ''
# Every portal jsonp call carries program_index / page_index / v / lang on top of
# callback+jsVersion (see util._jsonp). wlan_ac_ip and wlan_user_ipv6 have to be
# present even when empty, otherwise loadConfig answers with an error.
function Get-PageIndices([string]$Base, [string]$ClientIp) {
    $script:PageProgram = ''
    $script:PageIndex   = ''
    if (-not $ClientIp -or -not $Base) { return }
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ClientIp))
    RunCurl -Stage 'config' -Extra @("$Base/page/loadConfig?callback=cb&program_index=&wlan_user_ip=$b64&wlan_ac_ip=&wlan_user_ipv6=&jsVersion=4.1")
    $r  = BodyText
    $m1 = [regex]::Match($r, '"program_index":"([^"]*)"')
    $m2 = [regex]::Match($r, '"page_index":"([^"]*)"')
    if ($m1.Success) { $script:PageProgram = $m1.Groups[1].Value }
    if ($m2.Success) { $script:PageIndex   = $m2.Groups[1].Value }
}

function Do-Logout {
    Say 'Signing out...'
    $h    = ([regex]::Match($Portal, '^https?://([^/]+)')).Groups[1].Value -replace ':\d+$', ''
    $base = "https://${h}:$EpHttpsPort/eportal/portal"
    $ref  = "https://${h}/"
    $rnd  = Get-Random -Minimum 1000 -Maximum 9999

    # Ask the portal who we are: uid is the account, ss5 is the client IP as the
    # portal itself sees it. Both are needed by the unbind call below.
    RunCurl -Stage 'status' -Extra @("$Portal/drcom/chkstatus?callback=cb&jsVersion=4.2.2")
    $st  = BodyText
    $uid = ([regex]::Match($st, '"uid":"([^"]*)"')).Groups[1].Value
    $cip = ([regex]::Match($st, '"ss5":"([^"]*)"')).Groups[1].Value
    if (-not $cip) { $cip = Get-LocalIp }
    Get-PageIndices $base $cip

    # 1) Unbind the terminal MAC - this is the call that actually drops the session.
    RunCurl -Stage 'unbind' -Extra @('-G', "$base/mac/unbind",
        '--data-urlencode', "callback=dr$rnd",
        '--data-urlencode', "user_account=$uid",
        '--data-urlencode', 'wlan_user_mac=000000000000',
        '--data-urlencode', "wlan_user_ip=$cip",
        '--data-urlencode', 'wlan_user_ipv6=::',
        '--data-urlencode', 'unbind_type=1',
        '--data-urlencode', 'jsVersion=4.2.2',
        '--data-urlencode', "program_index=$($script:PageProgram)",
        '--data-urlencode', "page_index=$($script:PageIndex)",
        '--data-urlencode', "v=$((Get-Random -Minimum 500 -Maximum 10500))",
        '--data-urlencode', 'lang=zh-cn') -Referer $ref

    $state = Wait-NetworkState 'portal' 'unbind'
    if ($state -eq 'portal') {
        Show-Info 'Campus portal confirmed. CAS sign-out was not requested.'
        Say 'Signed out.'
        Bye 0
    }
    if ($state -eq 'unknown') { Say 'Network check inconclusive. Sign-out could not be confirmed.'; Bye 2 }

    Show-Info "Internet still reachable. Continuing with CAS sign-out."
    # 2) CAS single sign-on sign-off, then follow the returned switch_uri.
    RunCurl -Stage 'logout' -Extra @('-G', "$base/cas/logout",
        '--data-urlencode', "callback=dr$($rnd + 1)",
        '--data-urlencode', "wlan_user_ip=$cip",
        '--data-urlencode', 'jsVersion=4.2.2',
        '--data-urlencode', "program_index=$($script:PageProgram)",
        '--data-urlencode', "page_index=$($script:PageIndex)",
        '--data-urlencode', "v=$((Get-Random -Minimum 500 -Maximum 10500))",
        '--data-urlencode', 'lang=zh-cn') -Referer $ref
    $r2 = BodyText
    $sw = ([regex]::Match($r2, '"switch_uri":"([^"]*)"')).Groups[1].Value -replace '\\/', '/'
    if ($sw) {
        RunCurl -Stage 'signout-redirect' -Extra @($sw)
    }

    if ((Wait-NetworkState 'portal' 'logout') -ne 'portal') {
        Say 'Sign-out could not be confirmed. Check your campus connection.'
        Bye 2
    }
    Show-Info 'Campus portal confirmed. CAS sign-out requested, session status unverified.'
    Say 'Signed out.'
    Bye 0
}

# ---------------------------------------------------------------- entry
if ($Logout) { Do-Logout }
$Interactive = -not [Console]::IsInputRedirected


if ($Pc) { $MacType = 0 }
if ($Mp) { $MacType = 1 }

# ---------------------------------------------------------------- init
function Esc-Dq([string]$v) {
    return $v.Replace('`', '``').Replace('"', '`"').Replace('$', '`$')
}

function Do-Init {
    $conf = Join-Path $PSScriptRoot 'campus.conf.ps1'
    if (Test-Path $conf) {
        $a = Read-Host "$conf already exists. Overwrite it? [y/N]"
        if ($a -notmatch '^(?i:y|yes)$') { Say 'aborted, nothing changed'; return }
    }
    $u = Read-Host 'Student/Staff ID'
    $sec = Read-Host 'Unified-auth password (not echoed)' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try   { $pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    if (-not $u -or -not $pw) { Say 'both fields are required, nothing changed'; return }
    $body = "# created by -Init; never commit this file`r`n" +
            "`$CAMPUS_USER = `"$((Esc-Dq $u))`"`r`n" +
            "`$CAMPUS_PASS = `"$((Esc-Dq $pw))`"`r`n"
    [IO.File]::WriteAllText($conf, $body, [Text.Encoding]::UTF8)
    Say "wrote $conf"
    Say 'note: the password is stored in plain text - keep the file private'
}

if ($Init) {
    Do-Init
    Bye 0
}

if ($Help) {
    Write-Host ''
    Write-Host '  usage: .\\campus-sso-login.cmd [option]'
    Write-Host ''
    Write-Host '    (no option)     log in; skip if already online'
    Write-Host '    -Menu           interactive menu'
    Write-Host '    -Sms -Mobile <mobile>  log in with an SMS code sent to your phone'
    Write-Host '    -Check          only report the online state'
    Write-Host '    -Mp             report as a phone (default, 2 device slots)'
    Write-Host '    -Pc             report as a PC (1 device slot)'
    Write-Host '    -Init           create campus.conf.ps1 (writes your password to disk)'
    Write-Host '    -Logout         log out (unbind MAC, then CAS sign-off)'
    Write-Host '    -Force          ignore the online state'
    Write-Host '    -DryRun         walk the chain but never submit a password'
    Write-Host '    -Debug          show waits, retries and request timings'
    Write-Host '    -Help           show this list'
    Write-Host ''
    Bye 0
}

# ---------------------------------------------------------------- 0. menu
# Same idea as the shell script: each entry re-runs this script with the
# equivalent switch in a child process, so the prompts keep working.
function Show-Menu {
    $self = $PSCommandPath
    # Carry the chosen terminal type down to the child so what the status bar
    # shows is what the login actually sends.
    while ($true) {
        # Recomputed every round so the switch below takes effect immediately.
        $typeArg = @()
        if ($MacType -eq 1) { $typeArg = @('-Mp') } elseif ($MacType -eq 0) { $typeArg = @('-Pc') }
        Write-Host ''
        Write-Host '  HSTC Campus Network'
        Write-Host '  --------------------------------------------------'
        if (Test-Online) { Write-Host '   Network   Online' }
        else             { Write-Host '   Network   Internet access not confirmed' }
        switch ($MacType) {
            1       { Write-Host '   Device    Phone (2 slots)' }
            0       { Write-Host '   Device    PC (1 slot)' }
            default { Write-Host ("   Device    Type {0} (unverified)" -f $MacType) }
        }
        Write-Host '  --------------------------------------------------'
        Write-Host '   1) Sign in'
        Write-Host '   2) Sign in with an SMS code'
        Write-Host '   3) Check connection'
        Write-Host '   4) Sign out'
        Write-Host '   5) Reconnect (sign out and back in)'
        Write-Host ("   6) Switch device type (current: {0})" -f $(if ($MacType -eq 1) { 'phone' } else { 'PC' }))
        Write-Host '   7) Create campus.conf.ps1  (stores password in plain text)'
        Write-Host '   h) Help'
        Write-Host '   0) Quit'
        Write-Host ''
        $pick = Read-Host '  Choose an option'
        if ($pick -eq '0') { return }
        if ($pick -eq '6') {
            if ($MacType -eq 1) { $MacType = 0 } else { $MacType = 1 }
            continue
        }
        switch ($pick) {
            '1' { & $self -Debug:$showDebug -Login @typeArg }
            '2' { & $self -Debug:$showDebug -Sms @typeArg }
            '3' { & $self -Debug:$showDebug -Check }
            '4' { & $self -Debug:$showDebug -Logout }
            '5' {
                & $self -Debug:$showDebug -Logout
                if ($LASTEXITCODE -eq 0) { & $self -Debug:$showDebug -Login @typeArg }
            }
            '7' { & $self -Debug:$showDebug -Init }
            'h' { & $self -Debug:$showDebug -Help }
            default { Write-Host '  Invalid choice. Try again.'; continue }
        }
        $null = Read-Host '  Press Enter to return to the menu'
    }
}

if ($Menu) {
    Show-Menu
    Bye 0
}

if ($Check) {
    if (Test-Online) { Say 'Already online. No sign-in needed.'; Bye 0 }
    Say 'Not online'; Bye 1
}
if ($Redirect -and -not $Force -and (Test-Online)) { Say 'Already online. No sign-in needed.'; Bye 0 }
Say 'Contacting the campus portal...'

# ---------------------------------------------------------------- 1. portal redirect
if ($Redirect) {
    $redir = $Redirect
}
else {
    RunCurl -Stage 'discovery' -Extra @($Probe)
    $pc = Status
    if ($pc -eq 204) { Say 'Already online. No sign-in needed.'; Bye 0 }
    $redir = HdrVal 'Location'
    # Only accept a URL that carries the client parameters; otherwise an unrelated
    # URL from an error/XML page would be picked up (e.g. an XML namespace).
    if (-not $redir) { $redir = ([regex]::Match((BodyText), "https?://[^'`"<> ]*wlanuserip=[^'`"<> ]*")).Value }
    if (-not $redir) {
        Show-Detail ("probe HTTP status = {0}" -f $pc)
        Show-Detail ("curl exit = {0}" -f $script:CurExit)
        Die 'Campus portal not detected. Check your campus connection and DNS settings.'
    }
}

function Get-Q([string]$u, [string]$n) {
    $m = [regex]::Match($u, "[?&]$([regex]::Escape($n))=([^&]*)")
    if ($m.Success) { return $m.Groups[1].Value } else { return $null }
}

$phost  = ([regex]::Match($redir, '^https?://([^/]+)')).Groups[1].Value -replace ':\d+$', ''
# Some ACs hand out the parameters URL-encoded (wlanssid=HSTC%5FWIFI,
# wlanacname=AC1%5FMaster, wlanacip=172%2E16%2E100%2E11), others do not.
function URL-Dec([string]$s) { if ($s) { return [uri]::UnescapeDataString($s) } return $s }
$wip    = URL-Dec (Get-Q $redir 'wlanuserip')
# The client MAC is called usermac on some ACs and wlanusermac on others.
$umac   = (Get-Q $redir 'usermac') -replace '[:-]', ''
if (-not $umac) { $umac = (Get-Q $redir 'wlanusermac') -replace '[:-]', '' }
$acip   = URL-Dec (Get-Q $redir 'wlanacip')
$acname = URL-Dec (Get-Q $redir 'wlanacname')
if (-not $wip -or -not $umac) { Die "The portal did not provide device details. Reconnect to campus Wi-Fi or Ethernet and retry." }

function Read-PortalPort([string]$Text, [string]$Key) {
    $pattern = '(?m)(?<![\w$])' + $Key + '\s*=\s*([0-9]{1,5})\s*(?:;|$)'
    foreach ($matchPort in [regex]::Matches($Text, $pattern)) {
        $value = [int]$matchPort.Groups[1].Value
        if ($value -ge 1 -and $value -le 65535) { return $value }
    }
}

# ---------------------------------------------------------------- 2. cas/create
$authz = ''
$tried = @{}
Show-Detail "Portal ports: HTTP $EpPort / HTTPS $EpHttpsPort (initial)"
foreach ($phase in 'initial', 'fallback') {
    if ($phase -eq 'fallback') {
        Show-Detail 'Checking the portal page for alternative ports...'
        RunCurl -Stage 'portal-page' -Extra @($redir)
        $pageHtml = BodyText
        $pageStatus = Status
        if ($script:CurExit -ne 0) {
            Show-Detail "Portal page request failed."
        } elseif ($pageStatus -ne 200 -or -not $pageHtml) {
            Show-Detail "No usable portal page (HTTP $pageStatus)."
        } else {
            $httpPort = Read-PortalPort $pageHtml 'epHTTPPort'
            $httpsPort = Read-PortalPort $pageHtml 'enHTTPSPort'
            $pagePattern = '^https://rz[.]hstc[.]edu[.]cn(:443)?/[^/?#]+([?].*)?$'
            $tagPattern = '<script\s+src\s*=\s*["''](?:[.]/|/)?a41[.]js([?]version=[0-9]+)?["'']'
            if ((-not $httpPort -or -not $httpsPort) -and $redir -cmatch $pagePattern -and $pageHtml -cmatch $tagPattern) {
                $asset = 'https://rz.hstc.edu.cn/a41.js' + $Matches[1]
                Show-Detail 'Checking a41.js for missing port settings...'
                RunCurl -Stage 'portal-config' -Extra @('--max-time','8','--max-filesize','1048576',$asset)
                if ($script:CurExit -eq 0 -and (Status) -eq 200) {
                    $configText = BodyText
                    if (-not $httpPort) { $httpPort = Read-PortalPort $configText 'epHTTPPort' }
                    if (-not $httpsPort) { $httpsPort = Read-PortalPort $configText 'enHTTPSPort' }
                } else {
                    Show-Detail 'Portal configuration unavailable.'
                }
            }
            if ($httpPort) { $EpPort = $httpPort }
            if ($httpsPort) { $EpHttpsPort = $httpsPort }
            $source = if ($httpPort -and $httpsPort) { 'detected' }
                      elseif ($httpPort) { 'HTTP detected, HTTPS fallback' }
                      elseif ($httpsPort) { 'HTTP fallback, HTTPS detected' }
                      else { 'no usable port settings found' }
            Show-Detail "Portal ports: HTTP $EpPort / HTTPS $EpHttpsPort ($source)"
        }
    }
    $bases = foreach ($portalHost in $phost, 'rz.hstc.edu.cn') {
        "http://${portalHost}:$EpPort/eportal/portal"
        "https://${portalHost}:$EpHttpsPort/eportal/portal"
    }
    if ($phase -eq 'fallback') { $bases += "http://${phost}:80/eportal/portal" }
    foreach ($base in $bases) {
        if ($tried.ContainsKey($base)) { continue }
        $tried[$base] = $true
        Show-Detail "Trying portal port $(([uri]$base).Port)"
        Get-PageIndices $base $wip
        RunCurl -Stage 'authorization' -Extra @('-G', "$base/cas/create",
            '--data-urlencode', 'callback=cb',
            '--data-urlencode', "program_index=$($script:PageProgram)",
            '--data-urlencode', "page_index=$($script:PageIndex)",
            '--data-urlencode', "v=$((Get-Random -Minimum 500 -Maximum 10500))",
            '--data-urlencode', 'lang=zh-cn',
            '--data-urlencode', 'login_method=1',
            '--data-urlencode', "wlan_user_ip=$wip",
            '--data-urlencode', "wlan_user_mac=$umac",
            '--data-urlencode', "wlan_ac_ip=$acip",
            '--data-urlencode', "wlan_ac_name=$acname",
            '--data-urlencode', "mac_type=$MacType",
            '--data-urlencode', 'jsVersion=4.1') -Referer $redir
        $create = BodyText
        $st     = Status
        Show-Info "Portal authorization: HTTP $st"
        $m = [regex]::Match($create, '"authorize_uri":"([^"]*)"')
        if ($m.Success) { $authz = $m.Groups[1].Value -replace '\\/', '/'; break }
    }
    if ($authz) { break }
}
if (-not $authz) { Die 'Could not start sign-in. Check the campus portal and retry.' }
Say 'Signing in...'

# ---------------------------------------------------------------- 3. execution token
# CAS often answers 302 first (dropping a session cookie) before serving the login
# page, so follow a few hops manually and keep the cookie jar.
$casUrl  = $authz
$casPage = ''
$ticketSeen = $false
for ($hop = 0; $hop -lt 6; $hop++) {
    RunCurl -Stage 'sign-in-page' -Extra @('-c', $Jar, '-b', $Jar, $casUrl) | Out-Null
    $st      = Status
    $casPage = BodyText
    Show-Info "Sign-in page: HTTP $st"
    if ($script:CurErr -match 'certificate|\(60\)') {
        Say 'Certificate verification failed. Check the campus network and retry.'
    }
    if ($st -ge 300 -and $st -lt 400) {
        $loc = HdrVal 'Location'
        if ($loc -match 'ticket=ST-') { $ticketSeen = $true }
        if (-not $loc) { break }
        if ($loc -notmatch '^https?://') {
            $origin = ([regex]::Match($casUrl, '^https?://[^/]+')).Value
            if ($loc.StartsWith('/')) { $loc = $origin + $loc } else { $loc = $origin + '/' + $loc }
        }
        $casUrl = $loc
        continue
    }
    break
}
[IO.File]::WriteAllText((Join-Path $WorkDir 'cas-login.html'), $casPage, [Text.Encoding]::UTF8)

if (-not $casPage) {
    Show-Detail ("curl exit    : {0}" -f $script:CurExit)
    Show-Detail ("curl version : " + $script:CurlVer)
    Show-Detail ("ssl-no-revoke: " + $script:SslNoRevoke)
    Die 'CAS page is empty - the CAS server was not reached'
}

# If CAS already trusted this client (IP-level SSO, or the authorization link that
# cas/create just registered) it hands out a ticket immediately and there is no
# login form at all. In that case go straight to the connectivity check.
if ($ticketSeen) {
    Show-Info 'CAS issued a ticket without prompting for credentials'
    if ((Wait-NetworkState 'online' 'verification') -eq 'online') { Say 'Connected. Internet access verified.'; Bye 0 }
    Show-Detail 'Ticket was seen but the probe is still not 204; falling back to the login form'
}

$m = [regex]::Match($casPage, 'name="execution"\s+value="([^"]+)"')
if (-not $m.Success) {
    Die "Could not read the sign-in form. Open the campus portal in a browser and retry."
}
$exec = $m.Groups[1].Value

function Complete-Login([string]$hint) {
    Say 'Checking internet access...'
    if ((Wait-NetworkState 'online' 'verification') -eq 'online') { Say 'Connected. Internet access verified.'; Bye 0 }
    Say "Could not confirm internet access. Check $hint and try again."
    Bye 2
}

# ---------------------------------------------------------------- 4a. SMS login
# The code is delivered to the phone, so this path is interactive by nature.
# Flow: POST /cas/passwordlessTokenSend (username=<mobile>), then submit the fm2
# form with _eventId=submitPasswordlessToken and the code in the "password" field.
if ($Sms) {
    $mob = $Mobile
    if (-not $mob -and $Interactive) { $mob = (Read-Host 'Mobile number').Trim() }
    if (-not $mob) { Die 'no mobile number given (-Sms -Mobile 138xxxxxxxx)' }

    if ($DryRun) {
        Say 'Dry run complete. No SMS sent.'
        Bye 0
    }

    Say 'Requesting a verification code...'
    RunCurl -Stage 'sms-send' -Extra @('-X', 'POST', "$CasBase/passwordlessTokenSend",
        '-H', 'X-Requested-With: XMLHttpRequest',
        '--data-urlencode', "username=$mob") -Referer $authz
    $send = BodyText
    if ($send -match '"error"') { Die "the portal refused to send a code. Check the phone number and try again." }

    $smsCode = Read-Host 'SMS code from your phone'
    if (-not $smsCode) { Die 'no SMS code entered' }

    RunCurl -Stage 'sms-submit' -Extra @('-L', '--max-redirs', '10',
        '-H', ("Origin: " + ($CasBase -replace '/cas$', '')),
        '--data-urlencode', "username=$mob",
        '--data-urlencode', "password=$smsCode",
        '--data-urlencode', 'captcha=',
        '--data-urlencode', 'currentMenu=2',
        '--data-urlencode', '_eventId=submitPasswordlessToken',
        '--data-urlencode', "execution=$exec",
        '--data-urlencode', 'geolocation=',
        '--data-urlencode', 'failN=-1',
        $authz) -Referer $authz

    $allHdr = Get-Content $Hdr -Raw -ErrorAction SilentlyContinue
    if ($allHdr -match 'ticket=ST-') { Show-Info 'CAS issued a ticket' }
    else { Show-Info 'no ticket seen (see last.hdr)' }

    Complete-Login 'the SMS code'
}

if (-not $User -and $Interactive) {
    $u = Read-Host 'Student/Staff ID'
    if ($u) { $User = $u.Trim() }
}
if (-not $Pass -and $Interactive) {
    $sec  = Read-Host 'Unified-auth password' -AsSecureString
    $Pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
                [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
if (-not $User) { Die 'No account (-User / CAMPUS_USER / campus.conf.ps1 / prompt)' }
if (-not $Pass) { Die 'No password (-Pass / CAMPUS_PASS / campus.conf.ps1 / prompt)' }

# ---------------------------------------------------------------- 4. RSA encrypt
RunCurl -Stage 'public-key' -Extra @("$CasBase/jwt/publicKey")
$pem = BodyText
if ($pem -notmatch 'BEGIN PUBLIC KEY') { Die 'Failed to fetch CAS public key' }

$b64 = ($pem -replace '-----[^-]+-----', '') -replace '\s', ''
$der = [Convert]::FromBase64String($b64)

function Get-DerLen { param([byte[]]$d, [ref]$i)
    $l = $d[$i.Value]; $i.Value++
    if ($l -band 0x80) {
        $n = $l -band 0x7F; $l = 0
        for ($k = 0; $k -lt $n; $k++) { $l = ($l -shl 8) -bor $d[$i.Value]; $i.Value++ }
    }
    return $l
}

$i = 0
if ($der[$i] -ne 0x30) { Die 'Public key is not SPKI' }; $i++
$null = Get-DerLen $der ([ref]$i)
if ($der[$i] -ne 0x30) { Die 'Missing AlgorithmIdentifier' }; $i++
$algLen = Get-DerLen $der ([ref]$i); $i += $algLen
if ($der[$i] -ne 0x03) { Die 'Missing BIT STRING' }; $i++
$null = Get-DerLen $der ([ref]$i); $i++          # skip the unused-bits byte
if ($der[$i] -ne 0x30) { Die 'Missing RSAPublicKey' }; $i++
$null = Get-DerLen $der ([ref]$i)
if ($der[$i] -ne 0x02) { Die 'Missing modulus' }; $i++
$mLen = Get-DerLen $der ([ref]$i)
$modulus = New-Object byte[] $mLen
[Array]::Copy($der, $i, $modulus, 0, $mLen); $i += $mLen
if ($der[$i] -ne 0x02) { Die 'Missing exponent' }; $i++
$eLen = Get-DerLen $der ([ref]$i)
$exponent = New-Object byte[] $eLen
[Array]::Copy($der, $i, $exponent, 0, $eLen)
if ($modulus[0] -eq 0) { $modulus = $modulus[1..($modulus.Length - 1)] }

$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
$rsa.PersistKeyInCsp = $false
$rp = New-Object System.Security.Cryptography.RSAParameters
$rp.Modulus  = $modulus
$rp.Exponent = $exponent
$rsa.ImportParameters($rp)
$encB64 = [Convert]::ToBase64String($rsa.Encrypt([Text.Encoding]::UTF8.GetBytes($Pass), $false))
Show-Detail ("Password RSA-encrypted ({0} chars base64)" -f $encB64.Length)

if ($DryRun) {
    Say 'dry-run done: whole chain parsed OK, password NOT submitted'
    Bye 0
}

# ---------------------------------------------------------------- 5. submit to CAS
$uri    = $authz
$method = 'POST'
$final  = $null
$sawTicket = $false

for ($hop = 0; $hop -lt 10; $hop++) {
    if ($method -eq 'POST') {
        RunCurl -Stage 'password-submit' -Extra @('-c', $Jar, '-b', $Jar,
            '--data-urlencode', "username=$User",
            '--data-urlencode', "password=__RSA__$encB64",
            '--data-urlencode', "execution=$exec",
            '--data-urlencode', '_eventId=submit',
            '--data-urlencode', 'geolocation=',
            '--data-urlencode', 'mfaState=',
            '--data-urlencode', 'currentMenu=1',
            '--data-urlencode', 'failN=-1',
            $uri) -Referer $redir
    } else {
        RunCurl -Stage 'redirect' -Extra @('-c', $Jar, '-b', $Jar, $uri)
    }

    $code = Status
    if ($method -eq 'POST') { Show-Info "Sign-in response: HTTP $code" }
    if ($code -ge 300 -and $code -lt 400) {
        $loc = HdrVal 'Location'
        if ($loc -match 'ticket=ST-') { $sawTicket = $true }
        Show-Detail "Following redirect (HTTP $code)"
        $uri = $loc; $method = 'GET'; continue
    }
    $final = @{ Code = $code; Body = (BodyText) }
    break
}

if ($sawTicket) { Show-Info 'CAS issued a ticket' }
else            { Show-Info 'No ticket seen; CAS may have rejected this login' }

if ($final) {
    Show-Detail ("final HTTP status = {0}" -f $final.Code)
    if ($final.Body) {
        [IO.File]::WriteAllText((Join-Path $WorkDir 'post.html'), $final.Body, [Text.Encoding]::UTF8)
    }
}

Complete-Login 'your account and network'
