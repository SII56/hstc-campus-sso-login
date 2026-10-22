# portal-recon.ps1
# 用途: 在【尚未认证】的 Windows 上运行，导出校园网认证门户的协议线索。
#       只发只读 HTTP 探测，不改任何系统设置，也不会尝试登录。
# 用法: powershell -ExecutionPolicy Bypass -File .\portal-recon.ps1

$ErrorActionPreference = 'Continue'

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    Write-Host '找不到 curl.exe（需要 Win10 1803+）。请改用浏览器开发者工具抓包。' -ForegroundColor Red
    exit 1
}

$TS = Get-Date -Format 'yyyyMMdd-HHmmss'
$Out = "portal-recon-$TS"
New-Item -ItemType Directory -Path $Out -Force | Out-Null
$Summary = Join-Path $Out 'summary.txt'
Set-Content -Path $Summary -Value '' -Encoding UTF8

function Say([string]$m) { $m | Tee-Object -FilePath $Summary -Append | Out-Null; Write-Host $m }
function Hr([string]$m)  { Say ''; Say "======== $m ========" }

Hr '0. 环境信息'
Say ("date : " + (Get-Date))
Say ("host : " + $env:COMPUTERNAME)
(ipconfig /all) 2>$null | Out-String | ForEach-Object { Say $_ }

Hr '1. 强制门户重定向探测'
$probes = @(
    'http://connect.rom.miui.com/generate_204',
    'http://captive.apple.com/hotspot-detect.html',
    'http://www.msftconnecttest.com/connecttest.txt',
    'http://detectportal.firefox.com/success.txt'
)
foreach ($p in $probes) {
    $name = ($p -replace '^https?://', '') -replace '[/:]', '_'
    $hdr  = Join-Path $Out "$name.headers"
    $body = Join-Path $Out "$name.body"
    Say ''
    Say ">>> $p"
    & curl.exe -sS -D $hdr -o $body --max-time 8 -A 'Mozilla/5.0' $p 2>>$Summary | Out-Null
    Say '--- headers ---'
    if (Test-Path $hdr) { (Get-Content $hdr) | ForEach-Object { Say $_ } }
    Say '--- body (first 800 bytes) ---'
    if (Test-Path $body) {
        $raw = Get-Content $body -Raw -ErrorAction SilentlyContinue
        if ($raw) { Say $raw.Substring(0, [Math]::Min(800, $raw.Length)) }
    }
}

Hr '2. 候选门户地址'
$cand = @()
Get-ChildItem -Path $Out -Include *.headers, *.body -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    $t = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
    if ($t) {
        $cand += [regex]::Matches($t, 'https?://[^"'' <>]+') | ForEach-Object { $_.Value }
    }
}
$cand = $cand | ForEach-Object { $_ -replace '[;,).]*$', '' } | Sort-Object -Unique
$cand | Set-Content (Join-Path $Out 'candidates.txt') -Encoding UTF8
$cand | ForEach-Object { Say $_ }

Hr '3. 抓取门户页并定位 JS'
$portal = $null
Get-ChildItem -Path $Out -Filter *.headers -File -ErrorAction SilentlyContinue | ForEach-Object {
    $m = Select-String -Path $_.FullName -Pattern '^Location:\s*(.+)$' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($m -and -not $portal) { $portal = $m.Matches[0].Groups[1].Value.Trim() }
}
if (-not $portal -and $cand.Count -gt 0) { $portal = $cand[0] }
Say ("portal = " + ($(if ($portal) { $portal } else { '<未找到>' })))
if ($portal) {
    $ph = Join-Path $Out 'portal.headers'
    $pb = Join-Path $Out 'portal.html'
    & curl.exe -sS -L -D $ph -o $pb --max-time 10 -A 'Mozilla/5.0' $portal 2>>$Summary | Out-Null
    Say '--- 门户响应头 ---'
    if (Test-Path $ph) { (Get-Content $ph) | ForEach-Object { Say $_ } }
    Say '--- 门户 HTML 前 3000 字节 ---'
    if (Test-Path $pb) {
        $h = Get-Content $pb -Raw -ErrorAction SilentlyContinue
        if ($h) {
            Say $h.Substring(0, [Math]::Min(3000, $h.Length))
            Say '--- 引用的 JS/CSS ---'
            ([regex]::Matches($h, '(src|href)="[^"]+"') | ForEach-Object { $_.Value }) |
                Sort-Object -Unique | ForEach-Object { Say $_ }
        }
    }
}

Hr '4. 厂商指纹统计'
$fp = @{}
$keys = @('srun', 'eportal', 'InterFace.do', 'drcom', 'DDr', '0MKKey', 'DDDDD',
          'wlanuserip', 'wlanacname', 'nasip', 'ac_id', 'portal', 'ruijie')
Get-ChildItem -Path $Out -Include *.html, *.body -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    $t = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
    if ($t) {
        foreach ($k in $keys) {
            $c = ([regex]::Matches($t, [regex]::Escape($k), 'IgnoreCase')).Count
            if ($c -gt 0) { $fp[$k] = [int]$fp[$k] + $c }
        }
    }
}
$fp.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { Say ("{0,4}  {1}" -f $_.Value, $_.Name) }

Hr '完成'
Say "结果目录: $Out"
Say '把 summary.txt 与 candidates.txt 全文发我。'
