# netdiag.ps1 - samples the campus network path while you toggle a TUN proxy.
# Usage: double-click netdiag.cmd, wait for the countdown, then enable TUN.
param(
    [int]$Seconds = 150,
    [int]$IntervalSec = 3,
    [string]$LogPath = ""
)
$ErrorActionPreference = 'Continue'
if ([string]::IsNullOrWhiteSpace($LogPath)) {
    $LogPath = Join-Path $PSScriptRoot ("netdiag-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".log")
}

function Write-Log([string]$text) {
    $line = (Get-Date -Format 'HH:mm:ss') + "  " + $text
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    Write-Host $line
}

function Get-CampusAdapter {
    $configs = Get-NetIPConfiguration | Where-Object { $_.IPv4Address -and $_.IPv4DefaultGateway }
    foreach ($c in $configs) {
        $a = Get-NetAdapter -InterfaceIndex $c.InterfaceIndex -ErrorAction SilentlyContinue
        if (-not $a) { continue }
        $label = "" + $a.Name + " " + $a.InterfaceDescription
        if ($label -match '(?i)wintun|\btap\b|\btun\b|wireguard|vpn|clash|mihomo|virtual|hyper-v|vmware|loopback') { continue }
        return [pscustomobject]@{
            Name = $a.Name
            Desc = $a.InterfaceDescription
            Index = [int]$a.ifIndex
            IPv4 = [string]$c.IPv4Address[0].IPAddress
            Gateway = [string]$c.IPv4DefaultGateway[0].NextHop
        }
    }
    return $null
}

function Test-TcpBound {
    param([string]$Source, [string]$Target, [int]$Port, [int]$TimeoutMs = 3000)
    $socket = $null
    try {
        $socket = New-Object System.Net.Sockets.Socket(
            [System.Net.Sockets.AddressFamily]::InterNetwork,
            [System.Net.Sockets.SocketType]::Stream,
            [System.Net.Sockets.ProtocolType]::Tcp)
        if ($Source) {
            $socket.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($Source), 0)))
        }
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $ar = $socket.BeginConnect($Target, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return "timeout" }
        $socket.EndConnect($ar)
        return ("ok " + $watch.ElapsedMilliseconds + "ms")
    }
    catch {
        $inner = $_.Exception
        if ($_.Exception.InnerException) { $inner = $_.Exception.InnerException }
        return ("fail: " + $inner.Message)
    }
    finally {
        if ($socket) { $socket.Close() }
    }
}

function Test-HttpBound {
    param([string]$Source, [string]$Target, [int]$Port, [int]$TimeoutMs = 3000)
    $socket = $null
    try {
        $socket = New-Object System.Net.Sockets.Socket(
            [System.Net.Sockets.AddressFamily]::InterNetwork,
            [System.Net.Sockets.SocketType]::Stream,
            [System.Net.Sockets.ProtocolType]::Tcp)
        if ($Source) {
            $socket.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($Source), 0)))
        }
        $ar = $socket.BeginConnect($Target, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return "timeout" }
        $socket.EndConnect($ar)
        $socket.ReceiveTimeout = $TimeoutMs
        $crlf = [string][char]13 + [char]10
        $request = "GET / HTTP/1.0" + $crlf + "Host: " + $Target + $crlf + "Connection: close" + $crlf + $crlf
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($request)
        [void]$socket.Send($bytes)
        $buffer = New-Object byte[] 256
        $read = $socket.Receive($buffer)
        if ($read -le 0) { return "no-response" }
        $text = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        $nl = [string][char]13 + [char]10
        $first = ([regex]::Split($text, $nl + '|' + [char]10))[0]
        return ("http: " + $first)
    }
    catch {
        $inner = $_.Exception
        if ($_.Exception.InnerException) { $inner = $_.Exception.InnerException }
        return ("fail: " + $inner.Message)
    }
    finally {
        if ($socket) { $socket.Close() }
    }
}

function Get-DefaultRoutes {
    $parts = @()
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {
        $parts += ("" + $_.InterfaceAlias + "->" + $_.NextHop + " m=" + $_.RouteMetric + "/" + $_.InterfaceMetric)
    }
    if ($parts.Count -eq 0) { return "none" }
    return ($parts -join "; ")
}

function Get-UpAdapters {
    $parts = @()
    Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
        $parts += ("" + $_.Name + "[idx" + $_.ifIndex + "]")
    }
    return ($parts -join ", ")
}

Write-Log "=== netdiag start ==="
Write-Log ("log file: " + $LogPath)
Write-Log ("host: " + $env:COMPUTERNAME + "  time: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))

$campus = Get-CampusAdapter
if ($campus) {
    Write-Log ("campus adapter: " + $campus.Name + " (" + $campus.Desc + ") idx=" + $campus.Index + " ip=" + $campus.IPv4 + " gw=" + $campus.Gateway)
}
else {
    Write-Log "campus adapter: NOT FOUND (no physical adapter with IPv4 + default gateway)"
}

Write-Host ""
Write-Host "Now enable the TUN proxy in 10 seconds. Keep it on until this window finishes." -ForegroundColor Yellow
for ($i = 10; $i -gt 0; $i--) {
    Write-Host ("  starting in " + $i + "...") -ForegroundColor Yellow
    Start-Sleep -Seconds 1
}
Write-Host "  sampling started. Turn TUN on now if you have not." -ForegroundColor Yellow

$deadline = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $deadline) {
    $source = $null
    $current = Get-CampusAdapter
    if ($current) { $source = $current.IPv4 }

    Write-Log ("--- adapters: " + (Get-UpAdapters))
    Write-Log ("    routes: " + (Get-DefaultRoutes))
    if ($current) {
        Write-Log ("    campus ip=" + $current.IPv4 + " gw=" + $current.Gateway + " idx=" + $current.Index)
    }
    else {
        Write-Log "    campus ip=NOT FOUND"
    }

    $gatewayPing = "n/a"
    if ($current) {
        $gatewayPing = if (Test-Connection -ComputerName $current.Gateway -Count 1 -Quiet -ErrorAction SilentlyContinue) { "ok" } else { "no-icmp-echo" }
    }
    Write-Log ("    ping gateway: " + $gatewayPing)

    if ($source) {
        Write-Log ("    portal 175.12.104.1:10001 -> " + (Test-TcpBound -Source $source -Target '175.12.104.1' -Port 10001))
        Write-Log ("    dns    223.5.5.5:53       -> " + (Test-TcpBound -Source $source -Target '223.5.5.5' -Port 53))
        Write-Log ("    http   1.1.1.1:80 bound   -> " + (Test-HttpBound -Source $source -Target '1.1.1.1' -Port 80))
        Write-Log ("    http   1.1.1.1:80 plain   -> " + (Test-HttpBound -Source $null -Target '1.1.1.1' -Port 80))
    }
    else {
        Write-Log "    bound tests skipped (no campus adapter)"
    }
    Write-Log ""
    Start-Sleep -Seconds $IntervalSec
}

Write-Log "=== netdiag done ==="
Write-Host ""
Write-Host ("Done. Result file: " + $LogPath) -ForegroundColor Green
Write-Host "You can turn the TUN proxy off now. Send this file path back in the chat."
