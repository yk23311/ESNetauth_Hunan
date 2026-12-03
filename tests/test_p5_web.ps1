param(
    [Parameter(Mandatory = $true)][string]$WebExe,
    [Parameter(Mandatory = $true)][string]$Portal,
    [Parameter(Mandatory = $true)][string]$Case
)

$ErrorActionPreference = 'Stop'

function Open-Listener($Address, $Port = 0) {
    $listener = [Net.Sockets.TcpListener]::new($Address, $Port)
    $listener.ExclusiveAddressUse = $true
    $listener.Start()
    return $listener
}

function Read-Output($Path) {
    $file = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    $reader = [IO.StreamReader]::new($file)
    try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
}

function Read-Response($Address, $Path, $Type, $Source) {
    $request = [Net.HttpWebRequest]::Create("http://${Address}:$port$Path")
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 2000
    $request.ReadWriteTimeout = 2000
    $request.KeepAlive = $false
    try {
        $response = $request.GetResponse()
    } catch [Net.WebException] {
        if ($_.Exception.Response) {
            $status = [int]$_.Exception.Response.StatusCode
            $_.Exception.Response.Dispose()
            throw "GET $Path returned HTTP $status"
        }
        throw
    }
    try {
        if ($response.StatusCode -ne 200 -or $response.ContentType -cne $Type) {
            throw "GET $Path returned HTTP $([int]$response.StatusCode), Content-Type $($response.ContentType)"
        }
        $stream = $response.GetResponseStream()
        try {
            $body = Get-FileHash -InputStream $stream
            if ($body.Hash -ne (Get-FileHash -LiteralPath $Source).Hash) {
                throw "GET $Path body differs from $Source"
            }
        } finally {
            $stream.Dispose()
        }
    } finally {
        $response.Dispose()
    }
}

$v4 = [Net.IPAddress]::Loopback
$v6 = [Net.IPAddress]::IPv6Loopback
if ($Case -in 'dual_stack', 'ipv6_occupied') {
    try {
        $probe = Open-Listener $v6
        $probe.Stop()
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [Net.Sockets.SocketException] -or $cause.NativeErrorCode -notin 10043, 10047, 10049, 10050) { throw }
        Write-Output "IPv6 loopback unavailable: WSA $($cause.NativeErrorCode) $($cause.Message)"
        exit 77
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('esnetauth-p5-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$stdout = Join-Path $work 'stdout.txt'
$stderr = Join-Path $work 'stderr.txt'
$reservation = $null
$ipv6Reservation = $null
$child = $null
$escapeJunction = $null

try {
    $argsForWeb = @('--probe-url', 'http://127.0.0.1:1/')
    $index = Join-Path $Portal 'index.html'
    if ($Case -eq 'disk') {
        $override = Join-Path $work '前端 覆盖'
        [void][IO.Directory]::CreateDirectory($override)
        $index = Join-Path $override 'index.html'
        [IO.File]::WriteAllText($index, '<!doctype html><title>P5 disk override</title>')
        $assets = Join-Path $override 'assets'
        $outside = Join-Path $work 'outside'
        [void][IO.Directory]::CreateDirectory($assets)
        [void][IO.Directory]::CreateDirectory($outside)
        [IO.File]::WriteAllText((Join-Path $outside 'secret.txt'), 'not a portal asset')
        $escapeJunction = Join-Path $assets 'escape'
        New-Item -ItemType Junction -Path $escapeJunction -Target $outside | Out-Null
        $argsForWeb += '--portal', '"前端 覆盖"'
    } elseif ($Case -eq 'missing') {
        $argsForWeb += '--portal', 'missing'
    }

    $bindConflict = 'bind[^\r\n]+WSA 100(13|48)\b'
    for ($attempt = 1; $attempt -le 3; ++$attempt) {
        $reservation = Open-Listener $v4
        $port = $reservation.LocalEndpoint.Port
        if ($Case -eq 'ipv6_occupied') {
            try {
                $ipv6Reservation = Open-Listener $v6 $port
            } catch {
                $cause = $_.Exception.GetBaseException()
                if ($attempt -eq 3 -or $cause -isnot [Net.Sockets.SocketException] -or
                    $cause.NativeErrorCode -notin 10013, 10048) { throw }
                $reservation.Stop()
                continue
            }
        }

        [IO.File]::WriteAllText((Join-Path $work 'config.json'), ('{{"web_port":{0},"enabled":false}}' -f $port))
        if ($Case -ne 'bind_failure') { $reservation.Stop() }
        $child = Start-Process -FilePath $WebExe -WorkingDirectory $work -ArgumentList $argsForWeb `
            -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        if ($Case -eq 'bind_failure') { break }

        $address = "http://127.0.0.1:$port/"
        $ready = [Diagnostics.Stopwatch]::StartNew()
        do {
            $output = Read-Output $stdout
            if ($output.Contains($address) -or $child.HasExited) { break }
            Start-Sleep -Milliseconds 30
        } while ($ready.ElapsedMilliseconds -lt 5000)

        if ($child.HasExited) {
            $child.WaitForExit()
            $output = Read-Output $stdout
            if ($output -notmatch $bindConflict -or $attempt -eq 3) {
                throw "Web server exited before listening: $output $([IO.File]::ReadAllText($stderr))"
            }
        } elseif (!$output.Contains($address)) {
            throw "Web server did not announce $address"
        } elseif ($Case -ne 'dual_stack' -or $output -notmatch "警告[^\r\n]+\[::1\][^\r\n]+$bindConflict") {
            break
        } elseif ($attempt -eq 3) {
            throw "Could not reserve a dual-stack port: $output"
        }

        Write-Output "Port $port was occupied during startup. Reserving another port."
        if (!$child.HasExited) { $child.Kill() }
        $child.WaitForExit()
        $child.Dispose()
        $child = $null
        if ($ipv6Reservation) { $ipv6Reservation.Stop(); $ipv6Reservation = $null }
    }
    if ($Case -eq 'bind_failure') {
        if (!$child.WaitForExit(5000) -or $child.ExitCode -eq 0) { throw 'Expected a nonzero exit on an occupied IPv4 port' }
        $output = [IO.File]::ReadAllText($stdout)
        if ($output -notmatch 'WSA 100(13|48)[^\r\n]+：\S' -or $output -notmatch 'config\.json[^\r\n]+web_port') {
            throw "Missing Winsock details or port change instructions: $output"
        }
    } else {
        if ($Case -eq 'selfcheck' -and $output -notmatch '自检通过：GET / 返回 200（\d+ ms）') { throw $output }
        if ($Case -eq 'dual_stack') { Read-Response '[::1]' '/' 'text/html; charset=utf-8' $index }
        if ($Case -eq 'ipv6_occupied' -and $output -notmatch '警告：[^\r\n]+\[::1\][^\r\n]+WSA 100(13|48)') { throw $output }
        Read-Response '127.0.0.1' '/' 'text/html; charset=utf-8' $index
        if ($Case -eq 'disk') {
            $request = [Net.HttpWebRequest]::Create("http://127.0.0.1:$port/assets/escape/secret.txt")
            $request.Proxy = $null
            $request.Timeout = 2000
            try {
                $response = $request.GetResponse()
                $response.Dispose()
                throw 'Portal served a file outside its resolved root'
            } catch [Net.WebException] {
                if (!$_.Exception.Response) { throw }
                $status = [int]$_.Exception.Response.StatusCode
                $_.Exception.Response.Dispose()
                if ($status -ne 404) { throw "Portal escape returned HTTP $status" }
            }
        }
        if ($Case -in 'embedded', 'disk', 'missing') {
            Read-Response '127.0.0.1' '/assets/js/app.js' 'application/javascript; charset=utf-8' (Join-Path $Portal 'assets/js/app.js')
        }
        if ($Case -eq 'embedded') {
            Read-Response '127.0.0.1' '/assets/css/app.css' 'text/css; charset=utf-8' (Join-Path $Portal 'assets/css/app.css')
            foreach ($svg in Get-ChildItem -LiteralPath (Join-Path $Portal 'assets/svg') -Filter '*.svg' -File) {
                Read-Response '127.0.0.1' "/assets/svg/$($svg.Name)" 'image/svg+xml' $svg.FullName
            }
        }
        $output = Read-Output $stdout
        switch ($Case) {
            'embedded' { if ($output -notmatch '前端资源：内嵌') { throw $output } }
            'disk' { if (!$output.Contains("磁盘目录：$override")) { throw $output } }
            'missing' { if ($output -notmatch '警告：[^\r\n]+missing' -or $output -notmatch '前端资源：内嵌') { throw $output } }
            'dual_stack' { if (!$output.Contains("http://localhost:$port/")) { throw $output } }
        }
    }
    Write-Output "P5 $Case passed on port $port"
} finally {
    if ($child) {
        if (!$child.HasExited) { $child.Kill() }
        $child.WaitForExit()
        $child.Dispose()
    }
    if ($reservation) { $reservation.Stop() }
    if ($ipv6Reservation) { $ipv6Reservation.Stop() }
    if ($escapeJunction -and [IO.Directory]::Exists($escapeJunction)) {
        [IO.Directory]::Delete($escapeJunction)
    }
    $resolved = (Get-Item -LiteralPath $work).FullName
    if ($resolved -eq $work) { Remove-Item -LiteralPath $resolved -Recurse -Force }
}
