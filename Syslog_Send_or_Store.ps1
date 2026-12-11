<#
.SYNOPSIS
    Continuous Windows Server collector for Mimecast Incydr Alert Sessions and File Events.
    Polls every 2 minutes, streams RFC 5424 Syslog over TCP to a remote host, and falls back
    to 1-minute rotating local NDJSON spool files with automatic replay when the host returns.

.NOTES
    Event Log Source : Application / IncydrLogCollector
      - 1000 (Information) : Startup, spool replay completed, or poll cycle succeeded
      - 2000 (Warning)     : Syslog TCP fallback/pause, mutex skip, backlog clamp, or 429/5xx retry
      - 3000 (Error)       : Fatal startup error or poll cycle exception (loop retries next tick)
#>

[CmdletBinding()]
param(
    # Direct Incydr API Configuration
    [string]$BaseUrl      = "https://api.us2.code42.com",
    [string]$ClientId     = "key-REPLACE_WITH_API_KEY",
    [string]$ClientSecret = "REPLACE_WITH_API_SECRET",

    # Remote Syslog TCP Destination
    [string]$SyslogHost      = "10.0.0.10",   # Target remote Syslog IP or hostname
    [int]$SyslogPort         = 514,           # Target TCP port (e.g. 514, 1514, 54527)
    [int]$SyslogTimeoutMs    = 5000,          # TCP connect & send timeout in milliseconds
    [ValidateRange(0, 23)]
    [int]$SyslogFacility     = 16,            # 16 = local0
    [ValidateRange(0, 7)]
    [int]$SyslogSeverity     = 6,             # 6 = informational (PRI = 134)
    [switch]$UseOctetCounting,                # Optional: RFC 6587 octet counting instead of newline framing
    [switch]$DisableAutoReplay,               # Optional: keep fallback files on disk without auto-replaying

    # Continuous Loop & Fallback File Rotation Settings
    [ValidateRange(15, 3600)]
    [int]$PollIntervalSeconds = 120,          # Poll every 2 minutes
    [ValidateRange(1, 60)]
    [int]$FileRotationMinutes = 1,            # Rotate fallback NDJSON files every 1 minute
    [int]$RetentionHours      = 24,           # Max age of unsent fallback files before pruning
    [switch]$RunOnce,                         # Execute a single cycle and exit (for testing)

    # Collector Window & Reliability Options
    [string]$OutputRoot               = "C:\ProgramData\IncydrExport",
    [int]$InitialLookbackMinutes      = 2,
    [int]$LagBufferSeconds            = 60,
    [int]$MaxWindowMinutes            = 60,
    [int]$SessionLookbackMinutes      = 30,
    [int]$SessionCacheRetentionHours  = 24,
    [int]$HttpTimeoutSeconds          = 60,
    [string]$EventLogSource           = "IncydrLogCollector",
    [string]$MutexName                = "Global\IncydrLogCollectorLock",
    [switch]$AlertsOnly,                      # Base API plan: /v1/sessions and /v1/sessions/{id}/events only
    [switch]$RiskEventsOnly                   # Filters /v2/file-events to risk.score greater than 0
)

Set-StrictMode -Off
$ErrorActionPreference = "Stop"

# Enable TLS 1.2 alongside newer OS-default protocols (PS 5.1 & Windows Server safe)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$IncydrBaseUrl      = $BaseUrl.Trim().TrimEnd("/")
$IncydrClientId     = $ClientId.Trim()
$IncydrClientSecret = $ClientSecret.Trim()
$SyslogHost         = $SyslogHost.Trim()

$FallbackDir      = Join-Path $OutputRoot "fallback"
$StateDir         = Join-Path $OutputRoot "state"
$CheckpointPath   = Join-Path $StateDir "incydr_checkpoint.json"
$SessionCachePath = Join-Path $StateDir "seen_sessions.json"

$Utf8NoBom                = [System.Text.UTF8Encoding]::new($false)
$script:CycleStopwatch    = [System.Diagnostics.Stopwatch]::StartNew()
$script:SyslogDownInCycle = $false

#region Logging, Safe Property & Atomic File Helpers
function Write-ProgressVerbose {
    param([string]$Message)
    $ts      = [DateTime]::UtcNow.ToString("HH:mm:ss.fff")
    $elapsed = [Math]::Round($script:CycleStopwatch.Elapsed.TotalSeconds, 1)
    Write-Verbose ("[{0}Z | +{1,5:N1}s] {2}" -f $ts, $elapsed, $Message)
}

function Write-CollectorEvent {
    param(
        [int]$EventId,
        [ValidateSet("Information", "Warning", "Error")]
        [string]$Level,
        [string]$Message
    )

    $entryType = [System.Diagnostics.EventLogEntryType]::$Level
    try {
        # Write directly without SourceExists() so non-admin service accounts avoid Security log ACL errors
        [System.Diagnostics.EventLog]::WriteEntry($EventLogSource, $Message, $entryType, $EventId)
    }
    catch {
        Write-Warning "EventLog write failed [$Level/$EventId] (ensure source '$EventLogSource' is registered): $($_.Exception.Message)"
    }
}

function Get-SafeProp {
    param(
        [object]$Object,
        [string]$Name
    )
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function Get-HttpErrorDetails {
    param([System.Management.Automation.ErrorRecord]$ErrorRecord)

    $statusCode = $null
    $bodyText   = $null
    $ex         = $ErrorRecord.Exception

    $resp = Get-SafeProp -Object $ex -Name "Response"
    if ($null -ne $resp) {
        $sc = Get-SafeProp -Object $resp -Name "StatusCode"
        if ($null -ne $sc) { $statusCode = [int]$sc }

        if ($null -ne $resp.PSObject.Methods["GetResponseStream"]) {
            try {
                $stream = $resp.GetResponseStream()
                if ($null -ne $stream) {
                    $reader   = [System.IO.StreamReader]::new($stream)
                    $bodyText = $reader.ReadToEnd()
                    $reader.Dispose()
                }
            }
            catch { }
        }
    }

    $errDetails = Get-SafeProp -Object $ErrorRecord -Name "ErrorDetails"
    if ([string]::IsNullOrWhiteSpace($bodyText) -and $null -ne $errDetails) {
        $bodyText = Get-SafeProp -Object $errDetails -Name "Message"
    }

    return [PSCustomObject]@{
        StatusCode = $statusCode
        Body       = $bodyText
        Message    = $ex.Message
    }
}

function Get-StringSha256 {
    param([string]$InputText)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($InputText)
        $hash  = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash)).Replace("-", "").ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Write-AtomicTextFile {
    param(
        [string]$Path,
        [string]$Content
    )
    $tmpPath = "{0}.{1}.tmp" -f $Path, $PID
    [System.IO.File]::WriteAllText($tmpPath, $Content, $Utf8NoBom)
    Move-Item -Path $tmpPath -Destination $Path -Force
}

function Get-RotationBucketStamp {
    param([int]$IntervalMinutes)
    $utcNow     = [DateTime]::UtcNow
    $bucketMin  = [int]([Math]::Floor($utcNow.Minute / $IntervalMinutes) * $IntervalMinutes)
    $bucketTime = [DateTime]::new($utcNow.Year, $utcNow.Month, $utcNow.Day, $utcNow.Hour, $bucketMin, 0, [DateTimeKind]::Utc)
    return $bucketTime.ToString("yyyy-MM-dd_HH-mm")
}

function Get-StreamPrefixFromFileName {
    param([string]$FileName)
    if ($FileName -like "incydr_alert_file_events_*") { return "incydr_alert_file_events" }
    if ($FileName -like "incydr_alert_sessions_*")    { return "incydr_alert_sessions" }
    if ($FileName -like "incydr_file_events_*")       { return "incydr_file_events" }
    return "incydr_events"
}
#endregion

#region OAuth Token Management & API Client
$script:TokenState = @{
    AccessToken = $null
    ExpiresAt   = [DateTime]::MinValue
}

function Get-IncydrHeaders {
    if (-not $script:TokenState.AccessToken -or ([DateTime]::UtcNow -ge $script:TokenState.ExpiresAt)) {
        Write-ProgressVerbose "Requesting OAuth bearer token from $IncydrBaseUrl/v1/oauth..."
        $pair  = "{0}:{1}" -f $IncydrClientId, $IncydrClientSecret
        $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))

        $tokenResp = Invoke-RestMethod `
            -Uri "$IncydrBaseUrl/v1/oauth?grant_type=client_credentials" `
            -Method Post `
            -Headers @{
                Authorization = "Basic $basic"
                Accept        = "application/json"
            } `
            -Body "" `
            -TimeoutSec $HttpTimeoutSeconds

        $accessToken = Get-SafeProp -Object $tokenResp -Name "access_token"
        if ([string]::IsNullOrWhiteSpace($accessToken)) {
            throw "OAuth endpoint $IncydrBaseUrl/v1/oauth did not return an access_token."
        }

        $expiresIn  = Get-SafeProp -Object $tokenResp -Name "expires_in"
        $ttlSeconds = if ($expiresIn) { [int]$expiresIn } else { 900 }

        $script:TokenState.AccessToken = $accessToken
        $script:TokenState.ExpiresAt   = [DateTime]::UtcNow.AddSeconds([Math]::Max(60, $ttlSeconds - 120))
        Write-ProgressVerbose "OAuth token acquired (TTL: ${ttlSeconds}s; reusing until $($script:TokenState.ExpiresAt.ToString('HH:mm:ss'))Z)."
    }

    return @{
        Authorization = "Bearer $($script:TokenState.AccessToken)"
        Accept        = "application/json"
    }
}

function Invoke-IncydrApi {
    param(
        [string]$Uri,
        [string]$Method = "Get",
        [string]$Body = $null
    )

    $maxRetries = 4
    for ($attempt = 1; $attempt -le $maxRetries; $attempt++) {
        try {
            $params = @{
                Uri         = $Uri
                Method      = $Method
                Headers     = (Get-IncydrHeaders)
                ContentType = "application/json"
                TimeoutSec  = $HttpTimeoutSeconds
            }
            if ($Body) { $params["Body"] = $Body }

            # Stay comfortably under Incydr's 120 requests/minute ceiling
            Start-Sleep -Milliseconds 550
            return Invoke-RestMethod @params
        }
        catch {
            $errInfo    = Get-HttpErrorDetails -ErrorRecord $_
            $statusCode = $errInfo.StatusCode

            if ($statusCode -eq 401 -and $attempt -lt $maxRetries) {
                Write-ProgressVerbose "Received HTTP 401 on $Method $Uri; refreshing bearer token (attempt $attempt of $maxRetries)."
                $script:TokenState.AccessToken = $null
                continue
            }

            $isRetryable = ($statusCode -eq 429) -or ($null -ne $statusCode -and $statusCode -ge 500)
            if ($isRetryable -and $attempt -lt $maxRetries) {
                $backoff = [Math]::Pow(2, $attempt) * 2
                $warnMsg = "Transient HTTP $statusCode from $Method $Uri (attempt $attempt of $maxRetries). Retrying in $backoff seconds."
                Write-Warning $warnMsg
                Write-CollectorEvent -EventId 2000 -Level Warning -Message $warnMsg
                Start-Sleep -Seconds $backoff
                continue
            }

            $detail = if (-not [string]::IsNullOrWhiteSpace($errInfo.Body)) { " | Response: $($errInfo.Body)" } else { "" }
            throw "Incydr API request failed [$Method $Uri] (HTTP $statusCode): $($errInfo.Message)$detail"
        }
    }
}
#endregion

#region Syslog TCP Transport, Local Fallback Spool & Replay
function ConvertTo-SyslogFrameBytes {
    param(
        [string]$JsonLine,
        [string]$StreamPrefix
    )

    $pri       = ($SyslogFacility * 8) + $SyslogSeverity
    $ts        = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $hostName  = if ([string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) { "localhost" } else { $env:COMPUTERNAME }
    $cleanJson = $JsonLine.Replace("`r", " ").Replace("`n", " ")
    $syslogMsg = "<{0}>1 {1} {2} {3} {4} - - {5}" -f $pri, $ts, $hostName, $StreamPrefix, $PID, $cleanJson

    if ($UseOctetCounting) {
        $msgBytes  = $Utf8NoBom.GetBytes($syslogMsg)
        $frameText = "{0} {1}" -f $msgBytes.Length, $syslogMsg
        return $Utf8NoBom.GetBytes($frameText)
    }

    return $Utf8NoBom.GetBytes($syslogMsg + "`n")
}

function Send-JsonLinesToSyslog {
    param(
        [string[]]$JsonLines,
        [string]$StreamPrefix
    )

    $total = $JsonLines.Count
    if ($total -eq 0) {
        return [PSCustomObject]@{ SentCount = 0; FailedIndex = -1; ErrorMessage = $null }
    }

    $tcp        = $null
    $stream     = $null
    $sentCount  = 0
    $failedIdx  = -1
    $errMessage = $null

    try {
        $tcp        = [System.Net.Sockets.TcpClient]::new()
        $async      = $tcp.BeginConnect($SyslogHost, $SyslogPort, $null, $null)
        $waitHandle = $async.AsyncWaitHandle
        try {
            if (-not $waitHandle.WaitOne($SyslogTimeoutMs, $false)) {
                throw "TCP connect timed out after ${SyslogTimeoutMs}ms to ${SyslogHost}:${SyslogPort}"
            }
            $tcp.EndConnect($async)
        }
        finally {
            $waitHandle.Close()
        }

        $tcp.SendTimeout = $SyslogTimeoutMs
        $stream          = $tcp.GetStream()

        for ($i = 0; $i -lt $total; $i++) {
            $wireBytes = ConvertTo-SyslogFrameBytes -JsonLine $JsonLines[$i] -StreamPrefix $StreamPrefix
            $stream.Write($wireBytes, 0, $wireBytes.Length)
            $sentCount++
        }
        $stream.Flush()
    }
    catch {
        $failedIdx  = $sentCount
        $errMessage = $_.Exception.Message
    }
    finally {
        if ($null -ne $stream) { try { $stream.Dispose() } catch { } }
        if ($null -ne $tcp)    { try { $tcp.Close() }      catch { } }
    }

    return [PSCustomObject]@{
        SentCount    = $sentCount
        FailedIndex  = $failedIdx
        ErrorMessage = $errMessage
    }
}

function Write-FallbackNdjsonLines {
    param(
        [string[]]$JsonLines,
        [string]$StreamPrefix
    )

    if (-not $JsonLines -or $JsonLines.Count -eq 0) { return 0 }

    $bucketStamp = Get-RotationBucketStamp -IntervalMinutes $FileRotationMinutes
    $filePath    = Join-Path $FallbackDir ("{0}_{1}.json" -f $StreamPrefix, $bucketStamp)

    $fs = $null
    $sw = $null
    try {
        $fs = [System.IO.File]::Open(
            $filePath,
            [System.IO.FileMode]::Append,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::ReadWrite
        )
        $sw = [System.IO.StreamWriter]::new($fs, $Utf8NoBom)
        $sw.NewLine = "`n"

        foreach ($line in $JsonLines) {
            if (-not [string]::IsNullOrWhiteSpace($line)) {
                $sw.WriteLine($line)
            }
        }
        $sw.Flush()
    }
    finally {
        if ($null -ne $sw) { $sw.Dispose() }
        elseif ($null -ne $fs) { $fs.Dispose() }
    }

    Write-ProgressVerbose "Spooled $($JsonLines.Count) record(s) to fallback file $filePath"
    return $JsonLines.Count
}

function Send-RecordsWithFallback {
    param(
        [object[]]$Records,
        [string]$StreamPrefix
    )

    $list = @($Records | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) {
        return [PSCustomObject]@{ Sent = 0; Spooled = 0 }
    }

    $jsonLines = [string[]]::new($list.Count)
    for ($i = 0; $i -lt $list.Count; $i++) {
        $jsonLines[$i] = $list[$i] | ConvertTo-Json -Depth 20 -Compress
    }

    # Skip repeated TCP timeouts within the same cycle once the remote host is confirmed unreachable
    if ($script:SyslogDownInCycle) {
        $spooledCount = Write-FallbackNdjsonLines -JsonLines $jsonLines -StreamPrefix $StreamPrefix
        return [PSCustomObject]@{ Sent = 0; Spooled = $spooledCount }
    }

    $res = Send-JsonLinesToSyslog -JsonLines $jsonLines -StreamPrefix $StreamPrefix
    if ($res.FailedIndex -eq -1) {
        Write-ProgressVerbose "Sent $($res.SentCount) $StreamPrefix record(s) via TCP syslog to ${SyslogHost}:${SyslogPort}."
        return [PSCustomObject]@{ Sent = $res.SentCount; Spooled = 0 }
    }

    $script:SyslogDownInCycle = $true
    $remaining    = @($jsonLines[$res.FailedIndex..($jsonLines.Count - 1)])
    $spooledCount = Write-FallbackNdjsonLines -JsonLines $remaining -StreamPrefix $StreamPrefix

    $warnMsg = "Remote syslog ${SyslogHost}:${SyslogPort} unavailable ($($res.ErrorMessage)). Sent $($res.SentCount), spooled $spooledCount $StreamPrefix record(s) locally to $FallbackDir."
    Write-Warning $warnMsg
    Write-CollectorEvent -EventId 2000 -Level Warning -Message $warnMsg

    return [PSCustomObject]@{ Sent = $res.SentCount; Spooled = $spooledCount }
}

function Invoke-SpoolReplay {
    if ($DisableAutoReplay) { return 0 }

    $files = @(Get-ChildItem -Path $FallbackDir -Filter "incydr_*.json" -File -ErrorAction SilentlyContinue |
        Sort-Object CreationTimeUtc, Name)

    if ($files.Count -eq 0) { return 0 }

    Write-ProgressVerbose "Found $($files.Count) fallback file(s) in $FallbackDir; attempting TCP syslog replay to ${SyslogHost}:${SyslogPort}..."
    $totalReplayed = 0

    foreach ($file in $files) {
        $rawLines = [System.IO.File]::ReadAllLines($file.FullName, $Utf8NoBom)
        $lines    = @($rawLines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

        if ($lines.Count -eq 0) {
            Remove-Item -Path $file.FullName -Force -ErrorAction SilentlyContinue
            continue
        }

        $streamPrefix = Get-StreamPrefixFromFileName -FileName $file.Name
        $res          = Send-JsonLinesToSyslog -JsonLines $lines -StreamPrefix $streamPrefix

        if ($res.FailedIndex -eq -1) {
            $totalReplayed += $res.SentCount
            Remove-Item -Path $file.FullName -Force -ErrorAction SilentlyContinue
            Write-ProgressVerbose "Replayed and removed $($file.Name) ($($res.SentCount) record(s))."
        }
        else {
            $script:SyslogDownInCycle = $true

            if ($res.SentCount -gt 0) {
                $totalReplayed += $res.SentCount
                $remaining = @($lines[$res.FailedIndex..($lines.Count - 1)])
                Write-AtomicTextFile -Path $file.FullName -Content (($remaining -join "`n") + "`n")
            }

            $warnMsg = "Syslog TCP replay paused (${SyslogHost}:${SyslogPort} unreachable: $($res.ErrorMessage)). Replayed $totalReplayed record(s); remaining files kept in $FallbackDir."
            Write-Warning $warnMsg
            Write-CollectorEvent -EventId 2000 -Level Warning -Message $warnMsg
            break
        }
    }

    if ($totalReplayed -gt 0 -and -not $script:SyslogDownInCycle) {
        $infoMsg = "Replayed $totalReplayed buffered record(s) from $FallbackDir to ${SyslogHost}:${SyslogPort}."
        Write-CollectorEvent -EventId 1000 -Level Information -Message $infoMsg
    }

    return $totalReplayed
}

function Remove-ExpiredFallbackLogs {
    param([int]$HoursToKeep)

    if ($HoursToKeep -le 0) { return }
    $cutoff      = [DateTime]::UtcNow.AddHours(-$HoursToKeep)
    $activeStamp = Get-RotationBucketStamp -IntervalMinutes $FileRotationMinutes

    $expired = @(Get-ChildItem -Path $FallbackDir -Filter "incydr_*.json" -File -ErrorAction SilentlyContinue |
        Where-Object {
            $_.LastWriteTimeUtc -lt $cutoff -and
            $_.Name -notlike "*_$activeStamp.json"
        })

    if ($expired.Count -gt 0) {
        foreach ($file in $expired) {
            Remove-Item -Path $file.FullName -Force -ErrorAction SilentlyContinue
        }
        $warnMsg = "Pruned $($expired.Count) expired fallback file(s) older than ${HoursToKeep}h from $FallbackDir."
        Write-Warning $warnMsg
        Write-CollectorEvent -EventId 2000 -Level Warning -Message $warnMsg
    }
}
#endregion

#region Session Cache Management
function Import-SeenSessions {
    param(
        [string]$Path,
        [int]$RetentionHours
    )

    $cache  = @{}
    $cutoff = [DateTime]::UtcNow.AddHours(-$RetentionHours)

    if (-not (Test-Path -Path $Path -PathType Leaf)) { return $cache }

    $raw = Get-Content -Path $Path -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) { return $cache }

    $parsed = $raw | ConvertFrom-Json
    if ($null -eq $parsed) { return $cache }

    foreach ($prop in $parsed.PSObject.Properties) {
        $entry   = $prop.Value
        $hash    = Get-SafeProp -Object $entry -Name "hash"
        $seenStr = Get-SafeProp -Object $entry -Name "seen_utc"
        if ([string]::IsNullOrWhiteSpace($hash) -or [string]::IsNullOrWhiteSpace($seenStr)) { continue }

        $seenUtc = [DateTimeOffset]::Parse($seenStr).UtcDateTime
        if ($seenUtc -ge $cutoff) {
            $cache[$prop.Name] = @{
                hash     = $hash
                seen_utc = $seenUtc.ToString("o")
            }
        }
    }

    return $cache
}

function Clear-ExpiredSeenSessions {
    param(
        [hashtable]$Cache,
        [int]$RetentionHours
    )

    $cutoff  = [DateTime]::UtcNow.AddHours(-$RetentionHours)
    $expired = @()

    foreach ($key in $Cache.Keys) {
        $seenStr = $Cache[$key]["seen_utc"]
        if ([string]::IsNullOrWhiteSpace($seenStr) -or ([DateTimeOffset]::Parse($seenStr).UtcDateTime -lt $cutoff)) {
            $expired += $key
        }
    }

    foreach ($key in $expired) {
        $Cache.Remove($key)
    }
}

function Save-SeenSessions {
    param(
        [hashtable]$Cache,
        [string]$Path
    )
    $json = if ($Cache.Count -eq 0) { "{}" } else { $Cache | ConvertTo-Json -Depth 5 -Compress }
    Write-AtomicTextFile -Path $Path -Content $json
}
#endregion

#region Incydr Pull Functions
function Export-AlertSessions {
    param(
        [DateTime]$StartUtc,
        [DateTime]$EndUtc,
        [int]$LookbackMinutes,
        [hashtable]$SeenSessions,
        [bool]$PullLinkedEvents
    )

    $queryStartUtc = $StartUtc.AddMinutes(-$LookbackMinutes)
    $startMs       = [DateTimeOffset]::new($queryStartUtc).ToUnixTimeMilliseconds()
    $endMs         = [DateTimeOffset]::new($EndUtc.AddMilliseconds(1)).ToUnixTimeMilliseconds()
    $pageNum       = 0
    $pageSize      = 50

    $sessionsSent        = 0
    $sessionsSpooled     = 0
    $sessionsSkipped     = 0
    $linkedEventsSent    = 0
    $linkedEventsSpooled = 0
    $nowIso              = [DateTime]::UtcNow.ToString("o")

    Write-ProgressVerbose "Polling /v1/sessions: $($queryStartUtc.ToString('o')) to $($EndUtc.ToString('o')) (${LookbackMinutes}m lookback)."

    do {
        $uri      = "$IncydrBaseUrl/v1/sessions?on_or_after=$startMs&before=$endMs&has_alerts=true&page_number=$pageNum&page_size=$pageSize"
        $resp     = Invoke-IncydrApi -Uri $uri -Method Get
        $rawItems = Get-SafeProp -Object $resp -Name "items"
        $items    = if ($null -ne $rawItems) { @($rawItems) } else { @() }

        $newOrUpdated = [System.Collections.ArrayList]::new()
        $pageSkipped  = 0

        foreach ($session in $items) {
            $sid = Get-SafeProp -Object $session -Name "sessionId"
            if ([string]::IsNullOrWhiteSpace($sid)) { continue }

            $fingerprint = Get-StringSha256 -InputText ($session | ConvertTo-Json -Depth 15 -Compress)
            if ($SeenSessions.ContainsKey($sid) -and $SeenSessions[$sid]["hash"] -eq $fingerprint) {
                $sessionsSkipped++
                $pageSkipped++
                continue
            }

            [void]$newOrUpdated.Add($session)
            $SeenSessions[$sid] = @{
                hash     = $fingerprint
                seen_utc = $nowIso
            }
        }

        if ($newOrUpdated.Count -gt 0) {
            $batch    = $newOrUpdated.ToArray()
            $sendStat = Send-RecordsWithFallback -Records $batch -StreamPrefix "incydr_alert_sessions"
            $sessionsSent    += $sendStat.Sent
            $sessionsSpooled += $sendStat.Spooled

            if ($PullLinkedEvents) {
                foreach ($session in $batch) {
                    $sid     = Get-SafeProp -Object $session -Name "sessionId"
                    $evResp  = Invoke-IncydrApi -Uri "$IncydrBaseUrl/v1/sessions/$sid/events" -Method Get
                    $qResult = Get-SafeProp -Object $evResp -Name "queryResult"
                    $rawEvs  = Get-SafeProp -Object $qResult -Name "fileEvents"
                    $evList  = if ($null -ne $rawEvs) { @($rawEvs) } else { @() }

                    if ($evList.Count -gt 0) {
                        $evStat = Send-RecordsWithFallback -Records $evList -StreamPrefix "incydr_alert_file_events"
                        $linkedEventsSent    += $evStat.Sent
                        $linkedEventsSpooled += $evStat.Spooled
                    }
                }
            }
        }

        Write-ProgressVerbose "/v1/sessions page $pageNum -> fetched $($items.Count), new/updated $($newOrUpdated.Count), skipped $pageSkipped."
        $pageNum++
    } while ($items.Count -eq $pageSize)

    return [PSCustomObject]@{
        SessionsSent        = $sessionsSent
        SessionsSpooled     = $sessionsSpooled
        SessionsSkipped     = $sessionsSkipped
        LinkedEventsSent    = $linkedEventsSent
        LinkedEventsSpooled = $linkedEventsSpooled
    }
}

function Export-FileEvents {
    param(
        [DateTime]$StartUtc,
        [DateTime]$EndUtc,
        [bool]$OnlyRisky
    )

    $startIso = $StartUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $endIso   = $EndUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")

    $groups = [System.Collections.ArrayList]::new()
    [void]$groups.Add([ordered]@{
        filterClause = "AND"
        filters      = @(
            [ordered]@{ term = "event.inserted"; operator = "ON_OR_AFTER";  value = $startIso },
            [ordered]@{ term = "event.inserted"; operator = "ON_OR_BEFORE"; value = $endIso }
        )
    })

    if ($OnlyRisky) {
        [void]$groups.Add([ordered]@{
            filterClause = "AND"
            filters      = @(
                [ordered]@{ term = "risk.score"; operator = "GREATER_THAN"; value = 0 }
            )
        })
    }

    $pgToken      = ""
    $pageCount    = 0
    $totalSent    = 0
    $totalSpooled = 0

    Write-ProgressVerbose "Polling /v2/file-events: $startIso to $endIso (OnlyRisky: $OnlyRisky)."

    do {
        $pageCount++
        $queryObj = [ordered]@{
            groupClause = "AND"
            groups      = $groups.ToArray()
            pgNum       = 1
            pgSize      = 500
            pgToken     = $pgToken
            srtKey      = "event.id"
            srtDir      = "asc"
        }

        $jsonBody  = $queryObj | ConvertTo-Json -Depth 10 -Compress
        $resp      = Invoke-IncydrApi -Uri "$IncydrBaseUrl/v2/file-events" -Method Post -Body $jsonBody
        $rawEvents = Get-SafeProp -Object $resp -Name "fileEvents"
        $events    = if ($null -ne $rawEvents) { @($rawEvents) } else { @() }

        if ($events.Count -gt 0) {
            $sendStat      = Send-RecordsWithFallback -Records $events -StreamPrefix "incydr_file_events"
            $totalSent    += $sendStat.Sent
            $totalSpooled += $sendStat.Spooled
        }

        $pgToken = Get-SafeProp -Object $resp -Name "nextPgToken"
        $hasMore = -not [string]::IsNullOrWhiteSpace($pgToken)

        Write-ProgressVerbose "/v2/file-events page $pageCount -> fetched $($events.Count), sent: $totalSent, spooled: $totalSpooled, more pages: $hasMore."
    } while ($hasMore)

    return [PSCustomObject]@{
        EventsSent    = $totalSent
        EventsSpooled = $totalSpooled
    }
}

function Invoke-PollCycle {
    param([hashtable]$SeenSessions)

    $script:CycleStopwatch.Restart()
    $script:SyslogDownInCycle = $false

    # Replay any locally spooled fallback files first to preserve chronological order
    $replayedCount = Invoke-SpoolReplay

    $nowBufferedUtc = [DateTime]::UtcNow.AddSeconds(-$LagBufferSeconds)
    $startUtc       = $nowBufferedUtc.AddMinutes(-$InitialLookbackMinutes)

    if (Test-Path -Path $CheckpointPath -PathType Leaf) {
        $rawCkpt = Get-Content -Path $CheckpointPath -Raw
        if (-not [string]::IsNullOrWhiteSpace($rawCkpt)) {
            $ckpt    = $rawCkpt | ConvertFrom-Json
            $lastRun = Get-SafeProp -Object $ckpt -Name "last_run_utc"
            if (-not [string]::IsNullOrWhiteSpace($lastRun)) {
                $startUtc = [DateTimeOffset]::Parse($lastRun).UtcDateTime
            }
        }
    }

    if ($nowBufferedUtc -le $startUtc) {
        $noopMsg = "Cycle skipped: checkpoint already caught up ($($startUtc.ToString('o'))). Replayed: $replayedCount."
        Write-ProgressVerbose $noopMsg
        Write-CollectorEvent -EventId 1000 -Level Information -Message $noopMsg
        return
    }

    $maxEndUtc = $startUtc.AddMinutes($MaxWindowMinutes)
    $isCatchUp = $nowBufferedUtc -gt $maxEndUtc
    $endUtc    = if ($isCatchUp) { $maxEndUtc } else { $nowBufferedUtc }

    if ($isCatchUp) {
        $backlogMin = [Math]::Round(($nowBufferedUtc - $startUtc).TotalMinutes, 1)
        $clampMsg   = "Backlog detected ($backlogMin min behind). Clamping cycle to $MaxWindowMinutes minutes ($($startUtc.ToString('o')) to $($endUtc.ToString('o')))."
        Write-CollectorEvent -EventId 2000 -Level Warning -Message $clampMsg
        Write-Warning $clampMsg
    }

    Clear-ExpiredSeenSessions -Cache $SeenSessions -RetentionHours $SessionCacheRetentionHours

    $sessionStats = Export-AlertSessions `
        -StartUtc $startUtc `
        -EndUtc $endUtc `
        -LookbackMinutes $SessionLookbackMinutes `
        -SeenSessions $SeenSessions `
        -PullLinkedEvents:$AlertsOnly

    $fileStats = [PSCustomObject]@{ EventsSent = 0; EventsSpooled = 0 }
    if (-not $AlertsOnly) {
        $fileStats = Export-FileEvents `
            -StartUtc $startUtc `
            -EndUtc $endUtc `
            -OnlyRisky:$RiskEventsOnly
    }

    $totalSent    = $sessionStats.SessionsSent + $sessionStats.LinkedEventsSent + $fileStats.EventsSent
    $totalSpooled = $sessionStats.SessionsSpooled + $sessionStats.LinkedEventsSpooled + $fileStats.EventsSpooled

    $nextStartUtc = $endUtc.AddMilliseconds(1)
    Save-SeenSessions -Cache $SeenSessions -Path $SessionCachePath

    $ckptObj = [ordered]@{
        last_run_utc    = $nextStartUtc.ToString("o")
        updated_utc     = [DateTime]::UtcNow.ToString("o")
        syslog_sent     = $totalSent
        fallback_spooled = $totalSpooled
        spool_replayed  = $replayedCount
    }
    Write-AtomicTextFile -Path $CheckpointPath -Content ($ckptObj | ConvertTo-Json -Compress)

    Remove-ExpiredFallbackLogs -HoursToKeep $RetentionHours

    $script:CycleStopwatch.Stop()
    $lagSec  = [Math]::Round(([DateTime]::UtcNow - $endUtc).TotalSeconds, 1)
    $summary = @(
        "Incydr poll cycle succeeded."
        "Window: $($startUtc.ToString('o')) to $($endUtc.ToString('o'))"
        "SyslogTarget: ${SyslogHost}:${SyslogPort} (TCP) | Sent: $totalSent | FallbackSpooled: $totalSpooled | SpoolReplayed: $replayedCount"
        "SessionsSent: $($sessionStats.SessionsSent) (Spooled: $($sessionStats.SessionsSpooled), Skipped: $($sessionStats.SessionsSkipped))"
        "FileEventsSent: $($fileStats.EventsSent) (Spooled: $($fileStats.EventsSpooled))"
        "CatchUpMode: $isCatchUp | TrailingLagSeconds: $lagSec | DurationSeconds: $([Math]::Round($script:CycleStopwatch.Elapsed.TotalSeconds, 2))"
    ) -join "`n"

    Write-CollectorEvent -EventId 1000 -Level Information -Message $summary
    Write-Output ("[{0}Z] Sent: {1} | Spooled: {2} | Replayed: {3} | Duration: {4}s | Lag: {5}s" -f `
        [DateTime]::UtcNow.ToString("HH:mm:ss"),
        $totalSent,
        $totalSpooled,
        $replayedCount,
        [Math]::Round($script:CycleStopwatch.Elapsed.TotalSeconds, 2),
        $lagSec)
}
#endregion

#region Daemon Startup & Continuous Loop
$mutex         = $null
$mutexAcquired = $false

try {
    if ([string]::IsNullOrWhiteSpace($IncydrBaseUrl) -or
        [string]::IsNullOrWhiteSpace($IncydrClientId) -or
        [string]::IsNullOrWhiteSpace($IncydrClientSecret) -or
        $IncydrClientId -like "*REPLACE_WITH*" -or
        $IncydrClientSecret -like "*REPLACE_WITH*") {
        throw "Set valid BaseUrl, ClientId, and ClientSecret values at the top of the script before running."
    }

    if ([string]::IsNullOrWhiteSpace($SyslogHost) -or $SyslogPort -lt 1 -or $SyslogPort -gt 65535) {
        throw "Set a valid SyslogHost IP/hostname and TCP SyslogPort (1-65535) before running."
    }

    foreach ($dir in @($FallbackDir, $StateDir)) {
        if (-not (Test-Path -Path $dir)) {
            New-Item -Path $dir -ItemType Directory -Force | Out-Null
        }
    }

    $mutex = [System.Threading.Mutex]::new($false, $MutexName)
    try {
        $mutexAcquired = $mutex.WaitOne(0)
    }
    catch [System.Threading.AbandonedMutexException] {
        $mutexAcquired = $true
        Write-CollectorEvent -EventId 2000 -Level Warning -Message "Acquired abandoned mutex '$MutexName' from a previously terminated instance; starting continuous loop."
    }

    if (-not $mutexAcquired) {
        $skipMsg = "Exiting because another continuous Incydr collector instance already holds mutex '$MutexName'."
        Write-CollectorEvent -EventId 2000 -Level Warning -Message $skipMsg
        Write-Warning $skipMsg
        exit 0
    }

    $seenSessions = Import-SeenSessions -Path $SessionCachePath -RetentionHours $SessionCacheRetentionHours

    $startMsg = "Incydr continuous syslog collector started (PID $PID | Target: ${SyslogHost}:${SyslogPort}/TCP | Poll: ${PollIntervalSeconds}s | FallbackDir: $FallbackDir)."
    Write-CollectorEvent -EventId 1000 -Level Information -Message $startMsg
    Write-Output $startMsg

    do {
        $cycleStart = [DateTime]::UtcNow
        try {
            Invoke-PollCycle -SeenSessions $seenSessions
        }
        catch {
            $script:CycleStopwatch.Stop()
            $errMsg = @(
                "Incydr poll cycle failed after $([Math]::Round($script:CycleStopwatch.Elapsed.TotalSeconds, 2))s (daemon will retry next cycle)."
                "Error: $($_.Exception.Message)"
                "Stack: $($_.ScriptStackTrace)"
            ) -join "`n"

            Write-CollectorEvent -EventId 3000 -Level Error -Message $errMsg
            Write-Warning $errMsg
        }

        if ($RunOnce) { break }

        $elapsedSec = ([DateTime]::UtcNow - $cycleStart).TotalSeconds
        $sleepSec   = [int][Math]::Ceiling($PollIntervalSeconds - $elapsedSec)

        if ($sleepSec -gt 0) {
            Write-ProgressVerbose "Sleeping ${sleepSec}s until next poll cycle..."
            Start-Sleep -Seconds $sleepSec
        }
        else {
            Write-ProgressVerbose "Cycle exceeded ${PollIntervalSeconds}s; starting next cycle immediately."
        }
    } while ($true)
}
catch {
    $fatalMsg = "Incydr collector failed during startup: $($_.Exception.Message)`n$($_.ScriptStackTrace)"
    Write-CollectorEvent -EventId 3000 -Level Error -Message $fatalMsg
    Write-Error $fatalMsg
    exit 1
}
finally {
    if ($mutexAcquired -and $null -ne $mutex) {
        try { $mutex.ReleaseMutex() } catch { }
    }
    if ($null -ne $mutex) {
        $mutex.Dispose()
    }
}
#endregion
