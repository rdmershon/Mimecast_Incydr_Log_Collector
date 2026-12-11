<#
.SYNOPSIS
    Production collector for Mimecast Incydr Alert Sessions and File Events.
    Tuned for 5-minute Windows Server polling with flat NDJSON output for Bindplane,
    direct API endpoint/key/secret configuration, and real-time -Verbose per-page logging.

.NOTES
    Event Log Source : Application / IncydrLogCollector
      - 1000 (Information) : Run completed successfully with counts, lag, and runtime
      - 2000 (Warning)     : Mutex lock skip, catch-up window clamp, or transient 429/5xx retry
      - 3000 (Error)       : Fatal error (OAuth, API failure, invalid config, I/O error)
#>

[CmdletBinding()]
param(
    # Direct API Configuration (edit defaults here or pass via command-line parameters)
    [string]$BaseUrl      = "https://api.us2.code42.com",
    [string]$ClientId     = "key-REPLACE_WITH_API_KEY",
    [string]$ClientSecret = "REPLACE_WITH_API_SECRET",

    # Collector & Scheduling Options
    [string]$OutputRoot = "C:\ProgramData\IncydrExport",
    [int]$InitialLookbackMinutes = 5,
    [int]$LagBufferSeconds = 60,
    [int]$MaxWindowMinutes = 60,
    [int]$SessionLookbackMinutes = 30,
    [int]$SessionCacheRetentionHours = 24,
    [int]$RetentionDays = 3,
    [int]$HttpTimeoutSeconds = 60,
    [string]$EventLogSource = "IncydrLogCollector",
    [string]$MutexName = "Global\IncydrLogCollectorLock",
    [switch]$AlertsOnly,      # Base API plan: pulls /v1/sessions and /v1/sessions/{id}/events only
    [switch]$RiskEventsOnly   # Filters /v2/file-events to events with risk.score greater than 0
)

Set-StrictMode -Off
$ErrorActionPreference = "Stop"

# Enable TLS 1.2 alongside any newer OS-default protocols (PS 5.1 & Server 2016-2022 safe)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$IncydrBaseUrl      = $BaseUrl.Trim().TrimEnd("/")
$IncydrClientId     = $ClientId.Trim()
$IncydrClientSecret = $ClientSecret.Trim()

$LogDir           = Join-Path $OutputRoot "logs"
$StateDir         = Join-Path $OutputRoot "state"
$CheckpointPath   = Join-Path $StateDir "incydr_checkpoint.json"
$SessionCachePath = Join-Path $StateDir "seen_sessions.json"

$Utf8NoBom        = [System.Text.UTF8Encoding]::new($false)
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

#region Logging, Safe Property & Atomic File Helpers
function Write-ProgressVerbose {
    param([string]$Message)
    $ts      = [DateTime]::UtcNow.ToString("HH:mm:ss.fff")
    $elapsed = [Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 1)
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
        # Write directly without calling SourceExists() so non-admin service accounts never hit Security log ACLs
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
                    $reader = [System.IO.StreamReader]::new($stream)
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
        Write-ProgressVerbose "OAuth token acquired (TTL: ${ttlSeconds}s; next refresh at $($script:TokenState.ExpiresAt.ToString('HH:mm:ss'))Z)."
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

            # Keep sustained pagination comfortably below Incydr's 120 requests/minute ceiling
            Start-Sleep -Milliseconds 550
            return Invoke-RestMethod @params
        }
        catch {
            $errInfo    = Get-HttpErrorDetails -ErrorRecord $_
            $statusCode = $errInfo.StatusCode

            if ($statusCode -eq 401 -and $attempt -lt $maxRetries) {
                Write-ProgressVerbose "Received HTTP 401 on $Method $Uri; clearing cached token and retrying (attempt $attempt of $maxRetries)."
                $script:TokenState.AccessToken = $null
                continue
            }
            if (($statusCode -eq 429 -or ($null -ne $statusCode -and $statusCode -ge 500)) -and $attempt -lt $maxRetries) {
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

#region NDJSON Output, Session Cache & Retention
function Write-NdjsonRecords {
    param(
        [object[]]$Records,
        [string]$StreamPrefix
    )

    $list = @($Records | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) { return 0 }

    $dateStamp = [DateTime]::UtcNow.ToString("yyyy-MM-dd")
    $filePath  = Join-Path $LogDir ("{0}_{1}.json" -f $StreamPrefix, $dateStamp)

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

        foreach ($record in $list) {
            $sw.WriteLine(($record | ConvertTo-Json -Depth 20 -Compress))
        }
        $sw.Flush()
    }
    finally {
        if ($sw) { $sw.Dispose() }
        elseif ($fs) { $fs.Dispose() }
    }

    Write-ProgressVerbose "Appended $($list.Count) record(s) to $filePath"
    return $list.Count
}

function Import-SeenSessions {
    param(
        [string]$Path,
        [int]$RetentionHours
    )

    $cache  = @{}
    $cutoff = [DateTime]::UtcNow.AddHours(-$RetentionHours)

    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        Write-ProgressVerbose "No existing session cache found at $Path; starting fresh."
        return $cache
    }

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

    Write-ProgressVerbose "Loaded $($cache.Count) active session fingerprint(s) from $Path."
    return $cache
}

function Save-SeenSessions {
    param(
        [hashtable]$Cache,
        [string]$Path
    )
    $json = if ($Cache.Count -eq 0) { "{}" } else { $Cache | ConvertTo-Json -Depth 5 -Compress }
    Write-AtomicTextFile -Path $Path -Content $json
    Write-ProgressVerbose "Saved $($Cache.Count) session fingerprint(s) atomically to $Path."
}

function Remove-ExpiredLogs {
    param([int]$DaysToKeep)

    if ($DaysToKeep -le 0) { return }
    $cutoff   = [DateTime]::UtcNow.AddDays(-$DaysToKeep)
    $todayTag = [DateTime]::UtcNow.ToString("yyyy-MM-dd")

    $expired = @(Get-ChildItem -Path $LogDir -Filter "incydr_*.json" -File -ErrorAction SilentlyContinue |
        Where-Object {
            $_.LastWriteTimeUtc -lt $cutoff -and
            $_.Name -notlike "*_$todayTag.json"
        })

    if ($expired.Count -gt 0) {
        foreach ($file in $expired) {
            Remove-Item -Path $file.FullName -Force -ErrorAction SilentlyContinue
            Write-ProgressVerbose "Pruned expired log file: $($file.FullName)"
        }
    }
    else {
        Write-ProgressVerbose "Retention check complete ($DaysToKeep day retention): no expired files to delete."
    }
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

    # Extend lookback window to catch late-attaching alerts, deduplicated via $SeenSessions
    $queryStartUtc = $StartUtc.AddMinutes(-$LookbackMinutes)
    $startMs       = [DateTimeOffset]::new($queryStartUtc).ToUnixTimeMilliseconds()
    $endMs         = [DateTimeOffset]::new($EndUtc.AddMilliseconds(1)).ToUnixTimeMilliseconds()
    $pageNum       = 0
    $pageSize      = 50

    $sessionsWritten     = 0
    $sessionsSkipped     = 0
    $linkedEventsWritten = 0
    $nowIso              = [DateTime]::UtcNow.ToString("o")

    Write-ProgressVerbose "Starting /v1/sessions pull: $($queryStartUtc.ToString('o')) to $($EndUtc.ToString('o')) (includes ${LookbackMinutes}m lookback)."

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
            $batch = $newOrUpdated.ToArray()
            $sessionsWritten += Write-NdjsonRecords -Records $batch -StreamPrefix "incydr_alert_sessions"

            if ($PullLinkedEvents) {
                foreach ($session in $batch) {
                    $sid     = Get-SafeProp -Object $session -Name "sessionId"
                    $evResp  = Invoke-IncydrApi -Uri "$IncydrBaseUrl/v1/sessions/$sid/events" -Method Get
                    $qResult = Get-SafeProp -Object $evResp -Name "queryResult"
                    $rawEvs  = Get-SafeProp -Object $qResult -Name "fileEvents"
                    $evList  = if ($null -ne $rawEvs) { @($rawEvs) } else { @() }

                    Write-ProgressVerbose "  /v1/sessions/$sid/events -> $($evList.Count) linked file event(s)."
                    if ($evList.Count -gt 0) {
                        $linkedEventsWritten += Write-NdjsonRecords -Records $evList -StreamPrefix "incydr_alert_file_events"
                    }
                }
            }
        }

        Write-ProgressVerbose "/v1/sessions page $pageNum -> fetched $($items.Count), new/updated $($newOrUpdated.Count), skipped duplicates $pageSkipped (cumulative written: $sessionsWritten)."
        $pageNum++
    } while ($items.Count -eq $pageSize)

    return [PSCustomObject]@{
        SessionsWritten     = $sessionsWritten
        SessionsSkipped     = $sessionsSkipped
        LinkedEventsWritten = $linkedEventsWritten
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
    $totalWritten = 0

    Write-ProgressVerbose "Starting /v2/file-events pull: $startIso to $endIso (OnlyRisky: $OnlyRisky)."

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
            $totalWritten += Write-NdjsonRecords -Records $events -StreamPrefix "incydr_file_events"
        }

        $pgToken = Get-SafeProp -Object $resp -Name "nextPgToken"
        $hasMore = -not [string]::IsNullOrWhiteSpace($pgToken)

        Write-ProgressVerbose "/v2/file-events page $pageCount -> fetched $($events.Count), cumulative written: $totalWritten, more pages: $hasMore."
    } while ($hasMore)

    return $totalWritten
}
#endregion

#region Main Execution (Guarded by Global Mutex)
$mutex         = $null
$mutexAcquired = $false

try {
    if ([string]::IsNullOrWhiteSpace($IncydrBaseUrl) -or
        [string]::IsNullOrWhiteSpace($IncydrClientId) -or
        [string]::IsNullOrWhiteSpace($IncydrClientSecret) -or
        $IncydrClientId -like "*REPLACE_WITH*" -or
        $IncydrClientSecret -like "*REPLACE_WITH*") {
        throw "Set valid BaseUrl, ClientId, and ClientSecret values at the top of the script (or via parameters) before running."
    }

    foreach ($dir in @($LogDir, $StateDir)) {
        if (-not (Test-Path -Path $dir)) {
            New-Item -Path $dir -ItemType Directory -Force | Out-Null
            Write-ProgressVerbose "Created directory: $dir"
        }
    }

    $mutex = [System.Threading.Mutex]::new($false, $MutexName)
    try {
        $mutexAcquired = $mutex.WaitOne(0)
    }
    catch [System.Threading.AbandonedMutexException] {
        $mutexAcquired = $true
        Write-CollectorEvent -EventId 2000 -Level Warning -Message "Acquired abandoned mutex '$MutexName' from a previously terminated run; resuming collection."
    }

    if (-not $mutexAcquired) {
        $skipMsg = "Skipped scheduled tick because another instance already holds mutex '$MutexName'."
        Write-CollectorEvent -EventId 2000 -Level Warning -Message $skipMsg
        Write-Warning $skipMsg
        exit 0
    }
    Write-ProgressVerbose "Acquired mutex '$MutexName'."

    # Compute poll window with 60s indexing buffer and 60-min max catch-up cap
    $nowBufferedUtc = [DateTime]::UtcNow.AddSeconds(-$LagBufferSeconds)
    $startUtc       = $nowBufferedUtc.AddMinutes(-$InitialLookbackMinutes)
    $windowSource   = "InitialLookback (${InitialLookbackMinutes}m)"

    if (Test-Path -Path $CheckpointPath -PathType Leaf) {
        $rawCkpt = Get-Content -Path $CheckpointPath -Raw
        if (-not [string]::IsNullOrWhiteSpace($rawCkpt)) {
            $ckpt    = $rawCkpt | ConvertFrom-Json
            $lastRun = Get-SafeProp -Object $ckpt -Name "last_run_utc"
            if (-not [string]::IsNullOrWhiteSpace($lastRun)) {
                $startUtc     = [DateTimeOffset]::Parse($lastRun).UtcDateTime
                $windowSource = "Checkpoint ($CheckpointPath)"
            }
        }
    }

    Write-ProgressVerbose "Window start source: $windowSource -> $($startUtc.ToString('o')); buffered now: $($nowBufferedUtc.ToString('o'))."

    if ($nowBufferedUtc -le $startUtc) {
        $noopMsg = "Collection window already caught up (checkpoint: $($startUtc.ToString('o')), buffered now: $($nowBufferedUtc.ToString('o'))). Exiting cleanly."
        Write-CollectorEvent -EventId 1000 -Level Information -Message $noopMsg
        Write-Output $noopMsg
        exit 0
    }

    $maxEndUtc = $startUtc.AddMinutes($MaxWindowMinutes)
    $isCatchUp = $nowBufferedUtc -gt $maxEndUtc
    $endUtc    = if ($isCatchUp) { $maxEndUtc } else { $nowBufferedUtc }

    if ($isCatchUp) {
        $backlogMin = [Math]::Round(($nowBufferedUtc - $startUtc).TotalMinutes, 1)
        $clampMsg   = "Backlog detected ($backlogMin min behind). Clamping this run to $MaxWindowMinutes minutes ($($startUtc.ToString('o')) to $($endUtc.ToString('o')))."
        Write-CollectorEvent -EventId 2000 -Level Warning -Message $clampMsg
        Write-Warning $clampMsg
    }

    $seenSessions = Import-SeenSessions -Path $SessionCachePath -RetentionHours $SessionCacheRetentionHours

    $sessionStats = Export-AlertSessions `
        -StartUtc $startUtc `
        -EndUtc $endUtc `
        -LookbackMinutes $SessionLookbackMinutes `
        -SeenSessions $seenSessions `
        -PullLinkedEvents:$AlertsOnly

    $fileEventsWritten = 0
    if (-not $AlertsOnly) {
        $fileEventsWritten = Export-FileEvents `
            -StartUtc $startUtc `
            -EndUtc $endUtc `
            -OnlyRisky:$RiskEventsOnly
    }
    else {
        Write-ProgressVerbose "Skipping /v2/file-events because -AlertsOnly is enabled."
    }

    # Atomically persist session deduplication cache and +1 ms advanced checkpoint
    $nextStartUtc = $endUtc.AddMilliseconds(1)
    Save-SeenSessions -Cache $seenSessions -Path $SessionCachePath

    $ckptObj = [ordered]@{
        last_run_utc     = $nextStartUtc.ToString("o")
        updated_utc      = [DateTime]::UtcNow.ToString("o")
        sessions_written = $sessionStats.SessionsWritten
        events_written   = $fileEventsWritten
    }
    Write-AtomicTextFile -Path $CheckpointPath -Content ($ckptObj | ConvertTo-Json -Compress)
    Write-ProgressVerbose "Checkpoint updated atomically to $($nextStartUtc.ToString('o'))."

    Remove-ExpiredLogs -DaysToKeep $RetentionDays

    $script:Stopwatch.Stop()
    $lagSec = [Math]::Round(([DateTime]::UtcNow - $endUtc).TotalSeconds, 1)
    $summary = @(
        "Incydr log collection succeeded."
        "Window: $($startUtc.ToString('o')) to $($endUtc.ToString('o'))"
        "AlertSessionsWritten: $($sessionStats.SessionsWritten) (SkippedDuplicates: $($sessionStats.SessionsSkipped), LinkedEvents: $($sessionStats.LinkedEventsWritten))"
        "FileEventsWritten: $fileEventsWritten"
        "CatchUpMode: $isCatchUp | TrailingLagSeconds: $lagSec | DurationSeconds: $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))"
    ) -join "`n"

    Write-CollectorEvent -EventId 1000 -Level Information -Message $summary
    Write-Output $summary
    exit 0
}
catch {
    $script:Stopwatch.Stop()
    $errMsg = @(
        "Incydr log collection failed after $([Math]::Round($script:Stopwatch.Elapsed.TotalSeconds, 2))s."
        "Error: $($_.Exception.Message)"
        "Stack: $($_.ScriptStackTrace)"
    ) -join "`n"

    Write-CollectorEvent -EventId 3000 -Level Error -Message $errMsg
    Write-Error $errMsg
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
