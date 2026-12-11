<#
.SYNOPSIS
    Test version: Polls Mimecast Incydr Alert Sessions and File Events via API
    and writes flat NDJSON files for Bindplane ingestion using inline credentials.
#>

[CmdletBinding()]
param(
    [string]$OutputRoot = "C:\ProgramData\IncydrExport",
    [int]$InitialLookbackMinutes = 60,
    [int]$RetentionDays = 7,
    [switch]$AlertsOnly,      # Base API plan: pulls /v1/sessions and /v1/sessions/{id}/events only
    [switch]$RiskEventsOnly   # Filters /v2/file-events to events with risk.score greater than 0
)

# Clear strict mode in case a prior dot-sourced run enabled it in the current shell
Set-StrictMode -Off
$ErrorActionPreference = "Stop"

# Ensure TLS 1.2+ for Windows PowerShell 5.1 compatibility
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

#region Test Configuration (Inline Credentials - Local Testing Only)
$IncydrBaseUrl      = ""   # Adjust to your tenant API URL (us, us2, eu, etc.)
$IncydrClientId     = ""
$IncydrClientSecret = ""
#endregion

$IncydrBaseUrl = $IncydrBaseUrl.Trim().TrimEnd("/")
if ($IncydrClientId -like "*REPLACE_WITH*" -or $IncydrClientSecret -like "*REPLACE_WITH*") {
    throw "Update `$IncydrClientId and `$IncydrClientSecret in the Test Configuration block before running."
}

$LogDir         = Join-Path $OutputRoot "logs"
$StateDir       = Join-Path $OutputRoot "state"
$CheckpointPath = Join-Path $StateDir "incydr_checkpoint.json"
$Utf8NoBom      = [System.Text.UTF8Encoding]::new($false)

foreach ($dir in @($LogDir, $StateDir)) {
    if (-not (Test-Path -Path $dir)) {
        New-Item -Path $dir -ItemType Directory -Force | Out-Null
    }
}

#region Safe Property & HTTP Error Helpers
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

        # Windows PowerShell 5.1 WebResponse body extraction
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
#endregion

#region OAuth Token Management & API Helper
$script:TokenState = @{
    AccessToken = $null
    ExpiresAt   = [DateTime]::MinValue
}

function Get-IncydrHeaders {
    if (-not $script:TokenState.AccessToken -or ([DateTime]::UtcNow -ge $script:TokenState.ExpiresAt)) {
        $pair  = "{0}:{1}" -f $IncydrClientId, $IncydrClientSecret
        $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))

        $tokenResp = Invoke-RestMethod `
            -Uri "$IncydrBaseUrl/v1/oauth?grant_type=client_credentials" `
            -Method Post `
            -Headers @{
                Authorization = "Basic $basic"
                Accept        = "application/json"
            } `
            -Body ""

        $accessToken = Get-SafeProp -Object $tokenResp -Name "access_token"
        if ([string]::IsNullOrWhiteSpace($accessToken)) {
            throw "OAuth request to $IncydrBaseUrl/v1/oauth did not return an access_token. Response: $($tokenResp | Out-String)"
        }

        $expiresIn  = Get-SafeProp -Object $tokenResp -Name "expires_in"
        $ttlSeconds = if ($expiresIn) { [int]$expiresIn } else { 900 }

        $script:TokenState.AccessToken = $accessToken
        $script:TokenState.ExpiresAt   = [DateTime]::UtcNow.AddSeconds([Math]::Max(60, $ttlSeconds - 120))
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
            }
            if ($Body) { $params["Body"] = $Body }

            # Stay under Incydr's 120 requests/minute rate limit
            Start-Sleep -Milliseconds 550
            return Invoke-RestMethod @params
        }
        catch {
            $errInfo    = Get-HttpErrorDetails -ErrorRecord $_
            $statusCode = $errInfo.StatusCode

            if ($statusCode -eq 401 -and $attempt -lt $maxRetries) {
                $script:TokenState.AccessToken = $null
                continue
            }
            if (($statusCode -eq 429 -or ($null -ne $statusCode -and $statusCode -ge 500)) -and $attempt -lt $maxRetries) {
                $backoff = [Math]::Pow(2, $attempt) * 2
                Write-Warning "Incydr API returned HTTP $statusCode for $Uri. Retrying in $backoff seconds..."
                Start-Sleep -Seconds $backoff
                continue
            }

            $detail = if (-not [string]::IsNullOrWhiteSpace($errInfo.Body)) { " | Response: $($errInfo.Body)" } else { "" }
            throw "Incydr API request failed [$Method $Uri] (HTTP $statusCode): $($errInfo.Message)$detail"
        }
    }
}
#endregion

#region Flat NDJSON Writer & Retention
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

    return $list.Count
}

function Remove-ExpiredLogs {
    param([int]$DaysToKeep)

    if ($DaysToKeep -le 0) { return }
    $cutoff = [DateTime]::UtcNow.AddDays(-$DaysToKeep)

    Get-ChildItem -Path $LogDir -Filter "incydr_*.json" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTimeUtc -lt $cutoff } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}
#endregion

#region Incydr Pull Functions
function Export-AlertSessions {
    param(
        [DateTime]$StartUtc,
        [DateTime]$EndUtc,
        [bool]$PullLinkedEvents
    )

    $startMs             = [DateTimeOffset]::new($StartUtc).ToUnixTimeMilliseconds()
    $endMs               = [DateTimeOffset]::new($EndUtc).ToUnixTimeMilliseconds()
    $pageNum             = 0
    $pageSize            = 50
    $sessionsWritten     = 0
    $linkedEventsWritten = 0

    do {
        $uri      = "$IncydrBaseUrl/v1/sessions?on_or_after=$startMs&before=$endMs&has_alerts=true&page_number=$pageNum&page_size=$pageSize"
        $resp     = Invoke-IncydrApi -Uri $uri -Method Get
        $rawItems = Get-SafeProp -Object $resp -Name "items"
        $items    = if ($null -ne $rawItems) { @($rawItems) } else { @() }

        if ($items.Count -gt 0) {
            $sessionsWritten += Write-NdjsonRecords -Records $items -StreamPrefix "incydr_alert_sessions"

            # Pull alert-linked file events only when skipping /v2/file-events (prevents duplicate records)
            if ($PullLinkedEvents) {
                foreach ($session in $items) {
                    $sid = Get-SafeProp -Object $session -Name "sessionId"
                    if ([string]::IsNullOrWhiteSpace($sid)) { continue }

                    $evResp  = Invoke-IncydrApi -Uri "$IncydrBaseUrl/v1/sessions/$sid/events" -Method Get
                    $qResult = Get-SafeProp -Object $evResp -Name "queryResult"
                    $rawEvs  = Get-SafeProp -Object $qResult -Name "fileEvents"
                    $evList  = if ($null -ne $rawEvs) { @($rawEvs) } else { @() }

                    if ($evList.Count -gt 0) {
                        $linkedEventsWritten += Write-NdjsonRecords -Records $evList -StreamPrefix "incydr_alert_file_events"
                    }
                }
            }
        }

        $pageNum++
    } while ($items.Count -eq $pageSize)

    return [PSCustomObject]@{
        SessionsWritten     = $sessionsWritten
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
    $totalWritten = 0

    do {
        $queryObj = [ordered]@{
            groupClause = "AND"
            groups      = $groups.ToArray()
            pgNum       = 1
            pgSize      = 500
            pgToken     = $pgToken
            srtKey      = "event.id"
            srtDir      = "asc"
        }

        $jsonBody = $queryObj | ConvertTo-Json -Depth 10 -Compress
        Write-Verbose "POST /v2/file-events body: $jsonBody"

        $resp      = Invoke-IncydrApi -Uri "$IncydrBaseUrl/v2/file-events" -Method Post -Body $jsonBody
        $rawEvents = Get-SafeProp -Object $resp -Name "fileEvents"
        $events    = if ($null -ne $rawEvents) { @($rawEvents) } else { @() }

        if ($events.Count -gt 0) {
            $totalWritten += Write-NdjsonRecords -Records $events -StreamPrefix "incydr_file_events"
        }

        $pgToken = Get-SafeProp -Object $resp -Name "nextPgToken"
    } while (-not [string]::IsNullOrWhiteSpace($pgToken))

    return $totalWritten
}
#endregion

#region Checkpoint & Execution
$endUtc   = [DateTime]::UtcNow.AddSeconds(-30)
$startUtc = $endUtc.AddMinutes(-$InitialLookbackMinutes)

if (Test-Path -Path $CheckpointPath) {
    $rawCkpt = Get-Content -Path $CheckpointPath -Raw
    if (-not [string]::IsNullOrWhiteSpace($rawCkpt)) {
        $ckpt    = $rawCkpt | ConvertFrom-Json
        $lastRun = Get-SafeProp -Object $ckpt -Name "last_run_utc"
        if (-not [string]::IsNullOrWhiteSpace($lastRun)) {
            $startUtc = [DateTime]::Parse($lastRun).ToUniversalTime()
        }
    }
}

Write-Output "Exporting Incydr window: $($startUtc.ToString('o')) to $($endUtc.ToString('o'))"

$sessionStats = Export-AlertSessions -StartUtc $startUtc -EndUtc $endUtc -PullLinkedEvents:$AlertsOnly
Write-Output "Wrote $($sessionStats.SessionsWritten) alert sessions and $($sessionStats.LinkedEventsWritten) alert-linked file events."

$fileEventsWritten = 0
if (-not $AlertsOnly) {
    $fileEventsWritten = Export-FileEvents -StartUtc $startUtc -EndUtc $endUtc -OnlyRisky:$RiskEventsOnly
    Write-Output "Wrote $fileEventsWritten file events via /v2/file-events."
}

# Advance by 1 ms so inclusive ON_OR_BEFORE queries do not duplicate boundary events
$ckptJson = @{ last_run_utc = $endUtc.AddMilliseconds(1).ToString("o") } | ConvertTo-Json -Compress
[System.IO.File]::WriteAllText($CheckpointPath, $ckptJson, $Utf8NoBom)

Remove-ExpiredLogs -DaysToKeep $RetentionDays
Write-Output "Checkpoint updated to $($endUtc.AddMilliseconds(1).ToString('o')). Logs located in $LogDir"
#endregion
