#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Scan and display available Wi-Fi networks and their properties.
.DESCRIPTION
    Cross-platform Wi-Fi scanner for PowerShell 7.2+ (Linux and Windows).
    Uses nmcli with iw fallback on Linux, and Native Wifi (wlanapi.dll) with
    netsh fallback on Windows.
.EXAMPLE
    ./wifi_scan.ps1 -Unique -Sort signal
.EXAMPLE
    ./wifi_scan.ps1 -Band 5 -Verbose -Json
#>
#Requires -Version 7.2

param(
    [Alias('i')] [string]$Interface,
    [switch]$Rescan,
    [Alias('no-rescan')] [switch]$NoRescan,
    [Alias('b')] [ValidateSet('2.4', '5', '6')] [string]$Band,
    [Alias('s')] [ValidateSet('signal', 'ssid', 'channel', 'freq', 'rate', 'security')] [string]$Sort = 'signal',
    [Alias('r')] [switch]$Reverse,
    [Alias('u')] [switch]$Unique,
    [Alias('v', 'Detailed')] [switch]$Verbose,
    [switch]$Json,
    [Alias('no-color')] [switch]$NoColor,
    [ValidateSet('auto', 'nmcli', 'iw', 'wlanapi', 'netsh')] [string]$Backend = 'auto'
)

Set-StrictMode -Version Latest

$script:Invariant = [System.Globalization.CultureInfo]::InvariantCulture
$script:NmcliFields = @('IN-USE', 'SSID', 'BSSID', 'MODE', 'CHAN', 'FREQ', 'BANDWIDTH', 'RATE', 'SIGNAL', 'SECURITY', 'DEVICE')
$script:NmcliFieldsNoBw = @($script:NmcliFields | Where-Object { $_ -ne 'BANDWIDTH' })
$script:Wpa2Suites = @('PSK', '802.1X', 'FT/PSK', 'FT/802.1X', 'PSK-SHA256')
$script:IwLine = '(?mi)^(?![ \t]*(?:SSID|freq|signal|capability|RSN|WPA):)[^\n]*?'

function New-Network {
    param(
        [bool]$InUse = $false, [string]$Ssid = '', [string]$Bssid = '', [string]$Mode = '',
        $Channel = $null, $FreqMhz = $null, [string]$Band = '', [string]$Bandwidth = '',
        [string]$Rate = '', [double]$RateMbps = 0.0, [int]$Signal = 0, $SignalDbm = $null,
        [string]$Security = 'Open', [string]$Device = ''
    )
    [pscustomobject][ordered]@{
        in_use = $InUse; ssid = $Ssid; bssid = $Bssid; mode = $Mode
        channel = $Channel; freq_mhz = $FreqMhz; band = $Band; bandwidth = $Bandwidth
        rate = $Rate; rate_mbps = $RateMbps; signal = $Signal; signal_dbm = $SignalDbm
        security = $Security; device = $Device
    }
}

function Invoke-ExternalCommand {
    param([string]$FileName, [string[]]$Arguments = @())
    $cmd = Get-Command $FileName -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { return $null }
    $psi = [System.Diagnostics.ProcessStartInfo]::new($cmd.Source)
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    if (-not $IsWindows) { $psi.StandardOutputEncoding = $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8 }
    foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }
    $proc = [System.Diagnostics.Process]::new(); $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $proc.WaitForExit()
        [pscustomobject]@{ ExitCode = [int]$proc.ExitCode; StdOut = $stdout; StdErr = $errTask.GetAwaiter().GetResult() }
    } finally { $proc.Dispose() }
}

function Split-NmcliTerseLine {
    param([string]$Line)
    $fields = [System.Collections.Generic.List[string]]::new()
    $buf = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($ch -eq '\') { $i++; [void]$buf.Append(($i -lt $Line.Length ? $Line[$i] : '\')) }
        elseif ($ch -eq ':') { $fields.Add($buf.ToString()); [void]$buf.Clear() }
        else { [void]$buf.Append($ch) }
    }
    $fields.Add($buf.ToString())
    return , $fields.ToArray()
}

function Get-FreqToBand {
    param($FreqMhz, $Channel)
    if ($null -ne $FreqMhz) {
        switch ([int]$FreqMhz) {
            { $_ -ge 2400 -and $_ -le 2500 } { return '2.4 GHz' }
            { $_ -ge 5000 -and $_ -le 5900 } { return '5 GHz' }
            { $_ -ge 5925 -and $_ -le 7125 } { return '6 GHz' }
        }
        return ''
    }
    if ($null -ne $Channel) {
        $c = [int]$Channel
        if ($c -ge 1 -and $c -le 14) { return '2.4 GHz' }
        if ($c -ge 32 -and $c -le 177) { return '5 GHz' }
    }
    return ''
}

function Get-FreqToChannel {
    param($FreqMhz)
    if ($null -eq $FreqMhz) { return $null }
    switch ([int]$FreqMhz) {
        2484 { return 14 }
        5935 { return 2 }
        { $_ -ge 2412 -and $_ -le 2472 } { return [int](($_ - 2407) / 5) }
        { $_ -ge 5005 -and $_ -le 5900 } { return [int](($_ - 5000) / 5) }
        { $_ -ge 5955 -and $_ -le 7115 } { return [int](($_ - 5950) / 5) }
    }
    return $null
}

function Get-ChannelToFreq {
    param($Channel, [string]$BandHint = '')
    if ($null -eq $Channel) { return $null }
    $c = [int]$Channel
    if ($BandHint -eq '6 GHz') { return ($c -eq 2 ? 5935 : (($c -ge 1 -and $c -le 233) ? (5950 + 5 * $c) : $null)) }
    if ($BandHint -eq '2.4 GHz' -or ($BandHint -eq '' -and $c -ge 1 -and $c -le 14)) {
        return ($c -eq 14 ? 2484 : (($c -ge 1 -and $c -le 13) ? (2407 + 5 * $c) : $null))
    }
    if (($BandHint -eq '5 GHz' -or ($BandHint -eq '' -and $c -ge 32 -and $c -le 177)) -and $c -ge 1 -and $c -le 200) {
        return (5000 + 5 * $c)
    }
    return $null
}

function Convert-DbmToPercent { param([double]$Dbm) [Math]::Clamp([int][Math]::Round(2.0 * ($Dbm + 100.0)), 0, 100) }

function Test-UnicodeSupport {
    try {
        $enc = [Console]::OutputEncoding
        if (-not $enc) { return $false }
        $strict = [System.Text.Encoding]$enc.Clone()
        $strict.EncoderFallback = [System.Text.EncoderFallback]::ExceptionFallback
        [void]$strict.GetByteCount("`u{2582}`u{2584}`u{2586}`u{2588}")
        return $true
    } catch { return $false }
}

function Get-SignalBars {
    param([int]$Percent, [bool]$UnicodeOk)
    $levels = $UnicodeOk `
        ? @('____', "`u{2582}___", "`u{2582}`u{2584}__", "`u{2582}`u{2584}`u{2586}_", "`u{2582}`u{2584}`u{2586}`u{2588}") `
        : @('....', '#...', '##..', '###.', '####')
    $idx = 0; foreach ($t in @(5, 30, 55, 80)) { if ($Percent -ge $t) { $idx++ } }
    $levels[$idx]
}

function Get-PosInt {
    param([string]$Raw, [string]$Pattern = '\d+')
    $m = [string]::IsNullOrEmpty($Raw) ? $null : [regex]::Match($Raw, $Pattern)
    if (-not $m -or -not $m.Success) { return $null }
    $tok = $m.Groups[0].Value
    $val = $tok.Contains('.') ? [int][Math]::Round([double]::Parse($tok, $script:Invariant)) : [int]::Parse($tok, $script:Invariant)
    return ($val -gt 0 ? $val : $null)
}

function Get-ParsedRate {
    param([string]$RawRate)
    $cleaned = $RawRate.Trim()
    if (-not $cleaned -or $cleaned -eq '--') { return [pscustomobject]@{ Rate = ''; RateMbps = 0.0 } }
    $m = [regex]::Match($cleaned, '\d+(?:\.\d+)?')
    if (-not $m.Success) { return [pscustomobject]@{ Rate = $cleaned; RateMbps = 0.0 } }
    $value = [double]::Parse($m.Groups[0].Value, $script:Invariant); $lower = $cleaned.ToLowerInvariant()
    $mbps = ($lower -match 'gbit|gb/s|gbps') ? ($value * 1000.0) : (($lower -match 'kbit|kb/s|kbps') ? ($value / 1000.0) : $value)
    return ($mbps -gt 0.0 ? [pscustomobject]@{ Rate = $cleaned; RateMbps = [double]$mbps } : [pscustomobject]@{ Rate = ''; RateMbps = 0.0 })
}

function Format-RateMbps {
    param([double]$RateMbps)
    if ($RateMbps -le 0.0) { return '' }
    $r = [Math]::Round($RateMbps, 1)
    return (($r -eq [Math]::Truncate($r)) ? ([int]$r).ToString($script:Invariant) : $r.ToString('0.#', $script:Invariant)) + ' Mbit/s'
}

function Get-CommandErrorText {
    param($Proc)
    if (-not $Proc) { return 'executable not found' }
    if (-not [string]::IsNullOrWhiteSpace($Proc.StdErr)) { return $Proc.StdErr.Trim() }
    if (-not [string]::IsNullOrWhiteSpace($Proc.StdOut)) { return $Proc.StdOut.Trim() }
    return "exit code $($Proc.ExitCode)"
}

function Get-SecurityLabel {
    param([bool]$HasWpa, [bool]$HasRsn, [System.Collections.Generic.HashSet[string]]$RsnSuites, [bool]$HasPrivacy)
    $tokens = [System.Collections.Generic.List[string]]::new()
    if ($HasWpa) { $tokens.Add('WPA') }
    if ($HasRsn) {
        $hasSae = ($null -ne $RsnSuites) -and $RsnSuites.Contains('SAE')
        $hasWpa2 = ($null -ne $RsnSuites) -and [bool]($script:Wpa2Suites | Where-Object { $RsnSuites.Contains($_) } | Select-Object -First 1)
        if ($hasSae -and $hasWpa2) { $tokens.Add('WPA2'); $tokens.Add('WPA3') }
        elseif ($hasSae) { $tokens.Add('WPA3') }
        elseif (($null -ne $RsnSuites) -and $RsnSuites.Contains('OWE') -and -not $hasWpa2) { $tokens.Add('OWE') }
        else { $tokens.Add('WPA2') }
    }
    return ($tokens.Count -gt 0 ? ($tokens -join ' ') : ($HasPrivacy ? 'WEP' : 'Open'))
}

function Split-WhitespaceTokens {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return , ([string[]]@()) }
    return , $Text.Split([char[]]@(' ', "`t", "`r", "`n"), [StringSplitOptions]::RemoveEmptyEntries)
}

function ConvertFrom-NmcliOutput {
    param([string]$Output, [bool]$HasBandwidth = $true)
    $fields = $HasBandwidth ? $script:NmcliFields : $script:NmcliFieldsNoBw
    if (-not $Output) { return , ([object[]]@()) }
    $nets = @(foreach ($rawLine in ($Output -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($rawLine)) { continue }
        $parts = Split-NmcliTerseLine $rawLine
        if ($parts.Count -lt $fields.Count) { continue }
        $row = @{}; for ($i = 0; $i -lt $fields.Count; $i++) { $row[$fields[$i]] = $parts[$i] }

        $freqMhz = Get-PosInt $row['FREQ'] '\d+(?:\.\d+)?'
        $channel = (Get-PosInt $row['CHAN']) ?? (Get-FreqToChannel $freqMhz)
        $mode = $row['MODE'].Trim(); if ($mode -eq '--') { $mode = '' }
        $device = $row['DEVICE'].Trim(); if ($device -eq '--') { $device = '' }
        $bw = $row.ContainsKey('BANDWIDTH') ? $row['BANDWIDTH'].Trim() : ''
        $bwM = [regex]::Match($bw, '\d+(?:\.\d+)?')
        if ($bw -eq '--' -or ($bwM.Success -and [double]::Parse($bwM.Groups[0].Value, $script:Invariant) -eq 0.0)) { $bw = '' }

        $rateInfo = Get-ParsedRate $row['RATE']
        $sigM = [regex]::Match($row['SIGNAL'], '\d+')
        $sigPct = [Math]::Clamp(($sigM.Success ? [int]::Parse($sigM.Groups[0].Value, $script:Invariant) : 0), 0, 100)
        $sec = (Split-WhitespaceTokens $row['SECURITY']) -join ' '

        New-Network -InUse ($row['IN-USE'].Trim() -eq '*') -Ssid $row['SSID'] -Bssid $row['BSSID'].Trim() `
            -Mode $mode -Channel $channel -FreqMhz $freqMhz -Band (Get-FreqToBand $freqMhz $channel) `
            -Bandwidth $bw -Rate $rateInfo.Rate -RateMbps $rateInfo.RateMbps -Signal $sigPct `
            -Security ((!$sec -or $sec -eq '--') ? 'Open' : $sec) -Device $device
    })
    return , $nets
}

function Invoke-NmcliScan {
    param([string]$Interface, [string]$Rescan)
    if (-not (Get-Command nmcli -CommandType Application -ErrorAction SilentlyContinue)) { throw 'nmcli executable not found' }
    $mkArgs = { param($f) @('-t', '-e', 'yes', '-f', ($f -join ','), 'device', 'wifi', 'list', '--rescan', $Rescan) + ($Interface ? @('ifname', $Interface) : @()) }
    $hasBw = $true
    $proc = Invoke-ExternalCommand 'nmcli' (& $mkArgs $script:NmcliFields)
    if ($proc.ExitCode -ne 0 -and $proc.StdErr.ToLowerInvariant().Contains('bandwidth')) {
        $hasBw = $false; $proc = Invoke-ExternalCommand 'nmcli' (& $mkArgs $script:NmcliFieldsNoBw)
    }
    if ($proc.ExitCode -ne 0) { throw "nmcli failed: $(Get-CommandErrorText $proc)" }
    return , (ConvertFrom-NmcliOutput $proc.StdOut $hasBw)
}

function Get-LinuxWirelessInterfaces {
    $ifaces = @(Get-ChildItem '/sys/class/net' -ErrorAction SilentlyContinue | Sort-Object Name |
        Where-Object { Test-Path "$($_.FullName)/wireless" -PathType Container } | ForEach-Object Name)
    if ($ifaces.Count -gt 0 -or -not (Get-Command iw -CommandType Application -ErrorAction SilentlyContinue)) { return , $ifaces }
    $proc = Invoke-ExternalCommand 'iw' @('dev')
    if (-not $proc -or $proc.ExitCode -ne 0) { return , ([string[]]@()) }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $found = @(foreach ($m in [regex]::Matches($proc.StdOut, '(?m)^\s*Interface\s+(.+?)\s*$')) {
        if ($seen.Add($m.Groups[1].Value)) { $m.Groups[1].Value }
    })
    return , $found
}

function ConvertFrom-IwOutput {
    param([string]$Output, [string]$Device = '')
    if (-not $Output) { return , ([object[]]@()) }
    $norm = $Output.Replace("`r`n", "`n").Replace("`r", "`n")
    $nets = @(foreach ($block in [regex]::Split($norm, '(?m)^(?=BSS\s+[0-9a-fA-F:]{17})')) {
        $bssM = [regex]::Match($block, '^BSS\s+([0-9a-fA-F:]{17})(?:\(on\s+([^)]+)\))?([^\n]*)')
        if (-not $bssM.Success) { continue }
        $body = $block.Substring($bssM.Length)

        $ssidMs = [regex]::Matches($body, '(?m)^[ \t]*SSID: ?(.*?)[ \t]*$')
        $ssid = $ssidMs.Count -gt 0 ? $ssidMs[$ssidMs.Count - 1].Groups[1].Value : ''
        if (-not $ssid -or [regex]::IsMatch($ssid, '^(?:\x00|\\x00)+$')) { $ssid = '' }

        $freqMs = [regex]::Matches($body, '(?mi)^[ \t]*freq:\s*(\d+(?:\.\d+)?)')
        $freqMhz = $freqMs.Count -gt 0 ? [int][Math]::Round([double]::Parse($freqMs[$freqMs.Count - 1].Groups[1].Value, $script:Invariant)) : $null
        $chanM = [regex]::Match($body, $script:IwLine + '(?:DS Parameter set:\s*channel|\*\s*primary channel:)\s*(\d+)')
        $channel = $chanM.Success ? [int]::Parse($chanM.Groups[1].Value, $script:Invariant) : (Get-FreqToChannel $freqMhz)
        $sigMs = [regex]::Matches($body, '(?mi)^[ \t]*signal:\s*(-?\d+(?:\.\d+)?)\s*dBm')
        $sigDbm = $sigMs.Count -gt 0 ? [double]::Parse($sigMs[$sigMs.Count - 1].Groups[1].Value, $script:Invariant) : $null

        $mode = ''; $hasPriv = $false
        foreach ($capM in [regex]::Matches($body, '(?m)^[ \t]*capability:(.*)$')) {
            $toks = [System.Collections.Generic.HashSet[string]]::new([string[]](Split-WhitespaceTokens $capM.Groups[1].Value), [StringComparer]::Ordinal)
            if ($toks.Contains('ESS')) { $mode = 'Infra' } elseif ($toks.Contains('IBSS')) { $mode = 'Ad-Hoc' }
            if ($toks.Contains('Privacy')) { $hasPriv = $true }
        }

        $pwMs = [regex]::Matches($body, $script:IwLine + '\((\d+(?:\+\d+)?\s*MHz)\)')
        $htM = [regex]::Match($body, $script:IwLine + '\*\s*STA channel width:\s*(\d+\s*MHz)')
        $bw = $pwMs.Count -gt 0 ? $pwMs[$pwMs.Count - 1].Groups[1].Value : ($htM.Success ? $htM.Groups[1].Value : '')

        $rsnBlks = [regex]::Matches($body, '(?m)^[ \t]*RSN:[^\n]*(?:\n(?:(?:\t\t|[ \t]*\*)[^\n]*|[ \t]*(?=\n|$)))*')
        $suites = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($blk in $rsnBlks) {
            foreach ($sm in [regex]::Matches($blk.Value, 'Authentication suites:(.*)')) {
                foreach ($s in (Split-WhitespaceTokens $sm.Groups[1].Value.ToUpperInvariant())) { [void]$suites.Add($s) }
            }
        }

        New-Network -InUse ($bssM.Groups[3].Value.ToLowerInvariant().Contains('associated')) -Ssid $ssid `
            -Bssid $bssM.Groups[1].Value.ToUpperInvariant() -Mode $mode -Channel $channel -FreqMhz $freqMhz `
            -Band (Get-FreqToBand $freqMhz $channel) -Bandwidth $bw -Signal ($null -ne $sigDbm ? (Convert-DbmToPercent $sigDbm) : 0) `
            -SignalDbm $sigDbm -Security (Get-SecurityLabel ([regex]::IsMatch($body, '(?m)^[ \t]*WPA:')) ($rsnBlks.Count -gt 0) $suites $hasPriv) `
            -Device ($bssM.Groups[2].Success ? $bssM.Groups[2].Value : $Device).Trim()
    })
    return , $nets
}

function Invoke-IwScan {
    param([string]$Interface, [string]$Rescan)
    if (-not (Get-Command iw -CommandType Application -ErrorAction SilentlyContinue)) { throw 'iw executable not found' }
    $interfaces = $Interface ? @($Interface) : (Get-LinuxWirelessInterfaces)
    if ($interfaces.Count -eq 0) { throw 'No wireless interfaces found' }

    $nets = [System.Collections.Generic.List[object]]::new(); $errs = [System.Collections.Generic.List[string]]::new()
    foreach ($iface in $interfaces) {
        $proc = Invoke-ExternalCommand 'iw' (@('dev', $iface, 'scan') + ($Rescan -eq 'no' ? @('dump') : @()))
        if ($proc.ExitCode -ne 0 -and $Rescan -ne 'no' -and ($proc.StdErr -match 'operation not permitted|permission denied|eperm')) {
            $dump = $Rescan -eq 'auto' ? (Invoke-ExternalCommand 'iw' @('dev', $iface, 'scan', 'dump')) : $null
            if ($dump -and $dump.ExitCode -eq 0) { $proc = $dump }
            else { $errs.Add(($Rescan -eq 'auto' ? 'iw scan' : 'iw active scan') + " on $iface requires root privileges ($(Get-CommandErrorText $proc))"); continue }
        }
        if ($proc.ExitCode -ne 0) { $errs.Add("iw failed on ${iface}: $(Get-CommandErrorText $proc)"); continue }
        foreach ($n in (ConvertFrom-IwOutput $proc.StdOut $iface)) { $nets.Add($n) }
    }
    if ($errs.Count -gt 0 -and $nets.Count -eq 0) { throw ($errs -join '; ') }
    return , $nets.ToArray()
}

function Get-WlanIeInfo {
    param([byte[]]$IeBytes, [bool]$HasPrivacy = $false)
    $ch = $null; $htW = ''; $vhtW = ''; $heW = ''; $ehtW = ''; $hasWpa = $false; $hasRsn = $false
    $suites = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $akmMap = @{ 1 = '802.1X'; 2 = 'PSK'; 3 = 'FT/802.1X'; 4 = 'FT/PSK'; 5 = '802.1X'; 6 = 'PSK-SHA256'; 8 = 'SAE'; 9 = 'SAE'; 12 = '802.1X'; 18 = 'OWE'; 24 = 'SAE'; 25 = 'SAE' }
    $widths = @('20 MHz', '40 MHz', '80 MHz', '160 MHz', '320 MHz')

    for ($pos = 0; $null -ne $IeBytes -and ($pos + 2) -le $IeBytes.Length; ) {
        $id = [int]$IeBytes[$pos]; $len = [int]$IeBytes[$pos + 1]; $d = $pos + 2; $next = $d + $len
        if ($next -gt $IeBytes.Length) { break }
        switch ($id) {
            3 { if ($len -ge 1 -and $IeBytes[$d] -gt 0) { $ch = [int]$IeBytes[$d] } }
            48 {
                if ($len -ge 2) {
                    $hasRsn = $true; $p = $d + 6
                    if (($p + 2) -le $next) {
                        $p += 2 + (([int]$IeBytes[$p] + ([int]$IeBytes[$p + 1] -shl 8)) * 4)
                        if (($p + 2) -le $next) {
                            $cnt = [int]$IeBytes[$p] + ([int]$IeBytes[$p + 1] -shl 8); $p += 2
                            for ($k = 0; $k -lt $cnt -and ($p + 4) -le $next; $k++, ($p += 4)) {
                                if ($IeBytes[$p] -eq 0 -and $IeBytes[$p + 1] -eq 0x0F -and $IeBytes[$p + 2] -eq 0xAC -and $akmMap.ContainsKey([int]$IeBytes[$p + 3])) {
                                    [void]$suites.Add($akmMap[[int]$IeBytes[$p + 3]])
                                }
                            }
                        }
                    }
                }
            }
            221 { if ($len -ge 4 -and $IeBytes[$d] -eq 0 -and $IeBytes[$d + 1] -eq 0x50 -and $IeBytes[$d + 2] -eq 0xF2 -and $IeBytes[$d + 3] -eq 1) { $hasWpa = $true } }
            61 {
                if ($len -ge 2) {
                    if ($null -eq $ch -and $IeBytes[$d] -gt 0) { $ch = [int]$IeBytes[$d] }
                    $htW = ($IeBytes[$d + 1] -band 0x04) ? '40 MHz' : '20 MHz'
                }
            }
            192 {
                if ($len -ge 3) {
                    $cw = [int]$IeBytes[$d]; $diff = [Math]::Abs([int]$IeBytes[$d + 2] - [int]$IeBytes[$d + 1])
                    $vhtW = switch ($cw) { 1 { ($IeBytes[$d + 2] -eq 0) ? '80 MHz' : ($diff -eq 8 ? '160 MHz' : ($diff -gt 16 ? '80+80 MHz' : '80 MHz')) }; 2 { '160 MHz' }; 3 { '80+80 MHz' }; default { $vhtW } }
                }
            }
            255 {
                if ($len -ge 7 -and $IeBytes[$d] -eq 36 -and ($IeBytes[$d + 3] -band 0x02)) {
                    $op = $d + 7 + (($IeBytes[$d + 2] -band 0x40) ? 3 : 0) + (($IeBytes[$d + 2] -band 0x80) ? 1 : 0)
                    if (($op + 5) -le $next) { if ($null -eq $ch -and $IeBytes[$op] -gt 0) { $ch = [int]$IeBytes[$op] }; $heW = $widths[$IeBytes[$op + 1] -band 0x03] }
                } elseif ($len -ge 7 -and $IeBytes[$d] -eq 106 -and ($IeBytes[$d + 1] -band 0x01) -and ($IeBytes[$d + 6] -band 0x07) -le 4) {
                    $ehtW = $widths[$IeBytes[$d + 6] -band 0x07]
                }
            }
        }
        $pos = $next
    }
    $bw = $ehtW ? $ehtW : ($heW ? $heW : ($vhtW ? $vhtW : $htW))
    [pscustomobject]@{ Channel = $ch; Bandwidth = $bw; Security = (Get-SecurityLabel $hasWpa $hasRsn $suites $HasPrivacy) }
}

function Invoke-WlanApiScan {
    param([string]$Interface, [string]$Rescan)
    if (-not $IsWindows) { throw 'wlanapi backend is only supported on Windows' }
    if (-not ('WifiScanNative.WlanClient' -as [type])) {
        $csharp = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace WifiScanNative;

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct WLAN_INTERFACE_INFO {
    public Guid InterfaceGuid;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strInterfaceDescription;
    public uint isState;
}
[StructLayout(LayoutKind.Sequential)] public struct DOT11_SSID { public uint uSSIDLength; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] ucSSID; }
[StructLayout(LayoutKind.Sequential)] public struct WLAN_RATE_SET { public uint uRateSetLength; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 126)] public ushort[] usRateSet; }
[StructLayout(LayoutKind.Sequential)]
public struct WLAN_BSS_ENTRY {
    public DOT11_SSID dot11Ssid; public uint uPhyId;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] dot11Bssid;
    public uint dot11BssType, dot11BssPhyType; public int lRssi; public uint uLinkQuality;
    public byte bInRegDomain; public ushort usBeaconPeriod; public ulong ullTimestamp, ullHostTimestamp;
    public ushort usCapabilityInformation; public uint ulChCenterFrequency;
    public WLAN_RATE_SET wlanRateSet; public uint ulIeOffset, ulIeSize;
}
[StructLayout(LayoutKind.Sequential)]
public struct WLAN_ASSOCIATION_ATTRIBUTES {
    public DOT11_SSID dot11Ssid; public uint dot11BssType;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] dot11Bssid;
    public uint dot11PhyType, uDot11PhyIndex, wlanSignalQuality, ulRxRate, ulTxRate;
}
[StructLayout(LayoutKind.Sequential)] public struct WLAN_SECURITY_ATTRIBUTES { public int bSecurityEnabled, bOneXEnabled; public uint dot11AuthAlgorithm, dot11CipherAlgorithm; }
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct WLAN_CONNECTION_ATTRIBUTES {
    public uint isState, wlanConnectionMode;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strProfileName;
    public WLAN_ASSOCIATION_ATTRIBUTES wlanAssociationAttributes;
    public WLAN_SECURITY_ATTRIBUTES wlanSecurityAttributes;
}
[StructLayout(LayoutKind.Sequential)] public struct WLAN_NOTIFICATION_DATA { public uint NotificationSource, NotificationCode; public Guid InterfaceGuid; public uint dwDataSize; public IntPtr pData; }

public record NativeInterface(Guid Guid, string Description, uint State);
public record NativeBss(byte[] SsidBytes, string Bssid, uint BssType, int Rssi, uint LinkQuality, ushort CapabilityInformation, uint FreqKhz, double MaxRateMbps, byte[] IeBytes);
public record NativeResult(Guid Guid, string ConnectedBssid, double ConnectedRateMbps, NativeBss[] BssList, uint ErrorCode, string ErrorContext);

public static class WlanClient {
    public delegate void WlanNotificationCallback(ref WLAN_NOTIFICATION_DATA data, IntPtr context);
    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint v, IntPtr r, out uint nv, out IntPtr h);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(IntPtr h, IntPtr r);
    [DllImport("wlanapi.dll")] private static extern uint WlanEnumInterfaces(IntPtr h, IntPtr r, out IntPtr list);
    [DllImport("wlanapi.dll")] private static extern uint WlanRegisterNotification(IntPtr h, uint src, [MarshalAs(UnmanagedType.Bool)] bool ign, WlanNotificationCallback cb, IntPtr ctx, IntPtr r, out uint prev);
    [DllImport("wlanapi.dll")] private static extern uint WlanScan(IntPtr h, ref Guid g, IntPtr ssid, IntPtr ie, IntPtr r);
    [DllImport("wlanapi.dll")] private static extern uint WlanGetNetworkBssList(IntPtr h, ref Guid g, IntPtr ssid, uint bssType, [MarshalAs(UnmanagedType.Bool)] bool sec, IntPtr r, out IntPtr list);
    [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(IntPtr h, ref Guid g, uint op, IntPtr r, out uint sz, out IntPtr data, IntPtr vt);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr p);

    private static string Mac(byte[] b) => b is { Length: 6 } ? $"{b[0]:X2}:{b[1]:X2}:{b[2]:X2}:{b[3]:X2}:{b[4]:X2}:{b[5]:X2}" : "";

    private static IntPtr Open() {
        uint err = WlanOpenHandle(2, IntPtr.Zero, out _, out var h);
        if (err != 0) throw new InvalidOperationException("WlanOpenHandle failed with Win32 error " + err);
        return h;
    }

    public static NativeInterface[] EnumInterfaces() {
        IntPtr c = Open(), ptr = IntPtr.Zero;
        try {
            uint err = WlanEnumInterfaces(c, IntPtr.Zero, out ptr);
            if (err != 0) throw new InvalidOperationException("WlanEnumInterfaces failed with Win32 error " + err);
            int n = Marshal.ReadInt32(ptr, 0), sz = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
            var items = new NativeInterface[n];
            for (int i = 0; i < n; i++) {
                var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(IntPtr.Add(ptr, 8 + i * sz));
                items[i] = new NativeInterface(info.InterfaceGuid, info.strInterfaceDescription ?? "", info.isState);
            }
            return items;
        } finally { if (ptr != IntPtr.Zero) WlanFreeMemory(ptr); WlanCloseHandle(c, IntPtr.Zero); }
    }

    public static NativeResult[] GetNetworks(Guid[] guids, string rescanMode) {
        IntPtr client = Open();
        try {
            var results = new List<NativeResult>(guids.Length);
            foreach (Guid item in guids) {
                Guid g = item;
                if (rescanMode != "no") {
                    bool active = true;
                    using var done = new ManualResetEvent(false);
                    WlanNotificationCallback cb = (ref WLAN_NOTIFICATION_DATA d, IntPtr _) => {
                        if (Volatile.Read(ref active) && d.NotificationSource == 8 && d.InterfaceGuid == g && (d.NotificationCode == 7 || d.NotificationCode == 8))
                            try { done.Set(); } catch (ObjectDisposedException) { }
                    };
                    bool reg = WlanRegisterNotification(client, 8, false, cb, IntPtr.Zero, IntPtr.Zero, out _) == 0;
                    uint scanErr = 0;
                    try {
                        scanErr = WlanScan(client, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                        if (scanErr == 0 && reg) done.WaitOne(4000);
                    } finally {
                        Volatile.Write(ref active, false);
                        if (reg) WlanRegisterNotification(client, 0, false, null, IntPtr.Zero, IntPtr.Zero, out _);
                        GC.KeepAlive(cb);
                    }
                    if (scanErr != 0 && rescanMode == "yes") { results.Add(new NativeResult(g, "", 0, Array.Empty<NativeBss>(), scanErr, "WlanScan")); continue; }
                }

                string connBssid = ""; double connRate = 0; IntPtr connPtr = IntPtr.Zero;
                try {
                    if (WlanQueryInterface(client, ref g, 7, IntPtr.Zero, out _, out connPtr, IntPtr.Zero) == 0 && connPtr != IntPtr.Zero) {
                        var conn = Marshal.PtrToStructure<WLAN_CONNECTION_ATTRIBUTES>(connPtr);
                        if (conn.isState == 1) {
                            connBssid = Mac(conn.wlanAssociationAttributes.dot11Bssid);
                            connRate = Math.Max(conn.wlanAssociationAttributes.ulRxRate, conn.wlanAssociationAttributes.ulTxRate) / 1000.0;
                        }
                    }
                } finally { if (connPtr != IntPtr.Zero) WlanFreeMemory(connPtr); }

                IntPtr bssPtr = IntPtr.Zero;
                try {
                    uint bssErr = WlanGetNetworkBssList(client, ref g, IntPtr.Zero, 3, false, IntPtr.Zero, out bssPtr);
                    if (bssErr != 0 || bssPtr == IntPtr.Zero) { results.Add(new NativeResult(g, connBssid, connRate, Array.Empty<NativeBss>(), bssErr, "WlanGetNetworkBssList")); continue; }
                    uint total = (uint)Marshal.ReadInt32(bssPtr, 0);
                    int count = Marshal.ReadInt32(bssPtr, 4), esz = Marshal.SizeOf<WLAN_BSS_ENTRY>();
                    var list = new List<NativeBss>(count);
                    for (int i = 0; i < count; i++) {
                        long off = 8 + (long)i * esz;
                        if (off + esz > total) break;
                        IntPtr ep = IntPtr.Add(bssPtr, (int)off);
                        var e = Marshal.PtrToStructure<WLAN_BSS_ENTRY>(ep);
                        int slen = e.dot11Ssid.ucSSID != null ? (int)Math.Min(e.dot11Ssid.uSSIDLength, (uint)e.dot11Ssid.ucSSID.Length) : 0;
                        byte[] sb = slen > 0 ? e.dot11Ssid.ucSSID[..slen] : Array.Empty<byte>();
                        double maxR = 0;
                        if (e.wlanRateSet.usRateSet != null) {
                            int lim = Math.Min((int)(e.wlanRateSet.uRateSetLength / 2), e.wlanRateSet.usRateSet.Length);
                            for (int r = 0; r < lim; r++) maxR = Math.Max(maxR, (e.wlanRateSet.usRateSet[r] & 0x7FFF) * 0.5);
                        }
                        byte[] ie = Array.Empty<byte>();
                        if (e.ulIeSize > 0 && off + e.ulIeOffset + e.ulIeSize <= total) {
                            ie = new byte[e.ulIeSize];
                            Marshal.Copy(IntPtr.Add(ep, (int)e.ulIeOffset), ie, 0, (int)e.ulIeSize);
                        }
                        list.Add(new NativeBss(sb, Mac(e.dot11Bssid), e.dot11BssType, e.lRssi, e.uLinkQuality, e.usCapabilityInformation, e.ulChCenterFrequency, maxR, ie));
                    }
                    results.Add(new NativeResult(g, connBssid, connRate, list.ToArray(), 0, ""));
                } finally { if (bssPtr != IntPtr.Zero) WlanFreeMemory(bssPtr); }
            }
            return results.ToArray();
        } finally { WlanCloseHandle(client, IntPtr.Zero); }
    }
}
'@
        Add-Type -TypeDefinition $csharp -Language CSharp
    }

    $enumIfaces = @([WifiScanNative.WlanClient]::EnumInterfaces())
    if ($enumIfaces.Count -eq 0) { throw 'No wireless interfaces found' }

    $nicMap = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) { $id = $nic.Id.Trim('{', '}'); if ($id) { $nicMap[$id] = $nic.Name } } } catch { }

    $guidToName = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    $ifaceNorm = $Interface.Trim('{', '}')
    $targets = [System.Guid[]]@(foreach ($info in $enumIfaces) {
        $gStr = $info.Guid.ToString('D')
        $name = ($nicMap.ContainsKey($gStr) ? $nicMap[$gStr] : $info.Description)
        if (-not $name) { $name = $gStr }; $guidToName[$gStr] = $name
        if (-not $Interface -or $name -ieq $Interface -or $info.Description -ieq $Interface -or $gStr -ieq $ifaceNorm) { $info.Guid }
    })
    if ($targets.Count -eq 0) { throw "Wireless interface '$Interface' not found" }

    $nets = [System.Collections.Generic.List[object]]::new(); $errs = [System.Collections.Generic.List[string]]::new()
    foreach ($res in [WifiScanNative.WlanClient]::GetNetworks($targets, $Rescan)) {
        $dev = $guidToName[$res.Guid.ToString('D')]
        if ($res.ErrorCode -ne 0) {
            $hint = $res.ErrorCode -eq 5 ? ' (Access denied; on Windows 11 24H2+, enable Location Services for desktop apps)' : ''
            $errs.Add("$($res.ErrorContext) failed on $dev with Win32 error $($res.ErrorCode)$hint"); continue
        }
        foreach ($bss in $res.BssList) {
            $ssid = $bss.SsidBytes.Length -gt 0 ? [System.Text.Encoding]::UTF8.GetString($bss.SsidBytes) : ''
            if (-not $ssid -or [regex]::IsMatch($ssid, '^(?:\x00|\\x00)+$')) { $ssid = '' }
            $inUse = [bool]$res.ConnectedBssid -and ($bss.Bssid -eq $res.ConnectedBssid)
            $freq = $bss.FreqKhz -gt 0 ? [int][Math]::Round($bss.FreqKhz / 1000.0) : $null
            $ie = Get-WlanIeInfo $bss.IeBytes (($bss.CapabilityInformation -band 0x10) -ne 0)
            $ch = $ie.Channel ?? (Get-FreqToChannel $freq)
            $rateMbps = ($inUse -and $res.ConnectedRateMbps -gt 0) ? [double]$res.ConnectedRateMbps : [double]$bss.MaxRateMbps
            $sig = [Math]::Clamp([int]$bss.LinkQuality, 0, 100)
            if ($sig -eq 0 -and $bss.Rssi -lt 0) { $sig = Convert-DbmToPercent ([double]$bss.Rssi) }

            $nets.Add((New-Network -InUse $inUse -Ssid $ssid -Bssid $bss.Bssid `
                -Mode ($bss.BssType -eq 1 ? 'Infra' : ($bss.BssType -eq 2 ? 'Ad-Hoc' : '')) `
                -Channel $ch -FreqMhz $freq -Band (Get-FreqToBand $freq $ch) -Bandwidth $ie.Bandwidth `
                -Rate (Format-RateMbps $rateMbps) -RateMbps $rateMbps -Signal $sig `
                -SignalDbm ([double]$bss.Rssi) -Security $ie.Security -Device $dev))
        }
    }
    if ($errs.Count -gt 0 -and $nets.Count -eq 0) { throw ($errs -join '; ') }
    return , $nets.ToArray()
}

function Get-NetshSecurityLabel {
    param([string]$Auth, [string]$Enc)
    $au = $Auth.Trim().ToUpperInvariant(); $eu = $Enc.Trim().ToUpperInvariant()
    if (-not $au -or $au -eq 'OPEN') { return ($eu -eq 'WEP' ? 'WEP' : 'Open') }
    if ($au -eq 'SHARED' -or $au -eq 'WEP') { return 'WEP' }
    if ($au -eq 'OWE') { return 'OWE' }
    $base = ($au.Contains('WPA2') -and $au.Contains('WPA3')) ? 'WPA2 WPA3' `
        : ($au.Contains('WPA3') ? 'WPA3' : ($au.Contains('WPA2') ? 'WPA2' : ($au.Contains('WPA') ? 'WPA' : $Auth.Trim())))
    return (($au.Contains('ENTERPRISE') -or $au.Contains('802.1X')) ? "$base 802.1X" : $base)
}

function Get-NetshConnectedMap {
    param([string]$Interface)
    $map = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    $proc = Invoke-ExternalCommand 'netsh' (@('wlan', 'show', 'interfaces') + ($Interface ? @("name=$Interface") : @()))
    if (-not $proc -or $proc.ExitCode -ne 0 -or -not $proc.StdOut) { return $map }

    $name = ''; $state = ''; $bssid = ''; $rate = 0.0
    $flush = { if ($name -and $state -ieq 'connected' -and $bssid) { $map[$name] = [pscustomobject]@{ Bssid = $bssid.Replace('-', ':').ToUpperInvariant(); RateMbps = $rate } } }
    foreach ($line in ($proc.StdOut -split "`r?`n")) {
        $m = [regex]::Match($line, '^\s*([^:]+?)\s*:\s?(.*)$'); if (-not $m.Success) { continue }
        $k = $m.Groups[1].Value.Trim(); $v = $m.Groups[2].Value.Trim()
        if ($k -ieq 'Name') { & $flush; $name = $v; $state = ''; $bssid = ''; $rate = 0.0 }
        elseif ($k -ieq 'State') { $state = $v }
        elseif (($k -ieq 'BSSID' -or $k -ieq 'AP BSSID') -and $v -match '^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$') { $bssid = $v }
        elseif ($k -like 'Receive rate*' -or $k -like 'Transmit rate*') {
            $rm = [regex]::Match($v, '\d+(?:\.\d+)?'); if ($rm.Success) { $rate = [Math]::Max($rate, [double]::Parse($rm.Groups[0].Value, $script:Invariant)) }
        }
    }
    & $flush; return $map
}

function ConvertFrom-NetshOutput {
    param([string]$Output, $ConnectedMap = $null)
    if (-not $Output) { return , ([object[]]@()) }
    $nets = [System.Collections.Generic.List[object]]::new()
    $dev = ''; $ssid = ''; $hasSsid = $false; $mode = ''; $auth = ''; $enc = ''; $bssid = ''; $sig = 0; $band = ''; $ch = $null; $maxRate = 0.0

    $flush = {
        if (-not $hasSsid -or -not $bssid) { return }
        $modeOut = $mode -eq 'Infrastructure' ? 'Infra' : ($mode -match '^(?:Adhoc|Independent)$' ? 'Ad-Hoc' : $mode)
        $bm = [regex]::Match($band, '(2\.4|5|6)\s*GHz'); $bandHint = $bm.Success ? "$($bm.Groups[1].Value) GHz" : ''
        $freq = Get-ChannelToFreq $ch $bandHint
        $conn = ($ConnectedMap -and $dev -and $ConnectedMap.ContainsKey($dev)) ? $ConnectedMap[$dev] : $null
        $inUse = [bool]$conn -and ($conn.Bssid -eq $bssid)
        $rate = ($inUse -and $conn.RateMbps -gt 0) ? [double]$conn.RateMbps : $maxRate
        $nets.Add((New-Network -InUse $inUse -Ssid $ssid -Bssid $bssid -Mode $modeOut -Channel $ch -FreqMhz $freq `
            -Band ($bandHint ? $bandHint : (Get-FreqToBand $freq $ch)) -Rate (Format-RateMbps $rate) -RateMbps $rate `
            -Signal $sig -Security (Get-NetshSecurityLabel $auth $enc) -Device $dev))
    }

    foreach ($line in ($Output -split "`r?`n")) {
        $mIf = [regex]::Match($line, '^Interface name\s*:\s?(.*)$')
        if ($mIf.Success) { & $flush; $bssid = ''; $hasSsid = $false; $dev = $mIf.Groups[1].Value.Trim(); continue }
        $mSsid = [regex]::Match($line, '^SSID\s+\d+\s*:\s?(.*)$')
        if ($mSsid.Success) { & $flush; $bssid = ''; $sig = 0; $band = ''; $ch = $null; $maxRate = 0.0; $mode = ''; $auth = ''; $enc = ''; $ssid = $mSsid.Groups[1].Value; $hasSsid = $true; continue }
        $m = [regex]::Match($line, '^\s*([^:]+?)\s*:\s?(.*)$'); if (-not $m.Success) { continue }
        $k = $m.Groups[1].Value.Trim(); $v = $m.Groups[2].Value.Trim()
        switch -Regex ($k) {
            '^BSSID\s+\d+$'   { & $flush; $bssid = $v.Replace('-', ':').ToUpperInvariant(); $sig = 0; $band = ''; $ch = $null; $maxRate = 0.0 }
            '^Network type$'  { $mode = $v }
            '^Authentication$' { $auth = $v }
            '^Encryption$'    { $enc = $v }
            '^Signal$'        { $sm = [regex]::Match($v, '\d+'); if ($sm.Success) { $sig = [Math]::Clamp([int]::Parse($sm.Groups[0].Value, $script:Invariant), 0, 100) } }
            '^Band$'          { $band = $v }
            '^Channel$'       { $ch = Get-PosInt $v }
            '^(?:Basic|Other) rates' { foreach ($rm in [regex]::Matches($v, '\d+(?:\.\d+)?')) { $maxRate = [Math]::Max($maxRate, [double]::Parse($rm.Groups[0].Value, $script:Invariant)) } }
        }
    }
    & $flush; return , $nets.ToArray()
}

function Invoke-NetshScan {
    param([string]$Interface)
    if (-not $IsWindows) { throw 'netsh backend is only supported on Windows' }
    if (-not (Get-Command netsh -CommandType Application -ErrorAction SilentlyContinue)) { throw 'netsh executable not found' }
    $proc = Invoke-ExternalCommand 'netsh' (@('wlan', 'show', 'networks', 'mode=bssid') + ($Interface ? @("interface=$Interface") : @()))
    if ($proc.ExitCode -ne 0) { throw "netsh failed: $(Get-CommandErrorText $proc)" }
    return , (ConvertFrom-NetshOutput $proc.StdOut (Get-NetshConnectedMap $Interface))
}

function Invoke-WifiScan {
    param([string]$Backend, [string]$Interface, [string]$Rescan)
    switch ($Backend) {
        'nmcli'   { return , (Invoke-NmcliScan $Interface $Rescan) }
        'iw'      { return , (Invoke-IwScan $Interface $Rescan) }
        'wlanapi' { return , (Invoke-WlanApiScan $Interface $Rescan) }
        'netsh'   { return , (Invoke-NetshScan $Interface) }
    }
    if ($IsWindows) {
        try { return , (Invoke-WlanApiScan $Interface $Rescan) } catch {
            $e1 = $_.Exception.Message
            try { return , (Invoke-NetshScan $Interface) } catch {
                throw "Failed to scan Wi-Fi networks.`n  - $e1`n  - $($_.Exception.Message)`nTip: ensure WLAN AutoConfig (Wlansvc) is running and Location Services are enabled on Windows 11 24H2+."
            }
        }
    }
    try { return , (Invoke-NmcliScan $Interface $Rescan) } catch {
        $e1 = $_.Exception.Message
        try { return , (Invoke-IwScan $Interface $Rescan) } catch {
            throw "Failed to scan Wi-Fi networks.`n  - $e1`n  - $($_.Exception.Message)`nTip: ensure NetworkManager is running or try running with sudo if using iw."
        }
    }
}

function Select-BandNetworks {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Networks, [string]$Band)
    if (-not $Networks -or $Networks.Count -eq 0) { return , ([object[]]@()) }
    if (-not $Band) { return , $Networks }
    $out = @($Networks | Where-Object { $_.band -eq "$Band GHz" })
    return , $out
}

function Get-UniqueNetworks {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Networks)
    if (-not $Networks -or $Networks.Count -eq 0) { return , ([object[]]@()) }
    $best = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $order = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $Networks.Count; $i++) {
        $n = $Networks[$i]
        $key = $n.ssid ? ('S:' + $n.ssid) : ($n.bssid ? ('B:' + $n.bssid) : "B:__hidden_$i")
        if (-not $best.ContainsKey($key)) { $best[$key] = $n; $order.Add($key); continue }
        $p = $best[$key]
        if (($n.in_use -and -not $p.in_use) -or (($n.in_use -eq $p.in_use) -and (
            ($n.signal -gt $p.signal) -or ($n.signal -eq $p.signal -and $n.rate_mbps -gt $p.rate_mbps)))) { $best[$key] = $n }
    }
    $out = @(foreach ($k in $order) { $best[$k] })
    return , $out
}

function Sort-Networks {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Networks, [string]$SortBy = 'signal', [bool]$Reverse = $false)
    if (-not $Networks -or $Networks.Count -eq 0) { return , ([object[]]@()) }
    $desc = ($SortBy -eq 'signal' -or $SortBy -eq 'rate') -xor $Reverse
    $i = 0
    $wrapped = foreach ($n in $Networks) {
        $hidden = [string]::IsNullOrEmpty($n.ssid)
        $ch = $null -ne $n.channel ? [int]$n.channel : 0
        $fq = $null -ne $n.freq_mhz ? [int]$n.freq_mhz : 0
        $pg = ($SortBy -eq 'ssid' -and $hidden) -or ($SortBy -eq 'channel' -and $ch -eq 0) -or ($SortBy -eq 'freq' -and $fq -eq 0) ? 1 : 0
        $pv = switch ($SortBy) {
            'signal' { [int]$n.signal }; 'rate' { [double]$n.rate_mbps }; 'ssid' { $n.ssid.ToLowerInvariant() }
            'channel' { $ch }; 'freq' { $fq }; 'security' { $n.security.ToLowerInvariant() }
        }
        [pscustomobject]@{ PG = $pg; PV = $pv; TE = ($hidden ? 1 : 0); TS = $n.ssid.ToLowerInvariant(); TB = $n.bssid; TI = ($i++); Net = $n }
    }
    $sorted = @($wrapped | Sort-Object -Property @(
        @{ Expression = { $_.PG }; Descending = $false }, @{ Expression = { $_.PV }; Descending = $desc },
        @{ Expression = { $_.TE }; Descending = $false }, @{ Expression = { $_.TS }; Descending = $false },
        @{ Expression = { $_.TB }; Descending = $false }, @{ Expression = { $_.TI }; Descending = $false }
    ) | ForEach-Object Net)
    return , $sorted
}

function Format-NetworkTable {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Networks, [bool]$ShowDetails = $false, [bool]$UseColor = $false, $UnicodeOk = $null)
    if (-not $Networks -or $Networks.Count -eq 0) { return 'No Wi-Fi networks found.' }
    $uFlag = [bool]($UnicodeOk ?? (Test-UnicodeSupport))
    $paint = { param($txt, $ansi) ($UseColor -and $ansi) ? "$ansi$txt`e[0m" : $txt }
    $rowAnsi = { param($n) $n.in_use ? "`e[1;36m" : '' }
    $sigAnsi = { param($n) ($n.in_use ? "`e[1;" : "`e[") + ($n.signal -ge 70 ? '32m' : ($n.signal -ge 40 ? '33m' : '31m')) }

    $cols = @(
        @{ Label = '*';        Expression = { & $paint ($_.in_use ? '*' : '') (& $rowAnsi $_) } }
        @{ Label = 'SSID';     Expression = { & $paint ($_.ssid ? $_.ssid : '<hidden>') ($_.ssid ? (& $rowAnsi $_) : ($_.in_use ? "`e[1;36m" : "`e[2m")) } }
        @{ Label = 'BSSID';    Expression = { & $paint ($_.bssid ? $_.bssid : '-') (& $rowAnsi $_) } }
        @{ Label = 'BAND';     Expression = { & $paint ($_.band ? $_.band : '-') (& $rowAnsi $_) } }
        @{ Label = 'CH';       Alignment = 'Right'; Expression = { & $paint ($null -ne $_.channel ? [string]$_.channel : '-') (& $rowAnsi $_) } }
        @{ Label = 'FREQ';     Alignment = 'Right'; Expression = { & $paint ($null -ne $_.freq_mhz ? "$($_.freq_mhz) MHz" : '-') (& $rowAnsi $_) } }
        @{ Label = 'RATE';     Alignment = 'Right'; Expression = { & $paint ($_.rate ? $_.rate : '-') (& $rowAnsi $_) } }
        @{ Label = 'SIGNAL';   Alignment = 'Right'; Expression = { $s = ($ShowDetails -and $null -ne $_.signal_dbm) ? "$($_.signal)% ($([Math]::Round([double]$_.signal_dbm).ToString('0', $script:Invariant)) dBm)" : "$($_.signal)%"; & $paint $s (& $sigAnsi $_) } }
        @{ Label = 'BARS';     Expression = { & $paint (Get-SignalBars ([int]$_.signal) $uFlag) (& $sigAnsi $_) } }
        @{ Label = 'SECURITY'; Expression = { & $paint ($_.security ? $_.security : 'Open') (& $rowAnsi $_) } }
    )
    if ($ShowDetails) {
        $cols += @(
            @{ Label = 'WIDTH';  Alignment = 'Right'; Expression = { & $paint ($_.bandwidth ? $_.bandwidth : '-') (& $rowAnsi $_) } }
            @{ Label = 'MODE';   Expression = { & $paint ($_.mode ? $_.mode : '-') (& $rowAnsi $_) } }
            @{ Label = 'DEVICE'; Expression = { & $paint ($_.device ? $_.device : '-') (& $rowAnsi $_) } }
        )
    }

    $prevRender = $PSStyle.OutputRendering
    $PSStyle.OutputRendering = $UseColor ? 'Ansi' : 'PlainText'
    try {
        $table = ($Networks | Format-Table -Property $cols -AutoSize | Out-String -Width 4096).Trim("`r", "`n")
    } finally {
        $PSStyle.OutputRendering = $prevRender
    }

    $uniqueSsids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($n in $Networks) { if ($n.ssid) { [void]$uniqueSsids.Add($n.ssid) } }
    return "$table`n`nFound $($Networks.Count) access point(s) ($($uniqueSsids.Count) unique SSID(s))."
}

function Invoke-Main {
    param(
        [string]$Interface = '', [bool]$Rescan = $false, [bool]$NoRescan = $false,
        [string]$Band = '', [string]$Sort = 'signal', [bool]$Reverse = $false,
        [bool]$Unique = $false, [bool]$ShowDetails = $false, [bool]$Json = $false,
        [bool]$NoColor = $false, [string]$Backend = 'auto'
    )
    if ($Rescan -and $NoRescan) {
        [Console]::Error.WriteLine('Error: -Rescan and -NoRescan cannot be used together.')
        return [pscustomobject]@{ ExitCode = 2; Output = $null }
    }
    $rescanMode = $Rescan ? 'yes' : ($NoRescan ? 'no' : 'auto')
    try { $networks = Invoke-WifiScan $Backend $Interface $rescanMode } catch {
        [Console]::Error.WriteLine("Error: $($_.Exception.Message)")
        return [pscustomobject]@{ ExitCode = 1; Output = $null }
    }

    $networks = Select-BandNetworks $networks $Band
    if ($Unique) { $networks = Get-UniqueNetworks $networks }
    $networks = Sort-Networks $networks $Sort $Reverse
    if ($Json) {
        return [pscustomobject]@{ ExitCode = 0; Output = ($networks.Count -eq 0 ? '[]' : (ConvertTo-Json -InputObject $networks -Depth 4)) }
    }

    $useColor = -not $NoColor -and -not $env:NO_COLOR -and $(try { -not [Console]::IsOutputRedirected } catch { $false })
    return [pscustomobject]@{ ExitCode = 0; Output = (Format-NetworkTable $networks $ShowDetails $useColor) }
}

if ($MyInvocation.InvocationName -ne '.') {
    $res = Invoke-Main $Interface ([bool]$Rescan) ([bool]$NoRescan) $Band $Sort ([bool]$Reverse) ([bool]$Unique) ([bool]$Verbose) ([bool]$Json) ([bool]$NoColor) $Backend
    if ($null -ne $res.Output) { Write-Output $res.Output }
    exit $res.ExitCode
}
