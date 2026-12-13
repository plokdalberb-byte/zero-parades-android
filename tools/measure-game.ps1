param(
    [int]$Seconds = 60,
    [string]$OutputFile = "out\frames.csv"
)
$ErrorActionPreference = 'Stop'
$gamePid = (adb shell pidof ch.zp.port:game)
if (!$gamePid) { throw "Game process not running" }
$layer = adb shell dumpsys SurfaceFlinger --list | Where-Object { $_ -match 'SurfaceView.*ch.zp.port.*BLAST' } | Select-Object -Last 1
if ($layer -notmatch '(\w+ SurfaceView\[ch.zp.port/[^\]]+\]\(BLAST\)#\d+)') { throw 'SurfaceView not found' }
$name = $Matches[1]
$group = (adb shell "cat /proc/$gamePid/cgroup" | Where-Object { $_ -match '^\d+:memory:/[a-zA-Z0-9_/]+$' } | Select-Object -First 1) -replace '^\d+:memory:', ''
$refaultCmd = if ($group) { "grep '^workingset_refault_anon ' /dev/memcg$group/memory.stat 2>/dev/null;" } else { "" }
$timer = [Diagnostics.Stopwatch]::StartNew()
$prev = 0L
$lastCpu = 0L
$lastTime = 0
$nextThermal = 0
$temp = ''
$writer = [IO.StreamWriter]::new([IO.Path]::GetFullPath($OutputFile), $false)
try {
    $writer.WriteLine('Time,PresentNs,IntervalUs,SwapKiB,AnonKiB,CpuPct,TempC,MinorFaults,MajorFaults,SystemSwapInPages,AppAnonRefaults')
    while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
        $sample = @(adb shell "if [ -r /proc/$gamePid/stat ]; then date +%T; cat /proc/$gamePid/stat; $refaultCmd grep '^pswpin ' /proc/vmstat 2>/dev/null; grep -E 'VmSwap:|RssAnon:' /proc/$gamePid/status; dumpsys SurfaceFlinger --latency '$name'; fi")
        if (!$sample.Count) { break }
        $stat = $sample[1].Split(' ')
        $minor = $stat[9]
        $major = $stat[11]
        $refault=($sample | Where-Object { $_ -match '^workingset_refault_anon ' }) -replace '\D',''
        $swapin=($sample | Where-Object { $_ -match '^pswpin ' }) -replace '\D',''
        $cpu = [long]$stat[13] + [long]$stat[14]
        $now = $timer.Elapsed.TotalSeconds
        # Android exposes process ticks at USER_HZ=100.
        $pct = [math]::Round(($cpu - $lastCpu)/($now - $lastTime))
        $lastTime = $now
        $lastCpu = $cpu
        if ($now -ge $nextThermal) {
            $reading = adb shell 'dumpsys thermalservice | grep "mName=CPU, mStatus" | tail -n 1'
            if ($reading -match 'mValue=([0-9.]+)') { $temp = $Matches[1] }
            $nextThermal = $now + 10
        }
        $swap = ($sample | Where-Object { $_ -match '^VmSwap:' }) -replace '\D',''
        $anon = ($sample | Where-Object { $_ -match '^RssAnon:' }) -replace '\D',''
        $warm = $prev -eq 0
        foreach ($line in $sample) {
            if ($line -notmatch '^\d+\s+(\d+)\s+\d+') { continue }
            $ns = [long]$Matches[1]
            if ($ns -le $prev -or $ns -eq [long]::MaxValue) { continue }
            if (!$warm) {
                $us = [math]::Round(($ns - $prev) / 1000)
                $writer.WriteLine("$($sample[0]),$ns,$us,$swap,$anon,$pct,$temp,$minor,$major,$swapin,$refault")
            }
            $prev = $ns
        }
        $writer.Flush()
        Start-Sleep -Milliseconds 850
    }
} finally { $writer.Dispose() }
