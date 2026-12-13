param(
    [Parameter(Mandatory)][string]$InputFile,
    [string]$From = '00:00:00',
    [string]$To = '23:59:59'
)
$ErrorActionPreference = 'Stop'
$intervals = [Collections.Generic.List[double]]::new()
$samples = @{}
Import-Csv -LiteralPath $InputFile | ForEach-Object {
    if ($_.Time -ge $From -and $_.Time -le $To) {
        $intervals.Add([double]$_.IntervalUs / 1000)
        # Process counters are sampled by the host once per poll, not per frame.
        $samples[$_.Time] = $_
    }
}
if (!$intervals.Count) { throw 'No frames in the selected time window' }
# Sliding one-second display windows sampled every 100 ms.
$timeline=[Collections.Generic.List[double]]::new()
$elapsed=0.0
foreach ($dt in $intervals) { $elapsed+=$dt; $timeline.Add($elapsed) }
$left=0
$right=0
$slow=0
$windows=0
for ($edge=1000; $edge -le $elapsed; $edge+=100) {
    while ($right -lt $timeline.Count -and $timeline[$right] -le $edge) { $right++ }
    while ($left -lt $right -and $timeline[$left] -le ($edge-1000)) { $left++ }
    if ($right-$left -lt 10) { $slow++ }
    $windows++
}
$intervals.Sort()
$seconds = ($intervals | Measure-Object -Sum).Sum / 1000
$long = ($intervals | Where-Object { $_ -gt 200 } | Measure-Object).Count
function Get-SampleDelta([string]$Field) {
    $counter = @($samples.Values | Where-Object { $_.$Field -match '^\d+$' } | ForEach-Object { [long]$_.$Field } | Measure-Object -Minimum -Maximum)
    if ($counter.Count -and $counter[0].Count -gt 1) { $counter[0].Maximum - $counter[0].Minimum }
}
$temp = $samples.Values | Where-Object { $_.TempC } | ForEach-Object { [double]$_.TempC } | Measure-Object -Maximum
[PSCustomObject]@{
    Intervals = $intervals.Count
    DurationSec = [math]::Round($seconds, 2)
    Below10FpsSeconds = $slow/10
    Below10FpsPercent = if($windows){ [math]::Round(100*$slow/$windows,2) }
    FPS = [math]::Round($intervals.Count / $seconds, 2)
    P95ms = $intervals[[math]::Floor(0.95 * $intervals.Count)]
    P99ms = $intervals[[math]::Floor(0.99 * $intervals.Count)]
    MaxMs = $intervals[-1]
    Over200ms = $long
    Over200msPerMinute = [math]::Round($long * 60 / $seconds, 2)
    PeakSwapMiB = [math]::Round(($samples.Values | ForEach-Object { [long]$_.SwapKiB } | Measure-Object -Maximum).Maximum / 1024)
    ProcessMajorFaults = Get-SampleDelta 'MajorFaults'
    AppAnonRefaults = Get-SampleDelta 'AppAnonRefaults'
    SystemSwapInPages = Get-SampleDelta 'SystemSwapInPages'
    MeanCpuPct = [math]::Round(($samples.Values | Measure-Object -Property CpuPct -Average).Average)
    PeakCpuTempC = $temp.Maximum
}
