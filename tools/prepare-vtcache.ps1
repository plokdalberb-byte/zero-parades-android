param(
    [string]$GameDir = $env:ZP_GAME_DIR,
    [string]$Trace,
    [switch]$Push,
    [switch]$Reuse
)
if (-not $GameDir) { throw 'Specify -GameDir <path-to-ZeroParades> or set ZP_GAME_DIR.' }
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot)
try {
    if (!$Reuse) {
        New-Item -ItemType Directory -Force out | Out-Null
        if ((Get-PSDrive (Get-Item out).PSDrive.Name).Free -lt 4GB) {throw 'Need 4 GiB free on PC'}
        cargo build --locked --release -p vtcache --bin vtcache_cli
        if ($LASTEXITCODE) {throw 'Build failed'}
        & .\target\release\vtcache_cli.exe $GameDir --verify
        if ($LASTEXITCODE) {throw 'Decoder verification failed'}
        $cliArgs = @($GameDir, 'out/tiles.pack')
        if ($Trace) {$cliArgs += $Trace}
        & .\target\release\vtcache_cli.exe @cliArgs
        if ($LASTEXITCODE) {throw 'Cache generation failed'}
    }
    & .\target\release\vtcache_cli.exe $GameDir --index out/tiles.pack
    if ($LASTEXITCODE) {throw 'Route generation failed'}
    if ($Push) {
        $root='/sdcard/Android/data/ch.zp.port/files'
        $free=(adb shell df -k /sdcard | Select-Object -Last 1).Trim() -split '\s+'
        if ([long]$free[3] -lt 3600000) {throw 'Insufficient space'}
        $local=(Get-FileHash out/tiles.pack).Hash
        adb shell mkdir -p "$root/vtcache"
        adb push out/tiles.routes "$root/vtcache/tiles.routes"
        if ($LASTEXITCODE) {throw 'Route push failed'}
        adb push out/tiles.pack "$root/vtcache/tiles.partial"
        if ($LASTEXITCODE -ne 0) {throw 'Push failed'}
        $remote=(adb shell sha256sum "$root/vtcache/tiles.partial").Split(' ')[0]
        if ($local -ne $remote){throw 'Checksum mismatch'}
        adb shell mv "$root/vtcache/tiles.partial" "$root/vtcache/tiles.pack"
        if ($LASTEXITCODE -ne 0) {throw 'Activation failed'}
        Write-Output "Verified $local"
    }
} finally { Pop-Location }
