# Build or verify the optional 0.6.2 offline pack without touching the base AOT.
[CmdletBinding()]
param(
    [string]$Game = $env:ZP_GAME_DIR,
    [switch]$Rebuild,
    [switch]$Install
)
if (-not $Game) { throw 'Specify -Game <path-to-ZeroParades> or set ZP_GAME_DIR.' }
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $bin = 'out/world-full-v62.bin'
    if ($Rebuild -or !(Test-Path -LiteralPath $bin)) {
        cargo run -p aot_cli --release -- $Game $bin --modules UnityPlayer.dll,GameAssembly.dll
        if ($LASTEXITCODE) {throw 'PC AOT compilation failed'}
    }
    node tools/index-world-aot.cjs $bin
    if ($LASTEXITCODE) {throw 'AOT index validation failed'}
    $source = Get-Content -Raw -LiteralPath crates/zpruntime/src/world_code.rs
    $digest = (Get-FileHash -LiteralPath "$bin.idx").Hash
    if ($source -notmatch ('INDEX_SHA\s*:\s*&str\s*=\s*"' + $digest + '"')) {
        throw 'Pack does not match the digest pinned in this release. Check compiler and game versions.'
    }
    if ($Install) {
        $dest = '/sdcard/Android/data/ch.zp.port/files'
        $running = adb shell pidof ch.zp.port:game
        if ($running) { throw 'Close the game before replacing the pack.' }
        $space=adb shell df -k /sdcard
        if ($LASTEXITCODE -or $space[-1] -notmatch '^\S+\s+\d+\s+\d+\s+(\d+)' -or [long]$Matches[1] -lt 1300000) {
            throw 'Not enough verified free space on the phone.'
        }
        foreach ($path in @($bin,"$bin.idx")) {
            $name = Split-Path -Leaf $path
            adb push $path "$dest/$name.part"
            if ($LASTEXITCODE) {throw "Transfer failed for $name"}
            $phone = adb shell sha256sum "$dest/$name.part"
            if ($LASTEXITCODE -or $phone -notmatch (Get-FileHash -LiteralPath $path).Hash) {throw "Digest mismatch for $name"}
            adb shell mv "$dest/$name.part" "$dest/$name"
            if ($LASTEXITCODE) {throw "Could not publish $name"}
        }
    }
} finally { Pop-Location }
