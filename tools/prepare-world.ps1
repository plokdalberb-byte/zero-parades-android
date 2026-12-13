param(
    [string]$Game = $env:ZP_GAME_DIR,
    [switch]$UseDeviceProfile
)
if (-not $Game) { throw 'Specify -Game <path-to-ZeroParades> or set ZP_GAME_DIR.' }
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    New-Item -ItemType Directory -Force -Path out | Out-Null
    node tools/world.cjs $Game out/world
    if ($LASTEXITCODE -ne 0) { throw 'World overlay generation failed' }
    $options = @('--limit-per-module','6000','--profile','tools/world-aot.txt')
    if ($UseDeviceProfile) {
        adb pull /sdcard/Android/data/ch.zp.port/files/world-aot-v5.txt out/device-v5.txt
        if ($LASTEXITCODE -ne 0) { throw 'Device profile unavailable' }
        # Limit extra code to the most recently encountered entries in each module.
        $lines = Get-Content out/device-v5.txt
        $selection = foreach ($module in @('UnityPlayer','GameAssembly')) {
            $lines | Where-Object { $_ -match "^$module\.dll [0-9a-f]{1,8}$" } | Select-Object -Last 1500
        }
        if (!$selection) { throw 'No usable entries' }
        Set-Content -Path out/device-selected.txt -Value $selection -Encoding ascii
        $options += @('--profile','out/device-selected.txt')
    }
    cargo run --locked --release -p aot_cli -- $Game out/zp-aot-arm64.bin @options
    if ($LASTEXITCODE -ne 0) { throw 'AOT compilation failed' }
    & ./android/build_apk.ps1
} finally {
    Pop-Location
}
