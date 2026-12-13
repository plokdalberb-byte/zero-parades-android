$ErrorActionPreference = 'Stop'
$root = '/sdcard/Android/data/ch.zp.port/files'
node tools/verify-turbo.cjs
if ($LASTEXITCODE) {throw 'PC verification failed'}
$manifest = Get-Content out/turbo/turbo.txt
$source = "$root/game/ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64"
foreach ($row in $manifest) {
    $group,$file,$originalSize,$originalHash,$size,$hash = $row.Split(' ')
    if ((adb shell sha256sum "$source/$file").Split(' ')[0] -ne $originalHash) {throw "Source mismatch $file"}
}
adb shell mkdir -p "$root/world-v6"
adb push --sync out/turbo/base out/turbo/contact out/turbo/characters "$root/world-v6/" 
if ($LASTEXITCODE) {throw 'ADB push failed'}
foreach ($row in $manifest) {
    $group,$file,$originalSize,$originalHash,$size,$hash = $row.Split(' ')
    if ((adb shell sha256sum "$root/world-v6/$group/$file").Split(' ')[0] -ne $hash) {throw "Invalid $file"}
}
adb push out/turbo/turbo.txt "$root/world-v6/verified.txt"
if ($LASTEXITCODE) {throw 'Verification receipt failed'}
Write-Output 'All Turbo bundles verified on device'