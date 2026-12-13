$ErrorActionPreference = 'Stop'
$root = '/sdcard/Android/data/ch.zp.port/files'
$dest = "$root/world-v7"
$rows = Get-Content out/world-v7/manifest.txt
if ($rows.Count -ne 14) {throw 'incomplete set'}
function Test-DeviceFileHash($path,$expected){
    $sum=adb shell sha256sum $path
    if ($LASTEXITCODE -or $sum.Split(' ')[0] -ne $expected) {throw "Mismatch $path"}
}
$free=(adb shell df -k /sdcard | Select-Object -Last 1) -split '\s+'
if ([long]$free[3] -lt 3145728){throw 'Need 3 GiB free'}
foreach ($line in $rows) {
    $file,$n,$sha,$size,$hash,$parent=$line.Split(' ')
    Test-DeviceFileHash "$root/game/ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64/$file" $sha
    if($parent -ne $sha){Test-DeviceFileHash "$root/world-v6/base/$file" $parent}
    if((Get-FileHash "out/world-v7/$file").Hash -ne $hash){throw "PC mismatch $file"}
}
adb shell mkdir -p $dest
if($LASTEXITCODE){throw 'mkdir'}
foreach($item in Get-ChildItem out/world-v7 -File | Where-Object Name -ne 'manifest.txt'){
    adb push --sync $item.FullName "$dest/$($item.Name)"
    if($LASTEXITCODE){throw 'push failed'}
}
foreach($line in $rows){$file,$n,$sha,$size,$hash,$parent=$line.Split(' '); Test-DeviceFileHash "$dest/$file" $hash}
foreach($dll in 'GameAssembly.dll','UnityPlayer.dll'){
    Test-DeviceFileHash "$dest/$dll.img" (Get-FileHash "out/world-v7/$dll.img").Hash
}
adb push out/world-v7/manifest.txt "$dest/verified.txt"
if($LASTEXITCODE){throw 'receipt'}
Write-Output 'Verified v7'
