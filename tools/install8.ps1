$ErrorActionPreference='Stop'
$root='/sdcard/Android/data/ch.zp.port/files'
$dest="$root/world-v8"
function Confirm-AndroidHash($path,$hash) {
    $s=adb shell sha256sum $path
    if ($LASTEXITCODE -or $s.Split(' ')[0] -ne $hash){throw "Mismatch $path"}
}
$rows=Get-Content out/world-v8/manifest.txt
if ($rows.Count -ne 4 -or (Get-FileHash out/world-v8/manifest.txt).Hash -ne (Get-FileHash crates/win32_hle/src/world8.txt).Hash){throw 'manifest mismatch'}
$free=(adb shell df -k /sdcard | Select-Object -Last 1) -split '\s+'
if ([long]$free[3] -lt 2097152){throw 'Need 2 GiB free'}
Confirm-AndroidHash "$root/world-v7/verified.txt" (Get-FileHash crates/win32_hle/src/world7.txt).Hash
foreach ($line in $rows) {
    $file,$parent,$size,$hash=$line.Split(' ')
    Confirm-AndroidHash "$root/world-v7/$file" $parent
    if((Get-FileHash "out/world-v8/$file").Hash -ne $hash){throw "PC mismatch $file"}
}
adb shell mkdir -p $dest
if($LASTEXITCODE){throw 'mkdir'}
foreach($line in $rows){
    $file,$parent,$size,$hash=$line.Split(' ')
    foreach($part in $file,"$file.ok"){
        adb push --sync "out/world-v8/$part" "$dest/$part"
        if($LASTEXITCODE){throw 'push failed'}
    }
    Confirm-AndroidHash "$dest/$file" $hash
    Confirm-AndroidHash "$dest/$file.ok" (Get-FileHash "out/world-v8/$file.ok").Hash
}
adb push out/world-v8/manifest.txt "$dest/verified.txt"
if($LASTEXITCODE){throw 'receipt'}
Confirm-AndroidHash "$dest/verified.txt" (Get-FileHash out/world-v8/manifest.txt).Hash
Write-Output 'Verified v8'
