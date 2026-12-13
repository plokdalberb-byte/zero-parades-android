$ErrorActionPreference = 'Stop'
$nativeOut = Join-Path $PSScriptRoot 'build\native'
$nativeTools = Join-Path $PSScriptRoot 'build\native-tools'
$cmakeExe = Join-Path $nativeTools 'cmake\data\bin\cmake.exe'
$ninjaExe = Join-Path $nativeTools 'bin\ninja.exe'
if (!(Test-Path $cmakeExe)) { $cmakeExe = (Get-Command cmake.exe).Source }
if (!(Test-Path $ninjaExe)) { $ninjaExe = (Get-Command ninja.exe).Source }

$sdk = @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME, (Join-Path $env:LOCALAPPDATA 'Android\Sdk')) |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
$ndk = $env:ANDROID_NDK_HOME
if (-not $ndk -or -not (Test-Path $ndk)) {
    if ($sdk -and (Test-Path (Join-Path $sdk 'ndk'))) {
        $ndk = Get-ChildItem (Join-Path $sdk 'ndk') -Directory | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
}
if (-not $ndk -or -not (Test-Path $ndk)) {
    throw 'Android NDK not found. Set ANDROID_NDK_HOME or ANDROID_SDK_ROOT.'
}
$toolchain = Join-Path $ndk 'build\cmake\android.toolchain.cmake'
& $cmakeExe -S "$PSScriptRoot\native" -B $nativeOut -G Ninja "-DCMAKE_MAKE_PROGRAM=$ninjaExe" "-DCMAKE_TOOLCHAIN_FILE=$toolchain" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-31 -DANDROID_STL=c++_static -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE) { throw 'Driver configure failed' }
& $cmakeExe --build $nativeOut
if ($LASTEXITCODE) { throw 'Driver build failed' }
