$ErrorActionPreference = 'Stop'

$projRoot = Split-Path $PSScriptRoot
$androidDir = Join-Path $projRoot 'android'
$buildDir = Join-Path $androidDir 'build'
$classDir = Join-Path $buildDir ('classes-' + [guid]::NewGuid().ToString('N'))
$sdk = '$env:ANDROID_HOME'
$bt = Join-Path $sdk 'build-tools\35.0.0'
$androidJar = Join-Path $sdk 'platforms\android-35\android.jar'
$ndk = Join-Path $sdk 'ndk\27.2.12479018'
$glslc = Join-Path $ndk 'shader-tools\windows-x86_64\glslc.exe'

New-Item -ItemType Directory -Force -Path $buildDir, "$buildDir\res_flat", "$classDir", "$buildDir\dex", "$buildDir\stage\lib\arm64-v8a", "$buildDir\stage\assets\shaders", "$buildDir\stage\assets\aot" | Out-Null

Write-Output "=== 1. Compile BC1-BC7 Vulkan Compute Shaders -> SPIR-V ==="
$shaderNames = @('bcn_decompress', 'bcn_r8', 'bcn_rg8', 'bcn_bc6h')
if (Test-Path $glslc) {
    foreach ($sn in $shaderNames) {
        $compSrc = Join-Path $projRoot "crates\vk_bcn_bridge\shaders\$sn.comp"
        $spvOut = Join-Path $buildDir "stage\assets\shaders\$sn.spv"
        & $glslc --target-env=vulkan1.3 --target-spv=spv1.5 -O $compSrc -o $spvOut
        if ($LASTEXITCODE -ne 0) { throw "glslc failed for $sn" }
        & "$ndk\shader-tools\windows-x86_64\spirv-val.exe" --target-env vulkan1.3 $spvOut
        if ($LASTEXITCODE -ne 0) { throw "Invalid shader $sn" }
        Write-Output "  Compiled SPIR-V: $sn.spv ($((Get-Item $spvOut).Length) bytes)"
    }
} else {
    throw "glslc not found at $glslc"
}

& "$androidDir\build_driver.ps1"

Write-Output "=== 2. Cross-compile libzpruntime.so (aarch64-linux-android release) ==="
Push-Location $projRoot
cargo build -p zpruntime --target aarch64-linux-android --release
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cargo android build failed" }
Pop-Location
Copy-Item -Force (Join-Path $projRoot 'target\aarch64-linux-android\release\libzpruntime.so') (Join-Path $buildDir 'stage\lib\arm64-v8a\libzpruntime.so')

# Include generated AOT bundle directly from out\ without duplicating into stage\
$aotSrc = Join-Path $projRoot 'out\zp-aot-arm64.bin'

Write-Output "=== 3. Compile Android resources with aapt2 ==="
& "$bt\aapt2.exe" compile --dir "$androidDir\res" -o "$buildDir\res.zip"
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }
& "$bt\aapt2.exe" link -o "$buildDir\base.apk" -I $androidJar --manifest "$androidDir\AndroidManifest.xml" --java "$buildDir\gen" "$buildDir\res.zip"
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Write-Output "=== 4. Compile Java sources + convert to classes.dex (d8) ==="
$javaFiles = @(Get-ChildItem "$androidDir\src" -Recurse -Filter '*.java' | ForEach-Object { $_.FullName })
$genFiles = @(Get-ChildItem "$buildDir\gen" -Recurse -Filter '*.java' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
& javac -encoding UTF-8 --release 11 -cp $androidJar -d "$classDir" ($javaFiles + $genFiles)
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

$classFiles = @(Get-ChildItem "$classDir" -Recurse -Filter '*.class' | ForEach-Object { $_.FullName })
& "$bt\d8.bat" --min-api 31 --lib $androidJar --output "$buildDir\dex" $classFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

Write-Output "=== 5. Package APK (classes.dex + libzpruntime.so + SPIR-V + AOT) ==="
$unsignedApk = Join-Path $buildDir 'unsigned.apk'
$packSpecs = New-Object System.Collections.Generic.List[string]
$packSpecs.Add("deflate|classes.dex|$buildDir\dex\classes.dex")
$packSpecs.Add("deflate|lib/arm64-v8a/libzpruntime.so|$buildDir\stage\lib\arm64-v8a\libzpruntime.so")
foreach ($lib in 'zpdriver','adrenotools','main_hook','hook_impl','file_redirect_hook','gsl_alloc_hook') {
    $packSpecs.Add("deflate|lib/arm64-v8a/lib$lib.so|$buildDir\native\libs\lib$lib.so")
}
$hotSo = Join-Path $buildDir 'native\libs\libzphot.so'
if (Test-Path $hotSo) {
    $packSpecs.Add("deflate|lib/arm64-v8a/libzphot.so|$hotSo")
    Write-Output "  Bundled RO hot AOT libzphot.so: $((Get-Item $hotSo).Length) bytes"
}
foreach ($sn in $shaderNames) {
    $spvFile = "$buildDir\stage\assets\shaders\$sn.spv"
    if (Test-Path $spvFile) {
        $packSpecs.Add("store|assets/shaders/$sn.spv|$spvFile")
    }
}
$routes = Join-Path $projRoot 'out\tiles.routes'
if (Test-Path $routes) {
    $packSpecs.Add("deflate|assets/tiles.routes|$routes")
}
if (-not (Test-Path $hotSo) -and (Test-Path $aotSrc)) {
    $packSpecs.Add("store|assets/aot/zp-aot-arm64.bin|$aotSrc")
    Write-Output "  Bundled AOT cache: $((Get-Item $aotSrc).Length) bytes"
}
& java (Join-Path $projRoot 'tools\ApkPack.java') "$buildDir\base.apk" $unsignedApk @packSpecs
if ($LASTEXITCODE -ne 0) { throw "ApkPack failed" }

$alignedApk = Join-Path $buildDir 'aligned.apk'
& "$bt\zipalign.exe" -f -P 16 4 $unsignedApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

Write-Output "=== 6. Sign APK with debug keystore ==="
$ks = Join-Path $buildDir 'debug.jks'
if (-not (Test-Path $ks)) {
    $keytool = Get-ChildItem 'C:\Program Files\Java' -Recurse -Filter 'keytool.exe' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    if (-not $keytool) { throw "keytool.exe not found under C:\Program Files\Java" }
    & $keytool -genkeypair -v -keystore $ks -storepass android -alias zpdebug -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=ZeroParadesPort,O=LocalDev,C=US"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}
$finalApk = Join-Path $projRoot 'out\zero-parades-0.9.1-arm64.apk'
New-Item -ItemType Directory -Force -Path (Split-Path $finalApk) | Out-Null
& "$bt\apksigner.bat" sign --ks $ks --ks-pass pass:android --key-pass pass:android --out $finalApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }
& "$bt\apksigner.bat" verify --verbose $finalApk
if ($LASTEXITCODE -ne 0) { throw "APK signature verification failed" }
Remove-Item -Force -ErrorAction SilentlyContinue $unsignedApk, $alignedApk
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $classDir
Write-Output "=== SUCCESS: Built signed APK -> $finalApk ($((Get-Item $finalApk).Length) bytes) ==="
