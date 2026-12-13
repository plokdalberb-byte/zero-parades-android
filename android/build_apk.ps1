$ErrorActionPreference = 'Stop'

$projRoot = Split-Path $PSScriptRoot
$androidDir = Join-Path $projRoot 'android'
$buildDir = Join-Path $androidDir 'build'
$classDir = Join-Path $buildDir ('classes-' + [guid]::NewGuid().ToString('N'))

$sdk = @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME, (Join-Path $env:LOCALAPPDATA 'Android\Sdk')) |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $sdk) { throw 'Android SDK not found. Set ANDROID_SDK_ROOT or ANDROID_HOME.' }

$bt = Join-Path $sdk 'build-tools\35.0.0'
if (-not (Test-Path $bt)) {
    $bt = Get-ChildItem (Join-Path $sdk 'build-tools') -Directory | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
}
$androidJar = Join-Path $sdk 'platforms\android-35\android.jar'
if (-not (Test-Path $androidJar)) {
    $androidJar = Get-ChildItem (Join-Path $sdk 'platforms\android-*\android.jar') | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
$ndk = $env:ANDROID_NDK_HOME
if (-not $ndk -or -not (Test-Path $ndk)) {
    $ndk = Get-ChildItem (Join-Path $sdk 'ndk') -Directory | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $ndk -or -not (Test-Path $ndk)) { throw 'Android NDK not found. Set ANDROID_NDK_HOME.' }

$llvmBin = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin'
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = Join-Path $llvmBin 'aarch64-linux-android31-clang.cmd'
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_AR = Join-Path $llvmBin 'llvm-ar.exe'

$glslc = Join-Path $ndk 'shader-tools\windows-x86_64\glslc.exe'
$spirvVal = Join-Path $ndk 'shader-tools\windows-x86_64\spirv-val.exe'
$prebuiltSpvDir = Join-Path $projRoot 'crates\vk_bcn_bridge\shaders\spv'

New-Item -ItemType Directory -Force -Path $buildDir, "$buildDir\res_flat", "$classDir", "$buildDir\dex", "$buildDir\stage\lib\arm64-v8a", "$buildDir\stage\assets\shaders", $prebuiltSpvDir | Out-Null

Write-Output "=== 1. Compile BC1-BC7 Vulkan Compute Shaders -> SPIR-V ==="
$shaderNames = @('bcn_decompress', 'bcn_r8', 'bcn_rg8', 'bcn_bc6h')
foreach ($sn in $shaderNames) {
    $compSrc = Join-Path $projRoot "crates\vk_bcn_bridge\shaders\$sn.comp"
    $spvOut = Join-Path $prebuiltSpvDir "$sn.spv"
    $stageOut = Join-Path $buildDir "stage\assets\shaders\$sn.spv"
    if (Test-Path $glslc) {
        & $glslc --target-env=vulkan1.3 --target-spv=spv1.5 -O $compSrc -o $spvOut
        if ($LASTEXITCODE -ne 0) { throw "glslc failed for $sn" }
        if (Test-Path $spirvVal) {
            & $spirvVal --target-env vulkan1.3 $spvOut
            if ($LASTEXITCODE -ne 0) { throw "Invalid shader $sn" }
        }
    } elseif (-not (Test-Path $spvOut)) {
        throw "Neither glslc nor prebuilt shader found for $sn"
    }
    Copy-Item -Force $spvOut $stageOut
    Write-Output "  Prepared SPIR-V: $sn.spv ($((Get-Item $stageOut).Length) bytes)"
}

& "$androidDir\build_driver.ps1"

Write-Output "=== 2. Cross-compile libzpruntime.so (aarch64-linux-android release) ==="
Push-Location $projRoot
cargo build -p zpruntime --target aarch64-linux-android --release
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cargo android build failed" }
Pop-Location
Copy-Item -Force (Join-Path $projRoot 'target\aarch64-linux-android\release\libzpruntime.so') (Join-Path $buildDir 'stage\lib\arm64-v8a\libzpruntime.so')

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

Write-Output "=== 5. Package APK (classes.dex + libzpruntime.so + SPIR-V + optional AOT/world overlays) ==="
$unsignedApk = Join-Path $buildDir 'unsigned.apk'
$packSpecs = New-Object System.Collections.Generic.List[string]
$packSpecs.Add("deflate|classes.dex|$buildDir\dex\classes.dex")
$packSpecs.Add("deflate|lib/arm64-v8a/libzpruntime.so|$buildDir\stage\lib\arm64-v8a\libzpruntime.so")
foreach ($lib in 'zpdriver','adrenotools','main_hook','hook_impl','file_redirect_hook','gsl_alloc_hook') {
    $packSpecs.Add("deflate|lib/arm64-v8a/lib$lib.so|$buildDir\native\libs\lib$lib.so")
}
foreach ($sn in $shaderNames) {
    $spvFile = "$buildDir\stage\assets\shaders\$sn.spv"
    if (Test-Path $spvFile) {
        $packSpecs.Add("store|assets/shaders/$sn.spv|$spvFile")
    }
}
$turboTxt = Join-Path $projRoot 'out\turbo\turbo.txt'
if (Test-Path $turboTxt) {
    $packSpecs.Add("fast|assets/world/turbo.txt|$turboTxt")
}
$world = Join-Path $projRoot 'out\world'
$worldManifest = Join-Path $world 'manifest.txt'
if (Test-Path $worldManifest) {
    $patches = @(Get-Content $worldManifest | ForEach-Object { $_.Split(' ')[1] })
    foreach ($asset in (@('manifest.txt') + $patches)) {
        $assetPath = Join-Path $world $asset
        if (Test-Path $assetPath) {
            $packSpecs.Add("fast|assets/world/$asset|$assetPath")
        }
    }
}
$routes = Join-Path $projRoot 'out\tiles.routes'
if (Test-Path $routes) {
    $packSpecs.Add("deflate|assets/tiles.routes|$routes")
}
$aotSrc = Join-Path $projRoot 'out\zp-aot-arm64.bin'
if (Test-Path $aotSrc) {
    $packSpecs.Add("store|assets/aot/zp-aot-arm64.bin|$aotSrc")
    Write-Output "  Bundled AOT cache: $((Get-Item $aotSrc).Length) bytes"
}
& java (Join-Path $projRoot 'tools\ApkPack.java') "$buildDir\base.apk" $unsignedApk @packSpecs
if ($LASTEXITCODE -ne 0) { throw "ApkPack failed" }

$alignedApk = Join-Path $buildDir 'aligned.apk'
& "$bt\zipalign.exe" -f -P 16 4 $unsignedApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

Write-Output "=== 6. Sign APK ==="
$ks = if ($env:ZP_KEYSTORE) { $env:ZP_KEYSTORE } else { Join-Path $buildDir 'debug.jks' }
$ksPass = if ($env:ZP_KEYSTORE_PASS) { $env:ZP_KEYSTORE_PASS } else { 'android' }
$keyPass = if ($env:ZP_KEY_PASS) { $env:ZP_KEY_PASS } else { $ksPass }
if (-not (Test-Path $ks)) {
    $keytool = (Get-Command keytool.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
    if (-not $keytool) {
        $keytool = Get-ChildItem 'C:\Program Files\Java' -Recurse -Filter 'keytool.exe' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $keytool) { throw "keytool.exe not found in PATH or C:\Program Files\Java" }
    & $keytool -genkeypair -v -keystore $ks -storepass $ksPass -alias zpdebug -keypass $keyPass -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=ZeroParadesPort,O=LocalDev,C=US"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}
$finalApk = Join-Path $projRoot 'out\zero-parades-0.9.1-arm64.apk'
New-Item -ItemType Directory -Force -Path (Split-Path $finalApk) | Out-Null
& "$bt\apksigner.bat" sign --ks $ks --ks-pass "pass:$ksPass" --key-pass "pass:$keyPass" --out $finalApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }
& "$bt\apksigner.bat" verify --verbose $finalApk
if ($LASTEXITCODE -ne 0) { throw "APK signature verification failed" }

# Clean up large temporary build outputs
Remove-Item -Force -ErrorAction SilentlyContinue $unsignedApk, $alignedApk
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $classDir

Write-Output "=== SUCCESS: Built signed APK -> $finalApk ($((Get-Item $finalApk).Length) bytes) ==="
