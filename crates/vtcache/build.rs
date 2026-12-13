fn main() {
    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-changed=crunch.cpp");
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
    let mut b = cc::Build::new();
    b.cpp(true)
        .file("crunch.cpp")
        .warnings(false)
        .opt_level(3)
        .define("NDEBUG", None);
    if std::env::var("TARGET").unwrap() == "aarch64-linux-android" {
        let ndk = std::env::var_os("ANDROID_NDK_HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
                    .join("Android/Sdk/ndk/27.2.12479018")
            });
        let bin = ndk.join("toolchains/llvm/prebuilt/windows-x86_64/bin");
        b.compiler(bin.join("clang++.exe"))
            .archiver(bin.join("llvm-ar.exe"))
            .flag("--target=aarch64-linux-android31")
            .flag("-fno-strict-aliasing")
            .flag("-fno-exceptions")
            .flag("-fno-rtti")
            .flag("-fvisibility=hidden")
            .cpp_link_stdlib(None);
    } else {
        b.flag_if_supported("-fno-strict-aliasing");
    }
    b.compile("vtcrunch");
}
