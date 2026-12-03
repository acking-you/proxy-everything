fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/system_proxy/preferences.m");
        cc::Build::new()
            .file("src/system_proxy/preferences.m")
            .flag("-fobjc-arc")
            .compile("proxy_preferences");
        for framework in ["Foundation", "SystemConfiguration", "Security"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
}
