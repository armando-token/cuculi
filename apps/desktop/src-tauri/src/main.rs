#![forbid(unsafe_code)]

fn main() {
    println!(
        "{} (SDK v{} placeholder; native Tauri host arrives in M3)",
        antropic_desktop::HOST_NAME,
        antropic_desktop::sdk_major_supported()
    );
}
