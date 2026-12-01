#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod native;

fn main() -> std::process::ExitCode {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        if let Err(error) = native::run() {
            eprintln!("{error:#}");
            return std::process::ExitCode::FAILURE;
        }
        std::process::ExitCode::SUCCESS
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        eprintln!("crabapple-probe requires macOS on Apple silicon");
        std::process::ExitCode::FAILURE
    }
}
