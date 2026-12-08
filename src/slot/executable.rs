#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::time::SystemTime;
use std::{fs, path::PathBuf};

use anyhow::Result;

#[cfg(unix)]
type Fingerprint = (u64, u64);
#[cfg(windows)]
type Fingerprint = (u64, Option<SystemTime>);

fn fingerprint(metadata: &fs::Metadata) -> Fingerprint {
    #[cfg(unix)]
    {
        (metadata.dev(), metadata.ino())
    }
    #[cfg(windows)]
    {
        (metadata.len(), metadata.modified().ok())
    }
}

pub(super) struct Executable {
    path: PathBuf,
    running: Fingerprint,
}

impl Executable {
    pub fn current() -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let running = fs::metadata("/proc/self/exe")?;
            let path = fs::read_link("/proc/self/exe")?;
            Ok(Self {
                path: PathBuf::from(path.to_string_lossy().trim_end_matches(" (deleted)")),
                running: fingerprint(&running),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let path = std::env::current_exe()?;
            let running = fs::metadata(&path)?;
            Ok(Self {
                path,
                running: fingerprint(&running),
            })
        }
    }

    pub fn replaced(&self) -> bool {
        fs::metadata(&self.path).is_ok_and(|metadata| fingerprint(&metadata) != self.running)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loaded_executable_matches_its_file() {
        let executable = Executable::current().unwrap();
        assert!(!executable.replaced());
    }

    #[test]
    fn replacement_is_detected_after_atomic_install() {
        let directory =
            std::env::temp_dir().join(format!("arsonist-exe-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let path = directory.join("arsonist");
        fs::write(&path, "old executable").unwrap();
        let metadata = fs::metadata(&path).unwrap();
        let executable = Executable {
            path: path.clone(),
            running: fingerprint(&metadata),
        };
        assert!(!executable.replaced());
        let next = directory.join("replacement");
        fs::write(&next, "new executable with updated bytes").unwrap();
        fs::rename(&next, &path).unwrap();
        assert!(executable.replaced());
        fs::remove_dir_all(directory).unwrap();
    }
}
