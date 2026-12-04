use std::{fs, os::unix::fs::MetadataExt, path::PathBuf};

use anyhow::Result;

pub(super) struct Executable {
    path: PathBuf,
    running: (u64, u64),
}

impl Executable {
    pub fn current() -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let running = fs::metadata("/proc/self/exe")?;
            let path = fs::read_link("/proc/self/exe")?;
            Ok(Self {
                path: PathBuf::from(path.to_string_lossy().trim_end_matches(" (deleted)")),
                running: (running.dev(), running.ino()),
            })
        }
        #[cfg(target_os = "macos")]
        {
            let path = std::env::current_exe()?;
            let running = fs::metadata(&path)?;
            Ok(Self {
                path,
                running: (running.dev(), running.ino()),
            })
        }
    }

    pub fn replaced(&self) -> bool {
        fs::metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) != self.running)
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
        fs::create_dir(&directory).unwrap();
        let path = directory.join("arsonist");
        fs::write(&path, "old executable").unwrap();
        let metadata = fs::metadata(&path).unwrap();
        let executable = Executable {
            path: path.clone(),
            running: (metadata.dev(), metadata.ino()),
        };
        assert!(!executable.replaced());
        let next = directory.join("replacement");
        fs::write(&next, "new executable").unwrap();
        fs::rename(&next, &path).unwrap();
        assert!(executable.replaced());
        fs::remove_dir_all(directory).unwrap();
    }
}
