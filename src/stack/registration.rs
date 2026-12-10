//! Registered stacks. `stack up` records each stack's resolved definition,
//! the [`Stack`] it parsed with host paths made absolute, as JSON in
//! `state_dir/stacks/<stack>/stack.json`; `stack down` removes it. Units,
//! the firewall and every other stack command read only this, never the
//! stack file. Read and write it only while holding the [`StacksLock`].

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use super::file::Stack;
use super::{StacksLock, create_private_dir, write_private_file};
use crate::config::valid_pool_name;

pub const REGISTRATION_FILE: &str = "stack.json";

pub fn path(lock: &StacksLock, stack: &str) -> PathBuf {
    lock.dir().join(stack).join(REGISTRATION_FILE)
}

/// Records `stack` as registered, replacing an earlier registration whole.
pub fn save(lock: &StacksLock, stack: &Stack) -> Result<()> {
    stack.validate()?;
    let file = path(lock, &stack.name);
    if let Some(dir) = file.parent() {
        create_private_dir(dir)?;
    }
    write_private_file(&file, &serde_json::to_vec_pretty(stack)?)
}

/// Removes the stack's registration; false if it had none.
// [spec:ars:req:stack.cli.down]
pub fn remove(lock: &StacksLock, stack: &str) -> Result<bool> {
    let file = path(lock, stack);
    match fs::remove_file(&file) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("removing {}", file.display())),
    }
}

/// The stack's registration, or nothing if it is not registered. A
/// registration that does not parse, validate or carry its own name is an
/// error rather than nothing, so that no command mistakes it for absent.
pub fn load(lock: &StacksLock, name: &str) -> Result<Option<Stack>> {
    let file = path(lock, name);
    let bytes = match fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    let stack: Stack =
        serde_json::from_slice(&bytes).with_context(|| format!("{}", file.display()))?;
    if stack.name != name {
        bail!(
            "{} registers stack {:?}, not {name:?}",
            file.display(),
            stack.name
        );
    }
    stack
        .validate()
        .with_context(|| format!("{}", file.display()))?;
    Ok(Some(stack))
}

/// The names of the registered stacks, sorted. Directories beside them
/// that hold no registration, such as the stacks' image store, are not
/// stacks.
pub fn list(lock: &StacksLock) -> Result<Vec<String>> {
    let entries =
        fs::read_dir(lock.dir()).with_context(|| format!("listing {}", lock.dir().display()))?;
    let mut names = vec![];
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if valid_pool_name(&name) && path(lock, &name).is_file() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Every registered stack, in name order.
pub fn load_all(lock: &StacksLock) -> Result<Vec<Stack>> {
    let mut stacks = vec![];
    for name in list(lock)? {
        stacks.extend(load(lock, &name)?);
    }
    Ok(stacks)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::*;
    use crate::stack::testing::{cicada, temp_dir};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    // [spec:ars:req:stack.network.rules/test]
    // [spec:ars:req:stack.cli.down/test]
    #[test]
    fn registrations_round_trip_privately() {
        let state = temp_dir("registration");
        let lock = StacksLock::acquire(&state).unwrap();
        assert!(list(&lock).unwrap().is_empty());
        assert_eq!(load(&lock, "cicada").unwrap(), None);

        let stack = Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap();
        save(&lock, &stack).unwrap();
        let file = path(&lock, "cicada");
        assert_eq!(file, lock.dir().join("cicada/stack.json"));
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
        assert_eq!(load(&lock, "cicada").unwrap(), Some(stack.clone()));

        // Only directories holding a registration are stacks.
        fs::create_dir_all(lock.dir().join("images/x")).unwrap();
        fs::create_dir_all(lock.dir().join("other")).unwrap();
        fs::write(lock.dir().join("addresses.json"), "{}").unwrap();
        let mut other = stack.clone();
        other.name = "alpha".into();
        save(&lock, &other).unwrap();
        assert_eq!(list(&lock).unwrap(), ["alpha", "cicada"]);
        let names: Vec<String> = load_all(&lock)
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["alpha", "cicada"]);

        // A registration that does not carry its own name, or does not
        // validate, is an error, not an absent stack.
        fs::copy(&file, path(&lock, "alpha")).unwrap();
        let e = format!("{:#}", load(&lock, "alpha").unwrap_err());
        assert!(
            e.contains("registers stack \"cicada\", not \"alpha\""),
            "{e}"
        );
        assert!(load_all(&lock).is_err());
        let mut bad = stack.clone();
        let link = bad.services["server"].links["fdb"].clone();
        bad.services["server"].links.insert("nobody".into(), link);
        fs::write(&file, serde_json::to_vec(&bad).unwrap()).unwrap();
        let e = format!("{:#}", load(&lock, "cicada").unwrap_err());
        assert!(e.contains("has no service nobody"), "{e}");
        fs::write(&file, "{ not json").unwrap();
        assert!(load(&lock, "cicada").is_err());

        assert!(remove(&lock, "cicada").unwrap());
        assert!(!remove(&lock, "cicada").unwrap());
        assert_eq!(load(&lock, "cicada").unwrap(), None);
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }
}
