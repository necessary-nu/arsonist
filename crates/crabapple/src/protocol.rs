use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::path::{Component, PathBuf};

pub const VERSION: u32 = 1;
pub const MAX_FRAME: usize = 64 * 1024;

// [spec:ars:req:crabapple.executor.config]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub version: u32,
    pub boot_id: String,
    pub directory: PathBuf,
    pub cpu_count: u16,
    pub memory_mib: u64,
    pub hardware_model: String,
    pub machine_identifier: String,
    pub mac_address: String,
    #[serde(default)]
    pub cache: bool,
}

impl Launch {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "unsupported configuration version");
        ensure!(
            !self.boot_id.is_empty()
                && self.boot_id.len() <= 128
                && self
                    .boot_id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
            "invalid boot identity"
        );
        ensure!(
            self.directory.is_absolute()
                && self
                    .directory
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
            "boot directory must be an absolute path without traversal"
        );
        ensure!(self.cpu_count > 0, "CPU count must be positive");
        ensure!(
            self.memory_mib > 0 && self.memory_mib.checked_mul(1024 * 1024).is_some(),
            "invalid memory size"
        );
        for encoded in [&self.hardware_model, &self.machine_identifier] {
            ensure!(
                !encoded.is_empty() && encoded.len() <= 16 * 1024,
                "invalid platform data length"
            );
            ensure!(!STANDARD.decode(encoded)?.is_empty(), "empty platform data");
        }
        let octets: Vec<_> = self.mac_address.split(':').collect();
        ensure!(
            octets.len() == 6
                && octets
                    .iter()
                    .all(|v| v.len() == 2 && u8::from_str_radix(v, 16).is_ok()),
            "invalid MAC address"
        );
        let first = u8::from_str_radix(octets[0], 16)?;
        ensure!(
            first & 1 == 0 && self.mac_address != "00:00:00:00:00:00",
            "MAC address must be nonzero unicast"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Start,
    Stop,
    Status,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub version: u32,
    pub boot_id: String,
    pub sequence: u64,
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Configured,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    VmState,
    CommandRejected,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub version: u32,
    pub boot_id: String,
    pub sequence: u64,
    pub kind: EventKind,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// The inherited private socket authenticates the session; these fields only bind and order it.
// [spec:ars:req:crabapple.executor.control]
pub struct Session {
    boot_id: String,
    next_command: u64,
    next_event: u64,
    state: State,
}

impl Session {
    pub fn new(boot_id: String) -> Self {
        Self {
            boot_id,
            next_command: 1,
            next_event: 1,
            state: State::Configured,
        }
    }

    pub fn accept(&mut self, command: &Command) -> Result<Action> {
        ensure!(command.version == VERSION, "unsupported command version");
        ensure!(
            command.boot_id == self.boot_id,
            "command belongs to another boot"
        );
        ensure!(
            command.sequence == self.next_command,
            "out-of-order or replayed command"
        );
        self.next_command = self
            .next_command
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("command sequence exhausted"))?;
        ensure!(
            !matches!(self.state, State::Stopped | State::Failed),
            "boot is terminal"
        );
        ensure!(
            command.action != Action::Start || self.state == State::Configured,
            "VM can only start once"
        );
        Ok(command.action)
    }

    pub fn transition(&mut self, state: State) -> Result<Event> {
        ensure!(
            matches!(
                (self.state, state),
                (
                    State::Configured,
                    State::Starting | State::Stopped | State::Failed
                ) | (State::Starting, State::Running | State::Failed)
                    | (
                        State::Running,
                        State::Stopping | State::Stopped | State::Failed
                    )
                    | (State::Stopping, State::Stopped | State::Failed)
            ),
            "invalid VM state transition"
        );
        self.state = state;
        self.event(EventKind::VmState, None)
    }

    pub fn event(&mut self, kind: EventKind, message: Option<String>) -> Result<Event> {
        let sequence = self.next_event;
        self.next_event = sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("event sequence exhausted"))?;
        Ok(Event {
            version: VERSION,
            boot_id: self.boot_id.clone(),
            sequence,
            kind,
            state: self.state,
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn launch() -> Launch {
        Launch {
            version: VERSION,
            boot_id: "slot-1-boot-9".into(),
            directory: "/private/boot".into(),
            cpu_count: 4,
            memory_mib: 8192,
            hardware_model: "AQ==".into(),
            machine_identifier: "Ag==".into(),
            mac_address: "02:43:52:41:42:01".into(),
            cache: false,
        }
    }

    // [spec:ars:req:crabapple.executor.config/test]
    #[test]
    fn rejects_invalid_resources_and_extra_device_requests() {
        let valid = launch();
        valid.validate().unwrap();
        for (key, value) in [
            ("version", json!(2)),
            ("directory", json!("relative")),
            ("directory", json!("/private/../other")),
            ("memory_mib", json!(u64::MAX)),
            ("cpu_count", json!(0)),
            ("boot_id", json!("")),
            ("mac_address", json!("ff:ff:ff:ff:ff:ff")),
            ("hardware_model", json!("not base64")),
            ("machine_identifier", json!("")),
        ] {
            let mut value_json = serde_json::to_value(&valid).unwrap();
            value_json[key] = value;
            assert!(
                serde_json::from_value::<Launch>(value_json)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{key}"
            );
        }
        let mut extra = serde_json::to_value(&valid).unwrap();
        extra["shared_directories"] = json!(["/Users"]);
        assert!(serde_json::from_value::<Launch>(extra).is_err());
        let mut cache = serde_json::to_value(&valid).unwrap();
        cache.as_object_mut().unwrap().remove("cache");
        assert!(
            !serde_json::from_value::<Launch>(cache.clone())
                .unwrap()
                .cache
        );
        cache["cache"] = json!(true);
        assert!(
            serde_json::from_value::<Launch>(cache.clone())
                .unwrap()
                .cache
        );
        cache["cache"] = json!("/other-slot/cache.img");
        assert!(serde_json::from_value::<Launch>(cache).is_err());
    }

    // [spec:ars:req:crabapple.executor.control/test]
    #[test]
    fn stale_commands_do_not_change_boot_state() {
        let mut session = Session::new("boot-a".into());
        let mut command = Command {
            version: VERSION,
            boot_id: "boot-b".into(),
            sequence: 1,
            action: Action::Start,
        };
        assert!(session.accept(&command).is_err());
        command.boot_id = "boot-a".into();
        command.sequence = 2;
        assert!(session.accept(&command).is_err());
        command.sequence = 1;
        assert_eq!(session.accept(&command).unwrap(), Action::Start);
        session.transition(State::Starting).unwrap();
        session.transition(State::Running).unwrap();
        command.action = Action::Stop;
        assert!(session.accept(&command).is_err());
        assert_eq!(
            session.event(EventKind::VmState, None).unwrap().state,
            State::Running
        );
        command.sequence = 2;
        assert_eq!(session.accept(&command).unwrap(), Action::Stop);
    }

    // [spec:ars:req:crabapple.executor.process/test]
    #[test]
    fn terminal_boot_cannot_be_restarted() {
        let mut session = Session::new("boot".into());
        session.transition(State::Stopped).unwrap();
        assert!(session.transition(State::Starting).is_err());
        assert!(
            session
                .accept(&Command {
                    version: VERSION,
                    boot_id: "boot".into(),
                    sequence: 1,
                    action: Action::Start
                })
                .is_err()
        );
        let event = session.event(EventKind::VmState, None).unwrap();
        assert_eq!(event.boot_id, "boot");
        assert_eq!(event.state, State::Stopped);
        assert_eq!(event.sequence, 2);
    }
}
