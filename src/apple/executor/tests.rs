use super::*;

#[test]
fn a_reap_timeout_preserves_the_child_for_retry() {
    let child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let (control, _peer) = UnixStream::pair().unwrap();
    let channel = Channel::inherited(control.as_raw_fd(), nix::unistd::geteuid().as_raw()).unwrap();
    let mut executor = Executor {
        child,
        logs: Logs::pipe().unwrap().0,
        channel,
        boot: "test".into(),
        command_sequence: 1,
        event_sequence: 1,
        state: Some(State::Stopped),
    };
    assert!(executor.finish(Duration::ZERO).is_err());
    assert!(executor.exited().unwrap().is_none());
    executor.child.stdin.take();
    assert!(executor.finish(Duration::from_secs(2)).unwrap().success());
    assert!(executor.finish(Duration::ZERO).unwrap().success());
}

#[test]
fn invalid_events_cannot_advance_current_boot() {
    let mut state = Some(State::Starting);
    let mut sequence = 2;
    let mut event = Event {
        version: VERSION,
        boot_id: "old-boot".into(),
        sequence: 2,
        kind: EventKind::VmState,
        state: State::Running,
        message: None,
    };
    assert!(accept_event("current", &mut sequence, &mut state, &event).is_err());
    event.boot_id = "current".into();
    event.sequence = 1;
    assert!(accept_event("current", &mut sequence, &mut state, &event).is_err());
    event.sequence = 2;
    event.kind = EventKind::CommandRejected;
    assert!(accept_event("current", &mut sequence, &mut state, &event).is_err());
    assert_eq!((sequence, state), (2, Some(State::Starting)));
    event.kind = EventKind::VmState;
    accept_event("current", &mut sequence, &mut state, &event).unwrap();
    assert_eq!((sequence, state), (3, Some(State::Running)));
    assert!(accept_event("current", &mut sequence, &mut state, &event).is_err());
}

#[test]
fn terminal_events_end_the_control_session() {
    for terminal in [State::Stopped, State::Failed] {
        let mut state = None;
        let mut sequence = 1;
        for next in [
            State::Configured,
            State::Starting,
            State::Running,
            State::Stopping,
            terminal,
        ] {
            let event = Event {
                version: VERSION,
                boot_id: "boot".into(),
                sequence,
                kind: EventKind::VmState,
                state: next,
                message: None,
            };
            accept_event("boot", &mut sequence, &mut state, &event).unwrap();
            assert_eq!(state, Some(next));
            assert_eq!(sequence, event.sequence + 1);
        }
        let event = Event {
            version: VERSION,
            boot_id: "boot".into(),
            sequence,
            kind: EventKind::VmState,
            state: State::Configured,
            message: None,
        };
        assert!(accept_event("boot", &mut sequence, &mut state, &event).is_err());
        assert_eq!(state, Some(terminal));
        assert_eq!(sequence, event.sequence);
    }
}

#[test]
fn events_require_configuration_and_a_supported_version() {
    let mut state = None;
    let mut sequence = 1;
    let mut event = Event {
        version: VERSION,
        boot_id: "boot".into(),
        sequence,
        kind: EventKind::VmState,
        state: State::Running,
        message: None,
    };
    assert!(accept_event("boot", &mut sequence, &mut state, &event).is_err());
    event.state = State::Configured;
    event.version += 1;
    assert!(accept_event("boot", &mut sequence, &mut state, &event).is_err());
    assert_eq!((sequence, state), (1, None));
    event.version = VERSION;
    accept_event("boot", &mut sequence, &mut state, &event).unwrap();
    assert_eq!((sequence, state), (2, Some(State::Configured)));
}
