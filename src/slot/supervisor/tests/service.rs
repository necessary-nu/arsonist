use super::*;

#[test]
fn repeated_service_drains_never_force_a_running_job() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    runtime.job_duration = Duration::from_secs(25);
    signal(&control, 1, Signal::SIGUSR1);
    signal(&control, 2, Signal::SIGUSR1);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Stopped
    );
    assert_eq!(
        control.world.borrow().events,
        [
            "prepare:8192",
            "start",
            "drain",
            "drain",
            "drain",
            "dispose"
        ]
    );
}

// [spec:ars:req:crabapple.host.service/test]
#[test]
fn upgrades_wait_for_completion_and_disposal() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    let before = control.now();
    control.current = format!(
        "backend = 'crabapple'\n[crabapple]\nexecutable = '/Applications/Crabapple.app/Contents/MacOS/crabapple'\n{CONFIG}"
    );
    {
        let mut world = control.world.borrow_mut();
        world.replace_after = usize::MAX;
        world.replace_at = Some(before + Duration::from_secs(2));
    }
    runtime.job_duration = Duration::from_secs(25);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Replaced
    );
    assert_eq!(control.now() - before, Duration::from_secs(25));
    assert_eq!(
        control.world.borrow().events,
        ["prepare:8192", "start", "dispose"]
    );
}

// [spec:ars:req:crabapple.host.platform/test]
#[test]
fn reload_cannot_change_a_supervisors_backend() {
    let (mut control, mut runtime) = fixture([Prepare::Ready, Prepare::Ready]);
    control.world.borrow_mut().replace_after = 2;
    control.configs = [
        CONFIG.into(),
        CONFIG.into(),
        format!(
            "backend = 'crabapple'\n[crabapple]\nexecutable = '/Applications/Crabapple.app/Contents/MacOS/crabapple'\n{}",
            CONFIG.replace("8G", "12G")
        ),
    ]
    .into();
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Replaced
    );
    assert_eq!(
        control.world.borrow().events,
        [
            "prepare:8192",
            "start",
            "dispose",
            "prepare:8192",
            "start",
            "dispose"
        ]
    );
}
