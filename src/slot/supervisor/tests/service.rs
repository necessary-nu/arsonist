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
