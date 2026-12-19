use super::*;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

const CONFIG: &str = "[runner]\ncommand = ['echo', 'ok']\n[pools.test]\nimage = 'test-image'\ncount = 1\nmemory = '8G'\n";

struct World {
    now: Instant,
    signals: VecDeque<(Instant, ControlEvent)>,
    events: Vec<String>,
    disposed: usize,
    replace_after: usize,
    replace_at: Option<Instant>,
}

struct TestControl {
    world: Rc<RefCell<World>>,
    configs: VecDeque<String>,
    current: String,
}

impl Control for TestControl {
    fn load(&mut self) -> Result<Config> {
        if let Some(next) = self.configs.pop_front() {
            self.current = next;
        }
        Config::parse(&self.current, Path::new("/test/config.toml"), 4)
    }
    fn replaced(&self) -> bool {
        let world = self.world.borrow();
        world.disposed >= world.replace_after || world.replace_at.is_some_and(|at| world.now >= at)
    }
    fn now(&self) -> Instant {
        self.world.borrow().now
    }
    fn wait(&mut self, timeout: Option<Duration>) -> Result<Option<ControlEvent>> {
        let mut world = self.world.borrow_mut();
        let deadline = timeout.map(|duration| world.now + duration);
        if let Some(&(at, signal)) = world.signals.front()
            && deadline.is_none_or(|deadline| at <= deadline)
        {
            world.now = world.now.max(at);
            world.signals.pop_front();
            return Ok(Some(signal));
        }
        world.now = deadline.expect("test supervisor would block forever");
        Ok(None)
    }
}

enum Prepare {
    Ready,
    Fail,
    Stop,
    Missing,
}

struct TestRuntime {
    world: Rc<RefCell<World>>,
    preparations: VecDeque<Prepare>,
    fail_start: bool,
    fail_dispose: bool,
    job_duration: Duration,
}

impl Runtime for TestRuntime {
    type Boot = TestBoot;
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<TestBoot>> {
        let mut world = self.world.borrow_mut();
        world
            .events
            .push(format!("prepare:{}", config.pool(slot).memory_mib()));
        match self
            .preparations
            .pop_front()
            .expect("unexpected extra boot")
        {
            Prepare::Fail => anyhow::bail!("image preparation failed"),
            Prepare::Missing => return Ok(None),
            Prepare::Stop => {
                let now = world.now;
                world.signals.push_back((now, ControlEvent::Stop));
            }
            Prepare::Ready => {}
        }
        Ok(Some(TestBoot {
            world: self.world.clone(),
            complete_at: world.now + self.job_duration,
            fail_start: std::mem::take(&mut self.fail_start),
            fail_dispose: self.fail_dispose,
            forced: false,
        }))
    }
}

struct TestBoot {
    world: Rc<RefCell<World>>,
    complete_at: Instant,
    fail_start: bool,
    fail_dispose: bool,
    forced: bool,
}

impl Boot for TestBoot {
    fn start(&mut self) -> Result<()> {
        self.world.borrow_mut().events.push("start".into());
        ensure!(!self.fail_start, "failed launch");
        Ok(())
    }
    fn poll(&mut self) -> Result<Option<bool>> {
        Ok(if self.forced {
            Some(false)
        } else if self.world.borrow().now >= self.complete_at {
            Some(true)
        } else {
            None
        })
    }
    fn drain(&mut self) -> Result<()> {
        self.world.borrow_mut().events.push("drain".into());
        Ok(())
    }
    fn force(&mut self) -> Result<()> {
        self.world.borrow_mut().events.push("force".into());
        self.forced = true;
        Ok(())
    }
    fn dispose(&mut self) -> Result<()> {
        let mut world = self.world.borrow_mut();
        world.events.push("dispose".into());
        ensure!(!self.fail_dispose, "cleanup failed");
        world.disposed += 1;
        Ok(())
    }
    fn poll_interval(&self) -> Option<Duration> {
        Some(Duration::from_secs(1))
    }
}

fn fixture(preparations: impl IntoIterator<Item = Prepare>) -> (TestControl, TestRuntime) {
    let world = Rc::new(RefCell::new(World {
        now: Instant::now(),
        signals: VecDeque::new(),
        events: vec![],
        disposed: 0,
        replace_after: 1,
        replace_at: None,
    }));
    (
        TestControl {
            world: world.clone(),
            configs: VecDeque::new(),
            current: CONFIG.into(),
        },
        TestRuntime {
            world,
            preparations: preparations.into_iter().collect(),
            fail_start: false,
            fail_dispose: false,
            job_duration: Duration::from_secs(1),
        },
    )
}

fn signal(control: &TestControl, after: u64, event: ControlEvent) {
    let mut world = control.world.borrow_mut();
    let at = world.now + Duration::from_secs(after);
    world.signals.push_back((at, event));
}

#[test]
fn stop_before_preparation_never_creates_a_boot() {
    let (mut control, mut runtime) = fixture([]);
    signal(&control, 0, ControlEvent::Stop);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Stopped
    );
    assert!(control.world.borrow().events.is_empty());
}

#[test]
fn stop_during_preparation_disposes_without_launch() {
    let (mut control, mut runtime) = fixture([Prepare::Stop]);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Stopped
    );
    assert_eq!(control.world.borrow().events, ["prepare:8192", "dispose"]);
}

#[test]
fn second_stop_forces_without_another_drain() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    runtime.job_duration = Duration::from_secs(100);
    signal(&control, 1, ControlEvent::Stop);
    signal(&control, 2, ControlEvent::Stop);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Stopped
    );
    assert_eq!(
        control.world.borrow().events,
        ["prepare:8192", "start", "drain", "force", "dispose"]
    );
}

#[test]
fn observed_stop_drains_before_polling_more_guest_input() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    let config = Config::parse(CONFIG, Path::new("/test/config.toml"), 4).unwrap();
    let mut boot = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap();
    boot.complete_at = control.now();
    let mut stopping = true;
    assert!(supervise(&mut control, &mut boot, &mut stopping, "test-1").unwrap());
    assert_eq!(control.world.borrow().events, ["prepare:8192", "drain"]);
}

#[test]
fn graceful_stop_retries_until_the_job_finishes() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    runtime.job_duration = Duration::from_secs(25);
    signal(&control, 1, ControlEvent::Stop);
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

#[test]
fn cleanup_failure_prevents_reuse() {
    let (mut control, mut runtime) = fixture([Prepare::Ready, Prepare::Ready]);
    runtime.fail_dispose = true;
    let error = run_with(&mut control, "test-1", &mut runtime).unwrap_err();
    assert!(format!("{error:#}").contains("slot cannot be reused"));
    assert_eq!(
        control.world.borrow().events,
        ["prepare:8192", "start", "dispose"]
    );
}

#[test]
fn preparation_failure_uses_interruptible_backoff() {
    let (mut control, mut runtime) = fixture([Prepare::Fail, Prepare::Ready]);
    let before = control.now();
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Replaced
    );
    assert_eq!(control.now() - before, Duration::from_secs(6));
    assert_eq!(
        control.world.borrow().events,
        ["prepare:8192", "prepare:8192", "start", "dispose"]
    );

    let (mut control, mut runtime) = fixture([Prepare::Fail]);
    signal(&control, 2, ControlEvent::Stop);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Stopped
    );
    assert_eq!(control.world.borrow().events, ["prepare:8192"]);
}

#[test]
fn failed_start_is_disposed_before_retry() {
    let (mut control, mut runtime) = fixture([Prepare::Ready, Prepare::Ready]);
    runtime.fail_start = true;
    control.world.borrow_mut().replace_after = 2;
    let before = control.now();
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Replaced
    );
    assert_eq!(control.now() - before, Duration::from_secs(6));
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

// [spec:ars:req:crabapple.host.service/test]
#[test]
fn reload_preserves_last_valid_config_until_next_boot() {
    let (mut control, mut runtime) = fixture([Prepare::Ready, Prepare::Ready]);
    control.world.borrow_mut().replace_after = 2;
    control.configs = [
        CONFIG.into(),
        "invalid toml".into(),
        CONFIG.replace("8G", "12G"),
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
            "prepare:12288",
            "start",
            "dispose"
        ]
    );
}

#[test]
fn missing_images_allow_reload_before_retry() {
    let (mut control, mut runtime) = fixture([Prepare::Missing, Prepare::Ready]);
    control.configs = [CONFIG.into(), CONFIG.into(), CONFIG.replace("8G", "12G")].into();
    let before = control.now();
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Replaced
    );
    assert_eq!(control.now() - before, Duration::from_secs(31));
    assert_eq!(
        control.world.borrow().events,
        ["prepare:8192", "prepare:12288", "start", "dispose"]
    );
}

#[test]
fn removed_slot_waits_without_starting_again() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    control.world.borrow_mut().replace_after = 2;
    control.configs = [
        CONFIG.into(),
        CONFIG.into(),
        CONFIG.replace("count = 1", "count = 0"),
    ]
    .into();
    signal(&control, 3, ControlEvent::Stop);
    assert_eq!(
        run_with(&mut control, "test-1", &mut runtime).unwrap(),
        Exit::Stopped
    );
    assert_eq!(
        control.world.borrow().events,
        ["prepare:8192", "start", "dispose"]
    );
}

#[test]
fn retries_are_capped_and_success_resets_delay() {
    let (mut control, mut runtime) = fixture([
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Fail,
        Prepare::Ready,
    ]);
    let before = control.now();
    run_with(&mut control, "test-1", &mut runtime).unwrap();
    assert_eq!(control.now() - before, Duration::from_secs(916));

    let (mut control, mut runtime) =
        fixture([Prepare::Fail, Prepare::Ready, Prepare::Fail, Prepare::Ready]);
    control.world.borrow_mut().replace_after = 2;
    let before = control.now();
    run_with(&mut control, "test-1", &mut runtime).unwrap();
    assert_eq!(control.now() - before, Duration::from_secs(12));
}

// [spec:ars:req:crabapple.host.service/test]
#[test]
fn upgrades_wait_for_completion_and_disposal() {
    let (mut control, mut runtime) = fixture([Prepare::Ready]);
    let before = control.now();
    control.current = format!("backend = 'crabapple'\n{CONFIG}");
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

// [spec:ars:req:crabapple.host.platform+1/test]
#[test]
fn reload_cannot_change_a_supervisors_backend() {
    let (mut control, mut runtime) = fixture([Prepare::Ready, Prepare::Ready]);
    control.world.borrow_mut().replace_after = 2;
    control.configs = [
        CONFIG.into(),
        CONFIG.into(),
        format!("backend = 'crabapple'\n{}", CONFIG.replace("8G", "12G")),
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
