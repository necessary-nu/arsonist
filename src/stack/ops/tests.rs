use std::collections::VecDeque;
use std::thread;
use std::time::Instant;

use super::*;
use crate::stack::boots::RUN_LOCK;
use crate::stack::images::store_dir;
use crate::stack::registration::REGISTRATION_FILE;
use crate::stack::supervisor::{RUNNING_FILE, unit_dir};
use crate::stack::testing::{DIGEST, cicada, temp_dir};
use crate::stack::units::parse_instance;
use crate::stack::{HeldLock, StoreLock, stacks_dir};

const SHOW_ALL: &str =
    "show -p Id,LoadState,ActiveState,SubState,Result,Job @fdb @garage @garage-layout @server @ui";

/// Records each call and answers `show` from a queue, or once that is
/// empty with every unit named inactive. Like systemd, it refuses to
/// stop, disable or reset the units in `not_found`, which `show`
/// reports have no unit file.
#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    shows: VecDeque<String>,
    not_found: Vec<String>,
}

impl Systemctl for Fake {
    fn run(&mut self, args: &[&str]) -> Result<String> {
        let call = args
            .join(" ")
            .replace("arsonist-stack@cicada:", "@")
            .replace(".service", "");
        self.calls.push(call);
        let mut named = args
            .iter()
            .filter_map(|a| parse_instance(a).map(|(_, u)| (*a, u)));
        let missing = |unit: &str| self.not_found.iter().any(|n| n == unit);
        Ok(match args[0] {
            "show" => match self.shows.pop_front() {
                Some(text) => text,
                None => named
                    .map(|(inst, u)| {
                        let load = if missing(u) { "not-found" } else { "loaded" };
                        format!(
                            "Id={inst}\nLoadState={load}\nActiveState=inactive\nSubState=dead\nResult=success\nJob=\n"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            },
            "stop" | "disable" | "reset-failed" => {
                if let Some((_, unit)) = named.find(|(_, u)| missing(u)) {
                    bail!("systemctl {}: {unit} not loaded", args[0]);
                }
                String::new()
            }
            _ => String::new(),
        })
    }
}

fn stack() -> Stack {
    Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap()
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn block(unit: &str, load: &str, active: &str, sub: &str) -> String {
    format!(
        "Id={}\nLoadState={load}\nActiveState={active}\nSubState={sub}\nResult=success\nJob=\n",
        instance("cicada", unit)
    )
}

fn show_loads(units: &[(&str, &str, &str, &str)]) -> String {
    units
        .iter()
        .map(|(unit, load, active, sub)| block(unit, load, active, sub))
        .collect::<Vec<_>>()
        .join("\n")
}

fn show(units: &[(&str, &str, &str)]) -> String {
    let loaded: Vec<_> = units
        .iter()
        .map(|&(unit, active, sub)| (unit, "loaded", active, sub))
        .collect();
    show_loads(&loaded)
}

fn host(state: &Path) -> Config {
    Config::parse(
        &format!(
            "state_dir = \"{}\"\n[stacks]\nkernel = \"k@{DIGEST}\"\n",
            state.display()
        ),
        Path::new("c.toml"),
        16,
    )
    .unwrap()
}

fn unit_files(root: &Path) -> UnitFiles {
    let files = UnitFiles {
        dir: root.join("system"),
        wants: root.join("system/multi-user.target.wants"),
    };
    fs::create_dir_all(&files.wants).unwrap();
    files
}

/// What `stack up` has recorded by the time it writes the units.
fn register_at(config: &Config, stack: &Stack) {
    let lock = StacksLock::acquire(&config.state_dir).unwrap();
    registration::save(&lock, stack).unwrap();
    let mut assignments = Assignments::load(&lock).unwrap();
    let subnet = config.stacks().unwrap().subnet;
    assignments.register(stack, subnet).unwrap();
    assignments.save(&lock).unwrap();
}

fn registered(config: &Config) -> Vec<String> {
    registration::list(&StacksLock::acquire(&config.state_dir).unwrap()).unwrap()
}

/// Holds the unit's run lock with a record beside it, as the supervisor
/// of a running VM does.
fn supervise(config: &Config, unit: &str) -> HeldLock {
    let lock = StacksLock::acquire(&config.state_dir).unwrap();
    let dir = unit_dir(lock.dir(), "cicada", unit);
    fs::create_dir_all(&dir).unwrap();
    let run_lock = fs::File::create(dir.join(RUN_LOCK)).unwrap();
    run_lock.try_lock().unwrap();
    let record = RunningRecord {
        image: format!("docker.io/library/ui@{DIGEST}"),
        kernel: format!("k@{DIGEST}"),
        definition: "sha256:0".into(),
        booted_at_unix: 0,
    };
    fs::write(dir.join(RUNNING_FILE), serde_json::to_vec(&record).unwrap()).unwrap();
    HeldLock(run_lock)
}

// [spec:ars:req:stack.cli.up/test]
#[test]
fn up_stops_restarts_in_order_then_starts() {
    let mut sd = Fake::default();
    let plan = UpPlan {
        start: names(&["ui"]),
        restart: names(&["fdb", "server"]),
        leave: names(&["garage"]),
    };
    execute_up(&mut sd, &stack(), &plan).unwrap();
    assert_eq!(
        sd.calls,
        [
            "stop @server",
            "stop @fdb",
            "start --no-block @ui @fdb @server"
        ]
    );
    let mut idle = Fake::default();
    execute_up(&mut idle, &stack(), &UpPlan::default()).unwrap();
    assert!(idle.calls.is_empty());
}

// [spec:ars:req:stack.cli.ops/test]
#[test]
fn start_stop_restart_go_through_systemd() {
    let stack = stack();
    let run = |units: &[&str], act: Act| {
        let mut sd = Fake::default();
        act_on(&mut sd, &stack, &names(units), act).unwrap();
        sd.calls
    };
    assert_eq!(
        run(&[], Act::Start),
        ["start --no-block @fdb @garage @server @ui @garage-layout"]
    );
    assert_eq!(
        run(&[], Act::Stop),
        [
            "stop @ui",
            "stop @server",
            "stop @fdb @garage-layout",
            "stop @garage"
        ]
    );
    assert_eq!(
        run(&["garage-layout"], Act::Restart),
        [
            "stop @server",
            "stop @garage-layout",
            "start --no-block @server @garage-layout"
        ]
    );
    assert_eq!(run(&["ui"], Act::Stop), ["stop @ui"]);
    assert!(act_on(&mut Fake::default(), &stack, &names(&["x"]), Act::Start).is_err());
}

// [spec:ars:def:stack.units/test]
// [spec:ars:req:stack.cli.up/test]
// [spec:ars:req:stack.cli.down/test]
#[test]
fn units_install_enabled_and_uninstall() {
    let root = temp_dir("ops-units");
    let files = unit_files(&root);
    let stack = stack();
    let mut sd = Fake::default();
    let exe = Path::new("/usr/local/bin/arsonist");
    let mut converted = false;
    let mut convert = || {
        assert_eq!(files.installed("cicada")?.len(), 5, "written first");
        converted = true;
        Ok(())
    };
    install_units(
        &mut sd,
        &files,
        exe,
        Path::new("/etc/a.toml"),
        &stack,
        &mut convert,
    )
    .unwrap();
    assert!(converted);
    assert_eq!(
        sd.calls,
        [
            "daemon-reload",
            "enable arsonist-stack-network @fdb @garage @server @ui @garage-layout"
        ]
    );
    assert_eq!(files.installed("cicada").unwrap().len(), 5);

    let mut sd = Fake::default();
    sd.shows.push_back(show(&[
        ("fdb", "inactive", "dead"),
        ("ui", "failed", "failed"),
    ]));
    uninstall_units(&mut sd, &files, "cicada", &names(&["fdb", "ui"])).unwrap();
    assert_eq!(
        sd.calls,
        [
            "show -p Id,LoadState,ActiveState,SubState,Result,Job @fdb @ui",
            "reset-failed @ui",
            "disable @fdb @ui",
            "daemon-reload"
        ]
    );
    assert_eq!(
        files.installed("cicada").unwrap(),
        ["garage", "garage-layout", "server"]
    );
    fs::remove_dir_all(&root).unwrap();
}

// [spec:ars:req:stack.cli.up/test]
#[test]
fn up_wait_polls_until_ready_or_failed() {
    let stack = stack();
    let units = names(&["fdb", "garage-layout"]);
    let mut sd = Fake::default();
    sd.shows.extend([
        show(&[
            ("fdb", "activating", "start"),
            ("garage-layout", "inactive", "dead"),
        ])
        .replace("Job=\n", "Job=7\n"),
        show(&[
            ("fdb", "active", "running"),
            ("garage-layout", "activating", "start"),
        ]),
        show(&[
            ("fdb", "active", "running"),
            ("garage-layout", "active", "exited"),
        ]),
    ]);
    wait_until_up(&mut sd, &stack, &units, Duration::ZERO).unwrap();
    assert_eq!(sd.calls.len(), 3);

    let mut sd = Fake::default();
    sd.shows.extend([
        show(&[
            ("fdb", "activating", "start"),
            ("garage-layout", "activating", "start"),
        ]),
        show(&[
            ("fdb", "activating", "auto-restart"),
            ("garage-layout", "active", "exited"),
        ]),
    ]);
    let e = wait_until_up(&mut sd, &stack, &units, Duration::ZERO).unwrap_err();
    assert!(e.to_string().contains("cicada:fdb exited"), "{e}");
    assert!(e.to_string().contains("stack logs cicada"), "{e}");
}

// [spec:ars:req:stack.cli.ops/test]
#[test]
fn logs_read_one_unit_or_the_whole_stack() {
    assert_eq!(
        logs_args("cicada", Some("server"), true, Some("-1h")).unwrap(),
        [
            "--unit",
            "arsonist-stack@cicada:server.service",
            "--follow",
            "--since",
            "-1h"
        ]
    );
    assert_eq!(
        logs_args("cicada", None, false, None).unwrap(),
        [
            "--unit",
            "arsonist-stack@cicada:*.service",
            "--output",
            "with-unit"
        ]
    );
    assert!(logs_args("cicada", Some("*"), false, None).is_err());
    assert!(logs_args("../x", None, false, None).is_err());
}

// [spec:ars:req:stack.cli.up/test]
#[test]
fn a_failed_up_restores_the_registration() {
    let state = temp_dir("ops-restore");
    let lock = StacksLock::acquire(&state).unwrap();
    let stack = stack();
    let subnet = "172.31.0.0/24".parse().unwrap();
    let mut before = Assignments::default();
    before.register(&stack, subnet).unwrap();
    let mut edited = stack.clone();
    edited.services["ui"]
        .env
        .insert("LOG".into(), "debug".into());
    let mut after = before.clone();
    after.register(&edited, subnet).unwrap();
    registration::save(&lock, &edited).unwrap();
    after.save(&lock).unwrap();

    restore(&lock, "cicada", Some(&stack), &before).unwrap();
    assert_eq!(registration::load(&lock, "cicada").unwrap(), Some(stack));
    assert_eq!(Assignments::load(&lock).unwrap(), before);
    restore(&lock, "cicada", None, &Assignments::default()).unwrap();
    assert_eq!(registration::load(&lock, "cicada").unwrap(), None);
    drop(lock);
    fs::remove_dir_all(&state).unwrap();
}

// [spec:ars:req:stack.cli.down/test]
#[test]
fn forgetting_a_stack_keeps_its_volumes() {
    let state = temp_dir("ops-forget");
    let config = host(&state);
    let lock = StacksLock::acquire(&state).unwrap();
    let stack = stack();
    let mut other = stack.clone();
    other.name = "other".into();
    other.services["fdb"].address = None;
    let mut assignments = Assignments::default();
    for s in [&stack, &other] {
        registration::save(&lock, s).unwrap();
        assignments
            .register(s, config.stacks().unwrap().subnet)
            .unwrap();
    }
    assignments.save(&lock).unwrap();
    let dir = lock.dir().join("cicada");
    for sub in ["units/server", "jail/firecracker", "volumes"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    fs::write(dir.join("volumes/fdb-data.img"), "").unwrap();

    forget(&lock, &config, "cicada").unwrap();
    assert_eq!(registration::list(&lock).unwrap(), ["other"]);
    let assignments = Assignments::load(&lock).unwrap();
    assert!(assignments.stack("cicada").is_none());
    assert!(assignments.stack("other").is_some());
    assert!(!dir.join("units").exists() && !dir.join("jail").exists());
    assert!(dir.join("volumes/fdb-data.img").exists());
    remove_if_empty(&dir).unwrap();
    assert!(dir.exists(), "it still holds the volumes");
    drop(lock);
    fs::remove_dir_all(&state).unwrap();
}

// [spec:ars:req:stack.cli.down/test]
#[test]
fn down_removes_stacks_whose_units_were_never_written() {
    let state = temp_dir("ops-down-unwritten");
    let config = host(&state);
    register_at(&config, &stack());
    let files = unit_files(&state.join("systemd"));
    let dir = stacks_dir(&state).join("cicada");
    fs::create_dir_all(dir.join("volumes")).unwrap();
    fs::write(dir.join("volumes/fdb-data.img"), "").unwrap();
    let systemd = || Fake {
        not_found: names(&["fdb", "garage", "garage-layout", "server", "ui"]),
        ..Fake::default()
    };

    // A supervisor run by hand, outside systemd, still holds it.
    let held = supervise(&config, "ui");
    let mut sd = systemd();
    let e = take_down(&mut sd, &files, &config, "cicada", true, &mut |_| Ok(())).unwrap_err();
    assert!(e.to_string().contains("cicada:ui still runs"), "{e}");
    assert_eq!(sd.calls, [SHOW_ALL]);
    assert_eq!(registered(&config), ["cicada"]);

    drop(held);
    let mut sd = systemd();
    let mut firewalls = vec![];
    let mut firewall = |lock: &StacksLock| {
        firewalls.push(registration::list(lock)?);
        Ok(())
    };
    take_down(&mut sd, &files, &config, "cicada", true, &mut firewall).unwrap();
    assert_eq!(sd.calls, [SHOW_ALL, SHOW_ALL, "daemon-reload"]);
    assert_eq!(firewalls, [Vec::<String>::new()]);
    assert!(registered(&config).is_empty());
    let lock = StacksLock::acquire(&state).unwrap();
    assert_eq!(Assignments::load(&lock).unwrap(), Assignments::default());
    assert!(!dir.exists(), "its records and volumes are gone");
    drop(lock);
    fs::remove_dir_all(&state).unwrap();
}

/// Whether the stacks lock comes free within ten seconds with `stack`
/// unregistered.
fn forgotten_and_unlocked(state: &Path, stack: &str) -> bool {
    let dir = stacks_dir(state);
    let lock = fs::File::open(dir.join("stacks.lock")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if lock.try_lock().is_ok() {
            let registered = dir.join(stack).join(REGISTRATION_FILE).exists();
            lock.unlock().unwrap();
            if !registered {
                return true;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    false
}

// [spec:ars:req:stack.cli.down/test]
// [spec:ars:req:stack.images/test]
#[test]
fn down_leaves_boots_free_during_a_conversion() -> Result<()> {
    struct Down {
        unlocked: bool,
        kept_while_converting: bool,
        kept_after: bool,
        volumes_left: bool,
        outcome: Result<()>,
    }
    fn down() -> Down {
        let state = temp_dir("ops-down-converting");
        let config = host(&state);
        register_at(&config, &stack());
        let files = unit_files(&state.join("systemd"));
        let volumes = stacks_dir(&state).join("cicada/volumes");
        fs::create_dir_all(&volumes).unwrap();
        fs::write(volumes.join("fdb-data.img"), "").unwrap();
        let unpinned = store_dir(&state).join("unpinned");
        fs::create_dir_all(&unpinned).unwrap();

        // Another stack's pull holds it until its last image is converted.
        let converting = StoreLock::acquire(&state).unwrap();
        let found = thread::scope(|scope| {
            let down = scope.spawn(|| {
                let sd = &mut Fake::default();
                take_down(sd, &files, &config, "cicada", true, &mut |_| Ok(()))
            });
            let unlocked = forgotten_and_unlocked(&state, "cicada");
            let kept_while_converting = unpinned.exists();
            drop(converting);
            let outcome = down.join().unwrap();
            Down {
                unlocked,
                kept_while_converting,
                kept_after: unpinned.exists(),
                volumes_left: volumes.exists(),
                outcome,
            }
        });
        fs::remove_dir_all(&state).unwrap();
        found
    }
    fn check(
        Down {
            unlocked,
            kept_while_converting,
            kept_after,
            volumes_left,
            outcome,
        }: Down,
    ) -> Result<()> {
        ensure!(unlocked, "no unit could boot until the conversion ended");
        ensure!(kept_while_converting, "pruned under a conversion");
        outcome?;
        ensure!(!kept_after, "the prune did not follow the conversion");
        ensure!(!volumes_left, "the stack's volumes are left");
        Ok(())
    }
    check(down())
}

// [spec:ars:req:stack.cli.down/test]
#[test]
fn down_stops_and_disables_only_units_systemd_has() {
    let state = temp_dir("ops-down-mixed");
    let config = host(&state);
    let stack = stack();
    register_at(&config, &stack);
    let files = unit_files(&state.join("systemd"));
    let exe = Path::new("/usr/local/bin/arsonist");
    files.write(exe, Path::new("/etc/a.toml"), &stack).unwrap();
    let mut sd = Fake {
        not_found: names(&["garage-layout", "ui"]),
        ..Fake::default()
    };
    sd.shows.extend([
        show_loads(&[
            ("fdb", "loaded", "active", "running"),
            ("garage", "loaded", "inactive", "dead"),
            ("garage-layout", "not-found", "inactive", "dead"),
            // Its unit file was removed while it ran; systemd stops it.
            ("server", "not-found", "active", "running"),
            ("ui", "not-found", "failed", "failed"),
        ]),
        show_loads(&[
            ("fdb", "loaded", "inactive", "dead"),
            ("garage", "loaded", "failed", "failed"),
            ("garage-layout", "not-found", "inactive", "dead"),
            ("server", "not-found", "inactive", "dead"),
            ("ui", "not-found", "failed", "failed"),
        ]),
    ]);
    take_down(&mut sd, &files, &config, "cicada", false, &mut |_| Ok(())).unwrap();
    assert_eq!(
        sd.calls,
        [
            SHOW_ALL,
            "stop @server",
            "stop @fdb @garage",
            SHOW_ALL,
            "reset-failed @garage",
            "disable @fdb @garage",
            "daemon-reload"
        ]
    );
    assert!(files.installed("cicada").unwrap().is_empty());
    assert!(registered(&config).is_empty());
    fs::remove_dir_all(&state).unwrap();
}

// [spec:ars:req:stack.cli.up/test]
// [spec:ars:req:stack.cli.down/test]
#[test]
fn failed_conversion_leaves_units_written_but_disabled() {
    let state = temp_dir("ops-up-unconverted");
    let config = host(&state);
    let stack = stack();
    register_at(&config, &stack);
    let files = unit_files(&state.join("systemd"));
    let mut sd = Fake::default();
    let exe = Path::new("/usr/local/bin/arsonist");
    let mut convert = || bail!("stack cicada: could not convert garage");
    let e = install_units(
        &mut sd,
        &files,
        exe,
        Path::new("/etc/a.toml"),
        &stack,
        &mut convert,
    )
    .unwrap_err();
    assert!(e.to_string().contains("could not convert"), "{e}");
    assert_eq!(sd.calls, ["daemon-reload"], "neither enabled nor started");
    assert_eq!(files.installed("cicada").unwrap().len(), 5);

    let mut sd = Fake::default();
    take_down(&mut sd, &files, &config, "cicada", false, &mut |_| Ok(())).unwrap();
    assert_eq!(
        sd.calls,
        [
            SHOW_ALL,
            "stop @ui",
            "stop @server",
            "stop @fdb @garage-layout",
            "stop @garage",
            SHOW_ALL,
            "disable @fdb @garage @garage-layout @server @ui",
            "daemon-reload"
        ]
    );
    assert!(files.installed("cicada").unwrap().is_empty());
    assert!(registered(&config).is_empty());
    fs::remove_dir_all(&state).unwrap();
}

// [spec:ars:req:stack.deploy.slots/test]
#[test]
fn overlap_slots_install_act_ps_logs_and_down() -> Result<()> {
    struct Facts {
        writes_both_slot_drop_ins_and_enables_active_only: bool,
        act_start_uses_active_and_stop_stops_both: bool,
        logs_reads_both_slots: bool,
        ps_reports_active_and_staging_slot: bool,
        down_stops_and_removes_both_slots: bool,
    }
    fn produce() -> Facts {
        let state = temp_dir("ops-overlap-slots");
        let config = host(&state);
        let ov_stack = Stack::parse(
            &format!(
                "name = \"cicada\"\n[services.web]\nimage = \"x@{}\"\ndeploy = \"overlap\"\nready = {{ tcp = 8080 }}\n",
                crate::stack::testing::DIGEST
            ),
            Path::new("/srv/cicada/stack.toml"),
        )
        .unwrap();
        register_at(&config, &ov_stack);
        let files = unit_files(&state.join("systemd"));
        let active_b = BTreeMap::from([("web".to_string(), Slot::B)]);
        let mut sd = Fake::default();
        install_units_for(
            &mut sd,
            &files,
            Path::new("/usr/local/bin/arsonist"),
            Path::new("/etc/a.toml"),
            &ov_stack,
            &active_b,
            &mut || Ok(()),
        )
        .unwrap();
        let has_a = files
            .dir
            .join("arsonist-stack@cicada:web:a.service.d/stack.conf")
            .exists();
        let has_b = files
            .dir
            .join("arsonist-stack@cicada:web:b.service.d/stack.conf")
            .exists();
        let writes_both_slot_drop_ins_and_enables_active_only = has_a
            && has_b
            && sd
                .calls
                .iter()
                .any(|c| c.contains("enable") && c.contains("web:b") && !c.contains("web:a"));

        let mut sd_act = Fake::default();
        act_on_slots(&mut sd_act, &ov_stack, &[], &active_b, Act::Start).unwrap();
        act_on_slots(&mut sd_act, &ov_stack, &[], &active_b, Act::Stop).unwrap();
        let act_start_uses_active_and_stop_stops_both = sd_act.calls.len() == 2
            && sd_act.calls[0].contains("start --no-block")
            && sd_act.calls[0].contains("web:b")
            && !sd_act.calls[0].contains("web:a")
            && sd_act.calls[1].contains("stop")
            && sd_act.calls[1].contains("web:a")
            && sd_act.calls[1].contains("web:b");

        let log_args = logs_args_for("cicada", Some("web"), true, false, None).unwrap();
        let logs_reads_both_slots = log_args
            .iter()
            .any(|a| a == "arsonist-stack@cicada:web:a.service")
            && log_args
                .iter()
                .any(|a| a == "arsonist-stack@cicada:web:b.service");

        let staging_a = BTreeMap::from([("web".to_string(), Slot::A)]);
        let mut states = BTreeMap::new();
        states.insert(
            "arsonist-stack@cicada:web:b.service".to_string(),
            UnitState {
                load: "loaded".into(),
                active: "active".into(),
                sub: "running".into(),
                result: "success".into(),
                queued: false,
            },
        );
        let rows = plan::ps_rows_slots(
            &ov_stack,
            &active_b,
            &staging_a,
            &BTreeMap::from([("web".to_string(), [172, 31, 0, 6].into())]),
            &states,
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        let formatted = plan::format_ps(&rows);
        let ps_reports_active_and_staging_slot =
            formatted.contains("slot b (staging a)") && formatted.contains("172.31.0.6");

        let mut sd_down = Fake::default();
        take_down(&mut sd_down, &files, &config, "cicada", false, &mut |_| {
            Ok(())
        })
        .unwrap();
        let down_stops_and_removes_both_slots = sd_down
            .calls
            .iter()
            .any(|c| c.starts_with("stop ") && c.contains("web:a") && c.contains("web:b"))
            && files.installed("cicada").unwrap().is_empty();

        fs::remove_dir_all(&state).unwrap();
        Facts {
            writes_both_slot_drop_ins_and_enables_active_only,
            act_start_uses_active_and_stop_stops_both,
            logs_reads_both_slots,
            ps_reports_active_and_staging_slot,
            down_stops_and_removes_both_slots,
        }
    }
    fn check(
        Facts {
            writes_both_slot_drop_ins_and_enables_active_only,
            act_start_uses_active_and_stop_stops_both,
            logs_reads_both_slots,
            ps_reports_active_and_staging_slot,
            down_stops_and_removes_both_slots,
        }: Facts,
    ) -> Result<()> {
        ensure!(writes_both_slot_drop_ins_and_enables_active_only);
        ensure!(act_start_uses_active_and_stop_stops_both);
        ensure!(logs_reads_both_slots);
        ensure!(ps_reports_active_and_staging_slot);
        ensure!(down_stops_and_removes_both_slots);
        Ok(())
    }
    check(produce())
}

// [spec:ars:req:stack.deploy.cutover/test]
#[test]
fn overlap_cutover_stages_swaps_and_rolls_back() -> Result<()> {
    struct Facts {
        happy_path_flips_active_enables_new_disables_and_stops_old: bool,
        failed_staging_rolls_back_registration_and_keeps_active: bool,
        cleanup_stops_leftover_inactive_slot_and_clears_staging: bool,
    }
    fn produce() -> Facts {
        let state = temp_dir("ops-overlap-cutover");
        let config = host(&state);
        let digest2 = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let v1 = Stack::parse(
            &format!(
                "name = \"cicada\"\n[services.web]\nimage = \"x@{DIGEST}\"\ndeploy = \"overlap\"\nready = {{ tcp = 8080 }}\n"
            ),
            Path::new("/srv/cicada/stack.toml"),
        )
        .unwrap();
        let v2 = Stack::parse(
            &format!(
                "name = \"cicada\"\n[services.web]\nimage = \"x@{digest2}\"\ndeploy = \"overlap\"\nready = {{ tcp = 8080 }}\n"
            ),
            Path::new("/srv/cicada/stack.toml"),
        )
        .unwrap();
        register_at(&config, &v2);
        let files = unit_files(&state.join("systemd"));
        let exe = Path::new("/usr/local/bin/arsonist");
        let cfg_path = Path::new("/etc/a.toml");

        let mut active = BTreeMap::from([("web".to_string(), Slot::A)]);
        let mut sd = Fake::default();
        sd.shows.push_back(
            "Id=arsonist-stack@cicada:web:b.service\nLoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nJob=\n".into(),
        );
        sd.shows.push_back(
            "Id=arsonist-stack@cicada:web:b.service\nLoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nJob=\n".into(),
        );
        let mut fw_calls = 0usize;
        run_overlap_cutovers(
            &mut sd,
            &files,
            exe,
            cfg_path,
            &config,
            &v2,
            Some(&v1),
            &["web".to_string()],
            &mut active,
            Duration::ZERO,
            &mut |_, _| {
                fw_calls += 1;
                Ok(())
            },
            &mut |_| Ok(()),
        )
        .unwrap();
        let after_happy = {
            let lock = StacksLock::acquire(&config.state_dir).unwrap();
            Assignments::load(&lock).unwrap()
        };
        let happy_path_flips_active_enables_new_disables_and_stops_old = active.get("web")
            == Some(&Slot::B)
            && after_happy.active_slot("cicada", "web") == Some(Slot::B)
            && after_happy.staging_slot("cicada", "web").is_none()
            && fw_calls == 2
            && sd.calls.iter().any(|c| c == "start --no-block @web:b")
            && sd.calls.iter().any(|c| c == "enable @web:b")
            && sd.calls.iter().any(|c| c == "disable @web:a")
            && sd.calls.iter().any(|c| c == "stop @web:a");

        let v3 = Stack::parse(
            &format!(
                "name = \"cicada\"\n[services.web]\nimage = \"x@{DIGEST}\"\ndeploy = \"overlap\"\nready = {{ tcp = 8080 }}\n"
            ),
            Path::new("/srv/cicada/stack.toml"),
        )
        .unwrap();
        {
            let lock = StacksLock::acquire(&config.state_dir).unwrap();
            registration::save(&lock, &v3).unwrap();
        }
        let mut sd_fail = Fake::default();
        sd_fail.shows.push_back(
            "Id=arsonist-stack@cicada:web:a.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nJob=\n".into(),
        );
        let err = run_overlap_cutovers(
            &mut sd_fail,
            &files,
            exe,
            cfg_path,
            &config,
            &v3,
            Some(&v2),
            &["web".to_string()],
            &mut active,
            Duration::ZERO,
            &mut |_, _| Ok(()),
            &mut |_| Ok(()),
        );
        let (after_fail_a, after_fail_reg) = {
            let lock = StacksLock::acquire(&config.state_dir).unwrap();
            (
                Assignments::load(&lock).unwrap(),
                registration::load(&lock, "cicada").unwrap().unwrap(),
            )
        };
        let failed_staging_rolls_back_registration_and_keeps_active = err.is_err()
            && active.get("web") == Some(&Slot::B)
            && after_fail_a.active_slot("cicada", "web") == Some(Slot::B)
            && after_fail_a.staging_slot("cicada", "web").is_none()
            && after_fail_reg.services["web"].image == v2.services["web"].image
            && sd_fail.calls.iter().any(|c| c == "stop @web:a")
            && !sd_fail.calls.iter().any(|c| c == "stop @web:b");

        {
            let lock = StacksLock::acquire(&config.state_dir).unwrap();
            let mut a = Assignments::load(&lock).unwrap();
            a.overlap_mut("cicada", "web").unwrap().staging = Some(Slot::A);
            a.save(&lock).unwrap();
        }
        let mut sd_clean = Fake::default();
        sd_clean.shows.push_back(
            "Id=arsonist-stack@cicada:web:a.service\nLoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nJob=\n".into(),
        );
        cleanup_inactive_slots(&mut sd_clean, &config, &v2, &active).unwrap();
        let after_clean = {
            let lock = StacksLock::acquire(&config.state_dir).unwrap();
            Assignments::load(&lock).unwrap()
        };
        let cleanup_stops_leftover_inactive_slot_and_clears_staging =
            after_clean.staging_slot("cicada", "web").is_none()
                && sd_clean.calls.iter().any(|c| c == "stop @web:a")
                && sd_clean.calls.iter().any(|c| c == "disable @web:a");

        fs::remove_dir_all(&state).unwrap();
        Facts {
            happy_path_flips_active_enables_new_disables_and_stops_old,
            failed_staging_rolls_back_registration_and_keeps_active,
            cleanup_stops_leftover_inactive_slot_and_clears_staging,
        }
    }
    fn check(
        Facts {
            happy_path_flips_active_enables_new_disables_and_stops_old,
            failed_staging_rolls_back_registration_and_keeps_active,
            cleanup_stops_leftover_inactive_slot_and_clears_staging,
        }: Facts,
    ) -> Result<()> {
        ensure!(happy_path_flips_active_enables_new_disables_and_stops_old);
        ensure!(failed_staging_rolls_back_registration_and_keeps_active);
        ensure!(cleanup_stops_leftover_inactive_slot_and_clears_staging);
        Ok(())
    }
    check(produce())
}
