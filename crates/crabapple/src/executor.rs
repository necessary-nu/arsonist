use crate::{
    channel::{Channel, Frame, connected_socket},
    machine::{Machine, pump},
    protocol::{Action, Command, EventKind, Launch, Session, State},
};
use anyhow::{Result, bail, ensure};
use std::{
    os::fd::{AsRawFd, OwnedFd},
    time::Duration,
};

// [spec:ars:req:crabapple.executor.process]
pub fn run(control: OwnedFd, network: OwnedFd, supervisor_uid: u32) -> Result<()> {
    ensure!(
        cfg!(feature = "vm-tests"),
        "Crabapple launch refused: framework-helper confinement is unverified; independent NAT remains possible"
    );
    // SAFETY: Read-only identity and thread queries.
    let (uid, euid, main) = unsafe { (libc::getuid(), libc::geteuid(), libc::pthread_main_np()) };
    ensure!(
        uid > 0 && uid == euid,
        "executor must run as an unprivileged slot identity"
    );
    ensure!(main != 0, "executor must run on the main thread");
    let mut channel = Channel::inherited(control.as_raw_fd(), supervisor_uid)?;
    let attachment = connected_socket(network.as_raw_fd(), libc::SOCK_DGRAM)?;
    // The originals crossed exec without CLOEXEC. Only the validated CLOEXEC duplicates
    // may remain when Virtualization.framework starts helpers.
    drop((control, network));
    let launch: Launch = serde_json::from_slice(&channel.receive(Duration::from_secs(30))?)?;
    launch.validate()?;
    let mut session = Session::new(launch.boot_id.clone());
    let result = (|| {
        let mut machine = Machine::new(&launch, attachment)?;
        let result = serve(&mut channel, &mut session, &mut machine);
        let stopped = machine.stop();
        result.and(stopped)
    })();
    if let Err(error) = &result
        && let Ok(mut event) = session.transition(State::Failed)
    {
        event.message = Some(format!("{error:#}"));
        let _ = channel.send(&event);
    }
    result
}

fn serve(channel: &mut Channel, session: &mut Session, machine: &mut Machine) -> Result<()> {
    channel.send(&session.event(EventKind::VmState, None)?)?;
    let mut started = false;
    loop {
        match channel.poll()? {
            Frame::Closed => bail!("controlling session lost"),
            Frame::Pending => {}
            Frame::Message(frame) => {
                let command = serde_json::from_slice::<Command>(&frame)
                    .map_err(Into::into)
                    .and_then(|command| session.accept(&command));
                match command {
                    Err(error) => channel.send(
                        &session.event(EventKind::CommandRejected, Some(error.to_string()))?,
                    )?,
                    Ok(Action::Status) => {
                        channel.send(&session.event(EventKind::VmState, None)?)?
                    }
                    Ok(Action::Start) => {
                        channel.send(&session.transition(State::Starting)?)?;
                        machine.start()?;
                        started = true;
                        channel.send(&session.transition(State::Running)?)?;
                    }
                    Ok(Action::Stop) => {
                        if started {
                            channel.send(&session.transition(State::Stopping)?)?;
                        }
                        machine.stop()?;
                        channel.send(&session.transition(State::Stopped)?)?;
                        return Ok(());
                    }
                }
            }
        }
        if started {
            match machine.state() {
                State::Stopped => {
                    channel.send(&session.transition(State::Stopped)?)?;
                    return Ok(());
                }
                State::Failed => bail!("virtual machine entered an error state"),
                _ => {}
            }
        }
        pump();
    }
}
