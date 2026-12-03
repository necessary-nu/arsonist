use std::time::{Duration, Instant};

use super::*;

#[test]
fn retained_writer_does_not_hold_up_polling() {
    let (mut logs, mut writer) = Logs::pipe().unwrap();
    let mut output = vec![];
    logs.drain(&mut output).unwrap();
    assert!(output.is_empty());
    writer.write_all(b"executor error\n").unwrap();
    logs.drain(&mut output).unwrap();
    assert_eq!(output, b"executor error\n");
    logs.drain(&mut output).unwrap();
    assert_eq!(output, b"executor error\n");
    drop(writer);
    logs.drain(&mut output).unwrap();
    assert_eq!(output, b"executor error\n");
}

#[test]
fn output_larger_than_pipe_capacity_is_relayed() {
    let (mut logs, mut writer) = Logs::pipe().unwrap();
    let payload: Vec<_> = (0..256 * 1024).map(|value| (value % 251) as u8).collect();
    let sent = payload.clone();
    let sender = std::thread::spawn(move || writer.write_all(&sent).unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut output = vec![];
    while output.len() < payload.len() {
        let before = output.len();
        logs.drain(&mut output).unwrap();
        assert!(output.len() - before <= 65536);
        assert!(Instant::now() < deadline, "log relay did not make progress");
        std::thread::sleep(Duration::from_millis(1));
    }
    sender.join().unwrap();
    assert_eq!(output, payload);
}
