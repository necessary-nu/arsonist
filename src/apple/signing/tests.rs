use super::*;

#[test]
fn fragmented_and_coalesced_messages_keep_their_boundaries() {
    let (mut client, socket) = UnixStream::pair().unwrap();
    let mut channel = Channel::new(socket).unwrap();
    for byte in [0, 0, 0, 2, 11] {
        client.write_all(&[byte]).unwrap();
        assert!(channel.receive().unwrap().is_none());
    }
    client.write_all(&[12, 0, 0, 0, 1, 13]).unwrap();
    assert_eq!(channel.receive().unwrap(), Some(vec![11, 12]));
    assert_eq!(channel.receive().unwrap(), Some(vec![13]));
    assert!(channel.receive().unwrap().is_none());
    channel.send(&[14, 15]).unwrap();
    assert!(channel.send(&[16]).is_err());
    assert!(channel.flush().unwrap());
    let mut response = [0; 6];
    client.read_exact(&mut response).unwrap();
    assert_eq!(response, [0, 0, 0, 2, 14, 15]);
    drop(client);
    assert!(channel.receive().is_err());
}

#[test]
fn message_limits_apply_before_allocating_the_body() {
    for length in [0, MAX_MESSAGE as u32 + 1, u32::MAX] {
        let (mut client, socket) = UnixStream::pair().unwrap();
        let mut channel = Channel::new(socket).unwrap();
        client.write_all(&length.to_be_bytes()).unwrap();
        assert!(channel.receive().is_err());
        assert!(channel.input.is_empty());
    }
    let (mut client, socket) = UnixStream::pair().unwrap();
    let mut channel = Channel::new(socket).unwrap();
    let maximum = vec![19; MAX_MESSAGE];
    client
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let sending = std::thread::spawn(move || {
        client
            .write_all(&(MAX_MESSAGE as u32).to_be_bytes())
            .unwrap();
        client.write_all(&vec![19; MAX_MESSAGE]).unwrap();
        client
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(bytes) = channel.receive().unwrap() {
            assert_eq!(bytes, maximum);
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let _client = sending.join().unwrap();
    assert_eq!(decode(&STANDARD.encode(&maximum)).unwrap(), maximum);
    assert!(decode("").is_err());
    assert!(decode("invalid!").is_err());
    assert!(decode(&STANDARD.encode(vec![0; MAX_MESSAGE + 1])).is_err());
    assert!(channel.send(&[]).is_err());
    assert!(channel.send(&vec![0; MAX_MESSAGE + 1]).is_err());
}
