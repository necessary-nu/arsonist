use super::*;

// [spec:ars:req:network.transport/test]
#[test]
fn direct_networks_use_only_direct_paths() {
    use PathKind::{Direct, Relay};
    use Transport::{Any, Direct as OnlyDirect};
    assert_eq!(usable(Some(Direct), Some(1414), true, OnlyDirect), Ok(1414));
    assert_eq!(usable(Some(Direct), Some(1414), true, Any), Ok(1414));
    assert_eq!(usable(Some(Relay), Some(1162), true, Any), Ok(1162));
    assert_eq!(
        usable(Some(Relay), Some(1162), true, OnlyDirect),
        Err(Reason::RelayOnDirect)
    );
}

// [spec:ars:req:network.failure/test]
#[test]
fn no_connection_or_agreement_means_no_path() {
    use PathKind::Direct;
    assert_eq!(
        usable(None, Some(1414), true, Transport::Any),
        Err(Reason::NoConnection)
    );
    assert_eq!(
        usable(Some(Direct), None, true, Transport::Any),
        Err(Reason::NoConnection),
        "a connection without datagrams carries nothing"
    );
    assert_eq!(
        usable(Some(Direct), Some(1414), false, Transport::Direct),
        Err(Reason::NotCarried)
    );
}

struct Fixed(Option<PathKind>);

impl PeerLink for Fixed {
    fn path(&self) -> Option<PathKind> {
        self.0
    }
    fn max_packet(&self) -> Option<usize> {
        Some(1414)
    }
    fn carries(&self, network: usize) -> bool {
        network == 0
    }
    fn send(&self, packets: &[Bytes]) -> usize {
        packets.len()
    }
}

#[test]
fn views_follow_link_changes_only_when_they_happen() {
    let links = Links::new(2);
    let mut view: View = (0, vec![]);
    links.refresh(&mut view);
    assert_eq!(view.1.len(), 2);
    assert!(view.1.iter().all(Option::is_none));
    let seen = view.0;
    links.refresh(&mut view);
    assert_eq!(view.0, seen);
    links.set(1, Some(Arc::new(Fixed(Some(PathKind::Relay)))));
    links.refresh(&mut view);
    assert_ne!(view.0, seen);
    let link = view.1[1].as_ref().unwrap();
    assert_eq!(link.path(), Some(PathKind::Relay));
    assert!(link.carries(0) && !link.carries(1));
    links.set(1, None);
    links.refresh(&mut view);
    assert!(view.1[1].is_none());
    assert_eq!(PathKind::Direct.name(), "direct");
}
