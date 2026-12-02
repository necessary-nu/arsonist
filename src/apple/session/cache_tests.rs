use std::cell::Cell;

use super::{
    protocol::{Cache, CacheStatus},
    tests::{config, event, job},
    *,
};

const UUID: &str = "FE40B014-6269-4C9B-A700-5580CF0D55A2";

fn inspection() -> cache::Inspection {
    let (mut config, image) = config();
    config.pools[0].cache.0 = 100;
    config.cache.paths.push("/cache".into());
    settings::Settings::new(&config, &config.slots[0], &image, Some(UUID))
        .unwrap()
        .cache_inspection()
        .unwrap()
}

fn report(status: CacheStatus) -> GuestMessage {
    event(
        2,
        GuestEvent::CacheStatus {
            volume_uuid: UUID.into(),
            status,
        },
    )
}

fn forbidden() -> Result<settings::Prepared> {
    panic!("credentials released before cache admission")
}

fn waiting() -> Session {
    let mut session = Session::new("current".into(), Some(inspection()));
    session
        .accept(event(0, GuestEvent::Hello {}), forbidden)
        .unwrap();
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), forbidden)
        .unwrap();
    assert!(!session.drain().unwrap());
    assert!(!session.ready());
    let messages: Vec<HostMessage> = session
        .outgoing
        .split(|b| *b == b'\n')
        .filter(|b| !b.is_empty())
        .map(|b| serde_json::from_slice(b).unwrap())
        .collect();
    assert_eq!(messages.len(), 2);
    assert!(
        matches!(&messages[1].command, HostCommand::InspectCache { volume_uuid } if volume_uuid == UUID)
    );
    session
}

#[test]
fn cache_admission_precedes_credentials_and_agent_readiness() {
    let mut session = waiting();
    assert!(
        session
            .accept(event(2, GuestEvent::AgentReady {}), forbidden)
            .is_err()
    );
    let released = Cell::new(0);
    session
        .accept(
            report(CacheStatus::Ready {
                used: 89,
                total: 100,
            }),
            || {
                released.set(released.get() + 1);
                let mut prepared = job()?;
                prepared.job.cache = Some(Cache {
                    volume_uuid: UUID.into(),
                    paths: vec!["/cache".into()],
                });
                Ok(prepared)
            },
        )
        .unwrap();
    assert_eq!(released.get(), 1);
    assert!(!session.ready());
    assert!(session.cache_reset().is_none());
    assert!(String::from_utf8_lossy(&session.outgoing).contains("test-secret"));
    session
        .accept(event(3, GuestEvent::AgentReady {}), forbidden)
        .unwrap();
    assert!(session.ready());
    assert!(
        session
            .accept(
                event(
                    4,
                    GuestEvent::CacheStatus {
                        volume_uuid: UUID.into(),
                        status: CacheStatus::Ready {
                            used: 1,
                            total: 100
                        },
                    }
                ),
                forbidden
            )
            .is_err()
    );
}

#[test]
fn full_or_unusable_cache_requests_reset_without_credentials() {
    for status in [
        CacheStatus::Ready {
            used: 90,
            total: 100,
        },
        CacheStatus::Ready {
            used: 100,
            total: 100,
        },
        CacheStatus::Unusable {
            message: "read-only APFS volume".into(),
        },
    ] {
        let mut session = waiting();
        session.accept(report(status), forbidden).unwrap();
        assert!(session.cache_reset().is_some());
        assert!(!session.ready());
        assert!(session.completed().is_none());
        assert!(!session.drain().unwrap());
        assert!(!String::from_utf8_lossy(&session.outgoing).contains("configure"));
        assert!(
            session
                .accept(event(3, GuestEvent::AgentReady {}), forbidden)
                .is_err()
        );
    }
}

#[test]
fn invalid_cache_reports_cannot_authorize_work_or_reset() {
    for mode in [
        "uuid", "boot", "sequence", "zero", "capacity", "usage", "empty", "long",
    ] {
        let mut session = waiting();
        let status = match mode {
            "zero" => CacheStatus::Ready { used: 0, total: 0 },
            "capacity" => CacheStatus::Ready {
                used: 1,
                total: 101,
            },
            "usage" => CacheStatus::Ready {
                used: 101,
                total: 100,
            },
            "empty" => CacheStatus::Unusable {
                message: " ".into(),
            },
            "long" => CacheStatus::Unusable {
                message: "x".repeat(2049),
            },
            _ => CacheStatus::Ready {
                used: 1,
                total: 100,
            },
        };
        let mut message = report(status);
        match mode {
            "uuid" => {
                if let GuestEvent::CacheStatus { volume_uuid, .. } = &mut message.event {
                    *volume_uuid = "00000000-0000-0000-0000-000000000000".into();
                }
            }
            "boot" => message.boot_id = Some("previous".into()),
            "sequence" => message.sequence = 1,
            _ => {}
        }
        assert!(session.accept(message, forbidden).is_err(), "{mode}");
        assert!(session.cache_reset().is_none(), "{mode}");
        assert!(!session.ready(), "{mode}");
        assert_eq!(session.guest_sequence, 2, "{mode}");
    }
}
