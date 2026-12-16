//! What the kernel says of a request it refuses: the error, and, where
//! the socket asked for it (`NETLINK_EXT_ACK`), the message in its
//! extended acknowledgement.

use std::io;

use super::{NLMSG_HDRLEN, attrs};

const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;
const NLMSGERR_ATTR_MSG: u16 = 1;

/// What the kernel said of a request it refused, in the extended
/// acknowledgement that follows an error message's code and the request
/// it echoes, whole or (`NLM_F_CAPPED`) its header alone; `body` is the
/// message after its header, `flags` the header's.
pub(super) fn explanation(body: &[u8], flags: u16) -> Option<String> {
    if flags & NLM_F_ACK_TLVS == 0 {
        return None;
    }
    let echoed = match flags & NLM_F_CAPPED {
        0 => u32::from_ne_bytes(body.get(4..8)?.try_into().ok()?) as usize,
        _ => NLMSG_HDRLEN,
    };
    let tlvs = body.get((4 + echoed + 3) & !3..)?;
    let (_, text) = attrs(tlvs).find(|(ty, _)| *ty == NLMSGERR_ATTR_MSG)?;
    let text = text.split(|b| *b == 0).next()?;
    Some(String::from_utf8_lossy(text).into_owned()).filter(|t| !t.is_empty())
}

/// A refused request's error, with what the kernel said of it on top.
pub(super) fn refused(error: io::Error, said: Option<String>) -> anyhow::Error {
    match said {
        Some(said) => anyhow::Error::new(error).context(said),
        None => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Msg, NLMSG_ERROR, Reply, replies};
    use super::*;

    /// An error message refusing a request of `len` bytes with `errno`,
    /// echoing the request whole or (`capped`) its header alone, and saying
    /// `text` in an extended acknowledgement.
    fn refusal(len: usize, capped: bool, errno: i32, text: &[u8]) -> Vec<u8> {
        let flags = NLM_F_ACK_TLVS | if capped { NLM_F_CAPPED } else { 0 };
        let mut m = Msg::with_header(NLMSG_ERROR, flags, 9, &(-errno).to_ne_bytes());
        let mut echoed = vec![0; if capped { NLMSG_HDRLEN } else { len }];
        echoed[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        m.0.extend_from_slice(&echoed);
        m.0.resize(m.0.len().next_multiple_of(4), 0);
        m.attr(NLMSGERR_ATTR_MSG, text).unwrap();
        let mut b = m.finish();
        // Msg sets NLM_F_REQUEST, which a reply does not carry.
        b[6..8].copy_from_slice(&flags.to_ne_bytes());
        b
    }

    #[test]
    fn refusals_carry_what_the_kernel_said() -> anyhow::Result<()> {
        type Refusal = Option<(u32, Option<i32>, Option<String>)>;
        struct Read {
            explained: Vec<Refusal>,
            unexplained: Refusal,
            refused: String,
            plain: Option<i32>,
        }
        fn read() -> Read {
            let first = |b: &[u8]| match replies(b, 12).next() {
                Some((seq, Reply::Failed(e, said))) => Some((seq, e.raw_os_error(), said)),
                _ => None,
            };
            let said = b"Nexthop device is not up\0";
            let explained = [(48, false), (46, false), (48, true)]
                .map(|(len, capped)| first(&refusal(len, capped, libc::ENETDOWN, said)));
            let mut quiet = refusal(48, false, libc::ESRCH, said);
            quiet[6..8].copy_from_slice(&0u16.to_ne_bytes());
            let down = io::Error::from_raw_os_error(libc::ENETDOWN);
            let explained_error = refused(down, Some("Nexthop device is not up".into()));
            let plain = refused(io::Error::from_raw_os_error(libc::ESRCH), None);
            Read {
                explained: explained.to_vec(),
                unexplained: first(&quiet),
                refused: format!("{explained_error:#}"),
                plain: plain
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error),
            }
        }
        fn check(
            Read {
                explained,
                unexplained,
                refused,
                plain,
            }: Read,
        ) -> anyhow::Result<()> {
            let said = Some("Nexthop device is not up".to_string());
            for got in explained {
                let want = Some((9, Some(libc::ENETDOWN), said.clone()));
                anyhow::ensure!(got == want, "{got:?}");
            }
            let want = Some((9, Some(libc::ESRCH), None));
            anyhow::ensure!(unexplained == want, "{unexplained:?}");
            let want = "Nexthop device is not up: Network is down (os error 100)";
            anyhow::ensure!(refused == want, "{refused}");
            anyhow::ensure!(plain == Some(libc::ESRCH), "{plain:?}");
            Ok(())
        }
        check(read())
    }
}
