use std::{
    collections::VecDeque,
    io,
    net::{SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

use anyhow::Result;
use indexmap::IndexMap;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, Ipv4Repr,
        UdpPacket, UdpRepr,
    },
};

use super::{
    device::{BURST, MTU},
    policy::UdpRoute,
};
use crate::net::SlotAddress;

const MAX_FLOWS: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const FRAGMENT_PAYLOAD: usize = (MTU - 14 - 20) / 8 * 8;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key {
    port: u16,
    destination: SocketAddrV4,
}

struct Flow {
    socket: UdpSocket,
    last_used: Instant,
}

#[derive(Default)]
pub(super) struct Datagrams {
    flows: IndexMap<Key, Flow>,
    pending: VecDeque<Vec<u8>>,
    pending_key: Option<Key>,
    cursor: usize,
    identification: u16,
}

impl Datagrams {
    pub fn send(
        &mut self,
        route: UdpRoute<'_>,
        connect: impl FnOnce(SocketAddrV4) -> Result<UdpSocket>,
    ) -> bool {
        let key = Key {
            port: route.source_port,
            destination: route.destination,
        };
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS {
                let oldest = *self
                    .flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_used)
                    .unwrap()
                    .0;
                self.flows.swap_remove(&oldest);
                if self.pending_key == Some(oldest) {
                    self.pending.clear();
                    self.pending_key = None;
                }
            }
            let Ok(socket) = connect(route.destination) else {
                return false;
            };
            self.flows.insert(
                key,
                Flow {
                    socket,
                    last_used: Instant::now(),
                },
            );
        }
        let flow = self.flows.get_mut(&key).unwrap();
        match flow.socket.send(route.payload) {
            Ok(length) if length == route.payload.len() => {
                flow.last_used = Instant::now();
                true
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                false
            }
            _ => {
                self.flows.swap_remove(&key);
                false
            }
        }
    }

    pub fn poll(
        &mut self,
        address: &SlotAddress,
        guest: EthernetAddress,
        host: EthernetAddress,
        outgoing: &mut VecDeque<Vec<u8>>,
        allows: impl Fn(SocketAddrV4) -> bool,
    ) {
        self.flows
            .retain(|key, flow| flow.last_used.elapsed() < IDLE_TIMEOUT && allows(key.destination));
        if self
            .pending_key
            .is_some_and(|key| !self.flows.contains_key(&key))
        {
            self.pending.clear();
            self.pending_key = None;
        }
        while outgoing.len() < BURST {
            let Some(frame) = self.pending.pop_front() else {
                break;
            };
            outgoing.push_back(frame);
        }
        if !self.pending.is_empty() {
            return;
        }
        self.pending_key = None;
        let mut buffer = [0; 65536];
        for _ in 0..self.flows.len().min(BURST) {
            if outgoing.len() >= BURST || self.flows.is_empty() {
                break;
            }
            self.cursor %= self.flows.len();
            let (key, flow) = self.flows.get_index_mut(self.cursor).unwrap();
            let key = *key;
            self.cursor += 1;
            match flow.socket.recv(&mut buffer) {
                Ok(length) => {
                    flow.last_used = Instant::now();
                    if length + 8 > FRAGMENT_PAYLOAD {
                        self.identification = self.identification.wrapping_add(1);
                    }
                    self.pending = reply(
                        &buffer[..length],
                        key,
                        address,
                        guest,
                        host,
                        self.identification,
                    );
                    self.pending_key = Some(key);
                    while outgoing.len() < BURST {
                        let Some(frame) = self.pending.pop_front() else {
                            break;
                        };
                        outgoing.push_back(frame);
                    }
                    if !self.pending.is_empty() {
                        break;
                    }
                    self.pending_key = None;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => {
                    self.flows.swap_remove(&key);
                }
            }
        }
    }
}

fn reply(
    payload: &[u8],
    key: Key,
    address: &SlotAddress,
    guest: EthernetAddress,
    host: EthernetAddress,
    identification: u16,
) -> VecDeque<Vec<u8>> {
    let mut udp = vec![0; 8 + payload.len()];
    UdpRepr {
        src_port: key.destination.port(),
        dst_port: key.port,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut udp[..]),
        &(*key.destination.ip()).into(),
        &address.guest_ip.into(),
        payload.len(),
        |output| output.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    let mut frames = VecDeque::new();
    for (index, chunk) in udp.chunks(FRAGMENT_PAYLOAD).enumerate() {
        let offset = index * FRAGMENT_PAYLOAD;
        let mut bytes = vec![0; 14 + 20 + chunk.len()];
        let mut ethernet = EthernetFrame::new_unchecked(&mut bytes);
        ethernet.set_src_addr(host);
        ethernet.set_dst_addr(guest);
        ethernet.set_ethertype(EthernetProtocol::Ipv4);
        let mut ip = Ipv4Packet::new_unchecked(ethernet.payload_mut());
        Ipv4Repr {
            src_addr: *key.destination.ip(),
            dst_addr: address.guest_ip,
            next_header: IpProtocol::Udp,
            payload_len: chunk.len(),
            hop_limit: 64,
        }
        .emit(&mut ip, &ChecksumCapabilities::default());
        ip.set_ident(if udp.len() > FRAGMENT_PAYLOAD {
            identification
        } else {
            0
        });
        ip.set_dont_frag(udp.len() <= FRAGMENT_PAYLOAD);
        ip.set_more_frags(offset + chunk.len() < udp.len());
        ip.set_frag_offset(offset as u16);
        ip.payload_mut().copy_from_slice(chunk);
        ip.fill_checksum();
        frames.push_back(bytes);
    }
    frames
}

#[cfg(test)]
mod tests;
