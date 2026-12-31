//! What every arsonist crate on the host shares: logging, running external
//! tools, signals, private files, and the names, ports, IPv4 networks and
//! times that configurations and files carry.

pub mod cmd;
pub mod files;
pub mod log;
pub mod names;
pub mod net;
pub mod port;
pub mod signals;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod time;
