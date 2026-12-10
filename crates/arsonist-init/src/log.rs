//! Init's log lines, on the console. The host logs a guest's console at a
//! priority of its own, so a journald priority prefix would only show up in
//! the journal as text; errors and warnings say so in words instead.

use std::fmt;

#[doc(hidden)]
pub fn write(priority: u8, args: fmt::Arguments) {
    let label = match priority {
        0..=3 => "error: ",
        4 => "warning: ",
        _ => "",
    };
    eprintln!("{label}{args}");
}

#[macro_export]
macro_rules! error {
    ($($t:tt)*) => { $crate::log::write(3, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! warn {
    ($($t:tt)*) => { $crate::log::write(4, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! info {
    ($($t:tt)*) => { $crate::log::write(6, format_args!($($t)*)) };
}
