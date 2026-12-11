//! Event recording for non-HTTP services.
//!
//! A [`Comparator`] scripts the fake peer for a case ([`Comparator::setup`]) and maps what mercurio did on a socket, a local program or a datagram to a list of events ([`Comparator::events`]).
//!
//! - `normalise`: `[[regex, replacement], ...]` at fixture or case level is applied to every string (random nicks, versions, pids).
//! - `ignore: ["events:/0/send", "events:/*/payload"]` masks values at a JSON pointer (`*` = any index/key).

pub use super::comparators::comparator;
pub(crate) use super::recording::scripted_error;
pub use super::recording::{Comparator, Log, Recorder, Session};
