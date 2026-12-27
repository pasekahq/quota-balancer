//! The types of the last events of a vendor's stream, for the log line that says why an answer
//! ended. It keeps names only, never the data of an event.
//!
//! It is in this crate because both vendor crates fill one and the gateway prints it.

use std::collections::VecDeque;
use std::fmt;

/// Runs of equal event types kept.
pub const TAIL_RUNS: usize = 10;

/// Longest [`token`].
const MAX_TOKEN: usize = 64;

/// What [`token`] gives for a value that is not one.
const OTHER: &str = "other";

/// `value` when it is a plain identifier a vendor may name a type, reason or id by: 1 to 64
/// ASCII letters, digits, `_`, `-`, `.` and `:`. Anything else is `other`, so that no free text
/// of a vendor reaches a log line through a field that should hold a name.
pub fn token(value: &str) -> &str {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':');
    if (1..=MAX_TOKEN).contains(&value.len()) && value.bytes().all(plain) {
        value
    } else {
        OTHER
    }
}

/// The number of a stream's events and the types of the last ones, equal neighbours as one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventTail {
    count: u64,
    runs: VecDeque<(String, u64)>,
}

impl EventTail {
    /// Adds an event of type `name`; an event without one counts as `data`.
    pub fn push(&mut self, name: &str) {
        let name = if name.is_empty() { "data" } else { token(name) };
        self.count += 1;
        if let Some((last, n)) = self.runs.back_mut() {
            if last == name {
                *n += 1;
                return;
            }
        }
        if self.runs.len() == TAIL_RUNS {
            self.runs.pop_front();
        }
        self.runs.push_back((name.to_owned(), 1));
    }

    /// How many events were added.
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// The runs, oldest first: `message_start,content_block_start,content_block_delta*57`; `none`
/// without events.
impl fmt::Display for EventTail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.runs.is_empty() {
            return f.write_str("none");
        }
        for (i, (name, n)) in self.runs.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            f.write_str(name)?;
            if *n > 1 {
                write!(f, "*{n}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_neighbours_are_one_run_and_the_oldest_runs_go_first() {
        let mut tail = EventTail::default();
        assert_eq!(tail.to_string(), "none");
        for name in ["message_start", "delta", "delta", "delta", "", "stop"] {
            tail.push(name);
        }
        assert_eq!(tail.to_string(), "message_start,delta*3,data,stop");
        assert_eq!(tail.count(), 6);
        for i in 0..TAIL_RUNS {
            tail.push(&format!("e{i}"));
        }
        assert_eq!(tail.to_string(), "e0,e1,e2,e3,e4,e5,e6,e7,e8,e9");
        assert_eq!(tail.count(), 16);
    }

    #[test]
    fn free_text_is_no_token() {
        for plain in ["refusal", "req_011CTest-1", "response.output_text.delta"] {
            assert_eq!(token(plain), plain);
        }
        let long = "x".repeat(MAX_TOKEN + 1);
        for text in ["", "a b", "a\nb", "ключ", "a=b", long.as_str()] {
            assert_eq!(token(text), OTHER);
        }
    }
}
