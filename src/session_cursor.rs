//! What a reader of the session map has already been given.
//!
//! An incremental read returns the sessions that changed since the last one.
//! A single "last read" time cannot say which those are: a change dated in
//! the same instant as the read, a packet read from the capture a moment
//! after it was stamped, or a clock set back all leave a changed session on
//! the wrong side of it. The cursor keeps the stamp of each session as it was
//! given out, and a session is given out again when its stamp is another one.
//! With [`crate::sessions::SessionInfo::touch`], which never gives two changes
//! of a session the same stamp, no change is lost and none is given twice.

use crate::sessions::Session;
use chrono::{DateTime, Utc};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;

/// The stamps of the sessions one reader was given, by the hash of the
/// session's key (a process-random one): 16 bytes a session, not the key's 40.
#[derive(Default)]
pub(crate) struct SessionCursor {
    keys: RandomState,
    given: HashMap<u64, i64>,
}

fn stamp_of(at: DateTime<Utc>) -> i64 {
    at.timestamp()
        .wrapping_mul(1_000_000_000)
        .wrapping_add(i64::from(at.timestamp_subsec_nanos()))
}

impl SessionCursor {
    /// Begin one read of the map. `every` gives every session, changed or
    /// not.
    pub(crate) fn read(&mut self, every: bool) -> SessionRead<'_> {
        let expected = self.given.len();
        SessionRead {
            before: std::mem::replace(&mut self.given, HashMap::with_capacity(expected)),
            every,
            cursor: self,
        }
    }

    /// The reader itself changed `session` from `before` to `after` and
    /// needs no other look at it. A session somebody else changed since it
    /// was given is left to the next read.
    pub(crate) fn own_change(
        &mut self,
        session: &Session,
        before: DateTime<Utc>,
        after: DateTime<Utc>,
    ) {
        if let Some(given) = self.given.get_mut(&self.keys.hash_one(session)) {
            if *given == stamp_of(before) {
                *given = stamp_of(after);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.given.len()
    }
}

/// One read of the session map ([`SessionCursor::read`]). A session the read
/// does not visit is forgotten with it: the cursor holds no more sessions
/// than the map.
pub(crate) struct SessionRead<'a> {
    before: HashMap<u64, i64>,
    every: bool,
    cursor: &'a mut SessionCursor,
}

impl SessionRead<'_> {
    /// Whether the reader gets `session`, whose stamp is `at`, and from now
    /// on has it in that state. Ask for a session the reader wants only: one
    /// it leaves out for another reason has not been given.
    pub(crate) fn takes(&mut self, session: &Session, at: DateTime<Utc>) -> bool {
        let key = self.cursor.keys.hash_one(session);
        let stamp = stamp_of(at);
        if self.cursor.given.insert(key, stamp) == Some(stamp) {
            return false; // Visited already: a list can name a session twice.
        }
        self.every || self.before.get(&key) != Some(&stamp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::Protocol;
    use chrono::Duration;
    use std::net::{IpAddr, Ipv4Addr};

    fn session(port: u16) -> Session {
        Session {
            protocol: Protocol::TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
            src_port: port,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 23)),
            dst_port: 443,
        }
    }

    fn taken(cursor: &mut SessionCursor, every: bool, map: &[(u16, DateTime<Utc>)]) -> Vec<u16> {
        let mut read = cursor.read(every);
        map.iter()
            .filter(|(port, at)| read.takes(&session(*port), *at))
            .map(|(port, _)| *port)
            .collect()
    }

    #[test]
    fn a_change_dated_with_or_before_the_last_read_is_given_once() {
        let now = Utc::now();
        let mut cursor = SessionCursor::default();
        assert_eq!(taken(&mut cursor, false, &[(1, now), (2, now)]), [1, 2]);
        assert!(taken(&mut cursor, false, &[(1, now), (2, now)]).is_empty());
        // Session 3 is new and has the instant the others were read with.
        assert_eq!(
            taken(&mut cursor, false, &[(1, now), (2, now), (3, now)]),
            [3]
        );
        // The clock went back an hour: session 2 changed, session 4 is new.
        let back = now - Duration::hours(1);
        let map = [(1, now), (2, back), (3, now), (4, back)];
        assert_eq!(taken(&mut cursor, false, &map), [2, 4]);
        assert!(taken(&mut cursor, false, &map).is_empty());
    }

    #[test]
    fn a_full_read_gives_everything_and_the_next_one_what_changed() {
        let now = Utc::now();
        let mut cursor = SessionCursor::default();
        let map = [(1, now), (2, now)];
        assert_eq!(taken(&mut cursor, true, &map), [1, 2]);
        assert_eq!(taken(&mut cursor, true, &map), [1, 2]);
        assert!(taken(&mut cursor, false, &map).is_empty());
        let mut cursor = SessionCursor::default();
        assert_eq!(taken(&mut cursor, false, &map), [1, 2]);
        let twice = [(1, now), (1, now)];
        assert_eq!(taken(&mut cursor, true, &twice), [1]);
    }

    /// A session that left the map is forgotten, and one that comes back
    /// under the same key is new.
    #[test]
    fn the_cursor_holds_no_more_sessions_than_the_map() {
        let now = Utc::now();
        let mut cursor = SessionCursor::default();
        let map: Vec<_> = (0..500).map(|port| (port, now)).collect();
        assert_eq!(taken(&mut cursor, false, &map).len(), 500);
        assert!(taken(&mut cursor, false, &map[..3]).is_empty());
        assert_eq!(cursor.len(), 3);
        assert_eq!(taken(&mut cursor, false, &map[..5]), [3, 4]);
    }

    #[test]
    fn a_readers_own_change_is_not_given_back_to_it() {
        let now = Utc::now();
        let later = now + Duration::nanoseconds(1);
        let mut cursor = SessionCursor::default();
        assert_eq!(taken(&mut cursor, false, &[(1, now), (2, now)]), [1, 2]);
        cursor.own_change(&session(1), now, later);
        // Session 2 changed under the reader before its own change.
        cursor.own_change(&session(2), later, later + Duration::nanoseconds(1));
        let map = [(1, later), (2, later + Duration::nanoseconds(1))];
        assert_eq!(taken(&mut cursor, false, &map), [2]);
    }
}
