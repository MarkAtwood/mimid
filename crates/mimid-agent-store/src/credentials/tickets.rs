//! WebSocket tickets (bug mimid-1wgh.186; decision mimid-1wgh.195;
//! docs/design/frontend-auth.md §4.2): what a browser presents to open
//! the agent's JMAP WebSocket, whose API cannot set `Authorization`.
//!
//! INVENTED, NOT FROM SPEC. RFC 8887 §4.1 leaves a WebSocket's
//! authentication to the HTTP upgrade and has no path for a browser.
//!
//! A ticket is [`TICKET_OCTETS`] octets from the OS RNG, as unpadded
//! base64url ([`TICKET_LEN`] characters, none of which a URL query has to
//! escape). It is minted only from a [`Login`], which only a credential
//! check makes, so a ticket is that check's result carried one request
//! further and not a second credential: [`Logins::mint_ticket`] and
//! [`Logins::redeem_ticket`] are the whole of it. Each ticket
//!
//! - lives [`TICKET_LIFETIME`] from minting;
//! - is good once: redeeming removes it under the lock that finds it, so
//!   of two requests with one ticket exactly one gets the [`Login`];
//! - is bound to the credential that minted it: redeeming it after that
//!   credential was revoked (by any process; the table is read again
//!   first) fails, so revocation does not wait for the lifetime;
//! - is kept only as SHA-256 of its text, so memory holds no ticket that
//!   would open a socket, and its [`Ticket`] has a redacted `Debug`.
//!
//! At most [`MAX_TICKETS`] of one user's are outstanding at once. Minting
//! purges the expired ones first and is then refused
//! ([`TicketError::TooMany`]) rather than dropping one a client is about
//! to use; another user's tickets are not counted (bug mimid-hehk.76).
//!
//! [`Logins::mint_ticket`]: super::Logins::mint_ticket
//! [`Logins::redeem_ticket`]: super::Logins::redeem_ticket
//!
//! # Limitations
//!
//! - Tickets are in memory: a restart forgets them, which is harmless at
//!   this lifetime.
//! - Whoever reads a ticket in a URL before it is used (a proxy log of
//!   the upgrade's request line) can use it first, within
//!   [`TICKET_LIFETIME`]. The agent's `Origin` check stops another web
//!   page, not a client that forges `Origin`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::Login;

/// How long a ticket is good for after minting: 30 seconds. INVENTED,
/// NOT FROM SPEC (decision mimid-1wgh.195). A browser opens the socket
/// right after the fetch that minted the ticket, one round trip and a
/// handshake later, and reconnects with a fresh one; 30 seconds covers a
/// slow phone network many times over, and is as long as a ticket that
/// leaked into a request log stays useful.
pub const TICKET_LIFETIME: Duration = Duration::from_secs(30);

/// Octets of OS randomness in a ticket: 256 bits, as the Matrix and XMPP
/// derived tokens of frontend-auth.md §3.8, so guessing one within its
/// lifetime is out of the question however fast a client asks.
pub const TICKET_OCTETS: usize = 32;

/// Characters in a ticket's text: [`TICKET_OCTETS`] as unpadded base64url.
pub const TICKET_LEN: usize = (TICKET_OCTETS * 4).div_ceil(3);

/// The most tickets one user may have outstanding at once. INVENTED, NOT
/// FROM SPEC. A ticket is used within seconds, so even every one of
/// [`super::MAX_ACTIVE`] devices of one user reconnecting at once leaves
/// room; past it that user's minting is refused rather than the table
/// growing for a client that mints in a loop. The cap is per user, so a
/// client of one user cannot spend the tickets of every other user of
/// the agent (bug mimid-hehk.76).
pub const MAX_TICKETS: usize = 64;

/// What tells the tickets the time: [`Instant::now`] in the daemon.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// A ticket's text, as handed to the client. Its `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket(String);

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ticket(..)")
    }
}

impl Ticket {
    /// The text the client puts in the WebSocket URL.
    #[must_use]
    pub fn shown(&self) -> &str {
        &self.0
    }
}

/// Why no ticket was minted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TicketError {
    /// [`MAX_TICKETS`] unexpired tickets of this user are outstanding.
    #[error("{MAX_TICKETS} WebSocket tickets of this user are outstanding already")]
    TooMany,
    /// The credential is not active (revoked since it was checked).
    #[error("the credential is revoked")]
    Revoked,
    /// The OS RNG failed.
    #[error("the OS random number generator failed")]
    Random,
    /// The login is the agent's answer to a front end outside its
    /// process ([`Login::from_agent`]), not a check of this process's
    /// table (decision mimid-1wgh.284).
    #[error("the login was not checked by this process's credential table")]
    NotChecked,
}

/// One outstanding ticket: who minted it, until when.
#[derive(Debug)]
struct Outstanding {
    login: Login,
    expires: Instant,
}

/// The outstanding tickets of one agent (see the module documentation).
pub struct Tickets {
    /// By SHA-256 of the ticket's text.
    outstanding: Mutex<HashMap<[u8; 32], Outstanding>>,
    clock: Mutex<Clock>,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tickets")
            .field("outstanding", &lock(&self.outstanding).len())
            .finish_non_exhaustive()
    }
}

impl Default for Tickets {
    fn default() -> Self {
        Self {
            outstanding: Mutex::new(HashMap::new()),
            clock: Mutex::new(Arc::new(Instant::now)),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn digest(text: &[u8]) -> [u8; 32] {
    Sha256::digest(text).into()
}

impl Tickets {
    /// No tickets, on the system clock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Tells the time by `clock` from now on: for a test that has to see
    /// a ticket expire without waiting for it. The daemon never calls it.
    pub fn set_clock(&self, clock: Clock) {
        *lock(&self.clock) = clock;
    }

    fn now(&self) -> Instant {
        let clock = Arc::clone(&lock(&self.clock));
        clock()
    }

    /// How many tickets are outstanding, expired ones not yet purged
    /// included.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        lock(&self.outstanding).len()
    }

    /// A new ticket for `login`, good for [`TICKET_LIFETIME`].
    pub(super) fn mint(&self, login: &Login) -> Result<Ticket, TicketError> {
        let now = self.now();
        let mut outstanding = lock(&self.outstanding);
        outstanding.retain(|_, ticket| ticket.expires > now);
        // The cap is each user's own (bug mimid-hehk.76): a ticket of
        // another user's login never counts against this one, and every
        // credential of one user shares that user's cap.
        let user = login.tenant();
        let mine = outstanding
            .values()
            .filter(|ticket| ticket.login.tenant() == user)
            .count();
        if mine >= MAX_TICKETS {
            return Err(TicketError::TooMany);
        }
        let mut octets = [0u8; TICKET_OCTETS];
        getrandom::fill(&mut octets).map_err(|_| TicketError::Random)?;
        let text = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(octets)
        };
        outstanding.insert(
            digest(text.as_bytes()),
            Outstanding {
                login: login.clone(),
                expires: now + TICKET_LIFETIME,
            },
        );
        Ok(Ticket(text))
    }

    /// The login that minted ticket `presented`, if it is outstanding and
    /// unexpired; it is no longer outstanding afterwards, whatever the
    /// answer.
    pub(super) fn take(&self, presented: &[u8]) -> Option<Login> {
        if presented.len() != TICKET_LEN {
            return None;
        }
        let now = self.now();
        let ticket = lock(&self.outstanding).remove(&digest(presented))?;
        (ticket.expires > now).then_some(ticket.login)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::CredentialId;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn login(id: i64) -> Login {
        login_of(1, id)
    }

    /// A login of user `user` (1-based) through credential `credential`.
    /// Every call makes the same users in a fresh database, so equal
    /// arguments give equal logins of distinct users.
    fn login_of(user: i64, credential: i64) -> Login {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let mut tenant = None;
        for u in 1..=user {
            tenant = Some(
                mimid_agent_core::users::ensure(
                    &connection,
                    &format!("mimi://a.example/u/u{u}"),
                    "t",
                )
                .unwrap(),
            );
        }
        Login::checked(CredentialId(credential), format!("c{credential}"), tenant)
    }

    /// Tickets on a clock the test moves, in seconds after now.
    fn on_test_clock() -> (Tickets, Arc<AtomicU64>) {
        let start = Instant::now();
        let offset = Arc::new(AtomicU64::new(0));
        let tickets = Tickets::new();
        let read = Arc::clone(&offset);
        tickets.set_clock(Arc::new(move || {
            start + Duration::from_secs(read.load(Ordering::SeqCst))
        }));
        (tickets, offset)
    }

    #[test]
    fn a_ticket_is_random_base64url_of_its_named_length() {
        let tickets = Tickets::new();
        let one = tickets.mint(&login(1)).unwrap();
        let two = tickets.mint(&login(1)).unwrap();
        assert_ne!(one, two);
        for ticket in [&one, &two] {
            assert_eq!(ticket.shown().len(), TICKET_LEN);
            assert_eq!(TICKET_LEN, 43);
            assert!(
                ticket
                    .shown()
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{}",
                ticket.shown()
            );
        }
        assert_eq!(format!("{one:?}"), "Ticket(..)");
        assert!(!format!("{tickets:?}").contains(one.shown()));
    }

    #[test]
    fn a_ticket_is_good_once() {
        let tickets = Tickets::new();
        let ticket = tickets.mint(&login(7)).unwrap();
        assert_eq!(tickets.take(ticket.shown().as_bytes()), Some(login(7)));
        assert_eq!(tickets.take(ticket.shown().as_bytes()), None);
        assert_eq!(tickets.outstanding(), 0);
    }

    #[test]
    fn a_wrong_ticket_is_refused_and_spends_nothing() {
        let tickets = Tickets::new();
        let ticket = tickets.mint(&login(7)).unwrap();
        let mut wrong = ticket.shown().as_bytes().to_vec();
        wrong[0] = if wrong[0] == b'A' { b'B' } else { b'A' };
        for presented in [
            &wrong[..],
            b"",
            &ticket.shown().as_bytes()[1..],
            format!("{}A", ticket.shown()).as_bytes(),
        ] {
            assert_eq!(tickets.take(presented), None);
        }
        assert_eq!(tickets.take(ticket.shown().as_bytes()), Some(login(7)));
    }

    /// Expiry is by the injected clock: no sleeping.
    #[test]
    fn a_ticket_expires_after_its_lifetime() {
        let (tickets, offset) = on_test_clock();
        let early = tickets.mint(&login(1)).unwrap();
        let late = tickets.mint(&login(1)).unwrap();
        offset.store(TICKET_LIFETIME.as_secs() - 1, Ordering::SeqCst);
        assert_eq!(tickets.take(early.shown().as_bytes()), Some(login(1)));
        offset.store(TICKET_LIFETIME.as_secs(), Ordering::SeqCst);
        assert_eq!(tickets.take(late.shown().as_bytes()), None);
        // An expired ticket presented is gone too.
        assert_eq!(tickets.outstanding(), 0);
    }

    /// Fail closed at the cap; expired tickets make room, unexpired ones
    /// are never dropped for a new one.
    #[test]
    fn minting_is_refused_at_the_cap_until_tickets_expire() {
        let (tickets, offset) = on_test_clock();
        let minted: Vec<Ticket> = (0..MAX_TICKETS)
            .map(|_| tickets.mint(&login(1)).unwrap())
            .collect();
        assert!(matches!(tickets.mint(&login(1)), Err(TicketError::TooMany)));
        // Every one of them still works.
        assert_eq!(tickets.take(minted[0].shown().as_bytes()), Some(login(1)));
        // One taken leaves room for one.
        tickets.mint(&login(1)).unwrap();
        assert!(tickets.mint(&login(1)).is_err());
        offset.store(TICKET_LIFETIME.as_secs(), Ordering::SeqCst);
        tickets.mint(&login(1)).unwrap();
        assert_eq!(tickets.outstanding(), 1);
    }

    /// The cap belongs to each user, not to the agent (bug
    /// mimid-hehk.76): one user filling it is never counted against
    /// another, however many credentials of that user mint, and an
    /// expiry frees only the count of the user whose tickets expired.
    #[test]
    fn the_cap_is_per_user_and_expiry_frees_that_user() {
        let (tickets, offset) = on_test_clock();
        let alice = login_of(1, 1);
        let bob = login_of(2, 2);

        // Alice fills her own cap through several credentials of hers.
        let alice_tickets: Vec<Ticket> = (0..MAX_TICKETS)
            .map(|i| tickets.mint(&login_of(1, 10 + i as i64)).unwrap())
            .collect();
        assert!(matches!(tickets.mint(&alice), Err(TicketError::TooMany)));

        // Bob's tickets are not Alice's: at 29 seconds he fills his own
        // cap while her 64 are still unexpired.
        offset.store(TICKET_LIFETIME.as_secs() - 1, Ordering::SeqCst);
        let bob_tickets: Vec<Ticket> = (0..MAX_TICKETS)
            .map(|i| tickets.mint(&login_of(2, 100 + i as i64)).unwrap())
            .collect();
        assert!(matches!(tickets.mint(&bob), Err(TicketError::TooMany)));
        assert!(matches!(tickets.mint(&alice), Err(TicketError::TooMany)));

        // One of Alice's still works; taking it leaves room for her
        // alone, and Bob stays at his cap.
        assert_eq!(
            tickets.take(alice_tickets[0].shown().as_bytes()),
            Some(login_of(1, 10))
        );
        tickets.mint(&login_of(1, 999)).unwrap();
        assert!(matches!(tickets.mint(&bob), Err(TicketError::TooMany)));

        // At 30 seconds only Alice's have expired: her count is freed
        // and Bob's is not.
        offset.store(TICKET_LIFETIME.as_secs(), Ordering::SeqCst);
        tickets.mint(&alice).unwrap();
        assert!(matches!(tickets.mint(&bob), Err(TicketError::TooMany)));
        assert_eq!(
            tickets.take(bob_tickets[0].shown().as_bytes()),
            Some(login_of(2, 100))
        );
    }
}
