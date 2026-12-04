//! DCC as a transport between a client and its own agent (bead
//! mimid-rv0v): the socket one transfer uses, and the host encoding a
//! DCC query carries.
//!
//! Oracle: `~/PROJECT/IETF/specs/ircdocs-dcc.md`, the Direct
//! Client-to-Client document, §"DCC Query Syntax" and §"DCC SEND".
//!
//! This is not DCC between two users. A peer of this user is a rendered
//! MIMI identity with nothing listening behind it, so there is no second
//! endpoint for a DCC to reach; what the agent proxies is its own
//! attachments, which MIMI carries in the middle. Describing it as DCC
//! support would overstate it.
//!
//! The two parts of DCC the document calls hard cost nothing here, which
//! is why this works at all:
//!
//! - "for DCC queries to work, the querying client MUST know its' own
//!   public host address", which it leaves unsolved and forbids solving
//!   through `RPL_WELCOME`. The agent knows: the client connected to it.
//!   This is the whole reason the design works. DCC's history is of
//!   being defeated by NAT, because a client behind one advertises an
//!   address nothing can reach and the transfer never starts (Mark
//!   2026-11-29: "dcc was always fucked by nat. here, it wont be").
//!   Between a client and an agent on the same host there is no NAT to
//!   be defeated by.
//! - "plain DCC does not use any form of encryption and SHOULD be
//!   avoided." That is about crossing a network. This socket does not
//!   leave the host: the IRC front end is loopback by default, and
//!   off-loopback it is TLS on the same host, already carrying the same
//!   plaintext.
//!
//! # Limitations
//!
//! - One accept and one file per listener, and no `RESUME` or `ACCEPT`:
//!   the document has not written those sections.
//! - DCC CHAT is not here. It could be proxied onto a direct room, but a
//!   query window already is that.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// How long a listener waits to be accepted before giving up.
///
/// A client that was offered a transfer either takes it when the user
/// answers the prompt or does not. Long enough for a person to read a
/// dialog, short enough that an unanswered offer does not leave a socket
/// open: DCC carries no credential, so the listener's own lifetime is
/// what stands in for one (bead mimid-jphx).
pub(crate) const OFFER_LIFETIME: Duration = Duration::from_secs(120);

/// `<host>` as a DCC query carries it.
///
/// §"DCC Query Syntax": for IPv4 this is "the string representation of
/// the positive integer that is the IP address in network byte order",
/// so `127.0.0.1` is `2130706433`; IPv6 uses "the standard,
/// widely-implemented IPv6 hex representation separated by colons".
pub(crate) fn host_param(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => u32::from(v4).to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

/// The address in a DCC query's `<host>`, by the same rule, or `None`
/// for one that is neither form.
///
/// The integer form is tried first: an IPv4 address written as an
/// integer cannot be mistaken for the hex form, which always has a
/// colon.
///
/// Read only by the round-trip test until the outbound direction needs
/// it (bead mimid-mfl7), which is where a query's `<host>` arrives from
/// a client. Kept here rather than added there, because the property
/// worth testing is that what [`host_param`] writes reads back, and
/// that test needs both halves.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn host_of(param: &str) -> Option<IpAddr> {
    if let Ok(packed) = param.parse::<u32>() {
        return Some(IpAddr::V4(Ipv4Addr::from(packed)));
    }
    param.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// A `DCC SEND` query a client sent, parsed (bead mimid-mfl7).
pub(crate) struct Send {
    /// The name offered, which is the client's and not to be trusted as
    /// a path: it is a suggestion the record carries.
    pub(crate) file_name: String,
    /// Where to connect.
    pub(crate) host: IpAddr,
    /// The port there.
    pub(crate) port: u16,
}

/// A `DCC SEND <filename> <host> <port>` from the CTCP body `ctcp`,
/// without its delimiters, or `None` for anything else.
///
/// §"DCC Query Syntax": `DCC <type> <argument> <host> <port>`, the type
/// case-insensitive like every CTCP verb. Port 0 is Reverse DCC, which
/// asks this side to listen instead, and is not this function's (bead
/// mimid-nc9z): it returns `None` so the caller refuses rather than
/// connecting to port 0.
pub(crate) fn parse_send(ctcp: &str) -> Option<Send> {
    let mut words = ctcp.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("DCC") {
        return None;
    }
    if !words.next()?.eq_ignore_ascii_case("SEND") {
        return None;
    }
    let file_name = words.next()?.to_owned();
    let host = host_of(words.next()?)?;
    let port: u16 = words.next()?.parse().ok()?;
    if port == 0 || words.next().is_some() {
        return None;
    }
    Some(Send {
        file_name,
        host,
        port,
    })
}

/// Connects to `host` and `port` and reads the file, refusing one past
/// `limit` octets.
///
/// Bounded while reading and not after: the far side says how many bytes
/// it will send nowhere in the query -- the base grammar carries no
/// filesize -- so the only way to refuse a huge transfer is to stop
/// reading one (Mark 2026-11-29: "make sure nobody gets fucked by a
/// huuuge dcc"). `limit + 1` is read, so one octet past the limit is
/// enough to know.
///
/// # Errors
///
/// [`io::ErrorKind::FileTooLarge`] past `limit`, and whatever
/// connecting or reading failed with. No timeout: the caller owns that,
/// since what is reasonable depends on the size it expects.
pub(crate) async fn take(host: IpAddr, port: u16, limit: usize) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let stream = tokio::net::TcpStream::connect(SocketAddr::new(host, port)).await?;
    let mut bounded = stream.take(limit as u64 + 1);
    let mut bytes = Vec::new();
    bounded.read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("the transfer is past {limit} octets"),
        ));
    }
    Ok(bytes)
}

/// A listener for one transfer, on loopback and on a port the system
/// chose.
///
/// Loopback because the client is on this host by construction, and one
/// accept because DCC authenticates nobody: a listener that outlived its
/// transfer would serve whoever reached it.
pub(crate) struct Offer {
    listener: TcpListener,
    address: SocketAddr,
}

impl Offer {
    /// Binds one, on the loopback address matching `family`.
    pub(crate) async fn bind(family: IpAddr) -> io::Result<Self> {
        let loopback = match family {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let listener = TcpListener::bind(SocketAddr::new(loopback, 0)).await?;
        let address = listener.local_addr()?;
        Ok(Self { listener, address })
    }

    /// What the query should name: the address and port to connect to.
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Accepts once within [`OFFER_LIFETIME`], writes what `bytes`
    /// then yields, and closes. Returns how many bytes were written.
    ///
    /// `bytes` is called after the accept and not before, so an offer
    /// nobody takes costs a socket and not a copy of the file. The
    /// caller holds an id; the content is read when a client is actually
    /// there to receive it, which is what keeps many outstanding offers
    /// from multiplying into memory (Mark 2026-11-29: "make sure nobody
    /// gets fucked by a huuuge dcc").
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::TimedOut`] if nobody accepted, whatever
    /// `bytes` failed with, and whatever accepting or writing failed
    /// with.
    pub(crate) async fn give<F, R>(self, bytes: F) -> io::Result<usize>
    where
        F: FnOnce() -> R,
        R: std::future::Future<Output = io::Result<Vec<u8>>>,
    {
        let accepted = tokio::time::timeout(OFFER_LIFETIME, self.listener.accept()).await;
        let (mut stream, _) = match accepted {
            Ok(accepted) => accepted?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the offer was not accepted",
                ));
            }
        };
        let bytes = bytes().await?;
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        Ok(bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The integer form is the address in network byte order, which is
    /// the one thing in this encoding easy to get backwards.
    #[test]
    fn an_ipv4_host_is_a_network_order_integer() {
        assert_eq!(host_param("127.0.0.1".parse().unwrap()), "2130706433");
        assert_eq!(host_param("0.0.0.1".parse().unwrap()), "1");
        assert_eq!(host_param("1.0.0.0".parse().unwrap()), "16777216");
        // Little-endian would make 127.0.0.1 this instead.
        assert_ne!(host_param("127.0.0.1".parse().unwrap()), "16777343");
    }

    /// IPv6 is the ordinary text form.
    #[test]
    fn an_ipv6_host_is_hex_with_colons() {
        assert_eq!(host_param("::1".parse().unwrap()), "::1");
    }

    /// Both forms read back, and nothing else does.
    #[test]
    fn a_host_reads_back_as_it_was_written() {
        for text in ["127.0.0.1", "1.0.0.0", "::1", "fe80::1"] {
            let address: IpAddr = text.parse().unwrap();
            assert_eq!(host_of(&host_param(address)), Some(address), "{text}");
        }
        assert_eq!(host_of("127.0.0.1"), None, "dotted quad is not the form");
        assert_eq!(host_of(""), None);
        assert_eq!(host_of("not a host"), None);
        // Past what an address can be.
        assert_eq!(host_of("4294967296"), None);
    }

    /// A client's query reads back as what it named, and anything else
    /// is refused rather than connected to.
    #[test]
    fn a_dcc_send_query_is_parsed_or_refused() {
        let good = parse_send("DCC SEND report.bin 2130706433 5555").expect("a send");
        assert_eq!(good.file_name, "report.bin");
        assert_eq!(good.host, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(good.port, 5555);
        // The verb and the type are case-insensitive, as every CTCP
        // verb is (draft-oakley-irc-ctcp-02 §2).
        assert!(parse_send("dcc send f 1 2").is_some());
        // Port 0 is Reverse DCC and asks this side to listen, which is
        // not a thing to connect to.
        assert!(parse_send("DCC SEND f 2130706433 0").is_none());
        // Not a SEND, not a DCC, short, and with something extra.
        assert!(parse_send("DCC CHAT chat 2130706433 5555").is_none());
        assert!(parse_send("VERSION").is_none());
        assert!(parse_send("DCC SEND f 2130706433").is_none());
        assert!(parse_send("DCC SEND f 2130706433 5555 99").is_none());
        // A host that is neither form.
        assert!(parse_send("DCC SEND f 127.0.0.1 5555").is_none());
    }

    /// A transfer past the limit is refused, and one at it is not.
    #[tokio::test]
    async fn a_transfer_is_bounded_while_it_is_read() {
        for (sent, limit, ok) in [(8_usize, 8_usize, true), (9, 8, false), (0, 8, true)] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let _ = stream.write_all(&vec![b'x'; sent]).await;
                }
            });
            let got = take(address.ip(), address.port(), limit).await;
            assert_eq!(got.is_ok(), ok, "{sent} octets against a limit of {limit}");
            match got {
                Ok(bytes) => assert_eq!(bytes.len(), sent),
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::FileTooLarge),
            }
        }
    }

    /// The listener gives its bytes to the one connection it accepts.
    #[tokio::test]
    async fn an_offer_gives_its_bytes_once() {
        let offer = Offer::bind(IpAddr::V4(Ipv4Addr::LOCALHOST)).await.unwrap();
        let address = offer.address();
        assert!(address.ip().is_loopback(), "loopback only: {address}");
        assert_ne!(address.port(), 0, "a real port to connect to");
        let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&read);
        let written = tokio::spawn(async move {
            offer
                .give(|| {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    std::future::ready(Ok(b"the file".to_vec()))
                })
                .await
        });
        assert!(
            !read.load(std::sync::atomic::Ordering::SeqCst),
            "nothing is read before a client is there"
        );
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
            .await
            .unwrap();
        assert_eq!(got, b"the file");
        assert_eq!(written.await.unwrap().unwrap(), 8);
        // And it is gone: the port was closed with the transfer.
        assert!(
            tokio::net::TcpStream::connect(address).await.is_err(),
            "one accept only"
        );
    }
}
