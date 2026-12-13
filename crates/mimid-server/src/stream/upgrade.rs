//! The live stream's WebSocket opening handshake (RFC 6455 §4.2), and the
//! limit on what a client may send before its hello (bead
//! mimid-hehk.300).
//!
//! axum's `WebSocketUpgrade` and tokio-tungstenite fix a connection's
//! frame and message limits once, when it opens, and the limit after the
//! hello is [`MAX_MESSAGE_BYTES`](mimid_live::MAX_MESSAGE_BYTES). So the
//! upgrade is done here, and the connection's bytes pass through a
//! [`HelloGuard`] that reads the client's frame headers until its first
//! message ends: a header that would take that message past
//! [`MAX_HELLO_BYTES`] is refused as it arrives, before its payload is
//! read or buffered. A client not yet authenticated so holds no more than
//! the hello limit and a read buffer per connection, rather than a frame
//! of up to 16 MiB.
//!
//! # Limitations
//!
//! - Only HTTP/1.1 upgrades are served; WebSocket over HTTP/2 (RFC 8441)
//!   is not, nor is it enabled on mimid's listeners.
//! - Control frames before the hello are not counted against the limit:
//!   tungstenite holds each to 125 octets and does not keep them, and the
//!   hello timeout ends the connection.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, Version, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use mimid_live::MAX_HELLO_BYTES;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// The `Sec-WebSocket-Accept` value for an acceptable upgrade request,
/// or `None`, to be answered [`refusal`] (RFC 6455 §4.2.1, §4.2.2).
pub(super) fn accept<B>(request: &Request<B>) -> Option<HeaderValue> {
    let headers = request.headers();
    let ok = request.version() == Version::HTTP_11
        && has_token(headers, &header::CONNECTION, "upgrade")
        && has_token(headers, &header::UPGRADE, "websocket")
        && headers
            .get(header::SEC_WEBSOCKET_VERSION)
            .is_some_and(|v| v == "13");
    let key = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .filter(|key| {
            base64::engine::general_purpose::STANDARD
                .decode(key.as_bytes())
                .is_ok_and(|nonce| nonce.len() == 16)
        })
        .filter(|_| ok);
    HeaderValue::try_from(derive_accept_key(key?.as_bytes())).ok()
}

/// The answer to an upgrade request [`accept`] refused: `400`, naming the
/// version this server speaks (RFC 6455 §4.4).
pub(super) fn refusal() -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::SEC_WEBSOCKET_VERSION, "13")],
    )
        .into_response()
}

/// The `101 Switching Protocols` answer carrying `accept`.
pub(super) fn switching(accept: HeaderValue) -> Response {
    (
        StatusCode::SWITCHING_PROTOCOLS,
        [
            (header::CONNECTION, HeaderValue::from_static("upgrade")),
            (header::UPGRADE, HeaderValue::from_static("websocket")),
            (header::SEC_WEBSOCKET_ACCEPT, accept),
        ],
    )
        .into_response()
}

/// Whether some `name` header lists `token`, compared without case.
fn has_token(headers: &HeaderMap, name: &header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

/// The connection's bytes, with the client's frame headers read until its
/// first message ends, and the read that brings a header taking that
/// message past [`MAX_HELLO_BYTES`] failed. Writes pass through.
pub(super) struct HelloGuard<S> {
    io: S,
    scan: Scan,
}

impl<S> HelloGuard<S> {
    pub(super) fn new(io: S) -> Self {
        Self {
            io,
            scan: Scan::default(),
        }
    }
}

/// Where the client's frames stand before its first message ends.
#[derive(Debug, Default)]
struct Scan {
    at: At,
    /// The payload octets of the first message announced so far.
    message: u64,
}

#[derive(Debug)]
enum At {
    /// In a frame header (RFC 6455 §5.2), at most 14 octets.
    Header { bytes: [u8; 14], have: usize },
    /// In a payload, with this many octets left; `last` if it ends the
    /// first message.
    Payload { left: u64, last: bool },
    /// The first message has ended: the rest passes unread.
    Done,
    /// A header took the first message past the limit.
    Refused,
}

impl Default for At {
    fn default() -> Self {
        Self::Header {
            bytes: [0; 14],
            have: 0,
        }
    }
}

impl Scan {
    /// Reads `bytes`, the next ones the client sent.
    fn feed(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while let Some((&first, rest)) = bytes.split_first() {
            match &mut self.at {
                At::Done => return Ok(()),
                At::Refused => return Err(refused()),
                At::Payload { left, last } => {
                    let n = usize::try_from(*left).map_or(bytes.len(), |l| l.min(bytes.len()));
                    *left -= n as u64;
                    bytes = &bytes[n..];
                    if *left == 0 {
                        self.at = if *last { At::Done } else { At::default() };
                    }
                }
                At::Header {
                    bytes: header,
                    have,
                } => {
                    header[*have] = first;
                    *have += 1;
                    bytes = rest;
                    let Some((len, last)) = frame(&header[..*have]) else {
                        continue;
                    };
                    let data = header[0] & 0x08 == 0;
                    if data {
                        self.message = self.message.saturating_add(len);
                        if self.message > MAX_HELLO_BYTES as u64 {
                            self.at = At::Refused;
                            return Err(refused());
                        }
                    }
                    let last = data && last;
                    self.at = match (len, last) {
                        (0, true) => At::Done,
                        (0, false) => At::default(),
                        (left, last) => At::Payload { left, last },
                    };
                }
            }
        }
        Ok(())
    }
}

/// A whole frame header's payload length and FIN bit, or `None` while
/// `header` is not yet whole.
fn frame(header: &[u8]) -> Option<(u64, bool)> {
    let [first, second, rest @ ..] = header else {
        return None;
    };
    let extended = match second & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = if second & 0x80 == 0 { 0 } else { 4 };
    if rest.len() < extended + mask {
        return None;
    }
    let len = match extended {
        0 => u64::from(second & 0x7f),
        _ => rest[..extended]
            .iter()
            .fold(0, |len, &b| len << 8 | u64::from(b)),
    };
    Some((len, first & 0x80 != 0))
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the first message is past the hello limit",
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for HelloGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if matches!(this.scan.at, At::Refused) {
            return Poll::Ready(Err(refused()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        Poll::Ready(this.scan.feed(&buf.filled()[before..]))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HelloGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = MAX_HELLO_BYTES as u64;

    /// A masked client frame header with the 64-bit length form.
    fn header(fin: bool, opcode: u8, len: u64) -> Vec<u8> {
        let mut header = vec![u8::from(fin) << 7 | opcode, 0x80 | 127];
        header.extend_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&[0; 4]);
        header
    }

    /// Feeds `bytes` one octet at a time, so every header is split.
    fn trickle(scan: &mut Scan, bytes: &[u8]) -> io::Result<()> {
        bytes.chunks(1).try_for_each(|b| scan.feed(b))
    }

    #[test]
    fn a_hello_at_the_limit_passes_and_then_anything_does() {
        let mut bytes = header(true, 2, LIMIT);
        bytes.extend(std::iter::repeat_n(0, MAX_HELLO_BYTES));
        // After the hello, a header far past the limit is not read.
        bytes.extend(header(true, 2, 1 << 40));
        let mut scan = Scan::default();
        trickle(&mut scan, &bytes).unwrap();
        assert!(matches!(scan.at, At::Done));
        Scan::default().feed(&bytes).unwrap();
    }

    #[test]
    fn a_header_past_the_limit_is_refused_and_stays_refused() {
        for len in [LIMIT + 1, u64::MAX] {
            let mut scan = Scan::default();
            assert!(trickle(&mut scan, &header(true, 2, len)).is_err());
            assert!(scan.feed(&[0]).is_err());
        }
    }

    #[test]
    fn fragments_and_control_frames_are_counted_as_they_should_be() {
        // A Ping of 125 octets, short length form and masked, between
        // fragments, is not counted; the fragments add up.
        let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        ping.extend([0; 125]);
        let mut bytes = header(false, 2, LIMIT - 1);
        bytes.extend(std::iter::repeat_n(0, MAX_HELLO_BYTES - 1));
        bytes.extend(&ping);
        let mut at = bytes.clone();
        at.extend(header(true, 0, 1));
        at.push(0);
        let mut scan = Scan::default();
        trickle(&mut scan, &at).unwrap();
        assert!(matches!(scan.at, At::Done));

        let mut past = bytes;
        past.extend(header(true, 0, 2));
        assert!(trickle(&mut Scan::default(), &past).is_err());
    }

    #[test]
    fn short_and_16_bit_lengths_are_read() {
        assert_eq!(frame(&[0x82, 0x85, 0, 0, 0]), None);
        assert_eq!(frame(&[0x82, 0x85, 0, 0, 0, 0]), Some((5, true)));
        assert_eq!(frame(&[0x02, 126, 0x01]), None);
        assert_eq!(frame(&[0x02, 126, 0x01, 0x02]), Some((258, false)));
    }

    fn request(edit: impl FnOnce(&mut Request<()>)) -> Request<()> {
        let mut request = Request::get("/mimid/live")
            .header(header::CONNECTION, "keep-alive, Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            // RFC 6455 §1.3's example key and its accept value.
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        edit(&mut request);
        request
    }

    #[test]
    fn the_handshake_follows_rfc_6455() {
        assert_eq!(
            accept(&request(|_| {})).unwrap(),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let refused: [fn(&mut Request<()>); 5] = [
            |r| *r.version_mut() = Version::HTTP_10,
            |r| set(r, header::UPGRADE, "h2c"),
            |r| set(r, header::CONNECTION, "close"),
            |r| set(r, header::SEC_WEBSOCKET_VERSION, "8"),
            // Eight octets, not sixteen.
            |r| set(r, header::SEC_WEBSOCKET_KEY, "c2hvcnRrZXk="),
        ];
        for edit in refused {
            assert_eq!(accept(&request(edit)), None);
        }
        let response = refusal();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::SEC_WEBSOCKET_VERSION], "13");
    }

    fn set(request: &mut Request<()>, name: header::HeaderName, value: &'static str) {
        request
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
}
