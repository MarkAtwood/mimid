//! Frames: a 4-octet big-endian length, then that many octets holding one
//! CBOR map (decisions mimid-1wgh.200, mimid-1wgh.272).
//!
//! [`Reader`] cuts the bytes a caller read from the socket into frame
//! bodies. It reads the length first and refuses one over
//! [`MAX_FRAME_LEN`] before it holds any of the body, so a peer that
//! declares a huge frame costs four octets of buffer, not the frame.

use crate::{FRAME_PREFIX_LEN, MAX_FRAME_LEN};

/// Why a stream of frames cannot be read on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// A length prefix over [`MAX_FRAME_LEN`].
    #[error("a frame of {0} octets is over the limit")]
    TooLarge(u32),
    /// A length prefix of 0: no frame holds nothing, since each holds a
    /// map.
    #[error("a frame of 0 octets")]
    Empty,
}

/// `body` with its length prefix.
///
/// # Errors
///
/// [`FrameError::TooLarge`] for a body over [`MAX_FRAME_LEN`], and
/// [`FrameError::Empty`] for an empty one.
pub fn encode(body: &[u8]) -> Result<Vec<u8>, FrameError> {
    let len = check(body.len())?;
    let mut out = Vec::with_capacity(FRAME_PREFIX_LEN + body.len());
    out.extend(len.to_be_bytes());
    out.extend(body);
    Ok(out)
}

fn check(len: usize) -> Result<u32, FrameError> {
    if len == 0 {
        return Err(FrameError::Empty);
    }
    match u32::try_from(len) {
        Ok(n) if len <= MAX_FRAME_LEN => Ok(n),
        Ok(n) => Err(FrameError::TooLarge(n)),
        Err(_) => Err(FrameError::TooLarge(u32::MAX)),
    }
}

/// Bytes read so far, cut into frame bodies as they complete.
///
/// A caller pushes what it read ([`Reader::push`]) and takes bodies
/// ([`Reader::next_frame`]) until there is none. After an error the
/// stream has no frame boundary left to trust, and the caller drops the
/// connection.
#[derive(Debug, Default)]
pub struct Reader {
    buffer: Vec<u8>,
    /// The body length of the frame being read, once its prefix is in.
    want: Option<usize>,
    failed: Option<FrameError>,
}

impl Reader {
    /// An empty reader.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `bytes` read from the stream.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.failed.is_none() {
            self.buffer.extend_from_slice(bytes);
        }
    }

    /// How many more octets the next frame needs before it is whole: a
    /// caller that reads into a buffer of its own may read no more than
    /// this, so that the reader never holds more than one frame and the
    /// prefix of the next.
    #[must_use]
    pub fn wanted(&self) -> usize {
        let need = match self.want {
            Some(len) => len,
            None => FRAME_PREFIX_LEN,
        };
        need.saturating_sub(self.buffer.len()).max(1)
    }

    /// The next whole frame body, `None` if none is whole yet.
    ///
    /// # Errors
    ///
    /// The [`FrameError`] of a bad prefix, and the same error at every
    /// call after it.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.want.is_none() {
            let Some(prefix) = self.buffer.get(..FRAME_PREFIX_LEN) else {
                return Ok(None);
            };
            let declared = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
            let len = usize::try_from(declared).unwrap_or(usize::MAX);
            if let Err(e) = check(len) {
                self.failed = Some(e);
                self.buffer = Vec::new();
                return Err(e);
            }
            self.buffer.drain(..FRAME_PREFIX_LEN);
            self.want = Some(len);
        }
        match self.want {
            Some(len) if self.buffer.len() >= len => {
                let rest = self.buffer.split_off(len);
                let body = std::mem::replace(&mut self.buffer, rest);
                self.want = None;
                Ok(Some(body))
            }
            _ => Ok(None),
        }
    }

    /// The octets held and not yet returned as a frame.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_cut_however_its_bytes_arrive() {
        let framed = encode(&[0xa0]).unwrap();
        assert_eq!(framed, [0, 0, 0, 1, 0xa0]);
        let mut two = framed.clone();
        two.extend(encode(&[0xa1, 0x61, b'a', 0x01]).unwrap());
        let mut reader = Reader::new();
        let mut bodies = Vec::new();
        for byte in &two {
            reader.push(std::slice::from_ref(byte));
            while let Some(body) = reader.next_frame().unwrap() {
                bodies.push(body);
            }
        }
        assert_eq!(bodies, vec![vec![0xa0], vec![0xa1, 0x61, b'a', 0x01]]);
        assert_eq!(reader.buffered(), 0);
    }

    #[test]
    fn wanted_never_reads_past_the_frame_being_read() {
        let mut reader = Reader::new();
        assert_eq!(reader.wanted(), FRAME_PREFIX_LEN);
        reader.push(&[0, 0, 0, 3]);
        assert_eq!(reader.next_frame(), Ok(None));
        assert_eq!(reader.wanted(), 3);
        reader.push(&[0xa0]);
        assert_eq!(reader.wanted(), 2);
    }
}
