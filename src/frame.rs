//! Stream framing: `u32 length (little endian) | postcard(message)`.
//!
//! Every stream type has a hard maximum frame size; oversize frames are a
//! protocol violation and the receiver must close the stream/connection.

use serde::{Serialize, de::DeserializeOwned};

/// Rendezvous control stream.
pub const MAX_RDV: usize = 16 * 1024;
/// Peer control stream (includes clipboard text).
pub const MAX_CONTROL: usize = 1024 * 1024;
/// Peer input stream.
pub const MAX_INPUT: usize = 1024;
/// One encoded video frame.
pub const MAX_VIDEO: usize = 16 * 1024 * 1024;
/// QUIC datagram payload (no length prefix, but same encoding).
pub const MAX_DATAGRAM: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds limit of {1}")]
    TooLarge(usize, usize),
    #[error("truncated frame")]
    Truncated,
    #[error("decode error: {0}")]
    Decode(#[from] postcard::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Serialize `msg` into a length-prefixed frame.
pub fn encode<T: Serialize>(msg: &T, max: usize) -> Result<Vec<u8>, FrameError> {
    // Reserve the 4-byte prefix, serialize after it, then patch the length.
    let mut buf = postcard::to_extend(msg, vec![0u8; 4])?;
    let len = buf.len() - 4;
    if len > max {
        return Err(FrameError::TooLarge(len, max));
    }
    buf[..4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(buf)
}

/// Decode one frame from the start of `buf`. Returns the message and the
/// number of bytes consumed, or `Truncated` if more data is needed.
pub fn decode<T: DeserializeOwned>(buf: &[u8], max: usize) -> Result<(T, usize), FrameError> {
    if buf.len() < 4 {
        return Err(FrameError::Truncated);
    }
    let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    if len > max {
        return Err(FrameError::TooLarge(len, max));
    }
    let body = buf.get(4..4 + len).ok_or(FrameError::Truncated)?;
    Ok((postcard::from_bytes(body)?, 4 + len))
}

/// Encode a datagram payload (no length prefix).
pub fn encode_datagram<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let v = postcard::to_stdvec(msg)?;
    if v.len() > MAX_DATAGRAM {
        return Err(FrameError::TooLarge(v.len(), MAX_DATAGRAM));
    }
    Ok(v)
}

pub fn decode_datagram<T: DeserializeOwned>(buf: &[u8]) -> Result<T, FrameError> {
    if buf.len() > MAX_DATAGRAM {
        return Err(FrameError::TooLarge(buf.len(), MAX_DATAGRAM));
    }
    Ok(postcard::from_bytes(buf)?)
}

#[cfg(feature = "tokio")]
mod io {
    use super::*;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Read one frame. Returns `Ok(None)` on clean end-of-stream before a
    /// frame starts.
    pub async fn read_frame<T, R>(r: &mut R, max: usize) -> Result<Option<T>, FrameError>
    where
        T: DeserializeOwned,
        R: AsyncRead + Unpin,
    {
        let mut len = [0u8; 4];
        match r.read_exact(&mut len).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_le_bytes(len) as usize;
        if len > max {
            return Err(FrameError::TooLarge(len, max));
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                FrameError::Truncated
            } else {
                e.into()
            }
        })?;
        Ok(Some(postcard::from_bytes(&body)?))
    }

    pub async fn write_frame<T, W>(w: &mut W, msg: &T, max: usize) -> Result<(), FrameError>
    where
        T: Serialize,
        W: AsyncWrite + Unpin,
    {
        let buf = encode(msg, max)?;
        w.write_all(&buf).await?;
        Ok(())
    }
}

#[cfg(feature = "tokio")]
pub use io::{read_frame, write_frame};

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct M {
        a: u32,
        #[serde(with = "serde_bytes")]
        b: Vec<u8>,
    }

    #[test]
    fn roundtrip() {
        let m = M {
            a: 42,
            b: vec![1, 2, 3],
        };
        let buf = encode(&m, 100).unwrap();
        let (d, n): (M, usize) = decode(&buf, 100).unwrap();
        assert_eq!(d, m);
        assert_eq!(n, buf.len());
    }

    #[test]
    fn limits() {
        let m = M {
            a: 1,
            b: vec![0; 200],
        };
        assert!(matches!(encode(&m, 100), Err(FrameError::TooLarge(..))));
        let buf = encode(&m, 1000).unwrap();
        assert!(matches!(
            decode::<M>(&buf, 100),
            Err(FrameError::TooLarge(..))
        ));
        assert!(matches!(
            decode::<M>(&buf[..10], 1000),
            Err(FrameError::Truncated)
        ));
        // Huge declared length must not allocate.
        assert!(matches!(
            decode::<M>(&[0xff, 0xff, 0xff, 0xff], 1000),
            Err(FrameError::TooLarge(..))
        ));
    }
}
