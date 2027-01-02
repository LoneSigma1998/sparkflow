//! Per-syscall remaining-deadline framed IPC I/O (`P1-2`, `#![forbid(unsafe_code)]`).
//!
//! Recomputes `remaining = deadline.checked_duration_since(Instant::now())` BEFORE
//! every individual `read()` / `write()` / `flush()` syscall so fragmented or
//! slow-drip peers (e.g., 1 byte per 20ms) cannot stretch an RPC past `deadline`.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use serde_json::Value;
use sparkflow_core_protocol::decode_bounded_json;

const MIN_SYSCALL_TIMEOUT: Duration = Duration::from_micros(1);

/// Stream capable of applying per-syscall read/write timeouts before each I/O call.
pub(crate) trait DeadlineStream: Read + Write {
    fn set_io_read_timeout(&mut self, timeout: Duration) -> io::Result<()>;
    fn set_io_write_timeout(&mut self, timeout: Duration) -> io::Result<()>;
}

#[cfg(unix)]
impl DeadlineStream for std::os::unix::net::UnixStream {
    fn set_io_read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout.max(MIN_SYSCALL_TIMEOUT)))
    }

    fn set_io_write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout.max(MIN_SYSCALL_TIMEOUT)))
    }
}

#[cfg(windows)]
impl DeadlineStream for sparkflow_core_control_plane::windows_pipe::NamedPipeStream {
    fn set_io_read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout.max(MIN_SYSCALL_TIMEOUT)));
        Ok(())
    }

    fn set_io_write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout.max(MIN_SYSCALL_TIMEOUT)));
        Ok(())
    }
}

/// Returns the strictly positive remaining time until `deadline`, or `TimedOut`.
pub(crate) fn remaining_or_timeout(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|rem| !rem.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "IPC deadline exceeded"))
}

/// Writes `buf` completely and flushes, resetting the stream write timeout to
/// the freshly recomputed remaining deadline before EVERY `write()` syscall.
pub(crate) fn write_all_with_deadline<S: DeadlineStream>(
    stream: &mut S,
    mut buf: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let rem = remaining_or_timeout(deadline)?;
        stream.set_io_write_timeout(rem.max(MIN_SYSCALL_TIMEOUT))?;
        match stream.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole IPC frame",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    let rem = remaining_or_timeout(deadline)?;
    stream.set_io_write_timeout(rem.max(MIN_SYSCALL_TIMEOUT))?;
    stream.flush()
}

/// Reads `buf.len()` bytes completely, resetting the stream read timeout to the
/// freshly recomputed remaining deadline before EVERY `read()` syscall.
pub(crate) fn read_exact_with_deadline<S: DeadlineStream>(
    stream: &mut S,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let rem = remaining_or_timeout(deadline)?;
        stream.set_io_read_timeout(rem.max(MIN_SYSCALL_TIMEOUT))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading IPC frame",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    remaining_or_timeout(deadline).map(|_| ())
}

#[derive(Debug)]
pub(crate) enum FrameRpcError {
    TimedOut,
    FrameTooLarge { limit: usize },
    Io(io::Error),
    Protocol(String),
}

impl From<io::Error> for FrameRpcError {
    fn from(err: io::Error) -> Self {
        if matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            Self::TimedOut
        } else {
            Self::Io(err)
        }
    }
}

/// Executes one big-endian length-prefixed JSON RPC with per-syscall remaining
/// deadline enforcement across header write, payload write, header read, payload
/// read, and bounded JSON decoding.
pub(crate) fn rpc_json_with_deadline<S: DeadlineStream>(
    stream: &mut S,
    req: &Value,
    max_frame_bytes: usize,
    deadline: Instant,
) -> Result<Value, FrameRpcError> {
    let data = serde_json::to_vec(req).map_err(|e| FrameRpcError::Protocol(e.to_string()))?;
    if data.len() > max_frame_bytes || data.len() > u32::MAX as usize {
        return Err(FrameRpcError::FrameTooLarge {
            limit: max_frame_bytes,
        });
    }
    let mut framed = Vec::with_capacity(4 + data.len());
    framed.extend_from_slice(&(data.len() as u32).to_be_bytes());
    framed.extend_from_slice(&data);
    write_all_with_deadline(stream, &framed, deadline)?;

    let mut len_buf = [0_u8; 4];
    read_exact_with_deadline(stream, &mut len_buf, deadline)?;
    let size = u32::from_be_bytes(len_buf) as usize;
    if size > max_frame_bytes {
        return Err(FrameRpcError::FrameTooLarge {
            limit: max_frame_bytes,
        });
    }
    let mut resp = vec![0_u8; size];
    read_exact_with_deadline(stream, &mut resp, deadline)?;
    let decoded = decode_bounded_json(&resp, max_frame_bytes)
        .map_err(|e| FrameRpcError::Protocol(e.to_string()))?;
    remaining_or_timeout(deadline)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    struct SlowDripMockStream {
        bytes_per_read: usize,
        delay_per_read: Duration,
        read_timeouts: Vec<Duration>,
        write_timeouts: Vec<Duration>,
        payload: Vec<u8>,
        cursor: usize,
    }

    impl Read for SlowDripMockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let last_to = self
                .read_timeouts
                .last()
                .copied()
                .unwrap_or(Duration::from_secs(10));
            if self.delay_per_read > last_to {
                thread::sleep(last_to);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "mock read timeout"));
            }
            thread::sleep(self.delay_per_read);
            let rem = self.payload.len().saturating_sub(self.cursor);
            let take = rem.min(self.bytes_per_read).min(buf.len());
            buf[..take].copy_from_slice(&self.payload[self.cursor..self.cursor + take]);
            self.cursor += take;
            Ok(take)
        }
    }

    impl Write for SlowDripMockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl DeadlineStream for SlowDripMockStream {
        fn set_io_read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
            self.read_timeouts.push(timeout);
            Ok(())
        }
        fn set_io_write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
            self.write_timeouts.push(timeout);
            Ok(())
        }
    }

    #[test]
    fn slow_drip_fragmented_reads_shrink_timeout_and_abort_within_deadline() {
        let mut mock = SlowDripMockStream {
            bytes_per_read: 1,
            delay_per_read: Duration::from_millis(8),
            read_timeouts: Vec::new(),
            write_timeouts: Vec::new(),
            payload: vec![b'x'; 40],
            cursor: 0,
        };
        let mut out = [0_u8; 40];
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_millis(120);
        let err = read_exact_with_deadline(&mut mock, &mut out, deadline)
            .expect_err("40-byte 1B/8ms slow drip must abort at 120ms deadline");
        let elapsed = t0.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_millis(240),
            "slow-drip peer stretched read past deadline: {elapsed:?}"
        );
        assert!(mock.read_timeouts.len() >= 2);
        assert!(
            mock.read_timeouts.last().unwrap() < mock.read_timeouts.first().unwrap(),
            "per-syscall read timeout must shrink across fragments: {:?}",
            mock.read_timeouts
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_slow_drip_1_byte_per_20ms_cannot_stretch_rpc_past_deadline() {
        use std::os::unix::net::UnixStream;
        let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
        let peer = thread::spawn(move || {
            let mut hdr = [0_u8; 4];
            if server.read_exact(&mut hdr).is_err() {
                return;
            }
            let mut body = vec![0_u8; u32::from_be_bytes(hdr) as usize];
            if server.read_exact(&mut body).is_err() {
                return;
            }
            let reply = br#""Pong-slow-drip-payload-must-time-out-strictly""#;
            let mut framed = Vec::with_capacity(4 + reply.len());
            framed.extend_from_slice(&(reply.len() as u32).to_be_bytes());
            framed.extend_from_slice(reply);
            for byte in framed {
                thread::sleep(Duration::from_millis(20));
                if server.write_all(&[byte]).is_err() {
                    break;
                }
            }
        });

        let t0 = Instant::now();
        let deadline = t0 + Duration::from_millis(85);
        let res = rpc_json_with_deadline(&mut client, &serde_json::json!("Ping"), 4096, deadline);
        let elapsed = t0.elapsed();
        assert!(
            matches!(res, Err(FrameRpcError::TimedOut)),
            "expected TimedOut on 1B/20ms slow-drip reply, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(180),
            "1B/20ms fragmented response stretched 85ms RPC to {elapsed:?}"
        );
        drop(client);
        peer.join().expect("join slow-drip peer");
    }
}
