//! Bounded TCP ACK waiting for the directly dialed socket only.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

const MIN_ACK_WAIT: Duration = Duration::from_millis(20);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Owns a duplicate descriptor so closing/replacing the stream can never turn
/// a later probe or NODELAY restoration into an operation on an unrelated fd.
pub(super) struct TcpSocket {
    socket: socket2::Socket,
    restore_nodelay: Option<bool>,
}

impl TcpSocket {
    pub(super) fn of(stream: &tokio::net::TcpStream) -> Option<Self> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            Some(Self {
                socket: socket2::SockRef::from(stream).try_clone().ok()?,
                restore_nodelay: None,
            })
        }
        // In particular, Windows requires a reliably unprivileged ACK query
        // before enabling this optimization. It retains the fixed delay.
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            let _ = stream;
            None
        }
    }

    /// Called only after recognizing a ClientHello to be split into segments,
    /// before handing any of its bytes to TCP.
    pub(super) fn begin(&mut self) -> bool {
        let Ok(previous) = self.socket.nodelay() else {
            return false;
        };
        if self.socket.set_nodelay(true).is_err() {
            return false;
        }
        self.restore_nodelay = Some(previous);
        true
    }

    pub(super) fn acknowledged(&self) -> Option<bool> {
        acknowledged(&self.socket).ok()
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        if let Some(previous) = self.restore_nodelay {
            let _ = self.socket.set_nodelay(previous);
        }
    }
}

/// Starts after the preceding piece has been fully written and flushed.
/// A short ACK or unavailable probe falls back to the original deadline,
/// not an additional full delay after time already spent probing.
pub(super) struct AckWait {
    started: Instant,
    deadline: Instant,
    wake: Pin<Box<Sleep>>,
    interval: Duration,
    probing: bool,
}

impl AckWait {
    pub(super) fn new(delay: Duration) -> Self {
        let started = Instant::now();
        Self {
            started,
            deadline: started + delay,
            wake: Box::pin(tokio::time::sleep_until(started)),
            interval: Duration::from_millis(1),
            probing: delay >= MIN_ACK_WAIT,
        }
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut acknowledged: impl FnMut() -> Option<bool>,
    ) -> Poll<()> {
        loop {
            futures::ready!(self.wake.as_mut().poll(cx));
            let now = Instant::now();
            if now >= self.deadline {
                return Poll::Ready(());
            }
            if self.probing {
                match acknowledged() {
                    Some(true) if now - self.started >= MIN_ACK_WAIT => return Poll::Ready(()),
                    Some(false) => {}
                    // Too-fast ACKs may be from a middlebox. An absent/error
                    // probe likewise must not shorten the configured delay.
                    Some(true) | None => self.probing = false,
                }
            }
            let next = if self.probing {
                let next = (now + self.interval).min(self.deadline);
                self.interval = (self.interval * 2).min(MAX_POLL_INTERVAL);
                next
            } else {
                self.deadline
            };
            self.wake.as_mut().reset(next);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn acknowledged(socket: &socket2::Socket) -> io::Result<bool> {
    let info = crate::net::tcp_info::read(socket)
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    linux_acknowledged(&info)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn linux_acknowledged(info: &crate::net::tcp_info::TcpInfo) -> io::Result<bool> {
    // Without tcpi_notsent_bytes (Linux < 4.6) we cannot distinguish an ACK
    // from bytes still waiting to be sent.
    let notsent = info
        .notsent_bytes
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    Ok(info.unacked == 0 && notsent == 0)
}

#[cfg(target_vendor = "apple")]
fn acknowledged(socket: &socket2::Socket) -> io::Result<bool> {
    use std::os::fd::AsRawFd;

    // XNU's SO_NWRITE reports bytes queued or unacknowledged in the send
    // buffer, avoiding libc::tcp_connection_info's mismatched bitfield layout.
    let mut nwrite: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `socket` owns the fd for the duration of the call; `nwrite` is
    // writable for `len` bytes and getsockopt only borrows both pointers.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NWRITE,
            (&mut nwrite as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::c_int>() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(nwrite == 0)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn acknowledged(_: &socket2::Socket) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn slow_ack_shortens_wait_but_fast_unavailable_and_missing_acks_do_not() {
        for acknowledged_after in [Some(0), Some(10), Some(100), Some(900), None] {
            let start = Instant::now();
            let mut wait = AckWait::new(Duration::from_millis(500));
            let mut polls = 0;
            std::future::poll_fn(|cx| {
                wait.poll(cx, || {
                    polls += 1;
                    acknowledged_after
                        .map(|millis| start.elapsed() >= Duration::from_millis(millis))
                })
            })
            .await;
            let elapsed = start.elapsed();
            if acknowledged_after == Some(100) {
                assert!(elapsed >= Duration::from_millis(100));
                assert!(elapsed < Duration::from_millis(120));
            } else {
                assert_eq!(elapsed, Duration::from_millis(500));
            }
            assert!(polls <= 55, "polling must back off rather than spin");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn probe_failure_uses_remaining_fallback_and_short_delays_are_preserved() {
        for delay in [0, 5, 20, 500] {
            let start = Instant::now();
            let mut wait = AckWait::new(Duration::from_millis(delay));
            std::future::poll_fn(|cx| {
                wait.poll(cx, || {
                    (start.elapsed() < Duration::from_millis(100)).then_some(false)
                })
            })
            .await;
            assert_eq!(start.elapsed(), Duration::from_millis(delay));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_info_checks_unacked_unsent_and_returned_length() {
        let mut raw = [0u8; 148];
        let info = crate::net::tcp_info::parse(&raw).unwrap();
        assert!(linux_acknowledged(&info).unwrap());

        raw[24..28].copy_from_slice(&1u32.to_ne_bytes());
        assert!(!linux_acknowledged(&crate::net::tcp_info::parse(&raw).unwrap()).unwrap());

        raw[24..28].fill(0);
        raw[144..148].copy_from_slice(&1u32.to_ne_bytes());
        assert!(!linux_acknowledged(&crate::net::tcp_info::parse(&raw).unwrap()).unwrap());

        // Pre-4.6 tcp_info without tcpi_notsent_bytes falls back to fixed delay.
        let pre_4_6 = crate::net::tcp_info::parse(&raw[..144]).unwrap();
        assert!(linux_acknowledged(&pre_4_6).is_err());
        assert!(crate::net::tcp_info::parse(&raw[..27]).is_none());
    }
}
