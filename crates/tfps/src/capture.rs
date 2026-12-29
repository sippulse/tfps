//! Packet capture in both directions.
//!
//! A packet socket bound to `ETH_P_IP` is handed **incoming** frames only: the kernel
//! copies a host's outgoing frames to `ETH_P_ALL` taps alone (`dev_queue_xmit_nit`). When
//! TFPS runs on the softswitch's own host, the softswitch's `401`s therefore never reached
//! it, and the failed-authentication rule could not fire (issue #12).
//!
//! The incoming socket is kept exactly as it was. A second, `ETH_P_ALL` socket carries a
//! classic BPF filter that lets through **outgoing IPv4 frames only**, and none on the
//! loopback, where every frame is already received once as incoming. Whatever is left
//! after that is judged by [`tfps_core::egress::EgressFilter`], which drops forwarded
//! and stacked-device copies.
//!
//! [`Merge`] keeps the two in the order the kernel saw them. It stamps every frame, in and
//! out, with the same clock, so a request comes before its answer, an answer before the
//! request that follows it, and a forwarded frame before its copy. Handing out one queue
//! before the other does not do: in a burst, ten phones that registered were judged on ten
//! requests while their `200`s were still waiting, and blocked as a scanner.

use std::io::{self, IoSliceMut};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use nix::sys::socket::{recvmsg, setsockopt, sockopt, ControlMessageOwned, MsgFlags};
use nix::sys::time::TimeSpec;
use socket2::{Domain, Protocol, SockFilter, Socket, Type};

/// `AF_PACKET` on Linux; `socket2` has no constant for it.
const AF_PACKET: i32 = 17;
/// `ETH_P_IP` in network order, as `socket(2)` on `AF_PACKET` expects.
const ETH_P_IP_BE: i32 = 0x0008;
/// `ETH_P_ALL` in network order.
const ETH_P_ALL_BE: i32 = 0x0300;

/// `ETH_P_IP` as the filter's `SKF_AD_PROTOCOL` load returns it (host order).
pub const ETH_P_IP: u32 = 0x0800;
/// `PACKET_OUTGOING` from `<linux/if_packet.h>`.
pub const PACKET_OUTGOING: u32 = 4;

/// Classic BPF, enough for this program (`<linux/filter.h>`).
pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JEQ_K: u16 = 0x15;
pub const BPF_RET_K: u16 = 0x06;
/// Ancillary loads (`SKF_AD_OFF` + field).
pub const SKF_AD_OFF: u32 = 0xffff_f000;
pub const SKF_AD_PROTOCOL: u32 = 0;
pub const SKF_AD_PKTTYPE: u32 = 4;
pub const SKF_AD_IFINDEX: u32 = 8;
/// `BPF_MAXINSNS`.
pub const BPF_MAXINSNS: usize = 4096;

/// One classic BPF instruction: `(code, jt, jf, k)`.
pub type Insn = (u16, u8, u8, u32);

/// Accepts outgoing IPv4 frames on any device but the loopback; drops everything else.
pub fn outgoing_ipv4_program(lo_ifindex: u32) -> Vec<Insn> {
    const ACCEPT: u32 = 0x0004_0000; // the whole frame
    vec![
        /* 0 */ (BPF_LD_W_ABS, 0, 0, SKF_AD_OFF + SKF_AD_PKTTYPE),
        /* 1 */ (BPF_JEQ_K, 0, 5, PACKET_OUTGOING), // not outgoing -> 7
        /* 2 */ (BPF_LD_W_ABS, 0, 0, SKF_AD_OFF + SKF_AD_PROTOCOL),
        /* 3 */ (BPF_JEQ_K, 0, 3, ETH_P_IP), // not IPv4 -> 7
        /* 4 */ (BPF_LD_W_ABS, 0, 0, SKF_AD_OFF + SKF_AD_IFINDEX),
        /* 5 */ (BPF_JEQ_K, 1, 0, lo_ifindex), // loopback -> 7
        /* 6 */ (BPF_RET_K, 0, 0, ACCEPT),
        /* 7 */ (BPF_RET_K, 0, 0, 0),
    ]
}

/// Parses `/sys/class/net/<dev>/ifindex`.
pub fn parse_ifindex(s: &str) -> Option<u32> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The loopback's interface index, `1` when sysfs cannot say (it is `1` on Linux in
/// practice; the read only guards against an unusual namespace).
pub fn loopback_ifindex() -> u32 {
    std::fs::read_to_string("/sys/class/net/lo/ifindex")
        .ok()
        .and_then(|s| parse_ifindex(&s))
        .unwrap_or(1)
}

/// Which way a frame was going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Incoming,
    Outgoing,
}

/// When the kernel saw a frame, in nanoseconds. Only compared with other stamps.
pub type Stamp = i128;

/// A non-blocking source of frames.
pub trait Tap {
    /// The length of the next frame and its stamp; `Ok(None)` when nothing is waiting.
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Option<Stamp>)>>;
}

/// Largest IPv4 datagram.
const MAX_FRAME: usize = 65_536;

/// The next frame of one tap, read ahead so that it can be compared with the other's.
struct Slot {
    buf: Vec<u8>,
    next: Option<(usize, Option<Stamp>)>,
}

impl Slot {
    fn new() -> Self {
        Self {
            buf: vec![0; MAX_FRAME],
            next: None,
        }
    }

    fn fill(&mut self, tap: &mut impl Tap) -> io::Result<()> {
        if self.next.is_none() {
            self.next = tap.try_recv(&mut self.buf)?;
        }
        Ok(())
    }

    fn take(&mut self, buf: &mut [u8]) -> Option<usize> {
        let (len, _) = self.next.take()?;
        let n = len.min(buf.len());
        buf[..n].copy_from_slice(&self.buf[..n]);
        Some(n)
    }
}

/// Hands out incoming and outgoing frames in the order the kernel saw them.
pub struct Merge<I, O> {
    incoming: I,
    outgoing: Option<O>,
    next_in: Slot,
    next_out: Slot,
}

impl<I: Tap, O: Tap> Merge<I, O> {
    pub fn new(incoming: I, outgoing: Option<O>) -> Self {
        Self {
            incoming,
            outgoing,
            next_in: Slot::new(),
            next_out: Slot::new(),
        }
    }

    /// Whether outgoing frames are being captured at all.
    pub fn sees_outgoing(&self) -> bool {
        self.outgoing.is_some()
    }

    /// The next frame, or `None` when both sources are empty.
    pub fn poll(&mut self, buf: &mut [u8]) -> io::Result<Option<(Direction, usize)>> {
        // Outgoing first: whatever caused that frame was queued before it, so the incoming
        // queue read next is sure to show it.
        if let Some(out) = self.outgoing.as_mut() {
            self.next_out.fill(out)?;
        }
        self.next_in.fill(&mut self.incoming)?;
        let outgoing_first = match (self.next_in.next, self.next_out.next) {
            (Some((_, Some(i))), Some((_, Some(o)))) => o < i,
            // A tie, or a kernel that gave no stamp: incoming first.
            (Some(_), _) => false,
            (None, _) => true,
        };
        let (direction, slot) = if outgoing_first {
            (Direction::Outgoing, &mut self.next_out)
        } else {
            (Direction::Incoming, &mut self.next_in)
        };
        Ok(slot.take(buf).map(|n| (direction, n)))
    }

    /// The next frame, waiting up to `timeout`; `None` when nothing came.
    pub fn recv_timeout(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<Option<(Direction, usize)>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(got) = self.poll(buf)? {
                return Ok(Some(got));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            std::thread::sleep(IDLE_STEP.min(deadline - now));
        }
    }
}

/// How long an idle capture sleeps between looks. Short against any SIP timer.
const IDLE_STEP: Duration = Duration::from_millis(2);

/// A packet socket read without blocking.
pub struct SocketTap {
    socket: Socket,
    /// Room for the one control message asked for, the stamp.
    control: Vec<u8>,
}

impl SocketTap {
    fn new(socket: Socket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        setsockopt(&socket, sockopt::ReceiveTimestampns, &true)?;
        Ok(Self {
            socket,
            control: nix::cmsg_space!(TimeSpec),
        })
    }
}

impl Tap for SocketTap {
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Option<Stamp>)>> {
        loop {
            let mut iov = [IoSliceMut::new(buf)];
            let got = recvmsg::<()>(
                self.socket.as_raw_fd(),
                &mut iov,
                Some(&mut self.control),
                MsgFlags::empty(),
            );
            match got {
                Ok(msg) => {
                    let stamp = msg.cmsgs().ok().and_then(|mut all| {
                        all.find_map(|c| match c {
                            ControlMessageOwned::ScmTimestampns(t) => Some(
                                Stamp::from(t.tv_sec()) * 1_000_000_000 + Stamp::from(t.tv_nsec()),
                            ),
                            _ => None,
                        })
                    });
                    return Ok(Some((msg.bytes, stamp)));
                }
                Err(nix::Error::EAGAIN) => return Ok(None),
                Err(nix::Error::EINTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The incoming socket: every IPv4 frame the host receives.
pub fn open_incoming() -> io::Result<SocketTap> {
    let s = Socket::new(
        Domain::from(AF_PACKET),
        Type::DGRAM,
        Some(Protocol::from(ETH_P_IP_BE)),
    )?;
    SocketTap::new(s)
}

/// The outgoing socket: `ETH_P_ALL` narrowed by [`outgoing_ipv4_program`].
pub fn open_outgoing(lo_ifindex: u32) -> io::Result<SocketTap> {
    let s = Socket::new(
        Domain::from(AF_PACKET),
        Type::DGRAM,
        Some(Protocol::from(ETH_P_ALL_BE)),
    )?;
    let prog: Vec<SockFilter> = outgoing_ipv4_program(lo_ifindex)
        .into_iter()
        .map(|(code, jt, jf, k)| SockFilter::new(code, jt, jf, k))
        .collect();
    s.attach_filter(&prog)?;
    let mut tap = SocketTap::new(s)?;
    // Frames queued between socket() and the filter went in unfiltered: discard them.
    let mut scratch = vec![0u8; 65_536];
    while tap.try_recv(&mut scratch)?.is_some() {}
    Ok(tap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    /// The packet metadata the program looks at.
    struct Frame {
        pkttype: u32,
        protocol: u32,
        ifindex: u32,
    }

    /// A classic BPF interpreter for the instructions the program may use. Anything else
    /// panics, so a program that grows a new instruction must grow this too.
    fn run(prog: &[Insn], f: &Frame) -> u32 {
        let mut a = 0u32;
        let mut pc = 0usize;
        loop {
            let (code, jt, jf, k) = prog[pc];
            match code {
                BPF_LD_W_ABS => {
                    a = match k.wrapping_sub(SKF_AD_OFF) {
                        SKF_AD_PROTOCOL => f.protocol,
                        SKF_AD_PKTTYPE => f.pkttype,
                        SKF_AD_IFINDEX => f.ifindex,
                        other => panic!("unexpected load at ancillary offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JEQ_K => pc += 1 + usize::from(if a == k { jt } else { jf }),
                BPF_RET_K => return k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    fn accepts(lo: u32, pkttype: u32, protocol: u32, ifindex: u32) -> bool {
        run(
            &outgoing_ipv4_program(lo),
            &Frame {
                pkttype,
                protocol,
                ifindex,
            },
        ) > 0
    }

    const HOST: u32 = 0;
    const BROADCAST: u32 = 1;
    const MULTICAST: u32 = 2;
    const OTHERHOST: u32 = 3;

    #[test]
    fn an_outgoing_ipv4_frame_on_a_real_device_is_accepted() {
        assert!(accepts(1, PACKET_OUTGOING, ETH_P_IP, 2));
    }

    #[test]
    fn incoming_frames_of_every_kind_are_left_to_the_incoming_socket() {
        for t in [HOST, BROADCAST, MULTICAST, OTHERHOST] {
            assert!(!accepts(1, t, ETH_P_IP, 2), "pkttype {t}");
        }
    }

    #[test]
    fn outgoing_frames_that_are_not_ipv4_are_dropped() {
        for proto in [0x86DD, 0x0806, 0x8100, 0, 0xFFFF] {
            assert!(
                !accepts(1, PACKET_OUTGOING, proto, 2),
                "protocol {proto:#x}"
            );
        }
    }

    #[test]
    fn the_loopback_is_left_out_because_it_already_arrives_as_incoming() {
        assert!(!accepts(1, PACKET_OUTGOING, ETH_P_IP, 1));
    }

    #[test]
    fn the_loopback_index_is_taken_from_the_argument_not_assumed() {
        assert!(!accepts(7, PACKET_OUTGOING, ETH_P_IP, 7));
        assert!(accepts(7, PACKET_OUTGOING, ETH_P_IP, 1));
    }

    #[test]
    fn the_program_is_one_the_kernel_will_load() {
        for lo in [0, 1, u32::MAX] {
            let prog = outgoing_ipv4_program(lo);
            assert!(!prog.is_empty() && prog.len() <= BPF_MAXINSNS);
            for (pc, &(code, jt, jf, _)) in prog.iter().enumerate() {
                if code == BPF_JEQ_K {
                    assert!(
                        pc + 1 + usize::from(jt) < prog.len(),
                        "jt out of range at {pc}"
                    );
                    assert!(
                        pc + 1 + usize::from(jf) < prog.len(),
                        "jf out of range at {pc}"
                    );
                }
            }
            assert_eq!(
                prog.last().map(|i| i.0),
                Some(BPF_RET_K),
                "ends in a return"
            );
        }
    }

    #[test]
    fn an_ifindex_is_parsed_from_sysfs_text() {
        assert_eq!(parse_ifindex("1\n"), Some(1));
        assert_eq!(parse_ifindex("42"), Some(42));
        assert_eq!(parse_ifindex("4294967295\n"), Some(u32::MAX));
    }

    #[test]
    fn a_malformed_ifindex_is_rejected_not_guessed() {
        for s in [
            "",
            "\n",
            "abc",
            "-1",
            "1\0",
            "1 2",
            "\\1",
            "4294967296",
            "0x1",
            "1.0",
        ] {
            assert_eq!(parse_ifindex(s), None, "{s:?}");
        }
    }

    type Queue = Rc<RefCell<VecDeque<(Vec<u8>, Option<Stamp>)>>>;

    /// A fake tap over a shared queue, so one tap's read can enqueue on another.
    #[derive(Clone)]
    struct Fake {
        q: Queue,
        on_read: Option<(Queue, Vec<u8>, Stamp)>,
        fail: bool,
    }

    impl Fake {
        fn new(items: &[&[u8]]) -> Self {
            Self {
                q: Rc::new(RefCell::new(
                    items.iter().map(|i| (i.to_vec(), None)).collect(),
                )),
                on_read: None,
                fail: false,
            }
        }

        fn stamped(items: &[(&[u8], Stamp)]) -> Self {
            let tap = Self::new(&[]);
            tap.q
                .borrow_mut()
                .extend(items.iter().map(|(i, t)| (i.to_vec(), Some(*t))));
            tap
        }
    }

    impl Tap for Fake {
        fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Option<Stamp>)>> {
            if self.fail {
                return Err(io::Error::other("tap broke"));
            }
            let Some((item, stamp)) = self.q.borrow_mut().pop_front() else {
                return Ok(None);
            };
            if let Some((other, pkt, at)) = self.on_read.take() {
                other.borrow_mut().push_back((pkt, Some(at)));
            }
            let n = item.len().min(buf.len());
            buf[..n].copy_from_slice(&item[..n]);
            Ok(Some((n, stamp)))
        }
    }

    fn drain(m: &mut Merge<Fake, Fake>) -> Vec<(Direction, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        while let Some((d, n)) = m.poll(&mut buf).expect("poll") {
            out.push((d, buf[..n].to_vec()));
        }
        out
    }

    use Direction::{Incoming as In, Outgoing as Out};

    #[test]
    fn without_an_outgoing_socket_only_incoming_frames_flow() {
        let mut m = Merge::<Fake, Fake>::new(Fake::new(&[b"a", b"b"]), None);
        assert!(!m.sees_outgoing());
        assert_eq!(
            drain(&mut m),
            vec![(In, b"a".to_vec()), (In, b"b".to_vec())]
        );
    }

    #[test]
    fn both_directions_are_delivered() {
        let mut m = Merge::new(Fake::new(&[b"req"]), Some(Fake::new(&[b"401"])));
        assert!(m.sees_outgoing());
        assert_eq!(
            drain(&mut m),
            vec![(In, b"req".to_vec()), (Out, b"401".to_vec())]
        );
    }

    #[test]
    fn an_outgoing_frame_waits_for_incoming_frames_queued_before_it_was_read() {
        // Reading the outgoing copy reveals that its incoming original has been queued
        // meanwhile: the original must still come out first.
        let incoming = Fake::new(&[]);
        let mut outgoing = Fake::stamped(&[(b"fwd", 11)]);
        outgoing.on_read = Some((incoming.q.clone(), b"orig".to_vec(), 10));
        let mut m = Merge::new(incoming, Some(outgoing));
        assert_eq!(
            drain(&mut m),
            vec![(In, b"orig".to_vec()), (Out, b"fwd".to_vec())]
        );
    }

    #[test]
    fn a_backlog_comes_out_in_the_order_the_kernel_saw_it() {
        // Three phones registering one after another while the daemon was busy.
        let mut m = Merge::new(
            Fake::stamped(&[(b"reg1", 10), (b"reg2", 20), (b"reg3", 30)]),
            Some(Fake::stamped(&[(b"ok1", 11), (b"ok2", 21), (b"ok3", 31)])),
        );
        let order: Vec<_> = drain(&mut m).into_iter().map(|(_, p)| p).collect();
        assert_eq!(
            order,
            [b"reg1".as_slice(), b"ok1", b"reg2", b"ok2", b"reg3", b"ok3"]
        );
    }

    #[test]
    fn a_forwarded_copy_stamped_in_the_same_instant_follows_its_original() {
        let mut m = Merge::new(
            Fake::stamped(&[(b"orig", 10)]),
            Some(Fake::stamped(&[(b"fwd", 10)])),
        );
        assert_eq!(
            drain(&mut m),
            vec![(In, b"orig".to_vec()), (Out, b"fwd".to_vec())]
        );
    }

    #[test]
    fn a_frame_without_a_stamp_does_not_hold_anything_up() {
        let mut m = Merge::new(
            Fake::new(&[b"a", b"b"]),
            Some(Fake::stamped(&[(b"x", 5), (b"y", 6)])),
        );
        let order: Vec<_> = drain(&mut m).into_iter().map(|(_, p)| p).collect();
        assert_eq!(order, [b"a".as_slice(), b"b", b"x", b"y"]);
    }

    #[test]
    fn nothing_waiting_is_none_not_an_error() {
        let mut m = Merge::new(Fake::new(&[]), Some(Fake::new(&[])));
        assert_eq!(drain(&mut m), vec![]);
    }

    #[test]
    fn a_held_frame_longer_than_the_buffer_is_truncated_not_a_panic() {
        let mut m = Merge::new(Fake::new(&[]), Some(Fake::new(&[&[7u8; 100]])));
        let mut buf = [0u8; 64];
        assert_eq!(m.poll(&mut buf).expect("poll"), Some((Out, 64)));
    }

    #[test]
    fn a_failing_tap_is_an_error_not_silence() {
        let mut broken = Fake::new(&[]);
        broken.fail = true;
        let mut m = Merge::new(broken, Some(Fake::new(&[])));
        assert!(m.poll(&mut [0u8; 8]).is_err());
    }

    #[test]
    fn recv_timeout_returns_none_after_the_timeout_on_a_quiet_link() {
        let mut m = Merge::new(Fake::new(&[]), Some(Fake::new(&[])));
        let t = Instant::now();
        let got = m
            .recv_timeout(&mut [0u8; 8], Duration::from_millis(20))
            .expect("recv");
        assert_eq!(got, None);
        assert!(t.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn recv_timeout_returns_a_waiting_frame_at_once() {
        let mut m = Merge::new(Fake::new(&[b"x"]), Some(Fake::new(&[])));
        let got = m
            .recv_timeout(&mut [0u8; 8], Duration::from_secs(5))
            .expect("recv");
        assert_eq!(got, Some((In, 1)));
    }
}
