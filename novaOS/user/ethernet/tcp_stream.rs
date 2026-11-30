//! Bloc de contrôle d'un flux. L'appelant fournit le quota et le temps monotone en secondes.
//! Un segment en vol par flux borne la congestion. Chaque ACK cumulatif libère ses octets.
use super::tcp_wire::{ACK, FIN, RST, SYN, Segment};

#[repr(u16)]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum State {
    Closed,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    CloseWait,
    LastAck,
    TimeWait,
    Reset,
    TimedOut,
}

#[derive(Clone, Copy)]
struct Flight {
    flags: u8,
    bytes: usize,
    sent: u64,
    retries: u8,
    rto: u64,
}
impl Flight {
    fn space(self) -> u32 {
        self.bytes as u32 + u32::from(self.flags & (FIN | SYN) != 0)
    }
}

pub struct Stream<const N: usize> {
    pub state: State,
    una: u32,
    next: u32,
    receive_next: u32,
    peer_window: u16,
    win_seq: u32,
    win_ack: u32,
    peer_mss: u16,
    local_mss: u16,
    tx: [u8; N],
    queued: usize,
    rx: [u8; N],
    present: [bool; N],
    head: usize,
    ready: usize,
    pending_fin: Option<u32>,
    peer_closed: bool,
    end_write: bool,
    ack_pending: bool,
    pub(super) reset_pending: bool,
    flight: Option<Flight>,
    expiry: u64,
    link_deadline: Option<u64>,
    persist_at: u64,
    close_persist_start: Option<u64>,
    srtt8: Option<u64>,
    var4: u64,
    rto: u64,
    pub retransmissions: u64,
}
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl<const N: usize> Stream<N> {
    pub const fn empty() -> Self {
        assert!(N > 0 && N <= u16::MAX as usize);
        Self {
            state: State::Closed,
            una: 0,
            next: 0,
            receive_next: 0,
            peer_window: 0,
            win_seq: 0,
            win_ack: 0,
            peer_mss: 0,
            local_mss: 0,
            tx: [0; N],
            queued: 0,
            rx: [0; N],
            present: [false; N],
            head: 0,
            ready: 0,
            pending_fin: None,
            peer_closed: false,
            end_write: false,
            ack_pending: false,
            reset_pending: false,
            flight: None,
            expiry: 0,
            link_deadline: None,
            persist_at: 0,
            close_persist_start: None,
            srtt8: None,
            var4: 0,
            rto: 1,
            retransmissions: 0,
        }
    }
    pub fn open(&mut self, isn: u32, v6: bool, incoming: Option<Segment>) {
        *self = Self::empty();
        self.una = isn;
        self.next = isn;
        self.local_mss = if v6 { 1440 } else { 1460 };
        self.peer_mss = if v6 { 1220 } else { 536 };
        if let Some(s) = incoming {
            self.remember_syn(s);
            self.state = State::SynReceived;
        } else {
            self.state = State::SynSent;
        }
    }
    fn remember_syn(&mut self, s: Segment) {
        self.receive_next = s.seq.wrapping_add(1);
        self.peer_window = s.window;
        self.win_seq = s.seq;
        self.win_ack = s.ack;
        self.peer_mss = s.mss.unwrap_or(self.peer_mss).min(self.local_mss).max(1);
    }
    pub fn send(&mut self, data: &[u8]) -> Option<usize> {
        if self.end_write || !matches!(self.state, State::Established | State::CloseWait) {
            return None;
        }
        let n = data.len().min(N - self.queued);
        self.tx[self.queued..self.queued + n].copy_from_slice(&data[..n]);
        self.queued += n;
        Some(n)
    }
    pub fn recv(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.ready == 0 && !self.peer_closed {
            return None;
        }
        let n = out.len().min(self.ready);
        for b in &mut out[..n] {
            *b = self.rx[self.head];
            self.present[self.head] = false;
            self.head = (self.head + 1) % N;
        }
        self.ready -= n;
        if n > 0 {
            self.ack_pending = true
        }
        Some(n)
    }
    pub fn shutdown(&mut self) -> bool {
        if !matches!(self.state, State::Established | State::CloseWait) {
            return false;
        }
        self.end_write = true;
        true
    }
    pub fn readable(&self) -> bool {
        self.ready != 0 || self.peer_closed
    }
    pub fn write_closed(&self) -> bool {
        self.end_write
    }
    pub fn close(&mut self) {
        if self.present.iter().any(|&unread| unread) {
            self.terminate(State::Reset);
            self.reset_pending = true;
        } else {
            self.shutdown();
        }
    }
    pub fn writable(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait)
            && !self.end_write
            && self.queued < N
    }
    pub fn rto(&self) -> u16 {
        self.flight.map_or(self.rto, |f| f.rto) as u16
    }
    pub fn room(&self) -> usize {
        N - self.ready
    }
    fn terminate(&mut self, state: State) {
        self.state = state;
        self.flight = None;
        self.ack_pending = false;
        self.queued = 0;
        self.present.fill(false);
        self.ready = 0;
        self.pending_fin = None;
        self.peer_closed = false;
        self.reset_pending = false;
        self.link_deadline = None;
    }
    pub fn needs_link(&self) -> bool {
        self.reset_pending || !matches!(self.state, State::Closed | State::Reset | State::TimedOut)
    }
    pub fn expire(&mut self, now: u64) {
        if self.state == State::TimeWait && now >= self.expiry {
            self.state = State::Closed;
        } else if self.state == State::FinWait2 && now >= self.expiry {
            self.terminate(State::TimedOut);
        }
    }
    /// Le délai du voisin couvre aussi l'ouverture avant le premier SYN.
    pub fn observe_link(&mut self, now: u64, admitted: bool) {
        if admitted || !self.needs_link() {
            self.link_deadline = None;
        } else if now
            >= *self
                .link_deadline
                .get_or_insert_with(|| now.saturating_add(30))
        {
            self.terminate(State::TimedOut);
        }
    }
    fn time_wait(&mut self, now: u64) {
        self.state = State::TimeWait;
        self.expiry = now.saturating_add(120);
    }
    fn update_rtt(&mut self, rtt: u64) {
        let r = rtt.min(60).max(1);
        if let Some(s) = self.srtt8 {
            self.var4 = (3 * self.var4 + 4 * (s / 8).abs_diff(r)) / 4;
            self.srtt8 = Some((7 * s + 8 * r) / 8);
        } else {
            self.srtt8 = Some(8 * r);
            self.var4 = 2 * r
        }
        self.rto = (self.srtt8.unwrap().div_ceil(8) + self.var4.max(1)).clamp(1, 60);
    }
    fn acknowledge(&mut self, ack: u32, now: u64) {
        let Some(mut f) = self.flight else { return };
        if !before(self.una, ack) || before(self.next, ack) {
            return;
        }
        let step = ack.wrapping_sub(self.una);
        let complete = step == f.space();
        let n = (step as usize).min(f.bytes);
        if n > 0 {
            self.tx.copy_within(n..self.queued, 0);
            self.queued -= n;
            f.bytes -= n
        }
        self.una = ack;
        if !complete {
            f.sent = now;
            self.flight = Some(f);
            return;
        }
        self.flight = None;
        if f.retries == 0 {
            self.update_rtt(now.saturating_sub(f.sent))
        }
        if f.flags & FIN != 0 {
            match self.state {
                State::FinWait1 => {
                    self.state = State::FinWait2;
                    self.expiry = now.saturating_add(120);
                }
                State::Closing => self.time_wait(now),
                State::LastAck => self.state = State::Closed,
                _ => {}
            }
        }
    }
    fn input_data(&mut self, s: Segment, now: u64) {
        if self.peer_closed {
            return;
        }
        let base = self.receive_next;
        for (i, &b) in s.data.iter().enumerate() {
            let seq = s.seq.wrapping_add(i as u32);
            let d = seq.wrapping_sub(base) as usize;
            if d >= self.room() || self.pending_fin.is_some_and(|fin| !before(seq, fin)) {
                continue;
            }
            let pos = (self.head + self.ready + d) % N;
            if !self.present[pos] {
                self.rx[pos] = b;
                self.present[pos] = true;
            }
        }
        let fin = s.seq.wrapping_add(s.data.len() as u32);
        if s.flags & FIN != 0
            && (fin.wrapping_sub(base) as usize) < self.room()
            && self.pending_fin.is_none()
        {
            self.pending_fin = Some(fin);
        }
        while self.ready < N
            && self.pending_fin != Some(self.receive_next)
            && self.present[(self.head + self.ready) % N]
        {
            self.receive_next = self.receive_next.wrapping_add(1);
            self.ready += 1
        }
        if self.pending_fin == Some(self.receive_next) {
            self.pending_fin = None;
            self.peer_closed = true;
            self.receive_next = self.receive_next.wrapping_add(1);
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => self.time_wait(now),
                _ => {}
            }
        }
    }
    pub fn receive(&mut self, s: Segment, now: u64) {
        use State::*;
        if matches!(self.state, Closed | Reset | TimedOut) {
            return;
        }
        if self.state == TimeWait {
            if s.flags & FIN != 0
                && s.seq.wrapping_add(s.data.len() as u32 + 1) == self.receive_next
            {
                self.ack_pending = true;
                self.time_wait(now)
            }
            return;
        }
        if self.state == SynSent {
            if s.flags & ACK == 0 || self.flight.is_none() || s.ack != self.next {
                return;
            }
            if s.flags & RST != 0 {
                self.terminate(Reset);
                return;
            }
            if s.flags != SYN | ACK {
                return;
            }
            self.remember_syn(s);
            self.acknowledge(s.ack, now);
            self.state = Established;
            self.ack_pending = true;
            return;
        }
        if s.flags & SYN != 0 {
            // Un SYN dupliqué ne recrée pas d'état. Le temporisateur renvoie le SYN-ACK.
            if self.state != SynReceived {
                self.ack_pending = true;
            }
            return;
        }
        let offset = s.seq.wrapping_sub(self.receive_next) as i32 as i64;
        let end = offset + s.data.len() as i64 + i64::from(s.flags & FIN != 0);
        let in_window = if offset == end {
            offset == 0 || (offset > 0 && offset < (self.room() as i64))
        } else {
            end > 0 && offset < (self.room() as i64) && self.room() > 0
        };
        if !in_window {
            if s.flags & RST == 0 {
                self.ack_pending = true
            }
            return;
        }
        if s.flags & RST != 0 {
            if offset == 0 {
                self.terminate(Reset)
            } else {
                self.ack_pending = true
            }
            return;
        }
        if s.flags & ACK == 0 {
            return;
        }
        if before(self.next, s.ack) {
            self.ack_pending = true;
            return;
        }
        if self.state == SynReceived {
            if self.flight.is_none() || s.ack != self.next || s.seq != self.receive_next {
                return;
            }
            self.state = Established;
        }
        if !before(s.ack, self.una) {
            if before(self.win_seq, s.seq)
                || (self.win_seq == s.seq && !before(s.ack, self.win_ack))
            {
                self.peer_window = s.window;
                if s.window != 0 {
                    self.close_persist_start = None;
                }
                self.win_seq = s.seq;
                self.win_ack = s.ack;
            }
            self.acknowledge(s.ack, now)
        }
        if !s.data.is_empty() || s.flags & FIN != 0 {
            self.input_data(s, now);
            self.ack_pending = true;
        }
    }
    pub fn poll(&mut self, now: u64) -> Option<Segment<'_>> {
        use State::*;
        if self.reset_pending {
            self.reset_pending = false;
            return Some(Segment {
                seq: self.next,
                ack: self.receive_next,
                flags: RST | ACK,
                window: 0,
                mss: None,
                data: &[],
            });
        }
        self.expire(now);
        if matches!(self.state, Closed | Reset | TimedOut) {
            return None;
        }
        let mut emit = None;
        if let Some(mut f) = self.flight {
            if now.saturating_sub(f.sent) >= f.rto {
                if f.retries >= 6 {
                    self.terminate(TimedOut);
                    return None;
                }
                f.sent = now;
                f.retries += 1;
                f.rto = (2 * f.rto).min(60);
                self.retransmissions += 1;
                self.flight = Some(f);
                emit = Some(f);
            }
        } else {
            let (flags, n) = match self.state {
                SynSent => (SYN, 0),
                SynReceived => (SYN | ACK, 0),
                Established | CloseWait if self.queued > 0 => {
                    let mut win = self.peer_window as usize;
                    if win == 0 && now >= self.persist_at {
                        win = 1;
                        self.persist_at = now.saturating_add(self.rto);
                    }
                    (ACK, self.queued.min(self.peer_mss as usize).min(win))
                }
                Established | CloseWait if self.end_write && self.peer_window > 0 => {
                    self.state = if self.state == Established {
                        FinWait1
                    } else {
                        LastAck
                    };
                    (FIN | ACK, 0)
                }
                Established | CloseWait if self.end_write => {
                    let start = *self.close_persist_start.get_or_insert(now);
                    if now.saturating_sub(start) >= 120 {
                        self.terminate(TimedOut);
                        return None;
                    }
                    if now >= self.persist_at {
                        self.persist_at = now.saturating_add(self.rto);
                        return Some(Segment {
                            seq: self.una.wrapping_sub(1),
                            ack: self.receive_next,
                            flags: ACK,
                            window: self.room() as u16,
                            mss: None,
                            data: &[],
                        });
                    }
                    (ACK, 0)
                }
                _ => (ACK, 0),
            };
            if flags & (SYN | FIN) != 0 || n > 0 {
                let f = Flight {
                    flags,
                    bytes: n,
                    sent: now,
                    retries: 0,
                    rto: self.rto,
                };
                self.next = self.una.wrapping_add(f.space());
                self.flight = Some(f);
                emit = Some(f);
            }
        }
        if emit.is_none() && !self.ack_pending {
            return None;
        }
        self.ack_pending = false;
        let (seq, flags, n) = emit.map_or((self.next, ACK, 0), |f| (self.una, f.flags, f.bytes));
        Some(Segment {
            seq,
            ack: if flags & ACK != 0 {
                self.receive_next
            } else {
                0
            },
            flags,
            window: self.room() as u16,
            mss: (flags & SYN != 0).then_some(self.local_mss),
            data: &self.tx[..n],
        })
    }
}
