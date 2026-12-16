//! Integer ticks and a stable generator make schedules independent of
//! the executor, OS clock, and iteration order of hash tables.
use crate::ordered::{Reply, Request};

pub(super) struct Random(pub u64);

impl Random {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 32) as usize) % n
    }
}

#[derive(Clone)]
pub(super) enum Message {
    Call(Request),
    Answer(Reply),
}

#[derive(Clone)]
pub(super) struct Packet {
    pub from: usize,
    pub to: usize,
    pub rpc: usize,
    pub message: Message,
}

#[derive(Debug, Default)]
pub(super) struct Counts {
    pub drops: usize,
    pub duplicates: usize,
    pub late: usize,
    pub timeouts: usize,
    pub restarts: usize,
    pub retries: usize,
    pub successes: usize,
    pub votes: usize,
}

pub(super) struct Network {
    pub rng: Random,
    pub counts: Counts,
    pub faults: bool,
    pub cut: Option<usize>,
    pub tick: usize,
    packets: Vec<(usize, Packet)>,
}

impl Network {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Random(seed),
            counts: Counts::default(),
            faults: false,
            cut: None,
            tick: 0,
            packets: vec![],
        }
    }

    pub fn send(&mut self, packet: Packet) {
        if self.faults && self.rng.below(10) == 0 {
            self.counts.drops += 1;
            return;
        }
        if self.faults && self.rng.below(4) == 0 {
            self.counts.duplicates += 1;
            self.packets
                .push((self.tick + 1 + self.rng.below(20), packet.clone()));
        }
        let delay = if self.faults { self.rng.below(5) } else { 0 };
        self.packets.push((self.tick + 1 + delay, packet));
    }

    pub fn take_due(&mut self) -> Vec<Packet> {
        self.tick += 1;
        let mut due = Vec::new();
        let mut i = 0;
        while i < self.packets.len() {
            if self.packets[i].0 > self.tick {
                i += 1;
                continue;
            }
            let (_, packet) = self.packets.swap_remove(i);
            if self.cut == Some(packet.from) || self.cut == Some(packet.to) {
                self.counts.drops += 1;
            } else {
                due.push(packet);
            }
        }
        due
    }
}
