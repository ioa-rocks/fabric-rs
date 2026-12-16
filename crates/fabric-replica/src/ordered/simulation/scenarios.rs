use super::*;

impl Lab {
    fn scenario(&mut self) -> Result<()> {
        self.net.faults = true;
        self.launch(0, Operation::Write(1))?;
        self.launch(1, Operation::Write(2))?;
        for time in 0..150 {
            if time == 35 {
                self.net.cut = Some(self.net.rng.below(3));
            }
            if time == 65 {
                self.net.cut = None;
            }
            if time == 22 || time == 85 || self.net.rng.below(60) == 0 {
                let n = self.net.rng.below(3);
                self.restart(n)?;
            }
            self.tick()?;
            let n = self.net.rng.below(3);
            if self.voters[n].idle.is_some() && self.net.rng.below(5) == 0 {
                let id = self.net.rng.below(9) as u8;
                let op = if id == 0 && time < 70 {
                    Operation::Read
                } else {
                    Operation::Write(id)
                };
                self.launch(n, op)?;
            }
        }
        self.net.faults = false;
        self.settle()?;
        // Drain delayed duplicates before reopening every file. Replay IDs,
        // revoke, then try a fresh prohibited post and a permitted post.
        for _ in 0..21 {
            self.tick()?;
        }
        for n in 0..3 {
            self.restart(n)?;
        }
        for id in [1, 2, WITHDRAW, 9, 10] {
            self.serial(id as usize % 3, Operation::Write(id))?;
        }
        for n in 0..3 {
            self.serial(n, Operation::Read)?;
            self.history
                .converged(self.voters[n].idle.as_ref().unwrap().local_view())?;
        }
        Ok(())
    }
}

#[test]
fn seeded_faults() -> Result<()> {
    let seed = std::env::var("FABRIC_SEED")
        .ok()
        .map(|s| s.parse::<u64>())
        .transpose()?;
    let count = std::env::var("FABRIC_RUNS")
        .ok()
        .map(|s| s.parse::<u64>())
        .transpose()?
        .unwrap_or(if seed.is_some() { 1 } else { 8 });
    ensure!(count > 0, "at least one schedule required");
    for offset in 0..count {
        let seed = seed.unwrap_or(0).wrapping_add(offset);
        let mut lab = Lab::new(seed)?;
        lab.scenario().with_context(|| {
            format!(
                "FABRIC_SEED={seed} tick={} {:?} trace={:?}",
                lab.net.tick, lab.net.counts, lab.trace
            )
        })?;
        if count == 1 {
            println!("seed={seed} {:?}", lab.net.counts);
        }
    }
    println!("{count} schedules passed");
    Ok(())
}

#[test]
fn synchronized_proposers_need_backoff() -> Result<()> {
    for seed in 0..8 {
        let mut lab = Lab::new(seed)?;
        // All three keep retrying together. No injected loss or partition.
        for _ in 0..3 {
            for n in 0..3 {
                lab.launch(n, Operation::Write(n as u8 + 1))?;
            }
            lab.settle()?;
        }
        assert_eq!(lab.net.counts.successes, 0);
        assert_eq!(lab.net.counts.retries, 9);

        // Independent simulated clients keep their IDs and add jitter.
        // No client knows whether another has started or finished.
        let mut wake = [0; 3];
        for _ in 0..256 {
            for (n, next) in wake.iter_mut().enumerate() {
                let voter = &lab.voters[n];
                if voter.acknowledged || voter.running.is_some() {
                    continue;
                }
                if *next == 0 {
                    *next = lab.net.tick + 1 + lab.net.rng.below(2 * TIMEOUT);
                } else if lab.net.tick == *next {
                    lab.launch(n, Operation::Write(n as u8 + 1))?;
                    *next = 0;
                }
            }
            lab.tick()?;
            if lab.voters.iter().all(|v| v.acknowledged) {
                break;
            }
        }
        assert_eq!(lab.net.counts.successes, 3, "seed={seed}");
        for n in 0..3 {
            lab.serial(n, Operation::Read)?;
        }
        assert_eq!(lab.history.minimum(), 3);
    }
    Ok(())
}
