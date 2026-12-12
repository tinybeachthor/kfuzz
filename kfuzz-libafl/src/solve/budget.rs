//! Spending executions on the right stuck comparisons (Section 4.3).
//!
//! Each stuck comparison is a bandit arm. Its reward is how much closer to equal the
//! last attempts got it, per execution; arms that improve get pulled more, arms that
//! stall fade out without a hard cutoff (their exploration bonus shrinks as the total
//! grows), and arms that are solved or handed off are retired. Untried arms come
//! first, the most recently added first: a comparison no earlier input reached is the
//! frontier, usually opened by the last solve.

use std::collections::HashMap;

use super::Key;

#[derive(Debug, Clone)]
struct Arm {
    pulls: u32,
    /// Moving average of relative loss improvement per 100 executions, in 0..=1.
    reward: f64,
    done: bool,
    /// When it was added: newer untried arms are picked first.
    seq: u64,
}

#[derive(Debug, Default)]
pub struct Bandit {
    arms: HashMap<Key, Arm>,
    total: u64,
    added: u64,
}

/// How much weight the exploration term gets against the reward.
const EXPLORE: f64 = 0.6;
/// Weight of the newest attempt in the moving average.
const ALPHA: f64 = 0.5;

impl Bandit {
    pub fn add(&mut self, key: Key) {
        let seq = self.added;
        if let std::collections::hash_map::Entry::Vacant(e) = self.arms.entry(key) {
            e.insert(Arm { pulls: 0, reward: 0.0, done: false, seq });
            self.added += 1;
        }
    }

    pub fn contains(&self, key: Key) -> bool {
        self.arms.contains_key(&key)
    }

    pub fn pulls(&self, key: Key) -> u32 {
        self.arms.get(&key).map_or(0, |a| a.pulls)
    }

    /// Arms not retired yet.
    pub fn live(&self) -> usize {
        self.arms.values().filter(|a| !a.done).count()
    }

    pub fn retire(&mut self, key: Key) {
        if let Some(a) = self.arms.get_mut(&key) {
            a.done = true;
        }
    }

    /// The arm to try next: untried arms first, then the highest upper confidence bound.
    pub fn pick(&self) -> Option<Key> {
        self.pick_where(|_| true)
    }

    /// Like [`pick`](Self::pick), among the arms `allowed` accepts (the ones the current
    /// input actually reaches).
    pub fn pick_where(&self, allowed: impl Fn(Key) -> bool) -> Option<Key> {
        let live = || self.arms.iter().filter(|(k, a)| !a.done && allowed(**k));
        if let Some((k, _)) = live().filter(|(_, a)| a.pulls == 0).max_by_key(|(k, a)| (a.seq, std::cmp::Reverse(**k))) {
            return Some(*k);
        }
        let ln = (self.total.max(2) as f64).ln();
        live()
            .map(|(k, a)| (*k, a.reward + EXPLORE * (ln / f64::from(a.pulls)).sqrt()))
            .max_by(|x, y| x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal).then(y.0.cmp(&x.0)))
            .map(|(k, _)| k)
    }

    /// Records an attempt: the loss before and after, and the executions it cost.
    pub fn record(&mut self, key: Key, loss_before: u64, loss_after: u64, execs: usize) {
        self.total += 1;
        if let Some(a) = self.arms.get_mut(&key) {
            a.pulls += 1;
            let relative = if loss_before == 0 { 0.0 } else { (loss_before.saturating_sub(loss_after)) as f64 / loss_before as f64 };
            let per_100 = (relative * 100.0 / execs.max(1) as f64).min(1.0);
            a.reward = if a.pulls == 1 { per_100 } else { ALPHA * per_100 + (1.0 - ALPHA) * a.reward };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(site: u32) -> Key {
        Key { site, hit: 0 }
    }

    #[test]
    fn untried_arms_come_first_the_newest_first() {
        let mut b = Bandit::default();
        for s in [3, 1, 2] {
            b.add(key(s));
        }
        // adding an arm again does not make it new
        b.add(key(3));
        assert_eq!(b.pick(), Some(key(2)));
        b.record(key(2), 100, 100, 10);
        assert_eq!(b.pick(), Some(key(1)));
        b.record(key(1), 100, 100, 10);
        assert_eq!(b.pick(), Some(key(3)));
    }

    #[test]
    fn picking_can_be_restricted_to_the_arms_the_input_reaches() {
        let mut b = Bandit::default();
        for s in 1..=3 {
            b.add(key(s));
        }
        assert_eq!(b.pick_where(|k| k.site <= 2), Some(key(2)));
        assert_eq!(b.pick_where(|k| k.site > 3), None);
    }

    #[test]
    fn nothing_to_pick_when_empty_or_all_retired() {
        let mut b = Bandit::default();
        assert_eq!(b.pick(), None);
        b.add(key(1));
        b.retire(key(1));
        assert_eq!(b.pick(), None);
    }

    #[test]
    fn improving_arms_get_most_of_the_executions_but_a_stalled_one_is_not_cut_off() {
        let mut b = Bandit::default();
        let (good, stalled) = (key(1), key(2));
        b.add(good);
        b.add(stalled);
        let mut loss = 1_000_000u64;
        for _ in 0..300 {
            let k = b.pick().unwrap();
            if k == good {
                let after = loss * 6 / 10; // gets 40% closer each attempt, for 20 execs
                b.record(k, loss, after, 20);
                loss = after.max(1_000);
            } else {
                b.record(k, 50, 50, 200); // 200 executions, no progress
            }
        }
        let (g, s) = (b.pulls(good), b.pulls(stalled));
        assert!(g > 3 * s, "good {g} vs stalled {s}");
        assert!(s >= 2, "the stalled arm is still tried now and then ({s})");
    }

    #[test]
    fn a_stalled_arm_loses_to_a_fresh_improving_one_and_is_retired_on_request() {
        let mut b = Bandit::default();
        b.add(key(1));
        b.record(key(1), 10, 10, 100);
        b.add(key(2));
        assert_eq!(b.pick(), Some(key(2)), "an untried arm beats a stalled one");
        b.retire(key(2));
        assert_eq!(b.pick(), Some(key(1)));
        assert!(b.contains(key(2)) && b.pulls(key(2)) == 0);
    }
}
