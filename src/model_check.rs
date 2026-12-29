//! Bounded finite-state concurrent model checker (BFS over reachable states).
//!
//! Zero external crate dependencies. Explores interleavings up to `max_states`,
//! checks a safety invariant on every reachable state, and reconstructs the
//! shortest counterexample transition trace if a violation is found.

#![allow(dead_code)]

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCheckResult<S> {
    pub ok: bool,
    pub states_explored: usize,
    pub truncated: bool,
    pub counterexample: Option<Vec<(String, S)>>,
}

/// Explores all states reachable from `initial` via `step(state) -> Vec<(label, next_state)>`.
/// Stops immediately on the first state where `!invariant(&state)` and returns the shortest path.
pub fn explore_states<S, StepFn, InvFn>(
    initial: S,
    max_states: usize,
    mut step: StepFn,
    mut invariant: InvFn,
) -> ModelCheckResult<S>
where
    S: Clone + Eq + Hash,
    StepFn: FnMut(&S) -> Vec<(String, S)>,
    InvFn: FnMut(&S) -> bool,
{
    let mut visited: HashSet<S> = HashSet::new();
    let mut queue: VecDeque<(S, Vec<(String, S)>)> = VecDeque::new();

    if !invariant(&initial) {
        return ModelCheckResult {
            ok: false,
            states_explored: 1,
            truncated: false,
            counterexample: Some(vec![("init".to_string(), initial)]),
        };
    }

    visited.insert(initial.clone());
    queue.push_back((initial, Vec::new()));

    while let Some((state, path)) = queue.pop_front() {
        for (label, next) in step(&state) {
            if visited.contains(&next) {
                continue;
            }
            let mut next_path = path.clone();
            next_path.push((label, next.clone()));
            if !invariant(&next) {
                return ModelCheckResult {
                    ok: false,
                    states_explored: visited.len() + 1,
                    truncated: false,
                    counterexample: Some(next_path),
                };
            }
            if visited.len() >= max_states {
                return ModelCheckResult {
                    ok: true,
                    states_explored: visited.len(),
                    truncated: true,
                    counterexample: None,
                };
            }
            visited.insert(next.clone());
            queue.push_back((next, next_path));
        }
    }

    ModelCheckResult {
        ok: true,
        states_explored: visited.len(),
        truncated: false,
        counterexample: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct CounterState {
        pc1: u8,
        pc2: u8,
        r1: i32,
        r2: i32,
        shared: i32,
        locked: bool,
    }

    #[test]
    fn detects_lost_update_race_condition() {
        let init = CounterState {
            pc1: 0,
            pc2: 0,
            r1: 0,
            r2: 0,
            shared: 0,
            locked: false,
        };
        let res = explore_states(
            init,
            10_000,
            |s| {
                let mut next = Vec::new();
                // Task 1: read -> write (no lock)
                if s.pc1 == 0 {
                    let mut n = *s;
                    n.r1 = s.shared;
                    n.pc1 = 1;
                    next.push(("t1:read".to_string(), n));
                } else if s.pc1 == 1 {
                    let mut n = *s;
                    n.shared = s.r1 + 1;
                    n.pc1 = 2;
                    next.push(("t1:write".to_string(), n));
                }
                // Task 2: read -> write (no lock)
                if s.pc2 == 0 {
                    let mut n = *s;
                    n.r2 = s.shared;
                    n.pc2 = 1;
                    next.push(("t2:read".to_string(), n));
                } else if s.pc2 == 1 {
                    let mut n = *s;
                    n.shared = s.r2 + 1;
                    n.pc2 = 2;
                    next.push(("t2:write".to_string(), n));
                }
                next
            },
            |s| !(s.pc1 == 2 && s.pc2 == 2 && s.shared != 2),
        );
        assert!(!res.ok, "expected lost update race to violate invariant");
        assert!(res.counterexample.is_some());
        assert!(res.states_explored > 0);
    }

    #[test]
    fn passes_mutex_protected_counter_across_all_interleavings() {
        let init = CounterState {
            pc1: 0,
            pc2: 0,
            r1: 0,
            r2: 0,
            shared: 0,
            locked: false,
        };
        let res = explore_states(
            init,
            10_000,
            |s| {
                let mut next = Vec::new();
                if s.pc1 == 0 && !s.locked {
                    let mut n = *s;
                    n.locked = true;
                    n.pc1 = 1;
                    next.push(("t1:lock_read".to_string(), n));
                } else if s.pc1 == 1 {
                    let mut n = *s;
                    n.shared += 1;
                    n.locked = false;
                    n.pc1 = 2;
                    next.push(("t1:inc_unlock".to_string(), n));
                }
                if s.pc2 == 0 && !s.locked {
                    let mut n = *s;
                    n.locked = true;
                    n.pc2 = 1;
                    next.push(("t2:lock_read".to_string(), n));
                } else if s.pc2 == 1 {
                    let mut n = *s;
                    n.shared += 1;
                    n.locked = false;
                    n.pc2 = 2;
                    next.push(("t2:inc_unlock".to_string(), n));
                }
                next
            },
            |s| !(s.pc1 == 2 && s.pc2 == 2 && s.shared != 2),
        );
        assert!(res.ok, "mutex-protected counter must pass all interleavings");
        assert!(!res.truncated);
    }
}
