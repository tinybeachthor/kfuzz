//! Runtime contract checks, used when the code is built for fuzzing or testing.
//!
//! The fuzz harness filters inputs that violate the target's own precondition
//! before calling it, so a precondition panic here always comes from an internal
//! call site: either the caller is wrong or the precondition is stronger than
//! the code actually needs. Both are worth a report.

#[track_caller]
pub fn check_pre(ok: bool, func: &str, cond: &str) {
    if !ok {
        panic!("kfuzz: precondition of `{func}` violated by a caller: {cond}");
    }
}

#[track_caller]
pub fn check_post(ok: bool, func: &str, cond: &str) {
    if !ok {
        panic!("kfuzz: postcondition of `{func}` violated: {cond}");
    }
}
