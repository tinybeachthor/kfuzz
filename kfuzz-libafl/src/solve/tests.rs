use super::classify::Landscape;
use super::testutil::*;
use super::*;

const MAGIC: u64 = 0x4B46_555A;

/// Runs the solved input through the program again and returns the target's operands.
fn check_equal<F: FnMut(&[u8], &mut Rec)>(mut f: F, input: &[u8], key: Key) {
    let mut r = Rec::default();
    f(input, &mut r);
    let c = r.cmps.iter().find(|c| c.key == key).expect("target reached");
    assert!(c.equal(), "operands still differ: {c:?} for input {input:?}");
}

fn solved_input(o: &Outcome) -> &[u8] {
    match o {
        Outcome::Solved { input, .. } => input,
        other => panic!("not solved: {other:?}"),
    }
}

// ---- linear ------------------------------------------------------------------------

fn magic_program(input: &[u8], r: &mut Rec) {
    r.cmp(1, 4, le(input, 0, 4), MAGIC);
}

#[test]
fn a_32_bit_little_endian_field_is_solved_in_one_step() {
    let mut p = synth(magic_program);
    let out = solve_target(&mut p, &[0; 8], k(1, 0), 500);
    let Outcome::Solved { input, how, execs } = &out else { panic!("{out:?}") };
    assert_eq!(*how, How::Linear);
    assert_eq!(&input[..4], MAGIC.to_le_bytes()[..4].as_ref());
    assert_eq!(input[4..], [0; 4], "bytes that don't matter are left alone");
    // 1 base + 4 influencing bytes x 7 probes + 4 more for the unaffected bytes... bounded:
    assert!(*execs <= 1 + 8 * 7 + 1, "{execs} execs");
    check_equal(magic_program, input, k(1, 0));
}

#[test]
fn the_landscape_of_a_field_is_linear_with_the_byte_weights() {
    let mut p = synth(magic_program);
    let mut m = Meter::new(&mut p, 500);
    let base = m.run(&[0; 8]).unwrap();
    let bc = *base.get(k(1, 0)).unwrap();
    let path = base.path_to(k(1, 0)).unwrap();
    let inf = influence::probe(&mut m, &[0; 8], k(1, 0), &bc, &path);
    assert_eq!(inf.bytes, [0, 1, 2, 3]);
    let Landscape::Linear { coeffs } = classify::classify(&inf, &bc) else { panic!("not linear") };
    // diff = a - b, so a byte worth 256^i in the operand has coefficient 256^i
    assert_eq!(coeffs, [(0, 1), (1, 256), (2, 65536), (3, 1 << 24)]);
}

#[test]
fn multiplying_by_an_odd_constant_is_still_linear_and_solved_directly() {
    let prog = |input: &[u8], r: &mut Rec| {
        let x = le(input, 0, 4) as u32;
        r.cmp(2, 4, u64::from(x.wrapping_mul(13).wrapping_add(7)), 0x1234_5678);
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[9, 9, 9, 9], k(2, 0), 500);
    assert!(matches!(out, Outcome::Solved { how: How::Linear, .. }), "{out:?}");
    check_equal(prog, solved_input(&out), k(2, 0));
}

#[test]
fn a_scaled_length_field_is_solved_but_an_impossible_one_is_not() {
    // length is stored in 4-byte units: n = u16 * 4, compared with 100
    let scaled = |input: &[u8], r: &mut Rec| r.cmp(3, 2, le(input, 0, 2) * 4, 100);
    let mut p = synth(scaled);
    let out = solve_target(&mut p, &[0, 0], k(3, 0), 500);
    assert!(out.solved(), "{out:?}");
    assert_eq!(solved_input(&out), [25, 0]);

    // n * 2 can never equal an odd number: no solution exists, and we say so within budget
    let odd = |input: &[u8], r: &mut Rec| r.cmp(3, 2, le(input, 0, 2) * 2, 101);
    let mut q = synth(odd);
    let out = solve_target(&mut q, &[0, 0], k(3, 0), 500);
    assert!(!out.solved(), "{out:?}");
    assert!(out.execs() <= 500);
}

#[test]
fn a_comparison_in_a_loop_is_found_by_its_hit_index() {
    // bytes are compared with 0x10, 0x11, 0x12, 0x13 by the same site, one per iteration
    let prog = |input: &[u8], r: &mut Rec| {
        for (i, &b) in input.iter().take(4).enumerate() {
            r.cmp(7, 1, u64::from(b), 0x10 + i as u64);
        }
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0x10, 0x11, 0, 0x13], k(7, 2), 500);
    assert!(out.solved(), "{out:?}");
    assert_eq!(solved_input(&out), [0x10, 0x11, 0x12, 0x13]);
    // the other iterations of the same site were left as they were
    let mut q = synth(prog);
    let out = solve_target(&mut q, &[0xAA, 0xBB, 0, 0xCC], k(7, 2), 500);
    assert_eq!(solved_input(&out), [0xAA, 0xBB, 0x12, 0xCC]);
}

// ---- descent -------------------------------------------------------------------------

#[test]
fn a_smooth_nonlinear_relation_is_descended() {
    let prog = |input: &[u8], r: &mut Rec| r.cmp(4, 4, u64::from(input[0]) * u64::from(input[0]), 900);
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[1], k(4, 0), 500);
    let Outcome::Solved { input, how, execs } = &out else { panic!("{out:?}") };
    assert_eq!(*how, How::Descent);
    assert_eq!(input[0], 30);
    assert!(*execs < 100, "{execs} execs");
    check_equal(prog, input, k(4, 0));
}

#[test]
fn a_new_coverage_hit_on_the_way_counts_as_solved() {
    // b0^2 can reach 60000 only above 245, but coverage appears at b0 >= 100
    let prog = |input: &[u8], r: &mut Rec| {
        r.cmp(5, 4, u64::from(input[0]) * u64::from(input[0]), 60_000);
        r.cov = input[0] >= 100;
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0], k(5, 0), 500);
    assert!(matches!(out, Outcome::Solved { how: How::Coverage, .. }), "{out:?}");
}

#[test]
fn an_xor_relation_is_bit_smooth_and_solved_by_flipping_bits() {
    let prog = |input: &[u8], r: &mut Rec| r.cmp(6, 1, u64::from(input[0] ^ 0xA5), 0x3C);
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0], k(6, 0), 500);
    let Outcome::Solved { input, how, .. } = &out else { panic!("{out:?}") };
    assert_eq!(*how, How::Descent);
    assert_eq!(input[0], 0xA5 ^ 0x3C);
}

#[test]
fn the_xor_relation_is_classified_bit_smooth() {
    let prog = |input: &[u8], r: &mut Rec| r.cmp(6, 1, u64::from(input[0] ^ 0xA5), 0x3C);
    let mut p = synth(prog);
    let mut m = Meter::new(&mut p, 100);
    let base = m.run(&[0]).unwrap();
    let bc = *base.get(k(6, 0)).unwrap();
    let inf = influence::probe(&mut m, &[0], k(6, 0), &bc, &base.path_to(k(6, 0)).unwrap());
    assert_eq!(classify::classify(&inf, &bc), Landscape::BitSmooth);
}

// ---- hand-offs -----------------------------------------------------------------------

#[test]
fn a_checksum_is_recognised_as_hash_like_after_one_round_of_probes() {
    let prog = |input: &[u8], r: &mut Rec| r.cmp(8, 4, u64::from(crc32(input)), 0xDEAD_BEEF);
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[1, 2, 3, 4, 5, 6, 7, 8], k(8, 0), 5000);
    let Outcome::HandedOff { reason, landscape, execs, .. } = &out else { panic!("{out:?}") };
    assert_eq!(*reason, Reason::HashLike);
    assert_eq!(*landscape, Some(Landscape::HashLike));
    assert!(*execs <= 1 + 8 * 7, "{execs} execs: the probes are the whole cost");
}

#[test]
fn a_comparison_the_input_cannot_move_is_handed_off() {
    let prog = |_: &[u8], r: &mut Rec| r.cmp(9, 4, 1, 2);
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0; 4], k(9, 0), 500);
    assert!(matches!(out, Outcome::HandedOff { reason: Reason::NoInfluence, .. }), "{out:?}");
}

#[test]
fn a_target_that_disappears_when_the_input_changes_is_reported_as_gone() {
    // only reached when the first two bytes are exactly zero, and then the operands
    // don't depend on the input at all
    let prog = |input: &[u8], r: &mut Rec| {
        if input[0] == 0 && input[1] == 0 {
            r.cmp(10, 4, 7, 8);
        }
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0, 0, 0, 0], k(10, 0), 500);
    assert!(matches!(out, Outcome::HandedOff { reason: Reason::TargetGone, .. }), "{out:?}");
    // and a key that is not reached at all
    let mut q = synth(prog);
    let out = solve_target(&mut q, &[1, 1, 0, 0], k(10, 0), 500);
    assert!(matches!(out, Outcome::HandedOff { reason: Reason::TargetGone, execs: 1, .. }), "{out:?}");
}

#[test]
fn bytes_that_break_the_path_are_never_touched() {
    // the compare is only reached while b0 == 0, and b0 also feeds the operand
    let prog = |input: &[u8], r: &mut Rec| {
        if input[0] == 0 {
            r.cmp(11, 1, u64::from(input[0]) + u64::from(input[1]), 5);
        }
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0, 0], k(11, 0), 500);
    assert_eq!(solved_input(&out), [0, 5]);
}

#[test]
fn already_equal_operands_cost_one_execution() {
    let prog = |_: &[u8], r: &mut Rec| r.cmp(12, 4, 3, 3);
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0; 4], k(12, 0), 500);
    assert_eq!(out, Outcome::HandedOff { reason: Reason::AlreadyEqual, landscape: None, execs: 1, progress: (0, 0) });
}

#[test]
fn the_execution_budget_is_a_hard_limit() {
    let prog = |input: &[u8], r: &mut Rec| r.cmp(13, 4, u64::from(crc32(input)), 1);
    for limit in [1, 5, 20, 60] {
        let mut p = synth(prog);
        let out = solve_target(&mut p, &[0; 8], k(13, 0), limit);
        assert!(p.runs <= limit && out.execs() <= limit, "limit {limit}: {} runs", p.runs);
    }
}

#[test]
fn a_rugged_target_is_given_up_on_quickly() {
    // two bytes combine through a multiplicative mix that is neither linear nor smooth
    let prog = |input: &[u8], r: &mut Rec| {
        let v = (u32::from(input[0]).wrapping_mul(0x9E37) ^ u32::from(input[1]).wrapping_mul(0x85EB)) % 251;
        r.cmp(14, 1, u64::from(v), 77);
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[3, 4], k(14, 0), 4000);
    // it may get lucky, but it must not burn the whole budget on a rugged landscape
    assert!(out.solved() || out.execs() < 4000, "{out:?}");
}

#[test]
fn descent_does_not_trade_the_path_for_progress() {
    // From b0 = 4 up, an extra comparison appears before the target. Reaching the
    // target through b0 alone would "work" but by a different path; b1 must carry it.
    let prog = |input: &[u8], r: &mut Rec| {
        if input[0] >= 4 {
            r.cmp(20, 1, 0, 0);
        }
        let v = u64::from(input[0]) + u64::from(input[1]);
        r.cmp(21, 4, v * v, 10_000);
    };
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[0, 0], k(21, 0), 2000);
    let input = solved_input(&out);
    assert!(input[0] < 4, "the path to the target changed: {input:?}");
    assert_eq!(u64::from(input[0]) + u64::from(input[1]), 100);
}

#[test]
fn without_the_execution_order_only_presence_of_the_target_is_checked() {
    // the same program as the path test, but reported unordered like cmplog's map:
    // the path cannot be checked, so b0 may be used (and that is accepted)
    struct Unordered;
    impl Probe for Unordered {
        fn run(&mut self, input: &[u8]) -> Exec {
            let mut r = Rec::default();
            if input[0] >= 4 {
                r.cmp(20, 1, 0, 0);
            }
            let v = u64::from(input[0]) + u64::from(input[1]);
            r.cmp(21, 4, v * v, 10_000);
            Exec { cmps: r.cmps, unordered: true, ..Exec::default() }
        }
    }
    let out = solve_target(&mut Unordered, &[0, 0], k(21, 0), 2000);
    let input = solved_input(&out);
    assert_eq!(u64::from(input[0]) + u64::from(input[1]), 100);
}

#[test]
fn a_handed_off_descent_reports_how_far_it_got() {
    // distance can be lowered to 1 but never to 0: even values only
    let prog = |input: &[u8], r: &mut Rec| r.cmp(30, 4, u64::from(input[0] & !1) * u64::from(input[0] & !1), 10_000 + 1);
    let mut p = synth(prog);
    let out = solve_target(&mut p, &[2], k(30, 0), 2000);
    let Outcome::HandedOff { progress: (start, best), .. } = out else { panic!("{out:?}") };
    assert!(start > best && best > 0, "progress {start} -> {best}");
}
