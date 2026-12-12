//! LLVM often widens a masked or zero-extended 32-bit comparison into a 64-bit one, so
//! cmplog records `U64(const, x)` where both values fit in four bytes. LibAFL's stock
//! input-to-state mutator then looks for an eight-byte window equal to `x` and, with
//! the upper four bytes of a random input being random, almost never finds one.
//!
//! This stage runs after the tracing stage and adds narrower copies (`U32`, `U16`, `U8`)
//! of every such comparison, which the stock mutator can match.

use std::borrow::Cow;

use libafl::{
    observers::cmp::{CmpValues, CmpValuesMetadata},
    stages::{Restartable, Stage},
    Error, HasMetadata,
};
use libafl_bolts::Named;

#[derive(Debug, Default)]
pub struct NarrowCmps;

/// The narrower comparisons implied by a wide one (not including itself).
pub fn narrowed(v: &CmpValues) -> Vec<CmpValues> {
    let mut out = Vec::new();
    match *v {
        CmpValues::U64((a, b, c)) => {
            let bits = a | b;
            if bits >> 32 == 0 {
                out.push(CmpValues::U32((a as u32, b as u32, c)));
            }
            if bits >> 16 == 0 {
                out.push(CmpValues::U16((a as u16, b as u16, c)));
            }
            if bits >> 8 == 0 {
                out.push(CmpValues::U8((a as u8, b as u8, c)));
            }
        }
        CmpValues::U32((a, b, c)) => {
            let bits = a | b;
            if bits >> 16 == 0 {
                out.push(CmpValues::U16((a as u16, b as u16, c)));
            }
            if bits >> 8 == 0 {
                out.push(CmpValues::U8((a as u8, b as u8, c)));
            }
        }
        CmpValues::U16((a, b, c)) if (a | b) >> 8 == 0 => out.push(CmpValues::U8((a as u8, b as u8, c))),
        _ => {}
    }
    out
}

impl Named for NarrowCmps {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("NarrowCmps");
        &NAME
    }
}

impl<S: HasMetadata> Restartable<S> for NarrowCmps {
    fn should_restart(&mut self, _: &mut S) -> Result<bool, Error> {
        Ok(true)
    }
    fn clear_progress(&mut self, _: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<E, EM, S: HasMetadata, Z> Stage<E, EM, S, Z> for NarrowCmps {
    fn perform(&mut self, _: &mut Z, _: &mut E, state: &mut S, _: &mut EM) -> Result<(), Error> {
        if let Some(m) = state.metadata_map_mut().get_mut::<CmpValuesMetadata>() {
            let extra: Vec<CmpValues> = m.list.iter().flat_map(narrowed).collect();
            m.list.extend(extra);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_widened_u32_compare_gets_a_u32_copy() {
        let n = narrowed(&CmpValues::U64((0x4B46_555A, 0x8FE1_2345, true)));
        assert_eq!(n, vec![CmpValues::U32((0x4B46_555A, 0x8FE1_2345, true))]);
    }

    #[test]
    fn small_values_narrow_all_the_way() {
        let n = narrowed(&CmpValues::U64((7, 200, false)));
        assert_eq!(n.len(), 3);
        assert_eq!(n[2], CmpValues::U8((7, 200, false)));
        assert_eq!(narrowed(&CmpValues::U32((1, 0x1_0000, false))), vec![]);
        assert_eq!(narrowed(&CmpValues::U16((1, 2, true))), vec![CmpValues::U8((1, 2, true))]);
    }

    #[test]
    fn genuinely_wide_values_and_other_shapes_are_left_alone() {
        assert!(narrowed(&CmpValues::U64((1 << 40, 5, false))).is_empty());
        assert!(narrowed(&CmpValues::U8((1, 2, false))).is_empty());
        assert!(narrowed(&CmpValues::Bytes((
            libafl::observers::cmp::CmplogBytes::from_buf_and_len([0; 32], 1),
            libafl::observers::cmp::CmplogBytes::from_buf_and_len([0; 32], 1)
        )))
        .is_empty());
    }
}
