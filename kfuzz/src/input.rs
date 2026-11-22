use crate::Arbitrary;

/// A flat byte stream that symbolic inputs are decoded from.
///
/// Kani's concrete playback reports one byte vector per `kani::any()` call
/// (little-endian for integers). Concatenating those vectors in call order gives a
/// byte string that decodes, through this type, to the same values. Running out of
/// bytes yields zeros, so every byte string is a valid input.
pub struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Takes the next `N` bytes, zero-padding once the input is exhausted.
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let avail = self.remaining().min(N);
        out[..avail].copy_from_slice(&self.data[self.pos..self.pos + avail]);
        self.pos += avail;
        out
    }

    pub fn any<T: Arbitrary>(&mut self) -> T {
        T::arbitrary(self)
    }

    pub fn consumed(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_kani_playback_layout() {
        // What Kani's concrete playback prints for `any::<u64>()` then `any::<u16>()`:
        //   vec![2, 58, 255, 255, 3, 18, 1, 0],   // 301283365829122ul
        //   vec![221, 142],                        // 36573
        let seed: Vec<u8> = [vec![2, 58, 255, 255, 3, 18, 1, 0], vec![221, 142]].concat();
        let mut input = Input::new(&seed);
        assert_eq!(input.any::<u64>(), 301_283_365_829_122);
        assert_eq!(input.any::<u16>(), 36_573);
        assert_eq!(input.remaining(), 0);
    }

    #[test]
    fn exhausted_input_reads_zero() {
        let mut input = Input::new(&[0xff]);
        assert_eq!(input.any::<u32>(), 0xff);
        assert_eq!(input.any::<u32>(), 0);
        assert!(!input.any::<bool>());
    }

    #[test]
    fn compound_types() {
        let seed = [1u8, 7, 0, 0, 0, 9, 9];
        let mut input = Input::new(&seed);
        assert_eq!(input.any::<Option<u32>>(), Some(7));
        assert_eq!(input.any::<[u8; 2]>(), [9, 9]);
    }
}
