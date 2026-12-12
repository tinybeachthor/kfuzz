use crate::Arbitrary;

/// A flat byte stream that symbolic inputs are decoded from.
///
/// Values are decoded in call order, little-endian for integers (see
/// [`Arbitrary`]). Running out of bytes yields zeros, so every byte string is a
/// valid input.
pub struct Input<'a> {
    data: &'a [u8],
    /// Where the next value starts, as if the input were long enough: past the end it
    /// keeps counting, so that a value read there has the offset it would have in a
    /// longer input.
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
        if avail > 0 {
            out[..avail].copy_from_slice(&self.data[self.pos..self.pos + avail]);
        }
        // the one place input bytes enter the program: the concolic trace learns that
        // these are input bytes `pos..pos + N`, the padding included, so the solver can
        // ask for a longer input when a value read past the end matters
        #[cfg(feature = "concolic")]
        kfuzz_sym::input(out.as_ptr(), self.pos, N);
        self.pos += N;
        out
    }

    pub fn any<T: Arbitrary>(&mut self) -> T {
        T::arbitrary(self)
    }

    /// The input bytes read so far (at most the input's length).
    pub fn consumed(&self) -> usize {
        self.pos.min(self.data.len())
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_consecutive_values_little_endian() {
        // `any::<u64>()` then `any::<u16>()`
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
        assert_eq!((input.consumed(), input.remaining()), (1, 0));
    }

    #[test]
    fn vec_string_and_box_decode_a_length_byte_then_the_elements() {
        let seed = [3u8, 1, 2, 3, /* String */ 2, b'h', b'i', /* Box<[u16]> */ 1, 5, 0, /* Box<u8> */ 9];
        let mut input = Input::new(&seed);
        assert_eq!(input.any::<Vec<u8>>(), [1, 2, 3]);
        assert_eq!(input.any::<String>(), "hi");
        assert_eq!(&*input.any::<Box<[u16]>>(), &[5]);
        assert_eq!(*input.any::<Box<u8>>(), 9);
        assert_eq!(input.remaining(), 0);
    }

    #[test]
    fn lengths_are_capped_and_short_input_pads_with_zeros() {
        let seed = [255u8; 3];
        let v = Input::new(&seed).any::<Vec<u8>>();
        assert_eq!(v.len(), crate::MAX_LEN);
        assert_eq!(&v[..2], [255, 255]);
        assert!(v[2..].iter().all(|&b| b == 0));
        // an empty input is an empty vec and an empty string
        assert!(Input::new(&[]).any::<Vec<u32>>().is_empty());
        assert_eq!(Input::new(&[]).any::<String>(), "");
    }

    #[test]
    fn invalid_utf8_is_replaced_not_rejected() {
        let s = Input::new(&[3, b'a', 0xff, b'b']).any::<String>();
        assert_eq!(s, "a\u{fffd}b");
    }

    #[test]
    fn compound_types() {
        let seed = [1u8, 7, 0, 0, 0, 9, 9];
        let mut input = Input::new(&seed);
        assert_eq!(input.any::<Option<u32>>(), Some(7));
        assert_eq!(input.any::<[u8; 2]>(), [9, 9]);
    }
}
