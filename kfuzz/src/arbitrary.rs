use crate::Input;

/// Decodes a value from fuzz bytes.
///
/// The layout is fixed-width and flat, so a value's bytes sit at a known offset in
/// the input (which is what lets a solver map an operand back to input bytes):
/// - integers and floats: `size_of::<T>()` little-endian bytes;
/// - `bool`: one byte (0 is false, anything else true);
/// - arrays and tuples: their elements in order;
/// - `Option<T>`: a `bool` tag, then `T` if `Some`.
pub trait Arbitrary: Sized {
    fn arbitrary(input: &mut Input<'_>) -> Self;
}

macro_rules! le_bytes_impl {
    ($($t:ty),* $(,)?) => {$(
        impl Arbitrary for $t {
            fn arbitrary(input: &mut Input<'_>) -> Self {
                <$t>::from_le_bytes(input.bytes::<{ core::mem::size_of::<$t>() }>())
            }
        }
    )*};
}

le_bytes_impl!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64);

impl Arbitrary for bool {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        input.bytes::<1>()[0] & 1 == 1
    }
}

impl Arbitrary for char {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        // Not every `u32` is a `char`: map the invalid ones to NUL.
        char::from_u32(u32::arbitrary(input)).unwrap_or('\0')
    }
}

impl Arbitrary for () {
    fn arbitrary(_: &mut Input<'_>) -> Self {}
}

impl<T: Arbitrary, const N: usize> Arbitrary for [T; N] {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        core::array::from_fn(|_| T::arbitrary(input))
    }
}

impl<T: Arbitrary> Arbitrary for Option<T> {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        if bool::arbitrary(input) {
            Some(T::arbitrary(input))
        } else {
            None
        }
    }
}

macro_rules! tuple_impl {
    ($($name:ident),+) => {
        impl<$($name: Arbitrary),+> Arbitrary for ($($name,)+) {
            fn arbitrary(input: &mut Input<'_>) -> Self {
                ($($name::arbitrary(input),)+)
            }
        }
    };
}

tuple_impl!(A);
tuple_impl!(A, B);
tuple_impl!(A, B, C);
tuple_impl!(A, B, C, D);
