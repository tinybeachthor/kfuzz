use crate::Input;

/// Decodes a value from fuzz bytes.
///
/// The layout is fixed-width and flat, so a value's bytes sit at a known offset in
/// the input (which is what lets a solver map an operand back to input bytes):
/// - integers and floats: `size_of::<T>()` little-endian bytes;
/// - `bool`: one byte (0 is false, anything else true);
/// - arrays and tuples: their elements in order;
/// - `Option<T>`: a `bool` tag, then `T` if `Some`;
/// - `Vec<T>`, `Box<[T]>`: one length byte (capped at [`MAX_LEN`]), then that many
///   elements. `String`: the same, over bytes, decoded as UTF-8 with invalid
///   sequences replaced. Anything after a variable-length value starts at a
///   position that depends on its length;
/// - `Box<T>`: just `T`;
/// - structs: their fields in order; enums: one tag byte (the variant is the tag
///   modulo the number of variants), then that variant's fields. Derive it with
///   `#[derive(kfuzz::Arbitrary)]`.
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
        // Filled in place, in this crate's own code (not `core::array::from_fn`): the
        // concolic build instruments this crate, so it sees every element move into the
        // array, and a value that came from the input keeps being tracked.
        let mut out = core::mem::MaybeUninit::<[T; N]>::uninit();
        let base = out.as_mut_ptr().cast::<T>();
        for i in 0..N {
            // SAFETY: `i < N`, so the write is inside the array, and the loop fills every slot.
            unsafe { base.add(i).write(T::arbitrary(input)) };
        }
        // SAFETY: all `N` elements were written above.
        unsafe { out.assume_init() }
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

/// The longest `Vec`, `String` or boxed slice decoded from a length byte.
pub const MAX_LEN: usize = 64;

/// Reads a length byte, capped at [`MAX_LEN`].
pub fn length(input: &mut Input<'_>) -> usize {
    let n = usize::from(input.bytes::<1>()[0]);
    // a comparison, not `Ord::min` (a call into `core`, opaque to the concolic build)
    if n > MAX_LEN {
        MAX_LEN
    } else {
        n
    }
}

impl<T: Arbitrary> Arbitrary for Vec<T> {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        let n = length(input);
        // pushed one at a time here rather than `collect`ed inside `alloc`, so that the
        // concolic build (which instruments this crate) sees each element arrive
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(T::arbitrary(input));
        }
        v
    }
}

impl<T: Arbitrary> Arbitrary for Box<[T]> {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        Vec::<T>::arbitrary(input).into_boxed_slice()
    }
}

impl<T: Arbitrary> Arbitrary for Box<T> {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        Box::new(T::arbitrary(input))
    }
}

impl Arbitrary for String {
    fn arbitrary(input: &mut Input<'_>) -> Self {
        let bytes = Vec::<u8>::arbitrary(input);
        // valid UTF-8 keeps its buffer (and so, in the concolic build, its symbolic bytes);
        // anything else is repaired as before
        String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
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
