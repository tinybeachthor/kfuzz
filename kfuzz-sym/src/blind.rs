//! Blind spots: the places where the analysis of a function loses track of the input, or
//! where running it does not repeat. `kfuzz-mir` finds them and writes them to the
//! inventory by their [`code`](Category::code); `cargo kfuzz` reports them and lets
//! `kfuzz.toml` deny the ones code can avoid.

macro_rules! categories {
    ($($variant:ident = $code:literal, $kind:ident, $what:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Category { $($variant),* }

        impl Category {
            pub const ALL: &'static [Category] = &[$(Category::$variant),*];

            pub fn code(self) -> &'static str {
                match self { $(Category::$variant => $code),* }
            }

            pub fn kind(self) -> Kind {
                match self { $(Category::$variant => Kind::$kind),* }
            }

            pub fn describe(self) -> &'static str {
                match self { $(Category::$variant => $what),* }
            }
        }
    };
}

/// Who can remove a blind spot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The code under test, by not using the feature: `kfuzz.toml` can deny it.
    Code,
    /// kfuzz, which does not model it yet: reported, never denied.
    Kfuzz,
}

categories! {
    OpaqueCall = "opaque-call", Code, "a call into code that is not instrumented: its result and what it writes are fixed to what they were";
    DynCall = "dyn-call", Code, "a call through `dyn Trait`: the search cannot steer through it";
    FnPtr = "fn-ptr", Code, "a call through a function pointer: the search cannot steer through it";
    Ffi = "ffi", Code, "a foreign function: not visible at all";
    InlineAsm = "inline-asm", Code, "inline assembly: not visible at all";
    Nondeterministic = "nondeterministic", Code, "differs from run to run: snapshots flake and solved inputs do not replay";
    FloatMath = "float-math", Code, "a float function the replay does not model: the solver sees no input behind its result";
    Float = "float", Code, "float arithmetic: the solver is slow on it and often times out";
    CatchUnwind = "catch-unwind", Code, "recovering from a panic: unwind paths are not instrumented";
    Recursion = "recursion", Code, "recursion: path constraints grow with the depth until the replay truncates them";
    Union = "union", Code, "a union: its value is not followed";
    PointerCast = "pointer-cast", Code, "a raw pointer cast: the value is not followed";
    EnumDiscriminant = "enum-discriminant", Kfuzz, "a `match` on an enum whose layout depends on a type parameter or an `async` future: which variant it is does not depend on the input, as far as the replay sees";
    SliceLength = "slice-length", Kfuzz, "the length of a slice or `str` is not followed";
    ArrayRepeat = "array-repeat", Kfuzz, "`[x; n]`: the elements are not followed";
    SetDiscriminant = "set-discriminant", Kfuzz, "a variant of such an enum written in place: the value is forgotten";
}

impl Category {
    pub fn from_code(code: &str) -> Option<Category> {
        Category::ALL.iter().copied().find(|c| c.code() == code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_names_one_category() {
        for &c in Category::ALL {
            assert_eq!(Category::from_code(c.code()), Some(c));
        }
        assert_eq!(Category::from_code("unsafe"), None);
    }
}
