//! Compiles the comparison hooks (src/cmp_hooks.c), whole-archive so the linker keeps
//! them: only the instrumented crates refer to them, and they may come later on the
//! command line than this crate.

fn main() {
    println!("cargo:rerun-if-changed=src/cmp_hooks.c");
    cc::Build::new().file("src/cmp_hooks.c").flag_if_supported("-Wno-unused-parameter").link_lib_modifier("+whole-archive").compile("kfuzz_cmp_hooks");
}
