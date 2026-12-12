//! `cargo run -p kfuzz-sym --example dump -- FILE`: prints a trace, one event a line.
fn main() {
    let path = std::env::args().nth(1).expect("usage: dump TRACE");
    let t = kfuzz_sym::trace::decode_file(&std::fs::read(&path).expect("read")).expect("decode");
    for e in &t.events {
        println!("{e:?}");
    }
    println!("{} event(s){}", t.events.len(), if t.truncated { ", truncated" } else { "" });
}
