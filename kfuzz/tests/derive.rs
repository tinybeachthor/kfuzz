//! `#[derive(kfuzz::Arbitrary)]`: the generated impls, compiled and run.
//! `deny(warnings)` is deliberate: the derive must not make user code warn.
#![deny(warnings)]

use kfuzz::Input;

#[derive(kfuzz::Arbitrary, Debug, PartialEq)]
struct Header {
    magic: u32,
    flags: u8,
    name: String,
}

#[derive(kfuzz::Arbitrary, Debug, PartialEq)]
struct Pair(u8, u16);

#[derive(kfuzz::Arbitrary, Debug, PartialEq)]
struct Marker;

#[derive(kfuzz::Arbitrary, Debug, PartialEq)]
enum Shape {
    Empty,
    Square(u8),
    Rect { w: u8, h: u8 },
}

#[derive(kfuzz::Arbitrary, Debug, PartialEq)]
struct Wrapper<T> {
    inner: T,
    rest: Vec<u8>,
}

#[test]
fn a_struct_is_its_fields_in_order() {
    let bytes = [&[0x78, 0x56, 0x34, 0x12][..], &[7], &[2, b'o', b'k']].concat();
    let h: Header = Input::new(&bytes).any();
    assert_eq!(h, Header { magic: 0x1234_5678, flags: 7, name: "ok".into() });
    assert_eq!(Input::new(&[9, 1, 0]).any::<Pair>(), Pair(9, 1));
    assert_eq!(Input::new(&[]).any::<Marker>(), Marker);
}

#[test]
fn an_enum_variant_is_the_tag_byte_modulo_the_variant_count() {
    assert_eq!(Input::new(&[0]).any::<Shape>(), Shape::Empty);
    assert_eq!(Input::new(&[1, 5]).any::<Shape>(), Shape::Square(5));
    assert_eq!(Input::new(&[2, 3, 4]).any::<Shape>(), Shape::Rect { w: 3, h: 4 });
    // 3 wraps to the first variant, 4 to the second
    assert_eq!(Input::new(&[3]).any::<Shape>(), Shape::Empty);
    assert_eq!(Input::new(&[4, 8]).any::<Shape>(), Shape::Square(8));
    assert_eq!(Input::new(&[255, 1, 2]).any::<Shape>(), Shape::Empty); // 255 % 3 == 0
}

#[test]
fn derived_types_nest_and_take_type_parameters() {
    let w: Wrapper<Shape> = Input::new(&[1, 6, 2, 10, 11]).any();
    assert_eq!(w, Wrapper { inner: Shape::Square(6), rest: vec![10, 11] });
    let v: Vec<Pair> = Input::new(&[2, 1, 2, 0, 3, 4, 0]).any();
    assert_eq!(v, [Pair(1, 2), Pair(3, 4)]);
    let o: Option<Shape> = Input::new(&[1, 0]).any();
    assert_eq!(o, Some(Shape::Empty));
}
