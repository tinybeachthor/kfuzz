//! `#[kfuzz::contract]` and `#[kfuzz::harness]`.
//!
//! - `contract` turns `requires(..)` / `ensures(..)` into runtime checks: a wrapper
//!   with the original name and signature checks the preconditions, calls the
//!   original body (renamed `__kfuzz_impl_<fn>`) and checks the postconditions.
//! - `harness` generates a `fn(&mut kfuzz::Input)` fuzz entry point that decodes
//!   the parameters from the input bytes, in order, and calls the target. Written as
//!   `async fn`, it awaits the target on kfuzz's deterministic Tokio runtime
//!   (`kfuzz::rt::block_on`; needs kfuzz's `tokio` feature).
//!
//! `contract` also emits a `__kfuzz_pre_<fn>` helper so a harness can discard
//! inputs outside the target's precondition (the fuzzing equivalent of an
//! assumption).

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{parse_macro_input, Expr, FnArg, Ident, ItemFn, LitInt, Pat, Path, Token, Type};

// ---------------------------------------------------------------------------
// #[kfuzz::contract(requires(EXPR), ensures(|ret: &T| EXPR), ...)]
// ---------------------------------------------------------------------------

struct Clause {
    kind: Ident,
    expr: Expr,
}

impl Parse for Clause {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let kind: Ident = input.parse()?;
        if kind != "requires" && kind != "ensures" {
            return Err(syn::Error::new(kind.span(), "expected `requires(..)` or `ensures(..)`"));
        }
        let content;
        syn::parenthesized!(content in input);
        Ok(Self { kind, expr: content.parse()? })
    }
}

struct Clauses(Punctuated<Clause, Token![,]>);

impl Parse for Clauses {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        Ok(Self(Punctuated::parse_terminated(input)?))
    }
}

#[proc_macro_attribute]
pub fn contract(attr: TokenStream, item: TokenStream) -> TokenStream {
    let clauses = parse_macro_input!(attr as Clauses);
    let func = parse_macro_input!(item as ItemFn);
    expand_contract(clauses, func).unwrap_or_else(|e| e.to_compile_error()).into()
}

fn plain_params(func: &ItemFn) -> syn::Result<Vec<(Ident, Type)>> {
    func.sig
        .inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(r) => Err(syn::Error::new(
                r.span(),
                "kfuzz: methods are not supported yet; wrap the logic in a free function",
            )),
            FnArg::Typed(pt) => match &*pt.pat {
                Pat::Ident(pi) => Ok((pi.ident.clone(), (*pt.ty).clone())),
                other => Err(syn::Error::new(other.span(), "kfuzz: parameters must be plain identifiers")),
            },
        })
        .collect()
}

fn expand_contract(clauses: Clauses, func: ItemFn) -> syn::Result<TokenStream2> {
    let sig = &func.sig;
    let is_async = sig.asyncness.is_some();
    let params = plain_params(&func)?;
    let args: Vec<&Ident> = params.iter().map(|(i, _)| i).collect();

    let pick = |k: &str| -> Vec<&Expr> {
        clauses.0.iter().filter(|c| c.kind == k).map(|c| &c.expr).collect()
    };
    let requires = pick("requires");
    let ensures = pick("ensures");
    let req_text: Vec<String> = requires.iter().map(|e| quote!(#e).to_string()).collect();
    let ens_text: Vec<String> = ensures.iter().map(|e| quote!(#e).to_string()).collect();

    let name = &sig.ident;
    let name_text = name.to_string();
    let attrs = &func.attrs;
    let vis = &func.vis;
    let block = &func.block;

    // The wrapper can't be `const`: the checks panic with formatted messages.
    let mut wrap_sig = sig.clone();
    wrap_sig.constness = None;
    let mut impl_sig = wrap_sig.clone();
    impl_sig.ident = format_ident!("__kfuzz_impl_{}", name);
    let impl_name = &impl_sig.ident;

    // The wrapper only forwards its arguments, so a `mut` binding there would make
    // `unused_mut` fire in the user's crate. The original body keeps its `mut`s in the
    // impl function (cloned above, before this).
    for arg in wrap_sig.inputs.iter_mut() {
        if let FnArg::Typed(pt) = arg {
            if let Pat::Ident(pi) = &mut *pt.pat {
                pi.mutability = None;
            }
        }
    }

    // The precondition is a plain predicate, also for an `async fn`: a harness calls it
    // before it has a runtime.
    let mut pre_sig = wrap_sig.clone();
    pre_sig.ident = format_ident!("__kfuzz_pre_{}", name);
    pre_sig.unsafety = None;
    pre_sig.asyncness = None;
    pre_sig.output = syn::parse_quote!(-> bool);

    let call = if sig.unsafety.is_some() {
        quote!(unsafe { #impl_name(#(#args),*) })
    } else {
        quote!(#impl_name(#(#args),*))
    };
    let call = if is_async { quote!(#call.await) } else { call };

    Ok(quote! {
        // Same name and signature as the original, with the clauses as runtime checks.
        // `ensures` closures may mention parameters only if they are Copy or references
        // (the parameters must still be usable after the call). `old(..)` is not supported yet.
        #(#attrs)*
        #vis #wrap_sig {
            #( ::kfuzz::rt::check_pre(#requires, #name_text, #req_text); )*
            let __kfuzz_ret = #call;
            #( ::kfuzz::rt::check_post((#ensures)(&__kfuzz_ret), #name_text, #ens_text); )*
            __kfuzz_ret
        }

        #[doc(hidden)]
        #[inline(always)]
        #[allow(non_snake_case)]
        #impl_sig #block

        // Precondition as a predicate, used by the fuzz harness to filter inputs.
        #[doc(hidden)]
        #[allow(unused_variables, unused_mut, non_snake_case, dead_code)]
        #vis #pre_sig {
            true #( && (#requires) )*
        }
    })
}

// ---------------------------------------------------------------------------
// #[kfuzz::harness(path::to::target)]
// fn check_target(a: A, b: B) {}
// ---------------------------------------------------------------------------

struct HarnessArgs {
    target: Path,
}

impl Parse for HarnessArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let target: Path = input.parse()?;
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            match key.to_string().as_str() {
                // Kept so harnesses written for the old Kani pipeline still compile.
                "unwind" => {
                    input.parse::<LitInt>()?;
                }
                _ => return Err(syn::Error::new(key.span(), "unknown option; `unwind = N` is accepted and ignored")),
            }
        }
        Ok(Self { target })
    }
}

#[proc_macro_attribute]
pub fn harness(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as HarnessArgs);
    let func = parse_macro_input!(item as ItemFn);
    expand_harness(args, func).unwrap_or_else(|e| e.to_compile_error()).into()
}

fn expand_harness(args: HarnessArgs, func: ItemFn) -> syn::Result<TokenStream2> {
    if !func.block.stmts.is_empty() {
        return Err(syn::Error::new(
            func.block.span(),
            "kfuzz::harness: leave the body empty; the parameters declare the symbolic inputs",
        ));
    }
    let params = plain_params(&func)?;
    let idents: Vec<&Ident> = params.iter().map(|(i, _)| i).collect();
    let types: Vec<&Type> = params.iter().map(|(_, t)| t).collect();

    let name = &func.sig.ident;
    let target = &args.target;
    // `async fn check_f(..) {}` says that the target is an `async fn`: the harness itself is
    // a plain function, which runs the target to completion on a runtime. The 8 bytes after
    // the arguments seed that runtime's scheduler.
    // what the target returned goes to the snapshot when outcomes are recorded (`Debug`,
    // if its type has it: see `kfuzz::outcome::Out`)
    let record = quote! {
        {
            use ::kfuzz::rt::{OutputDebug as _, OutputOpaque as _};
            (&::kfuzz::rt::Out(&__kfuzz_out)).kfuzz_output();
        }
    };
    let run = if func.sig.asyncness.is_some() {
        quote! {
            let __kfuzz_seed = __kfuzz_input.bytes::<8>();
            ::kfuzz::rt::block_on(__kfuzz_seed, async move {
                let __kfuzz_out = #target(#(#idents),*).await;
                #record
            });
        }
    } else {
        quote! {
            let __kfuzz_out = #target(#(#idents),*);
            #record
        }
    };

    // path::to::f  ->  path::to::__kfuzz_pre_f
    let mut pre_path = target.clone();
    let last = pre_path
        .segments
        .last_mut()
        .ok_or_else(|| syn::Error::new(target.span(), "empty target path"))?;
    last.ident = format_ident!("__kfuzz_pre_{}", last.ident);

    Ok(quote! {
        /// Fuzz entry point generated by `kfuzz::harness`. Inputs are decoded in
        /// parameter order.
        pub fn #name(__kfuzz_input: &mut ::kfuzz::Input<'_>) {
            #( let #idents: #types = __kfuzz_input.any(); )*
            if !#pre_path(#(::core::clone::Clone::clone(&#idents)),*) {
                return; // outside the precondition: not a valid input
            }
            #run
        }
    })
}

// ---------------------------------------------------------------------------
// #[derive(kfuzz::Arbitrary)]
// ---------------------------------------------------------------------------

#[proc_macro_derive(Arbitrary)]
pub fn derive_arbitrary(item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as syn::DeriveInput);
    expand_arbitrary(input).unwrap_or_else(|e| e.to_compile_error()).into()
}

/// An expression that builds `path` (a struct or an enum variant) from the input.
fn construct(path: TokenStream2, fields: &syn::Fields) -> TokenStream2 {
    let draw = quote!(::kfuzz::Arbitrary::arbitrary(__kfuzz_input));
    match fields {
        syn::Fields::Unit => quote!(#path),
        syn::Fields::Unnamed(f) => {
            let draws = f.unnamed.iter().map(|_| &draw);
            quote!(#path(#(#draws),*))
        }
        syn::Fields::Named(f) => {
            let names = f.named.iter().map(|f| &f.ident);
            let draws = f.named.iter().map(|_| &draw);
            quote!(#path { #(#names: #draws),* })
        }
    }
}

fn expand_arbitrary(input: syn::DeriveInput) -> syn::Result<TokenStream2> {
    let name = &input.ident;
    let body = match &input.data {
        syn::Data::Struct(s) => construct(quote!(#name), &s.fields),
        syn::Data::Enum(e) => {
            if e.variants.is_empty() {
                return Err(syn::Error::new(input.ident.span(), "kfuzz: cannot derive Arbitrary for an enum with no variants"));
            }
            let count = e.variants.len();
            let n = proc_macro2::Literal::usize_unsuffixed(count);
            let arms = e.variants.iter().enumerate().map(|(i, v)| {
                let vname = &v.ident;
                let build = construct(quote!(#name::#vname), &v.fields);
                // the last arm is the catch-all, so the match is exhaustive
                if i + 1 == count {
                    quote!(_ => #build)
                } else {
                    let i = proc_macro2::Literal::usize_unsuffixed(i);
                    quote!(#i => #build)
                }
            });
            quote! {
                let __kfuzz_tag: u8 = ::kfuzz::Arbitrary::arbitrary(__kfuzz_input);
                match usize::from(__kfuzz_tag) % #n {
                    #(#arms,)*
                }
            }
        }
        syn::Data::Union(_) => {
            return Err(syn::Error::new(input.ident.span(), "kfuzz: cannot derive Arbitrary for a union"));
        }
    };

    // every type parameter must itself be decodable
    let mut generics = input.generics.clone();
    for p in generics.type_params_mut() {
        p.bounds.push(syn::parse_quote!(::kfuzz::Arbitrary));
    }
    let (impl_g, ty_g, where_c) = generics.split_for_impl();
    Ok(quote! {
        impl #impl_g ::kfuzz::Arbitrary for #name #ty_g #where_c {
            #[allow(clippy::match_single_binding, unused_variables)]
            fn arbitrary(__kfuzz_input: &mut ::kfuzz::Input<'_>) -> Self {
                #body
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Tests. The `#[proc_macro_attribute]` entry points can't be called outside a
// macro invocation, but all the work happens in `expand_*`, which take and
// return `proc_macro2` types, so they are tested directly. Whether the generated
// code *behaves* correctly is checked where it is used: kfuzz/tests/macros.rs.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use syn::{Item, ItemFn};

    fn ts(s: &str) -> TokenStream2 {
        s.parse().expect("test input must tokenize")
    }

    fn contract_of(attr: &str, item: &str) -> syn::Result<TokenStream2> {
        expand_contract(syn::parse2(ts(attr))?, syn::parse2(ts(item))?)
    }

    fn harness_of(attr: &str, item: &str) -> syn::Result<TokenStream2> {
        expand_harness(syn::parse2(ts(attr))?, syn::parse2(ts(item))?)
    }

    fn err(r: syn::Result<TokenStream2>) -> String {
        match r {
            Ok(t) => panic!("expected an error, got: {t}"),
            Err(e) => e.to_string(),
        }
    }

    /// Whitespace-free rendering, so assertions don't depend on token spacing.
    fn squash(x: &impl quote::ToTokens) -> String {
        quote!(#x).to_string().split_whitespace().collect()
    }

    /// The generated code must itself be valid Rust items.
    fn items(t: TokenStream2) -> Vec<ItemFn> {
        let file: syn::File = syn::parse2(t).expect("generated code must parse");
        file.items
            .into_iter()
            .map(|i| match i {
                Item::Fn(f) => f,
                _ => panic!("expected only functions"),
            })
            .collect()
    }

    fn has_attr(f: &ItemFn, path: &str) -> bool {
        f.attrs.iter().any(|a| squash(a.path()) == path)
    }

    fn find<'a>(fs: &'a [ItemFn], name: &str) -> &'a ItemFn {
        fs.iter().find(|f| f.sig.ident == name).unwrap_or_else(|| panic!("no `{name}`; have {:?}", fs.iter().map(|f| f.sig.ident.to_string()).collect::<Vec<_>>()))
    }

    // ---- clause parsing ----------------------------------------------------

    #[test]
    fn parses_clauses() {
        let c: Clauses = syn::parse2(ts("requires(a > 0), ensures(|r: &u32| *r > 0), requires(b != 0),")).unwrap();
        let kinds: Vec<String> = c.0.iter().map(|c| c.kind.to_string()).collect();
        assert_eq!(kinds, ["requires", "ensures", "requires"]);
        assert_eq!(squash(&c.0[1].expr), "|r:&u32|*r>0");
        // none at all is fine too
        assert_eq!(syn::parse2::<Clauses>(ts("")).unwrap().0.len(), 0);
    }

    #[test]
    fn rejects_unknown_clauses() {
        assert!(err(contract_of("assumes(a > 0)", "fn f(a: u32) {}")).contains("expected `requires(..)` or `ensures(..)`"));
        assert!(contract_of("requires a > 0", "fn f(a: u32) {}").is_err()); // missing parentheses
    }

    // ---- #[contract] expansion ---------------------------------------------

    const F: &str = "pub fn f(a: u32, b: u32) -> u32 { a + b }";
    const CLAUSES: &str = "requires(a > 0), requires(b > 0), ensures(|r: &u32| *r >= 2)";

    #[test]
    fn contract_emits_the_checked_wrapper_the_original_body_and_the_precondition_helper() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let names: Vec<String> = fs.iter().map(|f| f.sig.ident.to_string()).collect();
        assert_eq!(names, ["f", "__kfuzz_impl_f", "__kfuzz_pre_f"]);
        // nothing is conditional on a build flag
        assert!(fs.iter().all(|f| !has_attr(f, "cfg")));
    }

    #[test]
    fn runtime_wrapper_checks_pre_then_calls_then_checks_post() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let body = squash(&find(&fs, "f").block);
        let (a, b, call, post) = (
            body.find("check_pre(a>0").expect("first requires"),
            body.find("check_pre(b>0").expect("second requires"),
            body.find("__kfuzz_impl_f(a,b)").expect("call to the original body"),
            body.find("check_post(").expect("ensures"),
        );
        assert!(a < b && b < call && call < post, "{body}");
        // the user's expression text goes into the panic message
        assert!(body.contains(r#""f","a>0""#) || body.contains(r#""f","a > 0""#), "{body}");
        assert!(body.ends_with("__kfuzz_ret}"), "{body}"); // returns the value
        // the original body now lives in the impl function, unchanged
        assert_eq!(squash(&find(&fs, "__kfuzz_impl_f").block), "{a+b}");
    }

    #[test]
    fn precondition_helper_is_a_bool_predicate_over_all_requires() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let pre = find(&fs, "__kfuzz_pre_f");
        assert_eq!(squash(&pre.sig.output), "->bool");
        assert_eq!(squash(&pre.block), "{true&&(a>0)&&(b>0)}");
        // same parameters as the target, so a caller can clone-and-forward its inputs
        assert_eq!(squash(&pre.sig.inputs), "a:u32,b:u32");
        assert!(matches!(pre.vis, syn::Visibility::Public(_)));

        // no requires: the predicate is simply `true`
        let fs = items(contract_of("ensures(|r: &u32| *r < 9)", F).unwrap());
        assert_eq!(squash(&find(&fs, "__kfuzz_pre_f").block), "{true}");
    }

    #[test]
    fn no_ensures_means_no_postcondition_check() {
        let fs = items(contract_of("requires(a > 0)", F).unwrap());
        let body = squash(&find(&fs, "f").block);
        assert!(body.contains("check_pre") && !body.contains("check_post"), "{body}");
    }

    #[test]
    fn attributes_and_visibility_are_preserved() {
        let fs = items(contract_of("requires(a > 0)", "/// docs\n#[inline]\npub(crate) fn f(a: u32) -> u32 { a }").unwrap());
        let f = find(&fs, "f");
        assert!(has_attr(f, "inline") && has_attr(f, "doc"), "{}", squash(&f.attrs[0]));
        assert_eq!(squash(&f.vis), "pub(crate)");
        assert_eq!(squash(&find(&fs, "__kfuzz_pre_f").vis), "pub(crate)");
    }

    #[test]
    fn const_fn_loses_const() {
        let fs = items(contract_of("requires(a > 0)", "const fn f(a: u32) -> u32 { a }").unwrap());
        // the runtime checks panic with formatted messages, which const fns can't
        for name in ["f", "__kfuzz_impl_f", "__kfuzz_pre_f"] {
            assert!(find(&fs, name).sig.constness.is_none(), "{name}");
        }
    }

    #[test]
    fn unsafe_fn_is_called_in_an_unsafe_block_and_the_predicate_is_safe() {
        let fs = items(contract_of("requires(!p.is_null())", "unsafe fn f(p: *const u8) -> u8 { *p }").unwrap());
        assert!(find(&fs, "f").sig.unsafety.is_some());
        assert!(squash(&find(&fs, "f").block).contains("unsafe{__kfuzz_impl_f(p)}"));
        assert!(find(&fs, "__kfuzz_pre_f").sig.unsafety.is_none());
    }

    #[test]
    fn mut_parameters_stay_on_the_body_and_are_dropped_from_the_forwarding_wrapper() {
        let fs = items(contract_of("requires(n > 0)", "fn f(mut n: u32) -> u32 { n += 1; n }").unwrap());
        let wrapper = find(&fs, "f");
        assert!(squash(&wrapper.block).contains("__kfuzz_impl_f(n)"), "{}", squash(&wrapper.block));
        // A `mut` the wrapper never uses would raise `unused_mut` in the user's crate.
        assert_eq!(squash(&wrapper.sig.inputs), "n:u32");
        assert_eq!(squash(&find(&fs, "__kfuzz_pre_f").sig.inputs), "n:u32");
        // The function that holds the original body still needs it to compile.
        assert_eq!(squash(&find(&fs, "__kfuzz_impl_f").sig.inputs), "mutn:u32");
    }

    #[test]
    fn contract_rejects_what_it_cannot_support() {
        assert!(err(contract_of("", "fn f(&self) {}")).contains("methods are not supported yet"));
        assert!(err(contract_of("", "fn f((a, b): (u32, u32)) {}")).contains("parameters must be plain identifiers"));
        assert!(err(contract_of("", "fn f(_: u32) {}")).contains("parameters must be plain identifiers"));
    }

    // ---- async ----------------------------------------------------------------

    #[test]
    fn an_async_contract_awaits_the_body_and_keeps_the_precondition_a_plain_predicate() {
        let fs = items(contract_of("requires(n > 0), ensures(|r: &u32| *r > 0)", "pub async fn f(n: u32) -> u32 { n }").unwrap());
        let (wrapper, body, pre) = (find(&fs, "f"), find(&fs, "__kfuzz_impl_f"), find(&fs, "__kfuzz_pre_f"));
        assert!(wrapper.sig.asyncness.is_some() && body.sig.asyncness.is_some());
        assert!(pre.sig.asyncness.is_none(), "a harness calls the predicate before it has a runtime");
        let text = squash(&wrapper.block);
        assert!(text.contains("let__kfuzz_ret=__kfuzz_impl_f(n).await;"), "{text}");
        // the checks run before and after the await
        let (check_pre, awaited, check_post) = (text.find("check_pre").unwrap(), text.find(".await").unwrap(), text.find("check_post").unwrap());
        assert!(check_pre < awaited && awaited < check_post, "{text}");
        assert_eq!(squash(&pre.sig.output), "->bool");
    }

    #[test]
    fn an_async_unsafe_contract_awaits_outside_the_unsafe_block() {
        let fs = items(contract_of("", "async unsafe fn f(p: *const u8) -> u8 { *p }").unwrap());
        assert!(squash(&find(&fs, "f").block).contains("unsafe{__kfuzz_impl_f(p)}.await"), "{}", squash(&find(&fs, "f").block));
    }

    #[test]
    fn an_async_harness_runs_its_target_on_the_kfuzz_runtime_after_the_precondition_filter() {
        let fs = items(harness_of("crate::m::f", "async fn check_f(a: u32, b: u8) {}").unwrap());
        assert_eq!(fs.len(), 1);
        assert!(fs[0].sig.asyncness.is_none(), "the entry point is a plain `fn(&mut Input)`");
        let body = squash(&fs[0].block);
        for want in ["leta:u32=__kfuzz_input.any();", "letb:u8=__kfuzz_input.any();", "if!crate::m::__kfuzz_pre_f(", "::kfuzz::rt::block_on(__kfuzz_seed,asyncmove{", "crate::m::f(a,b).await"] {
            assert!(body.contains(want), "missing `{want}` in {body}");
        }
        let (filter, seed, run) = (body.find("__kfuzz_pre_f").unwrap(), body.find("__kfuzz_input.bytes::<8>()").unwrap(), body.find("block_on").unwrap());
        assert!(filter < seed && seed < run, "{body}");
        // the seed comes after the arguments, so the arguments keep the offsets they have in a sync harness
        assert!(body.find("letb:u8").unwrap() < seed, "{body}");
    }

    #[test]
    fn a_sync_harness_has_no_runtime_and_no_seed() {
        let body = squash(&items(harness_of("crate::f", "fn check_f(a: u32) {}").unwrap())[0].block);
        assert!(!body.contains("block_on") && !body.contains("bytes::<8>") && !body.contains(".await"), "{body}");
    }

    // ---- #[derive(Arbitrary)] ------------------------------------------------

    fn derived(src: &str) -> syn::Result<String> {
        expand_arbitrary(syn::parse2(ts(src))?).map(|t| squash(&t))
    }

    #[test]
    fn a_struct_draws_its_fields_in_order() {
        let out = derived("struct P { a: u8, b: u16 }").unwrap();
        assert!(out.contains("::kfuzz::Arbitrary::arbitrary(__kfuzz_input)"), "{out}");
        assert!(out.contains("P{a:::kfuzz::Arbitrary::arbitrary(__kfuzz_input),b:::kfuzz::Arbitrary::arbitrary(__kfuzz_input)}"), "{out}");
        let t = derived("struct T(u8, u8);").unwrap();
        assert!(t.contains("T(::kfuzz::Arbitrary::arbitrary(__kfuzz_input),::kfuzz::Arbitrary::arbitrary(__kfuzz_input))"), "{t}");
        assert!(derived("struct U;").unwrap().contains("{U}"));
    }

    #[test]
    fn an_enum_reads_a_tag_byte_and_picks_a_variant_modulo_the_count() {
        let out = derived("enum E { A, B(u8), C { x: u8 } }").unwrap();
        assert!(out.contains("let__kfuzz_tag:u8=") && out.contains("usize::from(__kfuzz_tag)%3"), "{out}");
        assert!(out.contains("0=>E::A") && out.contains("1=>E::B(") && out.contains("_=>E::C{x:"), "{out}");
    }

    #[test]
    fn type_parameters_get_an_arbitrary_bound_and_unsupported_items_are_refused() {
        let out = derived("struct W<T> { v: T }").unwrap();
        assert!(out.contains("impl<T:::kfuzz::Arbitrary>::kfuzz::ArbitraryforW<T>"), "{out}");
        assert!(derived("enum Never {}").unwrap_err().to_string().contains("no variants"));
        assert!(derived("union U { a: u8 }").unwrap_err().to_string().contains("union"));
    }

    // ---- #[harness] argument parsing ---------------------------------------

    #[test]
    fn parses_harness_args() {
        let a: HarnessArgs = syn::parse2(ts("crate::m::f")).unwrap();
        assert_eq!(squash(&a.target), "crate::m::f");

        // `unwind = N` was a Kani option: still accepted, and ignored
        let a: HarnessArgs = syn::parse2(ts("f, unwind = 257")).unwrap();
        assert_eq!(squash(&a.target), "f");

        // trailing comma is accepted
        assert!(syn::parse2::<HarnessArgs>(ts("f, unwind = 3,")).is_ok());
    }

    #[test]
    fn rejects_bad_harness_args() {
        let msg = |s: &str| syn::parse2::<HarnessArgs>(ts(s)).err().expect("should not parse").to_string();
        assert!(msg("f, bound = 3").contains("unknown option"));
        assert!(msg("f, unwind").contains("expected `=`"));
        assert!(msg("f, unwind = x").contains("expected integer literal"));
        assert!(syn::parse2::<HarnessArgs>(ts("")).is_err()); // a target is required
    }

    // ---- #[harness] expansion ----------------------------------------------

    const H: &str = "fn check_f(a: u32, b: u8, c: bool) {}";

    #[test]
    fn harness_emits_one_public_fuzz_entry_point_with_no_build_flags() {
        let fs = items(harness_of("crate::f, unwind = 5", H).unwrap());
        assert_eq!(fs.len(), 1);
        let fuzz = &fs[0];
        assert_eq!(fuzz.sig.ident, "check_f");
        assert!(!has_attr(fuzz, "cfg"));
        assert_eq!(squash(&fuzz.sig.inputs), "__kfuzz_input:&mut::kfuzz::Input<'_>");
        assert!(matches!(fuzz.vis, syn::Visibility::Public(_)), "the generated fuzz target must be able to call it");
    }

    #[test]
    fn inputs_are_drawn_in_parameter_order() {
        // The input bytes are consumed in parameter order, which fixes the layout
        // the solver and any saved corpus rely on.
        let fs = items(harness_of("crate::f", H).unwrap());
        let body = squash(&fs[0].block);
        let pos: Vec<usize> = ["leta:u32", "letb:u8", "letc:bool"]
            .iter()
            .map(|p| body.find(&format!("{p}=__kfuzz_input.any();")).unwrap_or_else(|| panic!("`{p}` missing in {body}")))
            .collect();
        assert!(pos[0] < pos[1] && pos[1] < pos[2], "{body}");
    }

    #[test]
    fn fuzz_entry_filters_on_the_precondition_with_cloned_inputs_then_calls_the_target() {
        let fs = items(harness_of("crate::m::f", H).unwrap());
        let body = squash(&fs[0].block);
        assert!(body.contains("if!crate::m::__kfuzz_pre_f("), "{body}");
        for arg in ["a", "b", "c"] {
            assert!(body.contains(&format!("::core::clone::Clone::clone(&{arg})")), "{arg} not cloned: {body}");
        }
        let (filter, ret, call) = (body.find("__kfuzz_pre_f").unwrap(), body.find("return;").unwrap(), body.find("=crate::m::f(a,b,c)").unwrap());
        assert!(filter < ret && ret < call, "{body}");
    }

    #[test]
    fn precondition_path_replaces_only_the_last_segment() {
        for (target, pre) in [("f", "__kfuzz_pre_f("), ("a::b::f", "a::b::__kfuzz_pre_f("), ("crate::f", "crate::__kfuzz_pre_f(")] {
            let body = squash(&items(harness_of(target, H).unwrap())[0].block);
            assert!(body.contains(pre), "{target}: {body}");
        }
    }

    #[test]
    fn harness_with_no_parameters_is_fine() {
        let fs = items(harness_of("crate::f", "fn check_f() {}").unwrap());
        assert!(squash(&fs[0].block).contains("__kfuzz_pre_f()"));
    }

    #[test]
    fn harness_rejects_what_it_cannot_support() {
        assert!(err(harness_of("crate::f", "fn check_f(a: u32) { let _ = a; }")).contains("leave the body empty"));
        assert!(err(harness_of("crate::f", "fn check_f(&self) {}")).contains("methods are not supported yet"));
        assert!(err(harness_of("crate::f", "fn check_f((a, b): (u8, u8)) {}")).contains("parameters must be plain identifiers"));
    }
}
