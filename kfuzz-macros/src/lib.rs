//! `#[kfuzz::contract]` and `#[kfuzz::harness]`.
//!
//! Each macro expands twice, selected by `cfg(kani)`:
//!
//! | build      | `contract`                                   | `harness`                                  |
//! |------------|----------------------------------------------|--------------------------------------------|
//! | Kani       | `#[kani::requires]` / `#[kani::ensures]`     | `#[kani::proof_for_contract]` + `any()`    |
//! | otherwise  | wrapper fn with runtime pre/post checks      | `fn(&mut kfuzz::Input)` fuzz entry point   |
//!
//! Both also emit a `__kfuzz_pre_<fn>` helper so the fuzz harness can discard
//! inputs outside the target's precondition, which is what
//! `proof_for_contract` does by assumption.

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
    if let Some(a) = &sig.asyncness {
        return Err(syn::Error::new(a.span(), "kfuzz: async fns are not supported (Kani is sequential)"));
    }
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

    // Runtime variants can't be `const`: the checks panic with formatted messages.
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

    let mut pre_sig = wrap_sig.clone();
    pre_sig.ident = format_ident!("__kfuzz_pre_{}", name);
    pre_sig.unsafety = None;
    pre_sig.output = syn::parse_quote!(-> bool);

    let call = if sig.unsafety.is_some() {
        quote!(unsafe { #impl_name(#(#args),*) })
    } else {
        quote!(#impl_name(#(#args),*))
    };

    Ok(quote! {
        // Kani build: hand the clauses to Kani's own contract machinery.
        #[cfg(kani)]
        #(#attrs)*
        #(#[kani::requires(#requires)])*
        #(#[kani::ensures(#ensures)])*
        #vis #sig #block

        // Fuzz/test build: same name and signature, with the clauses as runtime checks.
        // `ensures` closures may mention parameters only if they are Copy or references
        // (the parameters must still be usable after the call). `old(..)` is not supported yet.
        #[cfg(not(kani))]
        #(#attrs)*
        #vis #wrap_sig {
            #( ::kfuzz::rt::check_pre(#requires, #name_text, #req_text); )*
            let __kfuzz_ret = #call;
            #( ::kfuzz::rt::check_post((#ensures)(&__kfuzz_ret), #name_text, #ens_text); )*
            __kfuzz_ret
        }

        #[cfg(not(kani))]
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
// #[kfuzz::harness(path::to::target [, unwind = N])]
// fn check_target(a: A, b: B) {}
// ---------------------------------------------------------------------------

struct HarnessArgs {
    target: Path,
    unwind: Option<LitInt>,
}

impl Parse for HarnessArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let target: Path = input.parse()?;
        let mut unwind = None;
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            match key.to_string().as_str() {
                "unwind" => unwind = Some(input.parse()?),
                _ => return Err(syn::Error::new(key.span(), "unknown option; expected `unwind = N`")),
            }
        }
        Ok(Self { target, unwind })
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
    let vis = &func.vis;
    let target = &args.target;
    let unwind = args.unwind.as_ref().map(|n| quote!(#[kani::unwind(#n)]));

    // path::to::f  ->  path::to::__kfuzz_pre_f
    let mut pre_path = target.clone();
    let last = pre_path
        .segments
        .last_mut()
        .ok_or_else(|| syn::Error::new(target.span(), "empty target path"))?;
    last.ident = format_ident!("__kfuzz_pre_{}", last.ident);

    Ok(quote! {
        #[cfg(kani)]
        #[kani::proof_for_contract(#target)]
        #unwind
        #vis fn #name() {
            #( let #idents: #types = kani::any(); )*
            let _ = #target(#(#idents),*);
        }

        /// Fuzz entry point generated by `kfuzz::harness`. Inputs are decoded in
        /// parameter order, matching the order of `kani::any()` calls above.
        #[cfg(not(kani))]
        pub fn #name(__kfuzz_input: &mut ::kfuzz::Input<'_>) {
            #( let #idents: #types = __kfuzz_input.any(); )*
            if !#pre_path(#(::core::clone::Clone::clone(&#idents)),*) {
                return; // outside the precondition: Kani would assume this away too
            }
            let _ = #target(#(#idents),*);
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

    fn cfg(f: &ItemFn) -> Option<String> {
        f.attrs.iter().find(|a| a.path().is_ident("cfg")).map(|a| squash(&a.meta))
    }

    fn has_attr(f: &ItemFn, path: &str) -> bool {
        f.attrs.iter().any(|a| squash(a.path()) == path)
    }

    fn find<'a>(fs: &'a [ItemFn], name: &str, cfg_is: Option<&str>) -> &'a ItemFn {
        fs.iter()
            .find(|f| f.sig.ident == name && cfg(f).as_deref() == cfg_is)
            .unwrap_or_else(|| panic!("no `{name}` with cfg {cfg_is:?}; have {:?}", fs.iter().map(|f| (f.sig.ident.to_string(), cfg(f))).collect::<Vec<_>>()))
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
    fn contract_emits_one_item_per_build_plus_the_precondition_helper() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let shape: Vec<(String, Option<String>)> = fs.iter().map(|f| (f.sig.ident.to_string(), cfg(f))).collect();
        assert_eq!(
            shape,
            vec![
                ("f".to_string(), Some("cfg(kani)".to_string())),
                ("f".to_string(), Some("cfg(not(kani))".to_string())),
                ("__kfuzz_impl_f".to_string(), Some("cfg(not(kani))".to_string())),
                ("__kfuzz_pre_f".to_string(), None),
            ]
        );
    }

    #[test]
    fn kani_build_uses_kanis_own_contract_attributes() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let kani = find(&fs, "f", Some("cfg(kani)"));
        let requires: Vec<String> =
            kani.attrs.iter().filter(|a| squash(a.path()) == "kani::requires").map(|a| squash(&a.meta)).collect();
        assert_eq!(requires, ["kani::requires(a>0)", "kani::requires(b>0)"]);
        assert!(kani.attrs.iter().any(|a| squash(&a.meta) == "kani::ensures(|r:&u32|*r>=2)"));
        // the body is the user's, untouched
        assert_eq!(squash(&kani.block), "{a+b}");
        // the fuzz-side wrapper carries none of them
        let wrapper = find(&fs, "f", Some("cfg(not(kani))"));
        assert!(!has_attr(wrapper, "kani::requires") && !has_attr(wrapper, "kani::ensures"));
    }

    #[test]
    fn runtime_wrapper_checks_pre_then_calls_then_checks_post() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let body = squash(&find(&fs, "f", Some("cfg(not(kani))")).block);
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
        assert_eq!(squash(&find(&fs, "__kfuzz_impl_f", Some("cfg(not(kani))")).block), "{a+b}");
    }

    #[test]
    fn precondition_helper_is_a_bool_predicate_over_all_requires() {
        let fs = items(contract_of(CLAUSES, F).unwrap());
        let pre = find(&fs, "__kfuzz_pre_f", None);
        assert_eq!(squash(&pre.sig.output), "->bool");
        assert_eq!(squash(&pre.block), "{true&&(a>0)&&(b>0)}");
        // same parameters as the target, so a caller can clone-and-forward its inputs
        assert_eq!(squash(&pre.sig.inputs), "a:u32,b:u32");
        assert!(matches!(pre.vis, syn::Visibility::Public(_)));

        // no requires: the predicate is simply `true`
        let fs = items(contract_of("ensures(|r: &u32| *r < 9)", F).unwrap());
        assert_eq!(squash(&find(&fs, "__kfuzz_pre_f", None).block), "{true}");
    }

    #[test]
    fn no_ensures_means_no_postcondition_check() {
        let fs = items(contract_of("requires(a > 0)", F).unwrap());
        let body = squash(&find(&fs, "f", Some("cfg(not(kani))")).block);
        assert!(body.contains("check_pre") && !body.contains("check_post"), "{body}");
    }

    #[test]
    fn attributes_and_visibility_are_preserved() {
        let fs = items(contract_of("requires(a > 0)", "/// docs\n#[inline]\npub(crate) fn f(a: u32) -> u32 { a }").unwrap());
        for f in [find(&fs, "f", Some("cfg(kani)")), find(&fs, "f", Some("cfg(not(kani))"))] {
            assert!(has_attr(f, "inline") && has_attr(f, "doc"), "{}", squash(&f.attrs[0]));
            assert_eq!(squash(&f.vis), "pub(crate)");
        }
        assert_eq!(squash(&find(&fs, "__kfuzz_pre_f", None).vis), "pub(crate)");
    }

    #[test]
    fn const_fn_keeps_const_for_kani_only() {
        let fs = items(contract_of("requires(a > 0)", "const fn f(a: u32) -> u32 { a }").unwrap());
        assert!(find(&fs, "f", Some("cfg(kani)")).sig.constness.is_some());
        // the runtime checks panic with formatted messages, which const fns can't
        assert!(find(&fs, "f", Some("cfg(not(kani))")).sig.constness.is_none());
        assert!(find(&fs, "__kfuzz_impl_f", Some("cfg(not(kani))")).sig.constness.is_none());
        assert!(find(&fs, "__kfuzz_pre_f", None).sig.constness.is_none());
    }

    #[test]
    fn unsafe_fn_is_called_in_an_unsafe_block_and_the_predicate_is_safe() {
        let fs = items(contract_of("requires(!p.is_null())", "unsafe fn f(p: *const u8) -> u8 { *p }").unwrap());
        assert!(find(&fs, "f", Some("cfg(not(kani))")).sig.unsafety.is_some());
        assert!(squash(&find(&fs, "f", Some("cfg(not(kani))")).block).contains("unsafe{__kfuzz_impl_f(p)}"));
        assert!(find(&fs, "__kfuzz_pre_f", None).sig.unsafety.is_none());
    }

    #[test]
    fn mut_parameters_stay_on_the_body_and_are_dropped_from_the_forwarding_wrapper() {
        let fs = items(contract_of("requires(n > 0)", "fn f(mut n: u32) -> u32 { n += 1; n }").unwrap());
        let wrapper = find(&fs, "f", Some("cfg(not(kani))"));
        assert!(squash(&wrapper.block).contains("__kfuzz_impl_f(n)"), "{}", squash(&wrapper.block));
        // A `mut` the wrapper never uses would raise `unused_mut` in the user's crate.
        assert_eq!(squash(&wrapper.sig.inputs), "n:u32");
        assert_eq!(squash(&find(&fs, "__kfuzz_pre_f", None).sig.inputs), "n:u32");
        // The function that holds the original body still needs it to compile.
        assert_eq!(squash(&find(&fs, "__kfuzz_impl_f", Some("cfg(not(kani))")).sig.inputs), "mutn:u32");
        // and Kani's version is the user's function as written
        assert_eq!(squash(&find(&fs, "f", Some("cfg(kani)")).sig.inputs), "mutn:u32");
    }

    #[test]
    fn contract_rejects_what_it_cannot_support() {
        assert!(err(contract_of("", "async fn f(a: u32) {}")).contains("async fns are not supported"));
        assert!(err(contract_of("", "fn f(&self) {}")).contains("methods are not supported yet"));
        assert!(err(contract_of("", "fn f((a, b): (u32, u32)) {}")).contains("parameters must be plain identifiers"));
        assert!(err(contract_of("", "fn f(_: u32) {}")).contains("parameters must be plain identifiers"));
    }

    // ---- #[harness] argument parsing ---------------------------------------

    #[test]
    fn parses_harness_args() {
        let a: HarnessArgs = syn::parse2(ts("crate::m::f")).unwrap();
        assert_eq!(squash(&a.target), "crate::m::f");
        assert!(a.unwind.is_none());

        let a: HarnessArgs = syn::parse2(ts("f, unwind = 257")).unwrap();
        assert_eq!(a.unwind.unwrap().base10_parse::<u32>().unwrap(), 257);

        // trailing comma is accepted
        assert!(syn::parse2::<HarnessArgs>(ts("f, unwind = 3,")).is_ok());
    }

    #[test]
    fn rejects_bad_harness_args() {
        let msg = |s: &str| syn::parse2::<HarnessArgs>(ts(s)).err().expect("should not parse").to_string();
        assert!(msg("f, bound = 3").contains("unknown option; expected `unwind = N`"));
        assert!(msg("f, unwind").contains("expected `=`"));
        assert!(msg("f, unwind = x").contains("expected integer literal"));
        assert!(syn::parse2::<HarnessArgs>(ts("")).is_err()); // a target is required
    }

    // ---- #[harness] expansion ----------------------------------------------

    const H: &str = "fn check_f(a: u32, b: u8, c: bool) {}";

    #[test]
    fn harness_emits_a_kani_proof_and_a_fuzz_entry_point() {
        let fs = items(harness_of("crate::f, unwind = 5", H).unwrap());
        let shape: Vec<(String, Option<String>)> = fs.iter().map(|f| (f.sig.ident.to_string(), cfg(f))).collect();
        assert_eq!(
            shape,
            vec![
                ("check_f".to_string(), Some("cfg(kani)".to_string())),
                ("check_f".to_string(), Some("cfg(not(kani))".to_string())),
            ]
        );

        let kani = find(&fs, "check_f", Some("cfg(kani)"));
        assert!(kani.attrs.iter().any(|a| squash(&a.meta) == "kani::proof_for_contract(crate::f)"));
        assert!(kani.attrs.iter().any(|a| squash(&a.meta) == "kani::unwind(5)"));
        assert!(kani.sig.inputs.is_empty(), "a Kani harness takes no arguments");

        let fuzz = find(&fs, "check_f", Some("cfg(not(kani))"));
        assert_eq!(squash(&fuzz.sig.inputs), "__kfuzz_input:&mut::kfuzz::Input<'_>");
        assert!(matches!(fuzz.vis, syn::Visibility::Public(_)), "the generated fuzz target must be able to call it");
    }

    #[test]
    fn no_unwind_means_no_unwind_attribute() {
        let fs = items(harness_of("crate::f", H).unwrap());
        assert!(!find(&fs, "check_f", Some("cfg(kani)")).attrs.iter().any(|a| squash(a.path()).contains("unwind")));
    }

    #[test]
    fn inputs_are_drawn_in_parameter_order_in_both_builds() {
        // The fuzz side decodes bytes in this order, and Kani's playback lists
        // values in call order, so the two must agree for seeds to transfer.
        let fs = items(harness_of("crate::f", H).unwrap());
        for (cfg_is, draw) in [("cfg(kani)", "=kani::any();"), ("cfg(not(kani))", "=__kfuzz_input.any();")] {
            let body = squash(&find(&fs, "check_f", Some(cfg_is)).block);
            let pos: Vec<usize> = ["leta:u32", "letb:u8", "letc:bool"]
                .iter()
                .map(|p| body.find(&format!("{p}{draw}")).unwrap_or_else(|| panic!("`{p}{draw}` missing in {body}")))
                .collect();
            assert!(pos[0] < pos[1] && pos[1] < pos[2], "{cfg_is}: {body}");
        }
    }

    #[test]
    fn fuzz_entry_filters_on_the_precondition_with_cloned_inputs_then_calls_the_target() {
        let fs = items(harness_of("crate::m::f", H).unwrap());
        let body = squash(&find(&fs, "check_f", Some("cfg(not(kani))")).block);
        assert!(body.contains("if!crate::m::__kfuzz_pre_f("), "{body}");
        for arg in ["a", "b", "c"] {
            assert!(body.contains(&format!("::core::clone::Clone::clone(&{arg})")), "{arg} not cloned: {body}");
        }
        let (filter, ret, call) = (body.find("__kfuzz_pre_f").unwrap(), body.find("return;").unwrap(), body.find("=crate::m::f(a,b,c)").unwrap());
        assert!(filter < ret && ret < call, "{body}");
        // Kani side calls the target directly, with no filtering: the contract's own
        // `requires` is what Kani assumes.
        let kani_body = squash(&find(&fs, "check_f", Some("cfg(kani)")).block);
        assert!(kani_body.contains("=crate::m::f(a,b,c)") && !kani_body.contains("__kfuzz_pre_"), "{kani_body}");
    }

    #[test]
    fn precondition_path_replaces_only_the_last_segment() {
        for (target, pre) in [("f", "__kfuzz_pre_f("), ("a::b::f", "a::b::__kfuzz_pre_f("), ("crate::f", "crate::__kfuzz_pre_f(")] {
            let body = squash(&find(&items(harness_of(target, H).unwrap()), "check_f", Some("cfg(not(kani))")).block);
            assert!(body.contains(pre), "{target}: {body}");
        }
    }

    #[test]
    fn harness_with_no_parameters_is_fine() {
        let fs = items(harness_of("crate::f", "fn check_f() {}").unwrap());
        assert!(squash(&find(&fs, "check_f", Some("cfg(not(kani))")).block).contains("__kfuzz_pre_f()"));
    }

    #[test]
    fn harness_rejects_what_it_cannot_support() {
        assert!(err(harness_of("crate::f", "fn check_f(a: u32) { let _ = a; }")).contains("leave the body empty"));
        assert!(err(harness_of("crate::f", "fn check_f(&self) {}")).contains("methods are not supported yet"));
        assert!(err(harness_of("crate::f", "fn check_f((a, b): (u8, u8)) {}")).contains("parameters must be plain identifiers"));
    }
}
