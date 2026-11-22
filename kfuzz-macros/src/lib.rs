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
