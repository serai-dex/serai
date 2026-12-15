#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro_derive(TypeInfo, attributes(scale_info, codec))]
pub fn derive_type_info(_object: TokenStream) -> TokenStream {
  TokenStream::new()
}
