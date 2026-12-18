#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

mod field_element;
pub(crate) use field_element::*;

mod point;

mod shake;
use shake::Shake256Fixed;
mod ed448;
pub use ed448::Point as Ed448;
mod decaf448;
pub use decaf448::Point as Decaf448;

mod elligator2;
mod montgomery;
pub mod x448;
