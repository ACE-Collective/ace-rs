//! Data health: are the sources hunts read still delivering the fields the hunts use, and did a
//! parser change alter one of those fields.
//!
//! This crate is how that works: what is expected ([`expect`]), measured ([`check`]) and judged
//! ([`rules`], [`judge`]), the finding lifecycle ([`lifecycle`]), where a problem goes
//! ([`routing`]), parser diffs and their hunt impact ([`parsers`]) and sender health
//! ([`senders`]). It holds no backend, query language or vendor: a site plugs those in through
//! [`backend::DataBackend`], [`signatures::SignatureReader`], [`parsers::ParserProvider`] and
//! [`senders::SenderBackend`].

use std::future::Future;
use std::pin::Pin;

pub mod backend;
pub mod plugins;
pub mod report;
pub mod signatures;
pub mod source;

pub mod check;
pub mod evidence;
pub mod expect;
pub mod judge;
pub mod lifecycle;
pub mod parsers;
pub mod profile;
pub mod routing;
pub mod rules;
pub mod senders;

pub use plugins::Plugins;
pub use source::Source;

/// A boxed future, so plugin traits can be used as `dyn` objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One sampled or queried row, as its backend returned it.
pub type Row = serde_json::Map<String, serde_json::Value>;
