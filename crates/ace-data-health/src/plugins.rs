//! The plugins a site gives data health.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::backend::DataBackend;
use crate::parsers::ParserProvider;
use crate::senders::SenderBackend;
use crate::signatures::SignatureReader;

#[derive(Clone)]
pub struct Plugins {
    pub reader: Arc<dyn SignatureReader>,
    /// By [`DataBackend::name`].
    pub backends: BTreeMap<String, Arc<dyn DataBackend>>,
    pub parsers: Vec<Arc<dyn ParserProvider>>,
    pub senders: Option<Arc<dyn SenderBackend>>,
}

impl Plugins {
    pub fn new(reader: Arc<dyn SignatureReader>) -> Plugins {
        Plugins {
            reader,
            backends: BTreeMap::new(),
            parsers: Vec::new(),
            senders: None,
        }
    }

    pub fn backend(mut self, backend: Arc<dyn DataBackend>) -> Plugins {
        self.backends.insert(backend.name().to_owned(), backend);
        self
    }

    pub fn parser_provider(mut self, provider: Arc<dyn ParserProvider>) -> Plugins {
        self.parsers.push(provider);
        self
    }

    pub fn sender_backend(mut self, backend: Arc<dyn SenderBackend>) -> Plugins {
        self.senders = Some(backend);
        self
    }
}
