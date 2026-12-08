//! The test pool's modules (feature `test-pools`): ported modules, and test modules that count,
//! panic or try connections, for tests that run modules through a pool.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ace_results::{AnalysisType, ObservableKind, ResultEnvelope};
use ace_sdk::{Component, Lookup, Module, ModuleError, Outcome, Secrets, TaskContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::modules::{Modules, Registry, SetupError};

/// The module types `test-pool` links: ported modules and the test modules below. Its supervisor
/// builds its modules from this, and each of its task processes the one module its task names
/// (`crate::task_process`), as a pool binary's do from its own registry.
pub fn registry() -> Registry {
    Registry::new()
        .parser::<ace_mod_yara::YaraScanner>()
        .parser::<ace_mod_pdf::PdfAnalyzer>()
        .parser::<ace_mod_oletools::Olevba>()
        .parser::<ace_mod_oletools::RtfOle>()
        .parser::<ace_mod_xlm::XlmDeobfuscator>()
        .parser::<ace_mod_xlm::PCode>()
        .parser::<ace_mod_msoffice::MsofficeEncryption>()
        .parser::<ace_mod_archive::ArchiveAnalyzer>()
        .parser::<ace_mod_emailtree::LureUrlAnalyzer>()
        .parser::<ace_mod_emailtree::MailboxEmailAnalyzer>()
        .parser::<ace_mod_brocess::EmailConversationAttachmentAnalyzer>()
        .parser::<ace_mod_brocess::EmailConversationLinkAnalyzer>()
        .parser::<ace_mod_encrypted::ZipEncryptionAnalyzer>()
        .parser::<ace_mod_encrypted::RarEncryptionAnalyzer>()
        .parser::<ace_mod_encrypted::PdfEncryptionAnalyzer>()
        .parser::<ace_mod_email::EmailAnalyzer>()
        .parser::<ace_mod_files::FileType>()
        .parser::<ace_mod_files::X509Analyzer>()
        .parser::<ace_mod_files::DHashImageAnalyzer>()
        .parser::<ace_mod_files::LnkParseAnalyzer>()
        .parser::<ace_mod_urls::UrlExtraction>()
        .parser::<ace_mod_urls::IocExtraction>()
        .parser::<ace_mod_values::CommandLineAnalyzer>()
        .parser::<ace_mod_values::FilePathAnalyzer>()
        .parser::<ace_mod_values::ParseUrlAnalyzer>()
        .parser::<ace_mod_values::IdnaAnalyzer>()
        .parser::<ace_mod_values::ProtectedUrlAnalyzer>()
        .parser::<ace_mod_values::NetworkIdentifier>()
        .parser::<ace_mod_html::HtmlDataUrlAnalyzer>()
        .parser::<ace_mod_html::MhtmlAnalyzer>()
        .parser::<ace_mod_html::HtmlJavaScriptExtractor>()
        .parser::<ace_mod_html::HarExtractor>()
        .parser::<ace_mod_office::OneNoteAnalyzer>()
        .parser::<ace_mod_office::OfficeParserAnalyzer>()
        .parser::<ace_mod_office::OfficeXmlRelAnalyzer>()
        .parser::<ace_mod_office::XmlBinaryAnalyzer>()
        .parser::<ace_mod_office::XmlPlainTextAnalyzer>()
        .parser::<ace_mod_office::ExtractedOleAnalyzer>()
        .parser::<ace_mod_office::HiddenMimeAnalyzer>()
        .parser::<ace_mod_office::ActiveMimeAnalyzer>()
        .parser::<ace_mod_scripts::MicrosoftScriptEncodingAnalyzer>()
        .parser::<ace_mod_scripts::ExtractedRtfAnalyzer>()
        .parser::<ace_mod_scripts::VbScriptAnalyzer>()
        .parser::<ace_mod_scripts::NoWhiteSpaceAnalyzer>()
        .lookup::<Counted>()
        .lookup::<Panicky>()
        .lookup::<Connect>()
        .lookup::<Fetches>()
        .lookup::<LookupWrites>()
        .lookup::<ReadsFile>()
        .lookup::<FileRecord>()
        .lookup::<UsesTaskDir>()
        .parser::<Capabilities>()
        .parser::<PanickingParser>()
        .parser::<Logs>()
        .parser::<Kind>()
        .parser::<Spin>()
        .parser::<Stuck>()
        .parser::<WritesFiles>()
        .parser::<LambdaProbe>()
        .lookup::<Hung>()
        .parser::<RunsTool>()
        .parser::<ace_mod_sandbox::QrCodeAnalyzer>()
        .parser::<ace_mod_sandbox::OcrAnalyzer>()
        .parser::<ace_mod_sandbox::PdfTextAnalyzer>()
        .parser::<ace_mod_pdf::PdfLinkTextAnalyzer>()
        .parser::<ace_mod_sandbox::ExifAnalyzer>()
        .parser::<ace_mod_sandbox::JavaClassDecompiler>()
        .parser::<ace_mod_sandbox::UpxAnalyzer>()
        .parser::<ace_mod_sandbox::AutoItAnalyzer>()
        .parser::<ace_mod_sandbox::De4dotAnalyzer>()
        .parser::<ace_mod_sandbox::IlspyAnalyzer>()
        .parser::<ace_mod_sandbox::DmgAnalyzer>()
        .parser::<ace_mod_sandbox::Cve202130657Analyzer>()
        .parser::<ace_mod_pcap::PcapAnalyzer>()
        .parser::<ace_mod_pcap::PcapFiles>()
        .parser::<ace_mod_pcap::PcapTls>()
        .parser::<ace_mod_pcap::PcapDns>()
        .parser::<ace_mod_pcap::PcapHttp>()
}

/// The components `test-pool` runs, each with its block from `settings`, an object keyed by
/// module name. The YARA module is there only when `settings` has a block for it, since it
/// needs a signature directory, and so are `test_fetches` and `test_reads_file`, which give a
/// contained pool the bucket's port. A key that names no test module is refused.
pub fn components(settings: &Value) -> Result<Vec<Component>, SetupError> {
    let registry = registry();
    if let Some(unknown) = settings
        .as_object()
        .and_then(|blocks| blocks.keys().find(|key| registry.manifest(key).is_none()))
    {
        return Err(SetupError::Unknown(unknown.clone()));
    }
    Ok(registry
        .manifests()
        .into_iter()
        .filter(|manifest| {
            // the YARA module needs a signature directory, and test_fetches and test_reads_file
            // give their pool the bucket's port (PLAN.md decisions 28 and 45), so each is there
            // only when asked for
            ![
                ace_mod_yara::YaraScanner::NAME,
                Fetches::NAME,
                ReadsFile::NAME,
            ]
            .contains(&manifest.name)
                || settings.get(manifest.name).is_some()
        })
        .map(|manifest| Component {
            settings: settings.get(manifest.name).cloned(),
            ..Component::of(manifest)
        })
        .collect())
}

/// The modules `test-pool` runs: `components`, built.
pub fn modules(settings: &Value) -> Result<Modules, SetupError> {
    registry().build(&components(settings)?, &Secrets::new())
}

/// A tool named `name` that runs `program`, with no data of its own, for `test-pool --tool`.
pub fn test_tool(name: String, program: String) -> ace_sdk::tools::ToolSpec {
    ace_sdk::tools::ToolSpec {
        name: Box::leak(name.into_boxed_str()),
        program: Box::leak(program.into_boxed_str()),
        interpreter: None,
        args: &[],
        reads: &[],
        env: &[],
        request_env: &[],
        memory_bytes: 1024 * 1024 * 1024,
        file_size_bytes: ace_sdk::tools::FILE_SIZE_LIMIT,
        version_args: &[],
    }
}

/// The manifests of the test modules, for a core's catalog.
pub fn test_manifests() -> Vec<ace_sdk::Manifest> {
    vec![
        ace_sdk::Manifest::lookup::<Counted>(),
        ace_sdk::Manifest::lookup::<Panicky>(),
        ace_sdk::Manifest::lookup::<Connect>(),
        ace_sdk::Manifest::lookup::<Fetches>(),
        ace_sdk::Manifest::lookup::<LookupWrites>(),
        ace_sdk::Manifest::lookup::<ReadsFile>(),
        ace_sdk::Manifest::lookup::<FileRecord>(),
        ace_sdk::Manifest::lookup::<UsesTaskDir>(),
        ace_sdk::Manifest::parser::<Capabilities>(),
        ace_sdk::Manifest::parser::<LambdaProbe>(),
        ace_sdk::Manifest::parser::<PanickingParser>(),
        ace_sdk::Manifest::parser::<Logs>(),
        ace_sdk::Manifest::parser::<Kind>(),
        ace_sdk::Manifest::parser::<Spin>(),
        ace_sdk::Manifest::parser::<Stuck>(),
        ace_sdk::Manifest::parser::<WritesFiles>(),
        ace_sdk::Manifest::lookup::<Hung>(),
        ace_sdk::Manifest::parser::<RunsTool>(),
    ]
}

/// A test module's result: one line of text.
macro_rules! note_type {
    ($ty:ident, $name:literal, $module:literal) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $ty {
            pub note: String,
        }

        impl AnalysisType for $ty {
            const NAME: &'static str = $name;
            const VERSION: u32 = 1;
            const MODULE: &'static str = $module;
        }
    };
}

note_type!(CountedNote, "test_counted_note", "test_counted");
note_type!(PanickyNote, "test_panicky_note", "test_panicky");
note_type!(SpinNote, "test_spin_note", "test_spin");
note_type!(StuckNote, "test_stuck_note", "test_stuck");
note_type!(
    WritesFilesNote,
    "test_writes_files_note",
    "test_writes_files"
);
note_type!(HungNote, "test_hung_note", "test_hung");
note_type!(RunsToolNote, "test_runs_tool_note", "test_runs_tool");
note_type!(ConnectNote, "test_connect_note", "test_connect");
note_type!(FetchesNote, "test_fetches_note", "test_fetches");
note_type!(
    LookupWritesNote,
    "test_lookup_writes_note",
    "test_lookup_writes"
);
note_type!(ReadsFileNote, "test_reads_file_note", "test_reads_file");
note_type!(FileRecordNote, "test_file_record_note", "test_file_record");
note_type!(TaskDirNote, "test_task_dir_note", "test_task_dir");
note_type!(
    CapabilitiesNote,
    "test_capabilities_note",
    "test_capabilities"
);
note_type!(
    LambdaProbeNote,
    "test_lambda_probe_note",
    "test_lambda_probe"
);
note_type!(
    PanickingNote,
    "test_panicking_parser_note",
    "test_panicking_parser"
);

note_type!(LogsNote, "test_logs_note", "test_logs");
note_type!(KindNote, "test_kind_note", "test_kind");

/// How many `test_counted` tasks run right now, and the most that ever ran at once.
pub static RUNNING: AtomicUsize = AtomicUsize::new(0);
pub static MOST_AT_ONCE: AtomicUsize = AtomicUsize::new(0);

/// A lookup that counts how many of its tasks run at once, each for a fifth of a second.
pub struct Counted;

impl Module for Counted {
    const NAME: &'static str = "test_counted";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = CountedNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Counted)
    }
}

impl Lookup for Counted {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<CountedNote>, ModuleError> {
        let now = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
        MOST_AT_ONCE.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        Ok(Outcome::Done(ResultEnvelope::new(CountedNote {
            note: format!("{now} at once"),
        })))
    }
}

/// A lookup that panics on an fqdn starting with `panic`, and answers otherwise.
pub struct Panicky;

impl Module for Panicky {
    const NAME: &'static str = "test_panicky";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = PanickyNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Panicky)
    }
}

impl Lookup for Panicky {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<PanickyNote>, ModuleError> {
        let value = &ctx.observable().value;
        if value.starts_with("panic") {
            panic!("test_panicky was given {value}");
        }
        tokio::task::yield_now().await;
        Ok(Outcome::Done(ResultEnvelope::new(PanickyNote {
            note: "fine".to_owned(),
        })))
    }
}

/// The TCP port `test_connect`'s manifest allows.
pub const ALLOWED_PORT: u16 = 29011;
/// A port it doesn't.
pub const OTHER_PORT: u16 = 29012;

/// A lookup that connects to 127.0.0.1 on the port its manifest allows and on one it doesn't,
/// and says how each went.
pub struct Connect;

impl Module for Connect {
    const NAME: &'static str = "test_connect";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = ConnectNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Connect)
    }
}

impl Lookup for Connect {
    const TCP_PORTS: &'static [u16] = &[ALLOWED_PORT];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<ConnectNote>, ModuleError> {
        let mut notes = Vec::new();
        for port in [ALLOWED_PORT, OTHER_PORT] {
            let how = match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(_) => "connected".to_owned(),
                Err(e) => e.to_string(),
            };
            notes.push(format!("{port}: {how}"));
        }
        // and the bucket's, when the pool was told where it is (`pool::BUCKET_ENDPOINT_VAR`)
        if let Ok(endpoint) = std::env::var(crate::pool::BUCKET_ENDPOINT_VAR)
            && let Some(port) = crate::pool::url_port(&endpoint)
        {
            let host = endpoint
                .split_once("://")
                .and_then(|(_, rest)| rest.split(['/', ':']).next())
                .unwrap_or("127.0.0.1");
            let how = match tokio::net::TcpStream::connect((host, port)).await {
                Ok(_) => "connected".to_owned(),
                Err(e) => e.to_string(),
            };
            notes.push(format!("bucket: {how}"));
        }
        Ok(Outcome::Done(ResultEnvelope::new(ConnectNote {
            note: notes.join("; "),
        })))
    }
}

/// A lookup that adds a file it fetched (`Module::ADDS_FETCHED_FILES`): it writes the observable's
/// value as a file, which its pool uploads to the bucket (PLAN.md decision 28).
pub struct Fetches;

impl Module for Fetches {
    const NAME: &'static str = "test_fetches";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const ADDS_FETCHED_FILES: bool = true;
    type Output = FetchesNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Fetches)
    }
}

impl Lookup for Fetches {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<FetchesNote>, ModuleError> {
        let value = &ctx.observable().value;
        let file = ctx.write_file(&format!("{value}.fetched"), value.as_bytes(), None)?;
        Ok(Outcome::Done(
            ResultEnvelope::new(FetchesNote {
                note: "fetched".to_owned(),
            })
            .with_file(file),
        ))
    }
}

/// What a lookup on a file saw of it: the sha256 and size of the bytes it was given, or that it
/// was given none, and the file's path either way.
fn what_it_read<S>(ctx: &TaskContext<S>) -> Result<String, ModuleError> {
    let observable = ctx.observable();
    let path = observable
        .path
        .as_ref()
        .map_or("no path", |path| path.as_str());
    Ok(match &observable.file {
        Some(file) => {
            let bytes = std::fs::read(&file.local_path)
                .map_err(|e| ModuleError::other(format!("{}: {e}", file.local_path.display())))?;
            let read = ace_results::Sha256(
                sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(&bytes))
                    .into(),
            );
            format!(
                "bytes {} {} (the record says {}); {path}",
                read.to_hex(),
                bytes.len(),
                file.sha256.to_hex()
            )
        }
        None => format!("no bytes; {path}"),
    })
}

/// A lookup that reads its input file's bytes (`Module::READS_INPUT_FILE`, PLAN.md decision 45),
/// as an upload to a vendor's sandbox does, and says what it read.
pub struct ReadsFile;

impl Module for ReadsFile {
    const NAME: &'static str = "test_reads_file";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const READS_INPUT_FILE: bool = true;
    type Output = ReadsFileNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(ReadsFile)
    }
}

impl Lookup for ReadsFile {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<ReadsFileNote>, ModuleError> {
        Ok(Outcome::Done(ResultEnvelope::new(ReadsFileNote {
            note: what_it_read(ctx)?,
        })))
    }
}

/// A lookup on a file that doesn't declare it reads the bytes, which it isn't given.
pub struct FileRecord;

impl Module for FileRecord {
    const NAME: &'static str = "test_file_record";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    type Output = FileRecordNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(FileRecord)
    }
}

impl Lookup for FileRecord {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<FileRecordNote>, ModuleError> {
        Ok(Outcome::Done(ResultEnvelope::new(FileRecordNote {
            note: what_it_read(ctx)?,
        })))
    }
}

/// A lookup that writes a temporary file in its task's directory (`TaskContext::task_dir`, PLAN.md
/// decision 61), as a download streamed to disk does, reads it back, and says where the directory
/// was and what it held.
pub struct UsesTaskDir;

impl Module for UsesTaskDir {
    const NAME: &'static str = "test_task_dir";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = TaskDirNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(UsesTaskDir)
    }
}

impl Lookup for UsesTaskDir {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<TaskDirNote>, ModuleError> {
        let dir = ctx
            .task_dir()
            .ok_or_else(|| ModuleError::other("no task directory"))?;
        let io = |e: std::io::Error| ModuleError::other(format!("{}: {e}", dir.display()));
        let before = std::fs::read_dir(dir).map_err(io)?.count();
        let path = dir.join("download.part");
        let value = &ctx.observable().value;
        tokio::fs::write(&path, value.as_bytes())
            .await
            .map_err(io)?;
        let back = tokio::fs::read(&path).await.map_err(io)?;
        Ok(Outcome::Done(ResultEnvelope::new(TaskDirNote {
            note: format!(
                "{} held {before}; wrote and read back {} bytes",
                dir.display(),
                back.len()
            ),
        })))
    }
}

/// A lookup that writes a file without declaring it fetched files, which the core refuses
/// (PLAN.md decision 28).
pub struct LookupWrites;

impl Module for LookupWrites {
    const NAME: &'static str = "test_lookup_writes";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = LookupWritesNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(LookupWrites)
    }
}

impl Lookup for LookupWrites {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(
        &self,
        ctx: &TaskContext<()>,
    ) -> Result<Outcome<LookupWritesNote>, ModuleError> {
        let value = &ctx.observable().value;
        let file = ctx.write_file(&format!("{value}.written"), value.as_bytes(), None)?;
        Ok(Outcome::Done(
            ResultEnvelope::new(LookupWritesNote {
                note: "wrote".to_owned(),
            })
            .with_file(file),
        ))
    }
}

/// A parser that reports the user and capabilities its process had when it was set up, which
/// in a task process is just before containment.
pub struct Capabilities {
    status: String,
}

impl Module for Capabilities {
    const NAME: &'static str = "test_capabilities";
    const INPUTS: &'static [ObservableKind] = ObservableKind::BUILTIN;
    type Output = CapabilitiesNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let wanted = [
            "Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:", "CapEff:", "CapAmb:",
        ];
        let status = status
            .lines()
            .filter(|line| wanted.iter().any(|w| line.starts_with(w)))
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join("; ");
        Ok(Capabilities { status })
    }
}

impl ace_sdk::Parser for Capabilities {
    fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<CapabilitiesNote>, ModuleError> {
        Ok(Outcome::Done(ResultEnvelope::new(CapabilitiesNote {
            note: self.status.clone(),
        })))
    }
}

/// A parser that always panics.
pub struct PanickingParser;

impl Module for PanickingParser {
    const NAME: &'static str = "test_panicking_parser";
    const INPUTS: &'static [ObservableKind] = ObservableKind::BUILTIN;
    type Output = PanickingNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(PanickingParser)
    }
}

impl ace_sdk::Parser for PanickingParser {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<PanickingNote>, ModuleError> {
        panic!("test_panicking_parser was given {}", ctx.observable().value);
    }
}

/// A parser that logs a WARN with fields, a DEBUG line and an ERROR, and prints a line of its own on
/// stderr, then finishes, or, on an fqdn that starts with `exits.`, has its process exit 3.
pub struct Logs;

impl Module for Logs {
    const NAME: &'static str = "test_logs";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = LogsNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Logs)
    }
}

impl ace_sdk::Parser for Logs {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LogsNote>, ModuleError> {
        let value = &ctx.observable().value;
        tracing::warn!(
            path = "/rulesets/aa",
            count = 3,
            "test_logs: a warning about {value}"
        );
        tracing::debug!("test_logs: a routine line about {value}");
        let error = std::io::Error::other("no space left");
        tracing::error!(
            error = &error as &dyn std::error::Error,
            "test_logs: an error"
        );
        eprintln!("test_logs: a line of its own about {value}");
        if value.starts_with("exits.") {
            std::process::exit(3);
        }
        Ok(Outcome::Done(ResultEnvelope::new(LogsNote {
            note: format!("logged about {value}"),
        })))
    }
}

/// A parser that notes its observable's type and the types that type extends, as its process sees
/// them.
pub struct Kind;

impl Module for Kind {
    const NAME: &'static str = "test_kind";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = KindNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Kind)
    }
}

impl ace_sdk::Parser for Kind {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<KindNote>, ModuleError> {
        let kind = ctx.observable().kind;
        let note = std::iter::once(kind)
            .chain(kind.ancestors())
            .map(ObservableKind::as_str)
            .collect::<Vec<_>>()
            .join(" < ");
        Ok(Outcome::Done(ResultEnvelope::new(KindNote { note })))
    }
}

/// A parser that never returns, once it has read the first byte of its file: a hung task. Its
/// deadline is 2 seconds, well inside its CPU-time limit, so the deadline is what stops it.
pub struct Spin;

impl Module for Spin {
    const NAME: &'static str = "test_spin";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const RESOURCES: ace_sdk::Resources = ace_sdk::Resources {
        timeout: Duration::from_secs(2),
        memory_mb: 1024,
        cpu_seconds: 120,
    };
    type Output = SpinNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Spin)
    }
}

impl ace_sdk::Parser for Spin {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<SpinNote>, ModuleError> {
        let file = ctx.input_file()?;
        let first = std::fs::read(&file.local_path)?.first().copied();
        eprintln!(
            "test_spin: spinning on {} (first byte {first:?})",
            file.sha256
        );
        loop {
            std::hint::black_box(first);
            std::hint::spin_loop();
        }
    }
}

/// A parser that never returns, with a deadline too far off to matter, so only a kill from its
/// supervisor stops it. `test_spin`'s 2-second deadline would race a test's cancel or shutdown.
/// The CPU-time limit ends it if a failed test leaves it behind.
pub struct Stuck;

impl Module for Stuck {
    const NAME: &'static str = "test_stuck";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const RESOURCES: ace_sdk::Resources = ace_sdk::Resources {
        timeout: Duration::from_secs(300),
        memory_mb: 1024,
        cpu_seconds: 60,
    };
    type Output = StuckNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Stuck)
    }
}

impl ace_sdk::Parser for Stuck {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<StuckNote>, ModuleError> {
        eprintln!("test_stuck: stuck on {}", ctx.observable().value);
        loop {
            std::hint::spin_loop();
        }
    }
}

/// A parser that adds as many different files as the fqdn's first label says, so a test can make
/// a result whose uploads take a while.
pub struct WritesFiles;

impl Module for WritesFiles {
    const NAME: &'static str = "test_writes_files";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = WritesFilesNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(WritesFiles)
    }
}

impl ace_sdk::Parser for WritesFiles {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<WritesFilesNote>, ModuleError> {
        let value = &ctx.observable().value;
        let count: usize = value
            .split('.')
            .next()
            .and_then(|label| label.parse().ok())
            .ok_or_else(|| ModuleError::other(format!("{value} doesn't start with a count")))?;
        let mut result = ResultEnvelope::new(WritesFilesNote {
            note: format!("{count} files"),
        });
        for index in 0..count {
            let file = ctx
                .write_file(&format!("file-{index}"), index.to_string().as_bytes(), None)
                .map_err(|e| ModuleError::other(e.to_string()))?;
            result = result.with_file(file);
        }
        Ok(Outcome::Done(result))
    }
}

/// `test_hung`'s settings: where its upstream is, and whether it waits on it in a blocking
/// call, which no cancellation can interrupt, rather than an await.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct HungSettings {
    pub address: String,
    pub blocking: bool,
}

/// A lookup whose upstream accepts the connection and never answers.
pub struct Hung {
    address: String,
    blocking: bool,
}

impl Module for Hung {
    const NAME: &'static str = "test_hung";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = HungNote;
    type Settings = HungSettings;

    fn init(settings: &HungSettings) -> Result<Self, ModuleError> {
        Ok(Hung {
            address: settings.address.clone(),
            blocking: settings.blocking,
        })
    }
}

impl Lookup for Hung {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(
        &self,
        _: &TaskContext<HungSettings>,
    ) -> Result<Outcome<HungNote>, ModuleError> {
        let mut buffer = [0u8; 1];
        let read = if self.blocking {
            // holds a runtime thread until the upstream hangs up
            use std::io::Read;
            let mut stream = std::net::TcpStream::connect(&self.address)?;
            stream.read(&mut buffer)?
        } else {
            use tokio::io::AsyncReadExt;
            let mut stream = tokio::net::TcpStream::connect(&self.address).await?;
            stream.read(&mut buffer).await?
        };
        Ok(Outcome::Done(ResultEnvelope::new(HungNote {
            note: format!("the upstream answered after all ({read} bytes)"),
        })))
    }
}

/// The test pool's GUI commands (PLAN.md 5.12), run in a contained command process by
/// `commands::process_main`:
///
/// - `echo WORDS...`: prints the words.
/// - `exit N`: exits N.
/// - `sleep forever|SECONDS`: prints `pid N`, then sleeps.
/// - `fork`: starts a process, which seccomp answers with SIGSYS.
/// - `open PATH`: opens PATH and prints what happened.
/// - `flood BYTES`: prints that many bytes.
/// - `nul`: prints a NUL between two letters.
/// - `both`: writes to stdout, stderr and stdout again.
pub fn run_test_command(argv: &[String]) -> u8 {
    test_command(argv).unwrap_or(1)
}

fn test_command(argv: &[String]) -> std::io::Result<u8> {
    use std::io::Write;
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut out = std::io::stdout().lock();
    Ok(match words.as_slice() {
        ["echo", rest @ ..] => {
            writeln!(out, "{}", rest.join(" "))?;
            0
        }
        ["exit", code] => code.parse().unwrap_or(1),
        ["sleep", how] => {
            writeln!(out, "pid {}", std::process::id())?;
            out.flush()?;
            let seconds = how.parse::<u64>().unwrap_or(u64::MAX);
            let until = std::time::Instant::now() + Duration::from_secs(seconds.min(1 << 32));
            while std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200));
            }
            0
        }
        ["fork"] => {
            writeln!(out, "starting a process")?;
            out.flush()?;
            match std::process::Command::new("/bin/true").status() {
                Ok(status) => {
                    writeln!(out, "it ran: {status}")?;
                    0
                }
                Err(e) => {
                    writeln!(out, "it didn't: {e}")?;
                    1
                }
            }
        }
        ["open", path] => match std::fs::read(path) {
            Ok(bytes) => {
                writeln!(out, "read {} bytes", bytes.len())?;
                0
            }
            Err(e) => {
                writeln!(out, "can't open {path}: {e}")?;
                1
            }
        },
        ["flood", bytes] => {
            let mut left: usize = bytes.parse().unwrap_or(0);
            let chunk = vec![b'x'; 64 * 1024];
            while left > 0 {
                let n = left.min(chunk.len());
                out.write_all(&chunk[..n])?;
                left -= n;
            }
            0
        }
        ["nul"] => {
            out.write_all(b"a\0b\n")?;
            0
        }
        ["both"] => {
            writeln!(out, "out 1")?;
            out.flush()?;
            eprintln!("err 1");
            writeln!(out, "out 2")?;
            0
        }
        _ => {
            eprintln!("no test command {words:?}");
            2
        }
    })
}

/// A parser that runs the tool `test-tool` (`test-pool --tool test-tool=PATH`) with the arguments its
/// input file holds, one a line, `{input}` standing for the input's path, keeping a file named `out`,
/// and says how the run ended: `stopped: REASON`, `exited CODE`, `signal N`, or `error: WHY` for a
/// run that didn't happen, with the start of its stdout and what it kept. The run has five seconds,
/// or as many as a first line `timeout=SECONDS` gives it.
pub struct RunsTool;

impl Module for RunsTool {
    const NAME: &'static str = "test_runs_tool";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const TOOLS: &'static [&'static str] = &["test-tool"];
    const RESOURCES: ace_sdk::Resources = ace_sdk::Resources {
        timeout: Duration::from_secs(30),
        memory_mb: 1024,
        cpu_seconds: 60,
    };
    type Output = RunsToolNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(RunsTool)
    }
}

impl ace_sdk::Parser for RunsTool {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<RunsToolNote>, ModuleError> {
        use ace_sdk::tools::{ToolRun, ToolStatus};
        let file = ctx.input_file()?;
        let input = file.local_path.display().to_string();
        let text = std::fs::read_to_string(&file.local_path)?;
        let mut lines = text.lines().peekable();
        let seconds = match lines.peek().and_then(|l| l.strip_prefix("timeout=")) {
            Some(seconds) => {
                let seconds = seconds
                    .parse()
                    .map_err(|e| ModuleError::other(format!("timeout={seconds}: {e}")))?;
                lines.next();
                seconds
            }
            None => 5,
        };
        let args: Vec<String> = lines.map(|l| l.replace("{input}", &input)).collect();
        let run = ToolRun::new("test-tool", args)
            .read(&file.local_path)
            .keep("out")
            .timeout(Duration::from_secs(seconds));
        let note = match ctx.run_tool(run) {
            Ok(output) => {
                let status = match output.status {
                    ToolStatus::Stopped(stop) => format!("stopped: {stop:?}"),
                    ToolStatus::Exited(code) => format!("exited {code}"),
                    ToolStatus::Signaled(signal) => format!("signal {signal}"),
                };
                let stdout: String = output.stdout_text().trim().chars().take(100).collect();
                format!(
                    "{status}; stdout {stdout:?}; kept {:?}",
                    output.outputs.keys().collect::<Vec<_>>()
                )
            }
            Err(e) => format!("error: {e}"),
        };
        Ok(Outcome::Done(ResultEnvelope::new(RunsToolNote { note })))
    }
}

/// A parser for Lambda containment tests (PLAN.md 8.7): writes scratch files (including a read-only
/// subdirectory) into `std::env::temp_dir()`, tries `libc::fork()` and reports the errno, optionally
/// reads its file input, and hangs past its 2-second deadline when the observable or file starts
/// with `"hang"`.
pub struct LambdaProbe;

impl Module for LambdaProbe {
    const NAME: &'static str = "test_lambda_probe";
    const INPUTS: &'static [ObservableKind] = ObservableKind::BUILTIN;
    const RESOURCES: ace_sdk::Resources = ace_sdk::Resources {
        timeout: Duration::from_secs(2),
        memory_mb: 512,
        cpu_seconds: 30,
    };
    type Output = LambdaProbeNote;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(LambdaProbe)
    }
}

impl ace_sdk::Parser for LambdaProbe {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LambdaProbeNote>, ModuleError> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir();
        let junk_file = tmp.join("lambda-probe-leftover.txt");
        std::fs::write(&junk_file, b"leftover from parser")?;
        let locked_dir = tmp.join("lambda-probe-locked");
        std::fs::create_dir_all(&locked_dir)?;
        std::fs::write(locked_dir.join("inner.txt"), b"inside locked dir")?;
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o500))?;

        let input_summary = if ctx.observable().kind == ObservableKind::File {
            let file = ctx.input_file()?;
            let bytes = std::fs::read(&file.local_path)?;
            if bytes.starts_with(b"hang") {
                loop {
                    std::thread::sleep(Duration::from_secs(10));
                }
            }
            format!("file_bytes={}", bytes.len())
        } else {
            if ctx.observable().value.starts_with("hang:") {
                loop {
                    std::thread::sleep(Duration::from_secs(10));
                }
            }
            format!("value={}", ctx.observable().value)
        };

        // SAFETY: fork() with immediate _exit(0) in the child if it unexpectedly succeeds.
        let pid = unsafe { libc::fork() };
        let fork_note = if pid == 0 {
            // SAFETY: async-signal-safe immediate exit in forked child.
            unsafe { libc::_exit(0) };
        } else if pid < 0 {
            let err = std::io::Error::last_os_error();
            format!("fork_errno={}", err.raw_os_error().unwrap_or(-1))
        } else {
            let mut status = 0;
            // SAFETY: reap the child we just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            format!("fork_succeeded_pid={pid}")
        };

        Ok(Outcome::Done(ResultEnvelope::new(LambdaProbeNote {
            note: format!("{fork_note}; {input_summary}"),
        })))
    }
}
