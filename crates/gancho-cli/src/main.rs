//! `gancho`: sign files with the Uruguayan electronic ID card.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use gancho_card::native::{self, NativeSigner, PinStatus};
use gancho_card::pkcs11::Module;
use gancho_core::Signer;
use gancho_core::appearance::Appearance;
use gancho_core::ca;
use gancho_core::cades::{DetachedOptions, looks_like_pdf, sign_detached};
use gancho_core::cms::CmsError;
use gancho_core::ltv::add_validation_data;
use gancho_core::pdf::{PdfError, SignOptions, sign_pdf_lt, sign_pdf_timestamped};
use gancho_core::revocation::{HttpFetch, Source, Status};
use gancho_core::tsp::{DEFAULT_TSA_URL, HttpTsa, TimestampAuthority};
use gancho_core::verify::{
    SignatureReport, format_utc, parse_pdf_date, verify_detached, verify_pdf,
};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use x509_cert::Certificate;
use x509_cert::der::{Decode, DecodePem, Encode};

#[derive(Parser)]
#[command(
    version,
    about = "Firmá archivos con tu cédula de identidad electrónica"
)]
struct Cli {
    /// How to reach the card: directly through the system's smart-card
    /// service, or through an installed PKCS#11 driver.
    #[arg(long, global = true, value_enum, default_value_t = Backend::Native)]
    backend: Backend,
    /// PKCS#11 module to use (implies --backend pkcs11; defaults to
    /// $GANCHO_PKCS11_MODULE or a known install path).
    #[arg(long, global = true)]
    module: Option<PathBuf>,
    /// Card reader to use (any part of its name, as shown by `devices`).
    /// By default every reader with a card is tried.
    #[arg(long, global = true)]
    reader: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Backend {
    Native,
    Pkcs11,
}

#[derive(Subcommand)]
enum Command {
    /// List card readers and whether a card is inserted.
    Devices,
    /// Show the signing certificate stored on the card.
    Certs,
    /// Ask for the PIN, sign a test message on the card and verify it.
    SelfTest,
    /// Sign one or more files with the card (several take a single PIN
    /// entry). A PDF gets the signature inside it (PAdES-B-B, as Adobe
    /// Reader expects); any other file gets a separate `.p7s` signature next
    /// to it (CAdES-B-B).
    Sign(SignArgs),
    /// Check the signatures in a PDF, or a `.p7s` signature (no card needed).
    Verify(VerifyArgs),
    /// Add long-term validation data to a PDF that is already signed, for
    /// every signature in it (no card needed; uses the internet).
    Ltv(LtvArgs),
}

#[derive(clap::Args)]
struct LtvArgs {
    /// Signed PDF.
    input: PathBuf,
    /// Where to write the result (default: `<name>-lt.pdf` next to the
    /// input).
    #[arg(short, long)]
    output: Option<PathBuf>,
}

/// Where the signing time comes from.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TimeSource {
    /// This computer's clock. Verifiers show it as the time the signer
    /// claims, since nobody else vouches for it.
    Local,
    /// A timestamp server (TSA) certifies the time (PAdES-B-T). Needs
    /// internet access.
    Tsa,
}

#[derive(clap::Args)]
struct VerifyArgs {
    /// Signed PDF, `.p7s` signature, or a file with its `.p7s` next to it.
    input: PathBuf,
    /// The signed file, when checking a `.p7s` (default: the `.p7s` path
    /// without the extension, e.g. `contrato.docx` for `contrato.docx.p7s`).
    #[arg(long, value_name = "FILE")]
    data: Option<PathBuf>,
    /// Extra CA certificate (DER or PEM) to accept; a self-signed one is
    /// trusted as a root. Can be repeated.
    #[arg(long = "ca", value_name = "FILE")]
    cas: Vec<PathBuf>,
}

#[derive(clap::Args)]
struct SignArgs {
    /// Files to sign: PDFs, or any other file for a `.p7s` signature.
    #[arg(required = true, value_name = "INPUT")]
    inputs: Vec<PathBuf>,
    /// Where to write the signed PDF or the `.p7s`, when signing a single
    /// file (default: `<name>-firmado.pdf`, or `<file>.p7s`, next to the
    /// input).
    #[arg(short, long, conflicts_with = "output_dir")]
    output: Option<PathBuf>,
    /// Folder for the signed files (default: next to each input).
    #[arg(long, value_name = "DIR")]
    output_dir: Option<PathBuf>,
    /// Write a separate `.p7s` signature even for a PDF, leaving the PDF
    /// untouched.
    #[arg(long)]
    detached: bool,
    /// Reason shown by PDF readers, e.g. "Conformidad".
    #[arg(long)]
    reason: Option<String>,
    /// Location shown by PDF readers, e.g. "Montevideo".
    #[arg(long)]
    location: Option<String>,
    /// Extra CA certificate (DER or PEM) to embed when it issued the
    /// signer's certificate. Can be repeated.
    #[arg(long = "ca", value_name = "FILE")]
    cas: Vec<PathBuf>,
    /// Draw a visible signature box (bottom-left of the last page unless
    /// --page or --rect say otherwise).
    #[arg(long)]
    visible: bool,
    /// Page for the visible box, counting from 1 (implies --visible).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    page: Option<u32>,
    /// Box position in points from the lower-left corner of the page,
    /// as x1,y1,x2,y2 (implies --visible).
    #[arg(long, value_name = "X1,Y1,X2,Y2", value_parser = parse_rect)]
    rect: Option<[f32; 4]>,
    /// Where the signing time comes from: this computer's clock (the
    /// default), or a timestamp server that certifies it.
    #[arg(long, value_enum)]
    time: Option<TimeSource>,
    /// RFC 3161 timestamp server for `--time tsa` (giving one implies it).
    /// Default: http://timestamp.digicert.com
    #[arg(long, value_name = "URL")]
    tsa: Option<String>,
    /// Long-term validity (PAdES-B-LT): store the certificates' revocation
    /// status (OCSP/CRL) in the PDF so the signature can still be checked
    /// after the certificate expires. Needs internet access; best combined
    /// with `--time tsa`.
    #[arg(long, alias = "ltv")]
    lt: bool,
}

impl SignArgs {
    /// The timestamp server to use, if any.
    fn tsa_url(&self) -> Result<Option<String>> {
        match (self.time, &self.tsa) {
            (Some(TimeSource::Local), Some(_)) => {
                bail!("--tsa needs --time tsa, not --time local")
            }
            (_, Some(url)) => Ok(Some(url.clone())),
            (Some(TimeSource::Tsa), None) => Ok(Some(DEFAULT_TSA_URL.to_owned())),
            (Some(TimeSource::Local) | None, None) => Ok(None),
        }
    }
}

fn parse_rect(s: &str) -> std::result::Result<[f32; 4], String> {
    let nums: Vec<f32> = s
        .split(',')
        .map(|p| p.trim().parse::<f32>().map_err(|e| format!("{p:?}: {e}")))
        .collect::<std::result::Result<_, _>>()?;
    match nums[..] {
        [x1, y1, x2, y2] if x2 > x1 && y2 > y1 => Ok([x1, y1, x2, y2]),
        [_, _, _, _] => Err("x2 must exceed x1 and y2 must exceed y1".into()),
        _ => Err("expected four numbers: x1,y1,x2,y2".into()),
    }
}

impl SignArgs {
    /// Whether `input` gets a `.p7s` rather than a signed PDF.
    fn detached(&self, input: &[u8]) -> bool {
        self.detached || !looks_like_pdf(input)
    }

    /// Refuses PDF-only options when no file will be signed inside a PDF.
    /// In a mixed batch they apply to the PDFs.
    fn check_pdf_only(&self, jobs: &[SignJob]) -> Result<()> {
        if jobs.iter().any(|j| !j.detached) {
            return Ok(());
        }
        let pdf_only = [
            ("--reason", self.reason.is_some()),
            ("--location", self.location.is_some()),
            ("--visible", self.visible),
            ("--page", self.page.is_some()),
            ("--rect", self.rect.is_some()),
            ("--lt", self.lt),
        ];
        if let Some((flag, _)) = pdf_only.iter().find(|(_, set)| *set) {
            bail!("{flag} only applies when signing inside a PDF, not to a .p7s signature");
        }
        Ok(())
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Command::Verify(args) => return verify(args),
        Command::Ltv(args) => return ltv(args),
        _ => {}
    }
    let backend = if cli.module.is_some() {
        Backend::Pkcs11
    } else {
        cli.backend
    };
    match backend {
        Backend::Native => run_native(cli.command, cli.reader.as_deref()),
        Backend::Pkcs11 => {
            if cli.reader.is_some() {
                bail!("--reader only works with the native backend");
            }
            run_pkcs11(cli.command, cli.module)
        }
    }
}

fn run_native(command: Command, reader: Option<&str>) -> Result<()> {
    match command {
        Command::Devices => {
            let readers = native::readers()?;
            if readers.is_empty() {
                bail!("no smart card reader found; is the reader plugged in?");
            }
            for r in readers {
                let state = match (r.has_card, r.looks_like_cedula()) {
                    (false, _) => "empty".to_owned(),
                    (true, true) => format!("cédula, ATR {}", hex(&r.atr)),
                    (true, false) => format!("card inserted, ATR {}", hex(&r.atr)),
                };
                println!("{}  ({state})", r.name.to_string_lossy());
            }
        }
        Command::Certs => {
            let mut card = native::connect(reader)?;
            print_certificate(None, &card.certificate()?)?;
        }
        Command::SelfTest => self_test(&mut native_signer(reader)?)?,
        Command::Sign(args) => {
            // Read the files and check the options before asking for the
            // PIN so a typo doesn't cost a PIN entry.
            let jobs = sign_jobs(&args)?;
            sign_files(&mut native_signer(reader)?, &args, jobs)?;
        }
        Command::Verify(_) | Command::Ltv(_) => unreachable!("handled before connecting"),
    }
    Ok(())
}

fn run_pkcs11(command: Command, module_path: Option<PathBuf>) -> Result<()> {
    let module = match &module_path {
        Some(p) => Module::load(p),
        None => Module::load_default(),
    }
    .context("loading PKCS#11 module")?;

    match command {
        Command::Devices => {
            let tokens = module.tokens()?;
            if tokens.is_empty() {
                bail!("no card found; is it inserted in the reader?");
            }
            for t in tokens {
                println!(
                    "{}  {} ({} {}) serial {}",
                    t.slot, t.label, t.manufacturer, t.model, t.serial
                );
            }
        }
        Command::Certs => {
            let slot = module.first_token()?;
            for cred in module.certificates(slot)? {
                print_certificate(Some(&cred.label), &cred.certificate_der)?;
            }
        }
        Command::SelfTest => {
            let slot = module.first_token()?;
            let pin = rpassword::prompt_password("PIN: ")?;
            let mut signer = module.signer(slot, pin.into())?;
            self_test(&mut signer)?;
        }
        Command::Sign(args) => {
            let jobs = sign_jobs(&args)?;
            let slot = module.first_token()?;
            let pin = rpassword::prompt_password("PIN: ")?;
            let mut signer = module.signer(slot, pin.into())?;
            sign_files(&mut signer, &args, jobs)?;
        }
        Command::Verify(_) | Command::Ltv(_) => {
            unreachable!("handled before loading the module")
        }
    }
    Ok(())
}

/// Connects to the cédula, shows the PIN tries left and asks for the PIN.
fn native_signer(reader: Option<&str>) -> Result<NativeSigner<native::PcscTransport>> {
    let mut card = native::connect(reader)?;
    match card.pin_status()? {
        PinStatus::TriesLeft(n) => eprintln!("PIN tries left: {n}"),
        PinStatus::Blocked => bail!("the PIN is blocked"),
        PinStatus::Verified => {}
    }
    let pin = rpassword::prompt_password("PIN: ")?;
    Ok(NativeSigner::new(card, &pin)?)
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

/// A file to sign: where it comes from, its contents, where the signature
/// goes and whether that is a separate `.p7s`.
struct SignJob {
    input: PathBuf,
    data: Vec<u8>,
    output: PathBuf,
    detached: bool,
}

/// Reads every input, works out every output and checks the options, so
/// that mistakes are reported before the PIN is asked for.
fn sign_jobs(args: &SignArgs) -> Result<Vec<SignJob>> {
    if args.output.is_some() && args.inputs.len() > 1 {
        bail!("--output takes a single input; use --output-dir to sign several files");
    }
    args.tsa_url()?;
    let mut jobs: Vec<SignJob> = Vec::with_capacity(args.inputs.len());
    for input in &args.inputs {
        let data = read_file(input)?;
        let detached = args.detached(&data);
        let default = if detached {
            p7s_path(input)
        } else {
            default_output(input)
        };
        let output = match (&args.output, &args.output_dir) {
            (Some(p), _) => p.clone(),
            (None, Some(dir)) => dir.join(default.file_name().unwrap_or_default()),
            (None, None) => default,
        };
        if args.inputs.iter().any(|i| same_file(i, &output)) {
            bail!("{} would overwrite an input", output.display());
        }
        if let Some(other) = jobs.iter().find(|j| same_file(&j.output, &output)) {
            bail!(
                "{} and {} would both be written to {}",
                other.input.display(),
                input.display(),
                output.display()
            );
        }
        jobs.push(SignJob {
            input: input.clone(),
            data,
            output,
            detached,
        });
    }
    args.check_pdf_only(&jobs)?;
    Ok(jobs)
}

/// Signs each job with the same signer (one PIN entry). A file that fails
/// doesn't stop the others; a problem that would fail them all does.
fn sign_files(signer: &mut dyn Signer, args: &SignArgs, jobs: Vec<SignJob>) -> Result<()> {
    let extra = read_certificates(&args.cas)?;
    let mut pool: Vec<&[u8]> = ca::BUNDLED.to_vec();
    pool.extend(extra.iter().map(Vec::as_slice));
    let chain = ca::issuer_chain(signer.certificate_der(), &pool);
    if chain.is_empty() {
        eprintln!(
            "note: the issuing CA certificate is not available, so the signer may show as unverified"
        );
    }
    let tsa_url = args.tsa_url()?;
    let mut tsa = tsa_url.clone().map(HttpTsa);
    let detached_options = DetachedOptions {
        chain: chain.clone(),
        ..Default::default()
    };
    let options = SignOptions {
        reason: args.reason.clone(),
        location: args.location.clone(),
        chain,
        appearance: (args.visible || args.page.is_some() || args.rect.is_some()).then_some(
            Appearance {
                page: args.page,
                rect: args.rect,
            },
        ),
        ..Default::default()
    };
    let total = jobs.len();
    let mut failed = 0;
    for job in &jobs {
        let tsa = tsa.as_mut().map(|t| t as &mut dyn TimestampAuthority);
        let result = if job.detached {
            sign_detached(&job.data, signer, &detached_options, tsa)
                .map_err(PdfError::from)
                .with_context(|| format!("signing {}", job.input.display()))
                .and_then(|p7s| write(&job.output, p7s))
                .map(|()| println!("signature: {}", job.output.display()))
        } else {
            sign_pdf(signer, args, &options, tsa, job)
        };
        match result {
            Ok(()) => {}
            // A card, PIN, timestamp server or revocation check problem
            // would fail every remaining file too.
            Err(e) if fails_every_file(&e) || total == 1 => return Err(e),
            Err(e) => {
                eprintln!("error: {e:#}");
                failed += 1;
            }
        }
    }
    print_time_source(tsa_url.as_deref());
    if args.lt && jobs.iter().any(|j| !j.detached) {
        println!("long-term validation data: included");
        if tsa_url.is_none() {
            eprintln!(
                "note: without --time tsa the revocation data cannot prove the signature was made before a later revocation"
            );
        }
    }
    if failed > 0 {
        bail!("{failed} of {total} files could not be signed");
    }
    Ok(())
}

fn sign_pdf(
    signer: &mut dyn Signer,
    args: &SignArgs,
    options: &SignOptions,
    tsa: Option<&mut dyn TimestampAuthority>,
    job: &SignJob,
) -> Result<()> {
    let context = || format!("signing {}", job.input.display());
    let signed = if args.lt {
        let (signed, warnings) =
            sign_pdf_lt(&job.data, signer, options, tsa, &mut HttpFetch).with_context(context)?;
        for w in warnings {
            eprintln!("note: {w}");
        }
        signed
    } else {
        sign_pdf_timestamped(&job.data, signer, options, tsa).with_context(context)?
    };
    write(&job.output, signed)?;
    println!("signed: {}", job.output.display());
    Ok(())
}

fn write(path: &Path, bytes: Vec<u8>) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
}

fn fails_every_file(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<PdfError>(),
        Some(PdfError::Cms(CmsError::Sign(_) | CmsError::Timestamp(_)) | PdfError::Ltv(_))
    )
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn print_time_source(tsa_url: Option<&str>) {
    match tsa_url {
        Some(url) => println!("time:   certified by the timestamp server {url}"),
        None => println!("time:   this computer's clock (not certified by a timestamp server)"),
    }
}

fn ltv(args: &LtvArgs) -> Result<()> {
    let pdf = read_file(&args.input)?;
    let output = match &args.output {
        Some(p) => p.clone(),
        None => {
            let stem = args.input.file_stem().unwrap_or_default().to_string_lossy();
            args.input.with_file_name(format!("{stem}-lt.pdf"))
        }
    };
    let (out, warnings) = add_validation_data(&pdf, &mut HttpFetch)
        .with_context(|| format!("adding validation data to {}", args.input.display()))?;
    for w in &warnings {
        eprintln!("note: {w}");
    }
    if out == pdf {
        println!("nothing to add: the validation data is already there");
        return Ok(());
    }
    std::fs::write(&output, out).with_context(|| format!("writing {}", output.display()))?;
    println!("written: {}", output.display());
    Ok(())
}

fn verify(args: &VerifyArgs) -> Result<()> {
    let input = read_file(&args.input)?;
    let extra = read_certificates(&args.cas)?;
    let anchors: Vec<&[u8]> = extra
        .iter()
        .map(Vec::as_slice)
        .filter(|der| ca::is_root(der))
        .collect();
    let mut cas: Vec<&[u8]> = extra.iter().map(Vec::as_slice).collect();
    cas.retain(|c| !anchors.contains(c));
    if args.data.is_some() || !looks_like_pdf(&input) {
        return verify_p7s(args, input, &anchors, &cas);
    }
    let reports = verify_pdf(&input, &anchors, &cas)?;
    // A PDF without signatures inside may have a `.p7s` next to it.
    if reports.is_empty() && p7s_path(&args.input).is_file() {
        return verify_p7s(args, input, &anchors, &cas);
    }
    if reports.is_empty() {
        bail!("{} has no signatures", args.input.display());
    }
    if reports.len() > 1 {
        println!("{} signatures, oldest first\n", reports.len());
    }
    for (i, r) in reports.iter().enumerate() {
        let title = format!(
            "signature {}: {}",
            i + 1,
            r.field.as_deref().unwrap_or("(unnamed field)")
        );
        print_report(&title, r, true);
    }
    let bad = reports.iter().filter(|r| !r.is_valid()).count();
    if bad > 0 {
        bail!(
            "{bad} of {} signatures did not fully validate",
            reports.len()
        );
    }
    match reports.len() {
        1 => println!("the signature is valid"),
        n => println!("all {n} signatures are valid"),
    }
    Ok(())
}

/// Checks a detached signature. `input` is either the `.p7s` or the signed
/// file with its `.p7s` next to it.
fn verify_p7s(args: &VerifyArgs, input: Vec<u8>, anchors: &[&[u8]], cas: &[&[u8]]) -> Result<()> {
    let sidecar = p7s_path(&args.input);
    let is_signature = args.input.extension().is_some_and(|e| {
        ["p7s", "p7m", "p7b", "sig"].contains(&e.to_string_lossy().to_lowercase().as_str())
    });
    let (sig_path, signature, data_path) = if args.data.is_none() && sidecar.is_file() {
        (
            sidecar.clone(),
            read_file(&sidecar)?,
            Some(args.input.clone()),
        )
    } else if args.data.is_none() && !is_signature {
        bail!(
            "{} is not a PDF and there is no {} next to it; pass the signature file",
            args.input.display(),
            sidecar.display()
        );
    } else {
        let data = args.data.clone().or_else(|| {
            let stripped = args.input.with_extension("");
            (stripped != args.input && stripped.is_file()).then_some(stripped)
        });
        (args.input.clone(), input, data)
    };
    let data = data_path.as_deref().map(read_file).transpose()?;
    let report = verify_detached(&signature, data.as_deref(), anchors, cas).map_err(|e| {
        anyhow::anyhow!(
            "{e} (checking {}; pass the signed file with --data)",
            sig_path.display()
        )
    })?;
    let title = match &data_path {
        Some(d) => format!("signature {} over {}", sig_path.display(), d.display()),
        None => format!("signature {} (file included)", sig_path.display()),
    };
    print_report(&title, &report, false);
    if !report.is_valid() {
        bail!("the signature did not fully validate");
    }
    println!("the signature is valid");
    Ok(())
}

/// Prints one signature's findings. `in_pdf` adds what only applies to
/// signatures inside a PDF.
fn print_report(title: &str, r: &SignatureReport, in_pdf: bool) {
    let mark = |ok: bool| if ok { "ok" } else { "FAIL" };
    println!("{title}");
    if let Some(s) = &r.signer {
        println!("  signer:    {s}");
    }
    if let Some(t) = &r.signed_at {
        let shown = parse_pdf_date(t).map_or_else(|| t.clone(), format_utc);
        println!("  time:      {shown} (the signer's computer clock, not certified)");
    }
    if let Some(x) = &r.reason {
        println!("  reason:    {x}");
    }
    if let Some(x) = &r.location {
        println!("  location:  {x}");
    }
    match &r.integrity {
        Ok(()) => println!("  integrity: ok"),
        Err(e) => println!("  integrity: FAIL, {e}"),
    }
    if r.integrity.is_ok() && in_pdf {
        println!(
            "  coverage:  {}",
            match (r.covers_whole_file, r.changes_after.is_empty()) {
                (true, _) => "whole document".to_owned(),
                (false, true) =>
                    "ok, later additions are only signatures and validation data".to_owned(),
                (false, false) => format!(
                    "FAIL, the document was changed after this signature: {}",
                    r.changes_after.join(", ")
                ),
            }
        );
    }
    if r.integrity.is_ok() {
        for c in &r.chain {
            println!("  issued by: {c}");
        }
        println!(
            "  trust:     {}",
            if r.trusted {
                "ok, chains to a trusted root"
            } else {
                "FAIL, no path to a trusted root"
            }
        );
        if let Some(ts) = &r.timestamp {
            match &ts.integrity {
                Ok(()) => println!(
                    "  timestamp: {} by {}, {}",
                    ts.time.map_or_else(|| "?".into(), format_utc),
                    ts.tsa.as_deref().unwrap_or("?"),
                    if ts.trusted {
                        "trusted"
                    } else {
                        "authority not trusted"
                    }
                ),
                Err(e) => println!("  timestamp: FAIL, {e}"),
            }
        }
        match r.valid_at_signing_time {
            Some(ok) => println!("  dates:     {}", mark(ok)),
            None => println!("  dates:     unknown (no signing time)"),
        }
        for rev in &r.revocation {
            let status = match rev.finding {
                None => "unknown, no revocation data in the PDF".to_owned(),
                Some(f) => {
                    let source = match f.source {
                        Source::Ocsp => "OCSP",
                        Source::Crl => "CRL",
                    };
                    match f.status {
                        Status::Good => {
                            format!("no, per {source} of {}", format_utc(f.issued_at))
                        }
                        Status::Revoked(at) => format!(
                            "{} on {} per {source}",
                            if r.revoked {
                                "FAIL, revoked"
                            } else {
                                "after signing, revoked"
                            },
                            format_utc(at)
                        ),
                    }
                }
            };
            println!("  revoked:   {status} ({})", rev.subject);
        }
        println!(
            "  long-term: {}",
            if r.long_term() {
                "yes, the PDF carries the revocation data"
            } else {
                "no"
            }
        );
    }
    println!();
}

/// Reads certificates given as DER or PEM files.
fn read_certificates(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    paths
        .iter()
        .map(|p| {
            let bytes = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            let cert = if bytes.starts_with(b"-----BEGIN") {
                Certificate::from_pem(&bytes)
            } else {
                Certificate::from_der(&bytes)
            }
            .with_context(|| format!("{} is not an X.509 certificate", p.display()))?;
            Ok(cert.to_der()?)
        })
        .collect()
}

/// `contrato.docx` → `contrato.docx.p7s`, in the same folder.
fn p7s_path(input: &Path) -> PathBuf {
    let mut name = input.as_os_str().to_owned();
    name.push(".p7s");
    PathBuf::from(name)
}

/// `contrato.pdf` → `contrato-firmado.pdf`, in the same folder.
fn default_output(input: &Path) -> PathBuf {
    let stem = input.file_stem().unwrap_or_default().to_string_lossy();
    input.with_file_name(format!("{stem}-firmado.pdf"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn print_certificate(label: Option<&str>, der: &[u8]) -> Result<()> {
    let cert = Certificate::from_der(der)?;
    let tbs = cert.tbs_certificate();
    if let Some(label) = label {
        println!("label:   {label}");
    }
    println!("subject: {}", tbs.subject());
    println!("issuer:  {}", tbs.issuer());
    println!(
        "valid:   {} .. {}",
        tbs.validity().not_before,
        tbs.validity().not_after
    );
    println!();
    Ok(())
}

/// Signs a fixed message and checks the signature against the card's certificate.
fn self_test(signer: &mut impl Signer) -> Result<()> {
    let msg = b"open-gancho self-test";
    let sig = signer.sign_sha256_rsa(msg)?;

    let cert = Certificate::from_der(signer.certificate_der())?;
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    let key = VerifyingKey::<sha2::Sha256>::new(rsa::RsaPublicKey::from_public_key_der(&spki)?);
    key.verify(msg, &Signature::try_from(sig.as_slice())?)
        .context("card signature did not verify against its certificate")?;
    println!(
        "OK: signed as {} ({} byte signature) and verified",
        cert.tbs_certificate().subject(),
        sig.len()
    );
    Ok(())
}
