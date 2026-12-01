//! Gancho desktop: pick (or drop, or "Open with Gancho") one or more files,
//! enter the PIN once, sign them with the cédula (inside the PDF for PDFs, a
//! separate `.p7s` for anything else); or check the signatures in a PDF or
//! a `.p7s`. The window is plain HTML in `ui/`;
//! everything that touches the card or the file runs here. Release builds
//! also look for a newer version on GitHub Releases at startup.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use gancho_card::native::{self, NativeError, NativeSigner, PinStatus};
use gancho_core::Signer;
use gancho_core::appearance::Appearance;
use gancho_core::ca::{self, CertificateSummary};
use gancho_core::cades::{DetachedOptions, looks_like_pdf, sign_detached};
use gancho_core::cms::CmsError;
use gancho_core::ltv::LtvError;
use gancho_core::pdf::{PdfError, SignOptions, sign_pdf_lt, sign_pdf_timestamped};
use gancho_core::revocation::{HttpFetch, Status};
use gancho_core::tsp::{HttpTsa, TimestampAuthority};
use gancho_core::verify::{
    SignatureReport, VerifyError, format_utc, parse_pdf_date, verify_detached, verify_pdf,
};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

type Result<T> = std::result::Result<T, UiError>;

/// An error as the window shows it: a short message in plain Spanish that
/// says what to do next, and the technical details behind a toggle.
#[derive(Debug, Clone, Serialize)]
struct UiError {
    message: String,
    details: Option<String>,
    /// Another file the window should ask for and retry with: "signature"
    /// (the `.p7s`) or "data" (the file that was signed).
    #[serde(skip_serializing_if = "Option::is_none")]
    need: Option<&'static str>,
}

impl UiError {
    fn with_details(message: &str, details: impl ToString) -> Self {
        let details = details.to_string();
        eprintln!("gancho: {message} ({details})");
        Self {
            message: message.into(),
            details: Some(details),
            need: None,
        }
    }

    fn needs(need: &'static str, message: &str) -> Self {
        Self {
            need: Some(need),
            ..message.into()
        }
    }
}

impl From<String> for UiError {
    fn from(message: String) -> Self {
        Self {
            message,
            details: None,
            need: None,
        }
    }
}

impl From<&str> for UiError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl From<NativeError> for UiError {
    fn from(e: NativeError) -> Self {
        const RETRY: &str = "Sacala del lector, volvé a ponerla y tocá Actualizar.";
        let message = match e.cause() {
            NativeError::NoReader => {
                "No se encontró el lector de tarjetas. Conectalo a la computadora y tocá Actualizar."
                    .to_owned()
            }
            NativeError::NoService => "El servicio de tarjetas de la computadora no está \
                funcionando. Reiniciá la computadora y probá de nuevo."
                .to_owned(),
            NativeError::NoCard => "No hay ninguna cédula en el lector. Poné la cédula en el \
                lector y tocá Actualizar."
                .to_owned(),
            // Every reader holds some other card.
            NativeError::NotACedula(_) => "No se encontró la cédula. Poné la cédula en el \
                lector y tocá Actualizar."
                .to_owned(),
            NativeError::CardUnresponsive => format!("La cédula no responde. {RETRY}"),
            NativeError::CardBusy => {
                "Otro programa está usando la cédula. Cerralo y tocá Actualizar.".to_owned()
            }
            NativeError::PinFormat => "El PIN tiene que tener entre 4 y 8 números.".to_owned(),
            NativeError::WrongPin(1) => "PIN incorrecto. Te queda 1 intento.".to_owned(),
            NativeError::WrongPin(n) => format!("PIN incorrecto. Te quedan {n} intentos."),
            NativeError::PinBlocked => "El PIN está bloqueado. Para desbloquearlo hay que ir a \
                la Dirección Nacional de Identificación Civil."
                .to_owned(),
            NativeError::LastPinTry(_) => "Te queda un solo intento de PIN. Para no bloquear la \
                cédula, Gancho no lo usa: desbloqueá o cambiá el PIN en la Dirección Nacional \
                de Identificación Civil."
                .to_owned(),
            _ => format!("No se pudo leer la cédula. {RETRY}"),
        };
        Self::with_details(&message, e)
    }
}

/// Only one card operation at a time: the connection is exclusive, so a
/// lookup started while signing (or a second lookup) would only fail.
static CARD: Mutex<()> = Mutex::new(());

#[derive(Serialize)]
struct Card {
    reader: String,
    name: Option<String>,
    subject: String,
    issuer: String,
    valid_from: String,
    valid_until: String,
    expired: bool,
    /// `None` when the PIN is already verified in this session.
    pin_tries: Option<u8>,
    pin_blocked: bool,
}

#[derive(Deserialize)]
struct SignRequest {
    files: Vec<SignFile>,
    pin: String,
    reason: Option<String>,
    location: Option<String>,
    visible: bool,
    /// Where the user placed the box: 1-based page and `[x1, y1, x2, y2]`
    /// in PDF points, the same for every PDF of a batch. Without a page the
    /// box goes on the last page; without a rect, in the default spot.
    page: Option<u32>,
    rect: Option<[f32; 4]>,
    /// Timestamp server URL when the time should be certified by it;
    /// otherwise the computer's clock is used.
    tsa: Option<String>,
    /// Store revocation data for long-term validity.
    #[serde(default)]
    lt: bool,
}

#[derive(Deserialize)]
struct SignFile {
    input: PathBuf,
    output: PathBuf,
}

/// How one file of a batch went: `saved` when it was signed, `error` when
/// not.
#[derive(Serialize)]
struct Signed {
    input: PathBuf,
    saved: Option<PathBuf>,
    /// Problems with optional extras (for example the validation data of
    /// an earlier signer), in plain Spanish.
    notes: Vec<String>,
    error: Option<UiError>,
}

#[derive(Serialize)]
struct Check {
    field: Option<String>,
    signer: Option<String>,
    time: Option<String>,
    reason: Option<String>,
    location: Option<String>,
    valid: bool,
    /// Human-readable findings, problems first.
    notes: Vec<Note>,
}

#[derive(Serialize)]
struct Note {
    ok: bool,
    text: String,
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

#[tauri::command]
async fn card() -> Result<Card> {
    blocking(|| {
        let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
        let readers = native::readers()?;
        let mut card = native::connect(None)?;
        let der = card.certificate()?;
        let summary = ca::summarize(&der).ok_or("No se pudo leer el certificado de la cédula.")?;
        let (pin_tries, pin_blocked) = match card.pin_status()? {
            PinStatus::TriesLeft(n) => (Some(n), false),
            PinStatus::Blocked => (Some(0), true),
            PinStatus::Verified => (None, false),
        };
        let reader = readers
            .iter()
            .find(|r| r.has_card && r.looks_like_cedula())
            .map(|r| r.name.to_string_lossy().into_owned())
            .unwrap_or_default();
        Ok(card_view(reader, summary, pin_tries, pin_blocked))
    })
    .await
}

fn card_view(
    reader: String,
    s: CertificateSummary,
    pin_tries: Option<u8>,
    pin_blocked: bool,
) -> Card {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    Card {
        reader,
        name: s.common_name,
        subject: s.subject,
        issuer: s.issuer,
        valid_from: format_utc(s.not_before),
        valid_until: format_utc(s.not_after),
        expired: now > s.not_after,
        pin_tries,
        pin_blocked,
    }
}

#[derive(Serialize)]
struct Output {
    path: PathBuf,
    /// The input is a PDF and gets the signature inside it; otherwise the
    /// output is a separate `.p7s` signature.
    pdf: bool,
}

/// `contrato.pdf` → `contrato-firmado.pdf`, or for any other file
/// `contrato.docx` → `contrato.docx.p7s`, in `folder` or else next to it.
#[tauri::command]
fn default_output(input: PathBuf, folder: Option<PathBuf>) -> Output {
    let pdf = is_pdf_file(&input);
    let path = if pdf {
        let stem = input.file_stem().unwrap_or_default().to_string_lossy();
        input.with_file_name(format!("{stem}-firmado.pdf"))
    } else {
        p7s_path(&input)
    };
    let path = match (folder, path.file_name()) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => path,
    };
    Output { path, pdf }
}

fn is_pdf_file(path: &Path) -> bool {
    use std::io::Read;
    let mut head = Vec::with_capacity(1024);
    std::fs::File::open(path)
        .and_then(|f| f.take(1024).read_to_end(&mut head))
        .is_ok_and(|_| looks_like_pdf(&head))
}

fn p7s_path(input: &Path) -> PathBuf {
    let mut name = input.as_os_str().to_owned();
    name.push(".p7s");
    PathBuf::from(name)
}

/// Signs every file with one PIN entry. `progress` gets the index of each
/// file as its signing starts. A file that can't be signed doesn't stop the
/// others, but a card, PIN, timestamp server or revocation check problem
/// does, since it would fail them all.
#[tauri::command]
async fn sign(request: SignRequest, progress: Channel<usize>) -> Result<Vec<Signed>> {
    blocking(move || {
        // Checked before the PIN is used.
        let inputs = read_inputs(&request.files)?;
        let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
        let card = native::connect(None)?;
        let mut signer = NativeSigner::new(card, &request.pin)?;
        drop(request.pin);

        let chain = ca::issuer_chain(signer.certificate_der(), ca::BUNDLED);
        let detached_options = DetachedOptions {
            chain: chain.clone(),
            ..Default::default()
        };
        let options = SignOptions {
            reason: non_empty(request.reason),
            location: non_empty(request.location),
            chain,
            appearance: request.visible.then(|| Appearance {
                page: request.page,
                rect: request.rect.filter(usable_rect),
            }),
            ..Default::default()
        };
        let mut tsa = non_empty(request.tsa).map(HttpTsa);
        let mut results = Vec::with_capacity(inputs.len());
        let mut stopped = false;
        for (i, (file, input)) in request.files.into_iter().zip(inputs).enumerate() {
            let mut done = Signed {
                input: file.input,
                saved: None,
                notes: Vec::new(),
                error: None,
            };
            if stopped {
                done.error = Some("No se firmó por el error anterior.".into());
                results.push(done);
                continue;
            }
            let _ = progress.send(i);
            let tsa = tsa.as_mut().map(|t| t as &mut dyn TimestampAuthority);
            let signed = if looks_like_pdf(&input) {
                if request.lt {
                    sign_pdf_lt(&input, &mut signer, &options, tsa, &mut HttpFetch)
                } else {
                    sign_pdf_timestamped(&input, &mut signer, &options, tsa)
                        .map(|s| (s, Vec::new()))
                }
            } else {
                sign_detached(&input, &mut signer, &detached_options, tsa)
                    .map(|s| (s, Vec::new()))
                    .map_err(PdfError::from)
            };
            match signed {
                Ok((bytes, warnings)) => match std::fs::write(&file.output, bytes) {
                    Ok(()) => {
                        for w in &warnings {
                            eprintln!("gancho: {w}");
                        }
                        if !warnings.is_empty() {
                            done.notes.push(
                                "No se pudo guardar el estado de todos los certificados (por \
                                ejemplo, el de una firma anterior o el del sello de tiempo). El \
                                de tu firma sí quedó guardado."
                                    .to_owned(),
                            );
                        }
                        done.saved = Some(file.output);
                    }
                    Err(e) => {
                        done.error = Some(UiError::with_details(
                            "No se pudo guardar el archivo firmado.",
                            e,
                        ));
                    }
                },
                Err(e) => {
                    stopped = fails_every_file(&e);
                    done.error = Some(sign_error(e));
                }
            }
            results.push(done);
        }
        Ok(results)
    })
    .await
}

/// Reads every file of a batch, refusing outputs that would overwrite an
/// original or each other.
fn read_inputs(files: &[SignFile]) -> Result<Vec<Vec<u8>>> {
    if files.is_empty() {
        return Err("Elegí al menos un archivo.".into());
    }
    for (i, f) in files.iter().enumerate() {
        if files.iter().any(|other| same_file(&other.input, &f.output)) {
            return Err(format!(
                "Elegí otro nombre para {}: el original no se sobrescribe.",
                file_name(&f.output)
            )
            .into());
        }
        if files[..i]
            .iter()
            .any(|other| same_file(&other.output, &f.output))
        {
            return Err(format!(
                "Dos archivos se guardarían como {}. Elegí otra carpeta o quitá uno.",
                file_name(&f.output)
            )
            .into());
        }
    }
    files
        .iter()
        .map(|f| {
            std::fs::read(&f.input).map_err(|e| {
                UiError::with_details(&format!("No se pudo abrir {}.", file_name(&f.input)), e)
            })
        })
        .collect()
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .unwrap_or(p.as_os_str())
        .to_string_lossy()
        .into_owned()
}

fn fails_every_file(e: &PdfError) -> bool {
    matches!(
        e,
        PdfError::Cms(CmsError::Sign(_) | CmsError::Timestamp(_)) | PdfError::Ltv(_)
    )
}

fn sign_error(e: PdfError) -> UiError {
    let message = match &e {
        PdfError::Ltv(LtvError::Revoked { at, .. }) => format!(
            "Tu certificado fue revocado el {}. No se puede usar para firmar.",
            &format_utc(*at)[..10]
        ),
        PdfError::Ltv(_) => "No se pudo consultar si tu certificado está vigente. Revisá la \
            conexión a internet y probá de nuevo, o firmá sin validez a largo plazo."
            .to_owned(),
        PdfError::Cms(CmsError::Timestamp(_)) => "No se pudo obtener el \
            sello de tiempo. Revisá la conexión a internet y probá de nuevo, o usá la hora de \
            esta computadora."
            .to_owned(),
        PdfError::Certified => "El autor certificó este PDF sin permitir cambios, así que no se \
            puede firmar de nuevo."
            .to_owned(),
        PdfError::Cms(CmsError::Sign(_)) => "La cédula no pudo firmar. Sacala del lector, \
            volvé a ponerla y probá de nuevo."
            .to_owned(),
        PdfError::Encrypted => "El PDF está protegido con contraseña.".to_owned(),
        _ => "No se pudo firmar el archivo.".to_owned(),
    };
    UiError::with_details(&message, e)
}

/// A box the window could have produced: finite, not inverted, and big
/// enough to hold text.
fn usable_rect([x1, y1, x2, y2]: &[f32; 4]) -> bool {
    [x1, y1, x2, y2].iter().all(|v| v.is_finite()) && x2 - x1 >= 10.0 && y2 - y1 >= 10.0
}

/// The PDF's bytes, for the page preview where the signature is placed.
#[tauri::command]
async fn read_pdf(path: PathBuf) -> Result<tauri::ipc::Response> {
    blocking(move || {
        std::fs::read(&path)
            .map(tauri::ipc::Response::new)
            .map_err(|e| UiError::with_details("No se pudo abrir el PDF.", e))
    })
    .await
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Checks the signatures in a PDF, or a detached signature. For the
/// latter `path` is either the `.p7s` or the signed file, and `other` the
/// counterpart the window asked for when it could not be found next to it.
#[tauri::command]
async fn verify(path: PathBuf, other: Option<PathBuf>) -> Result<Vec<Check>> {
    blocking(move || {
        let bytes = read(&path)?;
        if other.is_none() && looks_like_pdf(&bytes) {
            let reports = verify_pdf(&bytes, &[], &[])
                .map_err(|e| UiError::with_details("No se pudo leer el PDF.", e))?;
            // A PDF without signatures inside may have a `.p7s` next to it.
            if !reports.is_empty() || !p7s_path(&path).is_file() {
                return Ok(reports.iter().map(check_view).collect());
            }
        }

        let (sig_path, signature, data) = if is_signature_name(&path) {
            let data = other.or_else(|| {
                let original = path.with_extension("");
                original.is_file().then_some(original)
            });
            (path, bytes, data.as_deref().map(read).transpose()?)
        } else {
            let sig_path = other.unwrap_or_else(|| p7s_path(&path));
            if !sig_path.is_file() {
                return Err(UiError::needs(
                    "signature",
                    "No se encontró la firma de este archivo. Elegí el archivo .p7s.",
                ));
            }
            (sig_path.clone(), read(&sig_path)?, Some(bytes))
        };
        let report = match verify_detached(&signature, data.as_deref(), &[], &[]) {
            Ok(r) => r,
            Err(VerifyError::NoContent) => {
                return Err(UiError::needs(
                    "data",
                    "Elegí el archivo que se firmó con esta firma.",
                ));
            }
            Err(e) => return Err(UiError::with_details("No se pudo leer la firma.", e)),
        };
        let mut check = check_view(&report);
        check.field = sig_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        Ok(vec![check])
    })
    .await
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| UiError::with_details("No se pudo abrir el archivo.", e))
}

/// `.p7s` and the other names detached CMS signatures go by.
fn is_signature_name(path: &Path) -> bool {
    path.extension().is_some_and(|e| {
        ["p7s", "p7m", "p7b", "sig"].contains(&e.to_string_lossy().to_lowercase().as_str())
    })
}

fn check_view(r: &SignatureReport) -> Check {
    let mut notes = Vec::new();
    let mut note = |ok: bool, text: String| notes.push(Note { ok, text });
    match &r.integrity {
        Ok(()) => note(
            true,
            "El documento no fue modificado desde que se firmó.".into(),
        ),
        Err(e) => note(false, format!("Firma inválida: {e}.")),
    }
    if r.integrity.is_ok() {
        if !r.covers_whole_file && r.changes_after.is_empty() {
            note(
                true,
                "Después de esta firma solo se agregaron otras firmas o datos de validación."
                    .into(),
            );
        }
        if !r.changes_after.is_empty() {
            note(
                false,
                format!(
                    "El documento se modificó después de esta firma: {}.",
                    r.changes_after.join(", ")
                ),
            );
        }
        if r.trusted {
            note(
                true,
                "El certificado encadena a la raíz nacional de Uruguay.".into(),
            );
        } else {
            note(
                false,
                "El certificado no encadena a una raíz de confianza.".into(),
            );
        }
        match r.valid_at_signing_time {
            Some(true) => note(true, "El certificado estaba vigente al firmar.".into()),
            Some(false) => note(false, "El certificado no estaba vigente al firmar.".into()),
            None => {}
        }
        if let Some(ts) = &r.timestamp {
            match (&ts.integrity, ts.trusted) {
                (Ok(()), trusted) => note(
                    trusted,
                    format!(
                        "Sello de tiempo del {} emitido por {}{}",
                        ts.time.map_or_else(|| "?".into(), format_utc),
                        ts.tsa.as_deref().unwrap_or("una autoridad desconocida"),
                        if trusted {
                            "."
                        } else {
                            " (autoridad no confiable)."
                        }
                    ),
                ),
                (Err(e), _) => note(false, format!("Sello de tiempo inválido: {e}.")),
            }
        } else {
            note(
                true,
                "La hora es la de la computadora de quien firmó (sin sello de tiempo).".into(),
            );
        }
        if r.revoked {
            note(
                false,
                "El certificado estaba revocado cuando se firmó.".into(),
            );
        } else if r.revocation.iter().any(|x| {
            x.finding
                .is_some_and(|f| matches!(f.status, Status::Revoked(_)))
        }) {
            note(
                true,
                "El certificado fue revocado después de firmar; la firma sigue valiendo.".into(),
            );
        }
        if r.long_term() {
            note(
                true,
                "Validez a largo plazo: el PDF guarda el estado de los certificados al firmar."
                    .into(),
            );
        }
    }
    notes.sort_by_key(|n| n.ok);
    Check {
        field: r.field.clone(),
        signer: r.signer.clone(),
        time: r
            .signed_at
            .as_deref()
            .map(|t| parse_pdf_date(t).map_or_else(|| t.to_owned(), format_utc)),
        reason: r.reason.clone(),
        location: r.location.clone(),
        valid: r.is_valid(),
        notes,
    }
}

/// Files handed to Gancho by the system ("Open with", double click, or a
/// second launch) that the window hasn't picked up yet.
static OPENED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Queues the files among `paths` and tells the window to pick them up.
/// The window also asks once at startup, so files that arrive before it is
/// ready are not lost.
fn open_files(app: &AppHandle, paths: impl IntoIterator<Item = PathBuf>) {
    let files: Vec<PathBuf> = paths.into_iter().filter(|p| p.is_file()).collect();
    if files.is_empty() {
        return;
    }
    OPENED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .extend(files);
    let _ = app.emit("opened-files", ());
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// File arguments from a launch, resolved against the launch's folder.
fn file_args(args: impl IntoIterator<Item = String>, cwd: &Path) -> Vec<PathBuf> {
    args.into_iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(|a| cwd.join(a))
        .collect()
}

#[tauri::command]
fn take_opened_files() -> Vec<PathBuf> {
    std::mem::take(&mut *OPENED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Card and file work blocks; keep it off the UI thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| UiError::with_details("Algo salió mal. Probá de nuevo.", e))?
}

// --- Updates ---------------------------------------------------------------

/// The update found by `check_update`, kept until the user installs it.
#[derive(Default)]
struct PendingUpdate(Mutex<Option<Update>>);

#[derive(Serialize)]
struct UpdateInfo {
    version: String,
    notes: Option<String>,
}

/// Looks for a newer release. `None` when there is none, when this build
/// has no updater key (local builds), or when the check fails: being
/// offline is no reason to bother anyone.
#[tauri::command]
async fn check_update(app: AppHandle) -> Option<UpdateInfo> {
    let pending = app.try_state::<PendingUpdate>()?;
    let update = match app.updater() {
        Ok(updater) => updater.check().await,
        Err(e) => Err(e),
    };
    let update = update
        .inspect_err(|e| eprintln!("gancho: no se pudo buscar actualizaciones ({e})"))
        .ok()??;
    let info = UpdateInfo {
        version: update.version.clone(),
        notes: non_empty(update.body.clone()),
    };
    *pending.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(update);
    Some(info)
}

/// Downloads the update found by `check_update`, checks its signature,
/// installs it and restarts the app.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<()> {
    let update = app
        .try_state::<PendingUpdate>()
        .and_then(|p| p.0.lock().unwrap_or_else(|e| e.into_inner()).take())
        .ok_or("No hay ninguna actualización para instalar.")?;
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|e| UiError::with_details("No se pudo descargar la actualización.", e))?;
    // Not in the middle of a signature: wait for it to finish.
    let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
    update
        .install(bytes)
        .map_err(|e| UiError::with_details("No se pudo instalar la actualización.", e))?;
    app.restart()
}

/// Whether this build was given an updater public key (the release
/// workflow adds it; see `.github/workflows/release.yml`).
fn updater_configured(config: &tauri::Config) -> bool {
    config
        .plugins
        .0
        .get("updater")
        .and_then(|u| u.get("pubkey"))
        .and_then(|k| k.as_str())
        .is_some_and(|k| !k.trim().is_empty())
}

fn main() {
    let context = tauri::generate_context!();
    let mut builder = tauri::Builder::default()
        // Must come first: a second launch (Windows and Linux open each
        // file with a new process) hands its files to the running window
        // and exits.
        .plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            open_files(app, file_args(args, Path::new(&cwd)));
        }))
        .plugin(tauri_plugin_dialog::init());
    if updater_configured(context.config()) {
        builder = builder
            .plugin(tauri_plugin_updater::Builder::new().build())
            .manage(PendingUpdate::default());
    }
    builder
        .setup(|app| {
            let cwd = std::env::current_dir().unwrap_or_default();
            open_files(app.handle(), file_args(std::env::args(), &cwd));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            card,
            default_output,
            read_pdf,
            sign,
            take_opened_files,
            verify,
            check_update,
            install_update
        ])
        .build(context)
        .expect("error while starting the Gancho window")
        .run(|_app, _event| {
            // macOS hands files over as an event rather than as arguments.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Opened { urls } = _event {
                let paths = urls.iter().filter_map(|u| u.to_file_path().ok());
                open_files(_app, paths);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use gancho_card::native::ReaderFailure;

    #[test]
    fn unresponsive_cedula_next_to_a_yubikey() {
        let e = UiError::from(NativeError::NotACedula(vec![
            ReaderFailure {
                reader: "Generic EMV Smartcard Reader".into(),
                atr: vec![0x3B],
                error: Box::new(NativeError::CardUnresponsive),
            },
            ReaderFailure {
                reader: "Yubico YubiKey OTP+FIDO+CCID".into(),
                atr: vec![0x3B],
                error: Box::new(NativeError::Status {
                    what: "SELECT application",
                    sw: 0x6A82,
                }),
            },
        ]));
        assert_eq!(
            e.message,
            "La cédula no responde. Sacala del lector, volvé a ponerla y tocá Actualizar."
        );
        assert!(e.details.unwrap().contains("YubiKey"));
    }

    /// A `.p7s` pair is found next to each other, and the window is asked
    /// for whichever half is missing.
    #[test]
    fn finds_or_asks_for_the_other_half() {
        use std::process::Command;
        if Command::new("openssl").arg("version").output().is_err() {
            eprintln!("skipping: openssl not installed");
            return;
        }
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gancho-core/tests/fixtures");
        let dir = std::env::temp_dir().join(format!("gancho-desktop-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("solo")).unwrap();
        let data = dir.join("nota.txt");
        std::fs::write(&data, "hola").unwrap();
        let ok = Command::new("openssl")
            .args([
                "cms", "-sign", "-binary", "-outform", "DER", "-md", "sha256", "-in",
            ])
            .arg(&data)
            .arg("-signer")
            .arg(fixtures.join("chain-leaf.der"))
            .arg("-inkey")
            .arg(fixtures.join("chain-leaf-key.pem"))
            .arg("-out")
            .arg(dir.join("nota.txt.p7s"))
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let run = |path: PathBuf, other: Option<PathBuf>| {
            tauri::async_runtime::block_on(verify(path, other))
        };

        for path in [data.clone(), dir.join("nota.txt.p7s")] {
            let checks = run(path, None).unwrap();
            assert_eq!(checks[0].field.as_deref(), Some("nota.txt.p7s"));
            // Intact, but the test CA is not a trusted root.
            assert!(
                checks[0]
                    .notes
                    .iter()
                    .any(|n| n.ok && n.text.contains("no fue modificado"))
            );
            assert!(!checks[0].valid);
        }

        std::fs::copy(&data, dir.join("solo/nota.txt")).unwrap();
        std::fs::copy(dir.join("nota.txt.p7s"), dir.join("solo/firma.p7s")).unwrap();
        let e = run(dir.join("solo/nota.txt"), None).err().unwrap();
        assert_eq!(e.need, Some("signature"));
        let e = run(dir.join("solo/firma.p7s"), None).err().unwrap();
        assert_eq!(e.need, Some("data"));
        let checks = run(dir.join("solo/firma.p7s"), Some(dir.join("solo/nota.txt"))).unwrap();
        assert!(
            checks[0]
                .notes
                .iter()
                .any(|n| n.text.contains("no fue modificado"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn placed_boxes() {
        assert!(usable_rect(&[36.0, 36.0, 256.0, 106.0]));
        assert!(!usable_rect(&[256.0, 36.0, 36.0, 106.0]));
        assert!(!usable_rect(&[36.0, 36.0, 40.0, 106.0]));
        assert!(!usable_rect(&[f32::NAN, 36.0, 256.0, 106.0]));
    }

    #[test]
    fn file_arguments_skip_the_program_and_flags() {
        let args = ["gancho-desktop", "-psn_0_12345", "a.pdf", "/tmp/b.pdf"].map(String::from);
        assert_eq!(
            file_args(args, Path::new("/home/ana")),
            [
                PathBuf::from("/home/ana/a.pdf"),
                PathBuf::from("/tmp/b.pdf")
            ]
        );
    }

    #[test]
    fn batch_outputs_must_not_collide() {
        let dir = std::env::temp_dir().join(format!("gancho-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.pdf"), dir.join("b.pdf"));
        std::fs::write(&a, b"%PDF").unwrap();
        std::fs::write(&b, b"%PDF").unwrap();
        let file = |input: &Path, output: &Path| SignFile {
            input: input.into(),
            output: output.into(),
        };
        let out = dir.join("out.pdf");
        assert!(read_inputs(&[file(&a, &out), file(&b, &out)]).is_err());
        assert!(read_inputs(&[file(&a, &b), file(&b, &out)]).is_err());
        assert_eq!(
            read_inputs(&[file(&a, &out), file(&b, &dir.join("b-firmado.pdf"))])
                .unwrap()
                .len(),
            2
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_other_cards() {
        let e = UiError::from(NativeError::NotACedula(vec![ReaderFailure {
            reader: "Yubico YubiKey OTP+FIDO+CCID".into(),
            atr: vec![0x3B],
            error: Box::new(NativeError::Status {
                what: "SELECT application",
                sw: 0x6A82,
            }),
        }]));
        assert_eq!(
            e.message,
            "No se encontró la cédula. Poné la cédula en el lector y tocá Actualizar."
        );
    }

    #[test]
    fn updater_needs_a_public_key() {
        let config = |json: &str| -> tauri::Config {
            serde_json::from_str(&format!(
                r#"{{"identifier": "uy.gancho.test", "plugins": {json}}}"#
            ))
            .unwrap()
        };
        assert!(!updater_configured(&config("{}")));
        assert!(!updater_configured(&config(
            r#"{"updater": {"endpoints": ["https://example.com/latest.json"]}}"#
        )));
        assert!(!updater_configured(&config(
            r#"{"updater": {"pubkey": " "}}"#
        )));
        assert!(updater_configured(&config(
            r#"{"updater": {"pubkey": "dW50cnVzdGVk"}}"#
        )));
        // The committed configuration has no key: local builds never update.
        assert!(!updater_configured(
            &serde_json::from_str(include_str!("../tauri.conf.json")).unwrap()
        ));
    }
}
