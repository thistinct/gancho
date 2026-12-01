// Window logic. Card and file work happens in Rust (src/main.rs) through
// `invoke`; this file only collects input and shows results.

const { invoke, Channel } = window.__TAURI__.core;
const { open, save } = window.__TAURI__.dialog;
const { listen } = window.__TAURI__.event;
const { getCurrentWebview } = window.__TAURI__.webview;

const $ = (id) => document.getElementById(id);
const pdfFilter = [{ name: "PDF", extensions: ["pdf"] }];
const p7sFilter = [{ name: "Firma", extensions: ["p7s"] }];
const baseName = (p) => p.split(/[\\/]/).pop();

// Files to sign, each with where its signature goes and whether it is a
// PDF (signed inside) rather than any other file (signed into a separate
// .p7s).
let files = [];
// Folder for the signed copies of a batch; null means next to each original.
let folder = null;
// Save path picked for a single file; null means the default name.
let singleOutput = null;
let card = null;
let signing = false;

const anyPdf = () => files.some((f) => f.pdf);
// The PDF whose page preview places the visible signature.
const previewInput = () => files.find((f) => f.pdf)?.input ?? null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, attrs);
  node.append(...children);
  return node;
}

// Shows an error from Rust: a short message, with the technical details
// (reader names, card answers) folded away for when someone asks for them.
function showError(target, e, prefix = "") {
  const message = e?.message ?? `${prefix}${e}`;
  target.className = "bad";
  target.replaceChildren(message);
  if (e?.details) {
    target.append(
      el(
        "details",
        { className: "error-details" },
        el("summary", { textContent: "Detalles" }),
        el("pre", { textContent: e.details }),
      ),
    );
  }
}

// --- Card -----------------------------------------------------------------

async function refreshCard() {
  $("refresh").disabled = true;
  $("card-status").textContent = "Buscando la cédula…";
  $("card-status").className = "muted";
  $("card-status").hidden = false;
  $("card-details").hidden = true;
  card = null;
  try {
    card = await invoke("card");
    $("card-name").textContent = card.name ?? card.subject;
    $("card-validity").textContent = `${card.valid_from.slice(0, 10)} al ${card.valid_until.slice(0, 10)}`;
    $("card-validity").className = card.expired ? "bad" : "";
    if (card.expired) $("card-validity").textContent += " (vencido)";
    $("card-pin").textContent = card.pin_blocked
      ? "bloqueado"
      : card.pin_tries == null
        ? "ya ingresado"
        : `${card.pin_tries} intentos disponibles`;
    $("card-pin").className = card.pin_blocked || card.pin_tries === 1 ? "bad" : "";
    $("card-status").hidden = true;
    $("card-details").hidden = false;
    $("sig-name").textContent = card.name ?? "tu nombre";
  } catch (e) {
    showError($("card-status"), e);
  }
  $("refresh").disabled = false;
  updateSignButton();
}

// --- Sign -----------------------------------------------------------------

function updateSignButton() {
  const pinOk = /^[0-9]{4,8}$/.test($("pin").value);
  const ready = files.length > 0 && card && !card.pin_blocked && pinOk && !signing;
  $("sign-button").disabled = !ready;
  $("sign-button").textContent = files.length > 1 ? `Firmar ${files.length} archivos` : "Firmar";
}

async function updateOutputs() {
  for (const f of files) {
    const target = await invoke("default_output", { input: f.input, folder });
    f.output = target.path;
    f.pdf = target.pdf;
  }
  if (files.length === 1 && singleOutput) files[0].output = singleOutput;
  renderFiles();
  if (previewInput() !== place.input) loadPreview();
  else updatePlacement();
}

function renderFiles() {
  const list = $("file-list");
  list.hidden = files.length === 0;
  list.replaceChildren(
    ...files.map((f) =>
      el(
        "li",
        {},
        el("span", { textContent: baseName(f.input), title: f.input }),
        el("button", {
          type: "button",
          className: "link",
          textContent: "Quitar",
          disabled: signing,
          onclick: () => removeFile(f.input),
        }),
      ),
    ),
  );
  $("input-hint").textContent = files.length
    ? "Podés agregar más o arrastrarlos acá"
    : "o arrastralos a esta ventana";
  $("pick-input").textContent = files.length ? "Agregar archivos…" : "Elegir archivos…";
  for (const node of document.querySelectorAll(".pdf-only")) node.hidden = files.length > 0 && !anyPdf();
  $("detached-note").hidden = !files.some((f) => !f.pdf);
  $("output-row").hidden = files.length === 0;
  if (files.length === 1) {
    $("output-label").textContent = "Se guarda como";
    $("output-name").textContent = baseName(files[0].output);
    $("reset-output").hidden = true;
  } else if (files.length > 1) {
    $("output-label").textContent = "Se guardan";
    $("output-name").textContent = folder ? `en ${baseName(folder)}` : "junto a cada original";
    $("reset-output").hidden = !folder;
  }
  updateSignButton();
}

async function addFiles(paths) {
  if (signing) return;
  for (const input of paths) {
    if (!files.some((f) => f.input === input)) files.push({ input, output: null, pdf: false });
  }
  if (files.length > 1) singleOutput = null;
  $("sign-result").textContent = "";
  await updateOutputs();
}

async function removeFile(input) {
  files = files.filter((f) => f.input !== input);
  if (files.length <= 1) singleOutput = null;
  await updateOutputs();
}

async function pickInput() {
  const picked = await open({ multiple: true });
  if (!picked) return;
  await addFiles(Array.isArray(picked) ? picked : [picked]);
}

async function pickOutput() {
  if (files.length === 1) {
    const [f] = files;
    const path = await save({ defaultPath: f.output, filters: f.pdf ? pdfFilter : p7sFilter });
    if (!path) return;
    singleOutput = path;
  } else {
    const dir = await open({ directory: true, defaultPath: folder ?? undefined });
    if (!dir) return;
    folder = dir;
  }
  await updateOutputs();
}

async function resetOutput() {
  folder = null;
  await updateOutputs();
}

async function sign(event) {
  event.preventDefault();
  const result = $("sign-result");
  const pin = $("pin").value;
  const batch = files.map(({ input, output }) => ({ input, output }));
  const useTsa = timeSource() === "tsa";
  const lt = $("lt").checked;
  const working = useTsa || lt ? "Firmando y consultando por internet" : "Firmando";
  $("pin").value = "";
  signing = true;
  renderFiles();
  $("refresh").disabled = true;
  result.className = "muted";
  result.textContent = `${working}…`;
  const progress = new Channel();
  progress.onmessage = (i) => {
    if (batch.length > 1) result.textContent = `${working} ${i + 1} de ${batch.length}…`;
  };
  try {
    const outcomes = await invoke("sign", {
      request: {
        files: batch,
        pin,
        reason: $("reason").value,
        location: $("location").value,
        visible: anyPdf() && $("visible").checked,
        // The last page is the default, so it stays the last page of
        // every PDF in a batch, whatever its length.
        page: place.doc && place.page !== place.count ? place.page : null,
        rect: place.doc ? place.rect : null,
        tsa: useTsa ? $("tsa").value : null,
        lt: anyPdf() && lt,
      },
      progress,
    });
    showOutcomes(outcomes);
    // Keep only what still needs signing, so it can be retried.
    const signed = new Set(outcomes.filter((o) => o.saved).map((o) => o.input));
    files = files.filter((f) => !signed.has(f.input));
    if (files.length <= 1) singleOutput = null;
  } catch (e) {
    showError(result, e, "No se pudo firmar: ");
  }
  signing = false;
  await updateOutputs();
  // The tries counter may have changed either way.
  await refreshCard();
}

function showOutcomes(outcomes) {
  const result = $("sign-result");
  const notes = (o) => o.notes.map((n) => el("div", { className: "muted", textContent: n }));
  if (outcomes.length === 1) {
    const [o] = outcomes;
    if (o.saved) {
      result.className = "ok";
      result.replaceChildren(`Listo: ${o.saved}`, ...notes(o));
    } else {
      showError(result, o.error);
    }
    return;
  }
  const failed = outcomes.filter((o) => o.error).length;
  result.className = failed ? "bad" : "ok";
  result.replaceChildren(
    failed
      ? `Se firmaron ${outcomes.length - failed} de ${outcomes.length} archivos.`
      : `Listo: se firmaron los ${outcomes.length} archivos.`,
    el(
      "ul",
      { className: "results" },
      ...outcomes.map((o) => {
        const li = el("li");
        if (o.saved) {
          li.className = "ok";
          li.append(`✓ ${baseName(o.saved)}`, ...notes(o));
        } else {
          showError(li, o.error);
          li.prepend(`✗ ${baseName(o.input)}: `);
        }
        return li;
      }),
    ),
  );
}

// --- Placing the visible signature ------------------------------------------
//
// The chosen page is drawn with pdf.js (vendored in ui/vendor/pdfjs) and the
// box is dragged over it. The box lives in PDF points (`place.rect`, as
// x1,y1,x2,y2 from the page's lower-left corner), the same numbers the CLI
// takes with --rect; screen positions are derived from it on every redraw.

const DEFAULT_BOX = { width: 220, height: 70, margin: 36 }; // points, as gancho-core
const MIN_BOX = { width: 60, height: 24 };
const MAX_PREVIEW_HEIGHT = 440;

let pdfjs = null;
const place = {
  input: null, // the file being previewed
  doc: null, // the PDF as pdf.js opened it
  page: 1,
  count: 0,
  rect: null,
  viewport: null, // the page as drawn: points ↔ CSS pixels
  task: null, // the drawing in progress
  loading: 0, // bumped per file, so a late load for an old file is dropped
  failed: false, // pdf.js could not open the file; the default spot is used
};

async function loadPreview() {
  const loading = ++place.loading;
  const input = previewInput();
  place.doc?.loadingTask.destroy();
  Object.assign(place, { input, doc: null, rect: null, viewport: null, failed: false });
  updatePlacement();
  // Other files are signed into a separate .p7s, with nothing to place.
  if (!input) return;
  try {
    if (!pdfjs) {
      pdfjs = await import("./vendor/pdfjs/pdf.min.mjs");
      pdfjs.GlobalWorkerOptions.workerSrc = "vendor/pdfjs/pdf.worker.min.mjs";
    }
    const data = await invoke("read_pdf", { path: input });
    const doc = await pdfjs.getDocument({ data: new Uint8Array(data) }).promise;
    if (loading !== place.loading) return doc.loadingTask.destroy();
    Object.assign(place, { doc, count: doc.numPages, page: doc.numPages });
    updatePlacement();
    await showPage();
  } catch (e) {
    if (loading !== place.loading) return;
    console.error("gancho: preview", e);
    place.failed = true;
    updatePlacement();
  }
}

function updatePlacement() {
  $("placement").hidden = !anyPdf() || !$("visible").checked || !(place.doc || place.failed);
  for (const id of ["page-view", "page-prev", "page-next", "page-label"]) $(id).hidden = place.failed;
  const pdfs = files.filter((f) => f.pdf).length;
  $("placement-hint").textContent = place.failed
    ? "No se pudo mostrar la vista previa. La firma va abajo a la izquierda de la última página."
    : pdfs > 1
      ? `Arrastrá el recuadro hasta donde va la firma; va en el mismo lugar en los ${pdfs} PDFs (en la última página de cada uno, salvo que elijas otra). Tirá de la esquina para cambiar el tamaño.`
      : "Arrastrá el recuadro hasta donde va la firma. Tirá de la esquina para cambiar el tamaño.";
  const shown = pdfs > 1 && place.input ? ` de ${baseName(place.input)}` : "";
  $("page-label").textContent = `Página ${place.page} de ${place.count}${shown}`;
  $("page-prev").disabled = place.page <= 1;
  $("page-next").disabled = place.page >= place.count;
}

async function showPage() {
  if (!place.doc || $("placement").hidden) return;
  const doc = place.doc;
  const page = await doc.getPage(place.page);
  if (doc !== place.doc) return;
  const natural = page.getViewport({ scale: 1 });
  const room = $("page-view").clientWidth - 22; // padding and border
  const scale = Math.min(room / natural.width, MAX_PREVIEW_HEIGHT / natural.height);
  const viewport = page.getViewport({ scale });
  const ratio = window.devicePixelRatio || 1;
  const canvas = $("page-canvas");

  place.task?.cancel();
  canvas.width = Math.floor(viewport.width * ratio);
  canvas.height = Math.floor(viewport.height * ratio);
  canvas.style.width = `${viewport.width}px`;
  canvas.style.height = `${viewport.height}px`;
  place.viewport = viewport;

  if (!place.rect) {
    // Bottom-left of the page as shown, like the CLI's default.
    const s = viewport.scale;
    const w = Math.min(DEFAULT_BOX.width * s, viewport.width);
    const h = Math.min(DEFAULT_BOX.height * s, viewport.height);
    const m = DEFAULT_BOX.margin * s;
    const left = Math.max(0, Math.min(m, viewport.width - w));
    const top = Math.max(0, viewport.height - h - m);
    setBox({ left, top, width: w, height: h });
  } else {
    setBox(boxOnScreen());
  }

  place.task = page.render({ canvas, canvasContext: canvas.getContext("2d"), viewport,
    transform: ratio === 1 ? null : [ratio, 0, 0, ratio, 0, 0] });
  try {
    await place.task.promise;
  } catch (e) {
    if (e?.name !== "RenderingCancelledException") throw e;
  }
}

// `place.rect` as a box on the canvas, in CSS pixels.
function boxOnScreen() {
  const [px1, py1, px2, py2] = place.rect;
  const [x1, y1] = place.viewport.convertToViewportPoint(px1, py1);
  const [x2, y2] = place.viewport.convertToViewportPoint(px2, py2);
  return {
    left: Math.min(x1, x2),
    top: Math.min(y1, y2),
    width: Math.abs(x2 - x1),
    height: Math.abs(y2 - y1),
  };
}

// Puts the box on screen, kept inside the page, and stores it in points.
function setBox({ left, top, width, height }) {
  const vp = place.viewport;
  const minW = Math.min(MIN_BOX.width * vp.scale, vp.width);
  const minH = Math.min(MIN_BOX.height * vp.scale, vp.height);
  width = Math.min(Math.max(width, minW), vp.width);
  height = Math.min(Math.max(height, minH), vp.height);
  left = Math.min(Math.max(left, 0), vp.width - width);
  top = Math.min(Math.max(top, 0), vp.height - height);

  const box = $("sig-box");
  box.style.left = `${left}px`;
  box.style.top = `${top}px`;
  box.style.width = `${width}px`;
  box.style.height = `${height}px`;

  const [ax, ay] = vp.convertToPdfPoint(left, top + height);
  const [bx, by] = vp.convertToPdfPoint(left + width, top);
  const round = (v) => Math.round(v * 10) / 10;
  place.rect = [Math.min(ax, bx), Math.min(ay, by), Math.max(ax, bx), Math.max(ay, by)].map(round);
}

// Drags the box (from its body) or resizes it (from the corner handle).
function startDrag(event) {
  if (event.button !== 0 || !place.viewport) return;
  event.preventDefault();
  const box = $("sig-box");
  box.focus();
  box.setPointerCapture(event.pointerId);
  const resizing = event.target === $("sig-handle");
  const start = { x: event.clientX, y: event.clientY, ...boxOnScreen() };
  const move = (e) => {
    const dx = e.clientX - start.x;
    const dy = e.clientY - start.y;
    setBox(
      resizing
        ? { ...start, width: start.width + dx, height: start.height + dy }
        : { ...start, left: start.left + dx, top: start.top + dy },
    );
  };
  const end = () => {
    box.removeEventListener("pointermove", move);
    box.removeEventListener("pointerup", end);
    box.removeEventListener("pointercancel", end);
  };
  box.addEventListener("pointermove", move);
  box.addEventListener("pointerup", end);
  box.addEventListener("pointercancel", end);
}

// Arrow keys move the box; with Shift they resize it.
function nudgeBox(event) {
  const step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[event.key];
  if (!step || !place.viewport) return;
  event.preventDefault();
  const [dx, dy] = step.map((v) => v * 5);
  const b = boxOnScreen();
  setBox(
    event.shiftKey
      ? { ...b, width: b.width + dx, height: b.height - dy }
      : { ...b, left: b.left + dx, top: b.top + dy },
  );
}

function turnPage(delta) {
  const page = Math.min(Math.max(place.page + delta, 1), place.count);
  if (page === place.page) return;
  place.page = page;
  updatePlacement();
  showPage();
}

let resizeTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(showPage, 150);
});

// --- Verify ---------------------------------------------------------------

// A signed PDF, a .p7s, or a file with its .p7s next to it. When the
// other half of a .p7s pair isn't next to it, Rust asks for it (`need`).
async function pickVerify() {
  const path = await open({ multiple: false });
  if (path) await verifyPath(path);
}

async function verifyPath(path) {
  $("verify-name").textContent = baseName(path);
  $("verify-name").className = "";
  const out = $("verify-result");
  out.replaceChildren(el("p", { className: "muted", textContent: "Verificando…" }));
  try {
    let checks;
    try {
      checks = await invoke("verify", { path, other: null });
    } catch (e) {
      if (!e?.need) throw e;
      out.replaceChildren(el("p", { className: "muted", textContent: e.message }));
      const other = await open({
        multiple: false,
        title: e.message,
        filters: e.need === "signature" ? p7sFilter : undefined,
      });
      if (!other) return;
      $("verify-name").textContent = `${baseName(path)} + ${baseName(other)}`;
      out.replaceChildren(el("p", { className: "muted", textContent: "Verificando…" }));
      checks = await invoke("verify", { path, other });
    }
    if (checks.length === 0) {
      out.replaceChildren(el("p", { className: "bad", textContent: "Este PDF no tiene firmas." }));
      return;
    }
    out.replaceChildren(...checks.map(renderCheck));
  } catch (e) {
    const p = el("p");
    showError(p, e, "No se pudo verificar: ");
    out.replaceChildren(p);
  }
}

function renderCheck(c, i, all) {
  const lines = [
    c.signer && `Firmante: ${c.signer}`,
    c.time && `Fecha: ${c.time}`,
    c.reason && `Motivo: ${c.reason}`,
    c.location && `Lugar: ${c.location}`,
  ].filter(Boolean);
  return el(
    "div",
    { className: "sig" },
    el("h3", {
      className: c.valid ? "ok" : "bad",
      textContent: `${c.valid ? "✓ Firma válida" : "✗ Firma no válida"} (${all.length > 1 ? `${i + 1} de ${all.length}, ` : ""}${c.field ?? `firma ${i + 1}`})`,
    }),
    ...lines.map((t) => el("div", { className: "muted", textContent: t })),
    el("ul", {}, ...c.notes.map((n) => el("li", { className: n.ok ? "" : "bad", textContent: n.text }))),
  );
}

// --- Updates --------------------------------------------------------------

// Asks once at startup whether a newer version was released. Rust returns
// null when there is none or the check failed, so nothing shows then.
async function checkUpdate() {
  const update = await invoke("check_update").catch(() => null);
  if (!update) return;
  $("update-text").textContent = `Hay una versión nueva de Gancho (${update.version}).`;
  $("update-text").title = update.notes ?? "";
  $("update").hidden = false;
}

async function installUpdate() {
  $("update-install").disabled = true;
  $("update-later").hidden = true;
  $("update-text").className = "muted";
  $("update-text").textContent = "Descargando la actualización…";
  try {
    // Gancho restarts on the new version when this succeeds.
    await invoke("install_update");
  } catch (e) {
    showError($("update-text"), e);
  }
}

// --- Wiring ---------------------------------------------------------------

// --- Files from outside: drag-and-drop and "Open with Gancho" -------------

const signTabShown = () => !$("sign").hidden;

function showDropOverlay(paths) {
  $("drop-text").textContent = !signTabShown()
    ? "Soltá el archivo para verificarlo"
    : paths.length === 1
      ? "Soltá el archivo para firmarlo"
      : `Soltá los ${paths.length} archivos para firmarlos`;
  $("drop-overlay").hidden = false;
}

async function dropped(paths) {
  $("drop-overlay").hidden = true;
  if (!paths.length) return;
  if (signTabShown()) await addFiles(paths);
  else await verifyPath(paths[0]);
}

getCurrentWebview().onDragDropEvent(({ payload }) => {
  if (payload.type === "enter") showDropOverlay(payload.paths);
  else if (payload.type === "leave") $("drop-overlay").hidden = true;
  else if (payload.type === "drop") dropped(payload.paths);
});

// Files opened with Gancho from Finder or Explorer go to the signing list.
async function takeOpenedFiles() {
  const paths = await invoke("take_opened_files");
  if (!paths.length) return;
  showTab("sign");
  await addFiles(paths);
}

function showTab(name) {
  const signing = name === "sign";
  $("tab-sign").setAttribute("aria-selected", signing);
  $("tab-verify").setAttribute("aria-selected", !signing);
  $("sign").hidden = !signing;
  $("verify").hidden = signing;
}

$("refresh").addEventListener("click", refreshCard);
$("tab-sign").addEventListener("click", () => showTab("sign"));
$("tab-verify").addEventListener("click", () => showTab("verify"));
$("pick-input").addEventListener("click", pickInput);
$("pick-output").addEventListener("click", pickOutput);
$("reset-output").addEventListener("click", resetOutput);
$("pick-verify").addEventListener("click", pickVerify);
$("pin").addEventListener("input", updateSignButton);
$("visible").addEventListener("change", () => {
  updatePlacement();
  showPage();
});
$("page-prev").addEventListener("click", () => turnPage(-1));
$("page-next").addEventListener("click", () => turnPage(1));
$("sig-box").addEventListener("pointerdown", startDrag);
$("sig-box").addEventListener("keydown", nudgeBox);
function timeSource() {
  return document.querySelector('input[name="time"]:checked').value;
}
for (const radio of document.querySelectorAll('input[name="time"]')) {
  radio.addEventListener("change", () => ($("tsa-row").hidden = timeSource() !== "tsa"));
}
$("sign").addEventListener("submit", sign);
$("update-install").addEventListener("click", installUpdate);
$("update-later").addEventListener("click", () => ($("update").hidden = true));

refreshCard();
listen("opened-files", takeOpenedFiles).then(takeOpenedFiles);
checkUpdate();
