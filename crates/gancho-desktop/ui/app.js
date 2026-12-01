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
// The file picked in the list, shown in the middle of the window.
let selected = null;

const anyPdf = () => files.some((f) => f.pdf);
const selectedFile = () => files.find((f) => f.input === selected) ?? null;
// The PDF whose page preview places the visible signature: the picked one,
// or the first PDF while a file that isn't one is picked.
const previewInput = () =>
  (selectedFile()?.pdf ? selected : files.find((f) => f.pdf)?.input) ?? null;
const extension = (p) => (/\.([^.\\/]{1,5})$/.exec(p)?.[1] ?? "").toUpperCase();

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, attrs);
  node.append(...children);
  return node;
}

// Shows an error from Rust: a short message, with the technical details
// (reader names, card answers) folded away for when someone asks for them.
function showError(target, e, prefix = "", className = "bad") {
  const message = e?.message ?? `${prefix}${e}`;
  target.className = className;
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
  setChip("busy", "Buscando la cédula…");
  $("card-status").textContent = "Buscando la cédula…";
  $("card-status").className = "muted";
  $("card-status").hidden = false;
  $("card-details").hidden = true;
  card = null;
  try {
    card = await invoke("card");
    const name = card.name ?? card.subject;
    $("card-name").textContent = name;
    $("card-validity").textContent = `${card.valid_from.slice(0, 10)} al ${card.valid_until.slice(0, 10)}`;
    $("card-validity").className = card.expired ? "bad" : "";
    if (card.expired) $("card-validity").textContent += " (vencido)";
    const pin = card.pin_blocked
      ? "PIN bloqueado"
      : card.pin_tries == null
        ? "PIN ya ingresado"
        : card.pin_tries === 1
          ? "queda 1 intento de PIN"
          : `${card.pin_tries} intentos de PIN`;
    $("card-pin").textContent = pin;
    $("card-pin").className = card.pin_blocked || card.pin_tries === 1 ? "bad" : "";
    $("card-reader").textContent = card.reader;
    $("card-status").hidden = true;
    $("card-details").hidden = false;
    $("sig-name").textContent = card.name ?? "tu nombre";
    const state = card.pin_blocked ? "bad" : card.expired || card.pin_tries === 1 ? "warn" : "ok";
    setChip(state, card.expired ? `${name} · certificado vencido` : `${name} · ${pin}`);
    // A blocked PIN stops all signing, so it doesn't wait for a click.
    if (card.pin_blocked) showCardPanel(true);
  } catch (e) {
    showError($("card-status"), e);
    // The whole message is in the panel; the top bar only says where to look.
    setChip("bad", "Revisá la cédula");
    showCardPanel(true);
  }
  $("refresh").disabled = false;
  updateSignButton();
}

// The card's state sits in the top bar; its details open below it.
function setChip(state, text) {
  $("card-chip").dataset.state = state;
  $("card-chip-text").textContent = text;
  $("card-chip").title = text;
}

function showCardPanel(show) {
  $("card").hidden = !show;
  $("card-chip").setAttribute("aria-expanded", show);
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
  else updateStage();
}

function renderFiles() {
  if (!selectedFile()) selected = files[0]?.input ?? null;
  const list = $("file-list");
  list.hidden = files.length === 0;
  list.replaceChildren(
    ...files.map((f) => {
      const ext = extension(f.input);
      const li = el(
        "li",
        { title: f.input, onclick: () => selectFile(f.input) },
        el("span", { className: `badge${f.pdf ? " pdf" : ""}`, textContent: ext || "ARCH" }),
        el(
          "span",
          { className: "meta" },
          el("span", { className: "name", textContent: baseName(f.input) }),
          el("span", { className: "out", textContent: f.output ? `→ ${baseName(f.output)}` : "" }),
        ),
        el("button", {
          type: "button",
          className: "remove",
          textContent: "×",
          title: "Quitar",
          ariaLabel: `Quitar ${baseName(f.input)}`,
          disabled: signing,
          onclick: (e) => {
            e.stopPropagation();
            removeFile(f.input);
          },
        }),
      );
      li.setAttribute("aria-current", f.input === selected);
      return li;
    }),
  );
  $("files-cap").textContent = files.length ? `Archivos · ${files.length}` : "Archivos";
  $("input-hint").textContent = files.length ? "Arrastrá más archivos acá" : "Arrastrá archivos a esta ventana";
  for (const node of document.querySelectorAll(".pdf-only")) node.hidden = files.length > 0 && !anyPdf();
  $("output-row").hidden = files.length === 0;
  if (files.length === 1) {
    $("output-label").textContent = "Se guarda como";
    $("output-name").textContent = baseName(files[0].output ?? "");
    $("output-name").className = "typed";
    $("reset-output").hidden = true;
  } else if (files.length > 1) {
    $("output-label").textContent = "Se guardan";
    $("output-name").textContent = folder ? baseName(folder) : "junto a cada original";
    $("output-name").className = folder ? "typed" : "";
    $("output-label").textContent = folder ? "Se guardan en" : "Se guardan";
    $("reset-output").hidden = !folder;
  }
  $("pick-output").textContent = files.length > 1 ? "Elegir carpeta…" : "Cambiar…";
  updateSignButton();
}

function selectFile(input) {
  if (input === selected) return;
  selected = input;
  renderFiles();
  if (previewInput() !== place.input) loadPreview();
  else {
    updateStage();
    showPage();
  }
}

async function addFiles(paths) {
  if (signing) return;
  for (const input of paths) {
    if (!files.some((f) => f.input === input)) files.push({ input, output: null, pdf: false });
  }
  if (files.length > 1) singleOutput = null;
  if (!signing) setResult(null);
  selected = paths.find((p) => files.some((f) => f.input === p)) ?? selected;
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
  $("sign-button").textContent = "Firmando…";
  setResult("muted", `${working}…`);
  const progress = new Channel();
  progress.onmessage = (i) => {
    if (batch.length > 1) {
      result.textContent = `${working} ${i + 1} de ${batch.length}…`;
      $("sign-button").textContent = `Firmando ${i + 1} de ${batch.length}…`;
    }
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
    showError(result, e, "No se pudo firmar: ", "banner bad");
  }
  signing = false;
  await updateOutputs();
  // The tries counter may have changed either way.
  await refreshCard();
}

// The banner above the page: progress while signing, then what happened.
// `null` hides it.
function setResult(kind, ...content) {
  const result = $("sign-result");
  result.hidden = kind == null;
  result.className = `banner ${kind ?? ""}`;
  result.replaceChildren(...content);
  // The page gets more or less room.
  showPage();
}

function showOutcomes(outcomes) {
  const result = $("sign-result");
  const notes = (o) => o.notes.map((n) => el("div", { className: "muted", textContent: n }));
  if (outcomes.length === 1) {
    const [o] = outcomes;
    if (o.saved) setResult("ok", `✓ Firmado: ${o.saved}`, ...notes(o));
    else {
      setResult("bad");
      showError(result, o.error, "", "banner bad");
    }
    return;
  }
  const failed = outcomes.filter((o) => o.error).length;
  setResult(
    failed ? "bad" : "ok",
    failed
      ? `Se firmaron ${outcomes.length - failed} de ${outcomes.length} archivos. Los que fallaron siguen en la lista.`
      : `✓ Se firmaron los ${outcomes.length} archivos.`,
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
  // The box keeps its spot when another PDF of the batch is shown: it goes
  // in the same place in all of them.
  Object.assign(place, { input, doc: null, viewport: null, failed: false });
  updateStage();
  // Other files are signed into a separate .p7s, with nothing to place.
  if (!input) {
    place.rect = null;
    return;
  }
  try {
    if (!pdfjs) {
      pdfjs = await import("./vendor/pdfjs/pdf.min.mjs");
      pdfjs.GlobalWorkerOptions.workerSrc = "vendor/pdfjs/pdf.worker.min.mjs";
    }
    const data = await invoke("read_pdf", { path: input });
    const doc = await pdfjs.getDocument({ data: new Uint8Array(data) }).promise;
    if (loading !== place.loading) return doc.loadingTask.destroy();
    Object.assign(place, { doc, count: doc.numPages, page: doc.numPages });
    updateStage();
    await showPage();
  } catch (e) {
    if (loading !== place.loading) return;
    console.error("gancho: preview", e);
    place.failed = true;
    updateStage();
  }
}

// What the middle of the window shows: a place to drop files, the page of
// the picked PDF with the signature box, or a note for files signed into a
// separate .p7s.
function updateStage() {
  const f = selectedFile();
  $("empty").hidden = files.length > 0;
  $("detached").hidden = !f || f.pdf;
  $("preview").hidden = !f?.pdf;
  if (f && !f.pdf) $("detached-name").textContent = baseName(f.output ?? `${f.input}.p7s`);
  if (!f?.pdf) return;

  const visible = $("visible").checked;
  $("preview-name").textContent = place.input ? baseName(place.input) : "";
  $("page-view").hidden = !place.doc;
  $("pager").hidden = !place.doc || place.failed;
  $("sheet").classList.toggle("no-box", !visible);
  const pdfs = files.filter((p) => p.pdf).length;
  $("placement-hint").textContent = !visible
    ? "La firma va en el documento pero no se ve en ninguna página."
    : place.failed
      ? "No se pudo mostrar la vista previa. La firma va abajo a la izquierda de la última página."
      : !place.doc
        ? "Cargando la página…"
        : pdfs > 1
          ? `Arrastrá el recuadro hasta donde va la firma. Va en el mismo lugar en los ${pdfs} PDFs (en la última página de cada uno, salvo que elijas otra).`
          : "Arrastrá el recuadro hasta donde va la firma; tirá de la esquina para cambiar el tamaño.";
  $("page-label").textContent = `${place.page} de ${place.count}`;
  $("page-prev").disabled = place.page <= 1;
  $("page-next").disabled = place.page >= place.count;
}

async function showPage() {
  if (!place.doc || $("preview").hidden || $("page-view").hidden) return;
  const doc = place.doc;
  const page = await doc.getPage(place.page);
  if (doc !== place.doc) return;
  const natural = page.getViewport({ scale: 1 });
  const view = $("page-view");
  const width = view.clientWidth - 36; // padding
  const height = view.clientHeight - 36;
  const scale = Math.max(0.1, Math.min(width / natural.width, height / natural.height));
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
  updateStage();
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
  $("verify-name").className = "typed";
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
      out.replaceChildren(el("div", { className: "bad-box bad", textContent: "Este PDF no tiene firmas." }));
      return;
    }
    out.replaceChildren(...checks.map(renderCheck));
  } catch (e) {
    const box = el("div");
    showError(box, e, "No se pudo verificar: ", "bad-box bad");
    out.replaceChildren(box);
  }
}

function renderCheck(c, i, all) {
  const rows = [
    ["Firmante", c.signer],
    ["Fecha", c.time],
    ["Motivo", c.reason],
    ["Lugar", c.location],
  ].filter(([, v]) => v);
  const which = all.length > 1 ? `Firma ${i + 1} de ${all.length}` : "";
  const field = c.field ?? "";
  return el(
    "article",
    { className: `report${c.valid ? "" : " invalid"}` },
    el(
      "div",
      { className: "report-head" },
      el("div", { className: "seal", textContent: c.valid ? "✓" : "✗", ariaHidden: "true" }),
      el(
        "div",
        {},
        el("h3", { textContent: c.valid ? "Firma válida" : "Firma no válida" }),
        el("p", { textContent: [which, field].filter(Boolean).join(" · ") }),
      ),
    ),
    rows.length
      ? el("dl", {}, ...rows.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })]))
      : "",
    c.notes.length
      ? el("ul", { className: "checks" }, ...c.notes.map((n) => el("li", { className: n.ok ? "" : "bad", textContent: n.text })))
      : "",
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
$("pick-input-big").addEventListener("click", pickInput);
$("card-chip").addEventListener("click", () => showCardPanel($("card").hidden));
document.addEventListener("click", (e) => {
  if (!$("card").hidden && !e.target.closest(".card-wrap")) showCardPanel(false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("card").hidden) {
    showCardPanel(false);
    $("card-chip").focus();
  }
});
$("pick-output").addEventListener("click", pickOutput);
$("reset-output").addEventListener("click", resetOutput);
$("pick-verify").addEventListener("click", pickVerify);
$("pin").addEventListener("input", updateSignButton);
$("visible").addEventListener("change", updateStage);
$("page-prev").addEventListener("click", () => turnPage(-1));
$("page-next").addEventListener("click", () => turnPage(1));
$("sig-box").addEventListener("pointerdown", startDrag);
$("sig-box").addEventListener("keydown", nudgeBox);
function timeSource() {
  return document.querySelector('input[name="time"]:checked').value;
}
for (const radio of document.querySelectorAll('input[name="time"]')) {
  radio.addEventListener("change", () => {
    const tsa = timeSource() === "tsa";
    $("tsa-row").hidden = !tsa;
    $("time-help").textContent = tsa
      ? "Un servidor certifica la hora de la firma. Necesita internet."
      : "La hora del reloj de esta computadora.";
  });
}
$("sign").addEventListener("submit", sign);
$("update-install").addEventListener("click", installUpdate);
$("update-later").addEventListener("click", () => ($("update").hidden = true));

updateStage();
refreshCard();
listen("opened-files", takeOpenedFiles).then(takeOpenedFiles);
checkUpdate();
