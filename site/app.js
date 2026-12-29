const $ = id => document.getElementById(id);
const labels = { honest: 'Original approval', add_claim: 'Extra signer claimed', remove_claim: 'Signer removed', altered_message: 'Artifact changed', corrupted_signature: 'Signature changed', changed_epoch: 'Epoch changed', changed_roles: 'Roles changed', repeated_claim: 'Signer repeated' };
const armLabels = { individual: 'Individual signatures', stateless_asm: 'Strict aggregate verifier', review_record: 'Review record', equation_only_diagnostic: 'Equation only · diagnostic', stale_cache_diagnostic: 'Stale cache · diagnostic' };
let index, selected, currentId, page = 0, policy = 'majority_security', step = 0, timer, history;
const loaded = new Map();
const motionPreference = matchMedia('(prefers-reduced-motion: reduce)');
function syncMotionPreference() {
  stop();
  $('motion-off').checked = motionPreference.matches;
  document.body.classList.toggle('motion-off', motionPreference.matches);
}
motionPreference.addEventListener('change', syncMotionPreference);
document.addEventListener('focusin', stop);
syncMotionPreference();
const hash = async bytes => [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(x => x.toString(16).padStart(2, '0')).join('');
const message = text => { $('notice').textContent = text; };
function stop() { clearInterval(timer); timer = undefined; $('play').textContent = 'Play checks'; }
async function verified(url, expected) {
  const response = await fetch(url, { cache: 'no-cache' });
  if (!response.ok) throw Error(`Evidence request returned ${response.status}`);
  const bytes = await response.arrayBuffer();
  if (await hash(bytes) !== expected) throw Error('Evidence checksum mismatch');
  return JSON.parse(new TextDecoder().decode(bytes));
}
function workspace(name) {
  stop(); document.querySelectorAll('[data-workspace]').forEach(el => { el.hidden = el.dataset.workspace !== name; });
  document.querySelectorAll('[data-nav]').forEach(el => el.setAttribute('aria-pressed', String(el.dataset.nav === name)));
}
async function select(id, move = false) {
  stop(); $('retry').hidden = true; currentId = id; selected = undefined; $('case-body').hidden = true; $('export').disabled = true;
  message('Checking saved evidence…');
  try {
    const row = index.cases.find(item => item.id === id);
    if (!row) throw Error('The requested approval is not in the saved census');
    if (!loaded.has(row.chunk)) loaded.set(row.chunk, await verified(`data/${row.chunk}`, index.chunks[row.chunk]));
    const item = loaded.get(row.chunk)[row.position];
    if (await hash(new TextEncoder().encode(JSON.stringify(item))) !== row.sha256) throw Error('Case checksum mismatch');
    if (currentId !== id) return;
    selected = item; step = 0; const address = new URL(location.href); address.searchParams.set('case', id); window.history.replaceState(null, '', address); render(); $('case-body').hidden = false; $('export').disabled = false;
    message('Saved evidence verified. This page replays results; it does not run cryptography.');
    $('note').value = readNote(id); if (move) { workspace('desk'); $('desk-title').focus({ preventScroll: true }); $('desk-title').scrollIntoView({ block: 'start', behavior: 'instant' }); }
  } catch (error) { if (currentId === id) { message(`${error.message}. Retry the saved data.`); $('retry').hidden = false; } }
}
function readNote(id) { try { return localStorage.getItem(`roster-room/note/${id}`) || ''; } catch { message('Local note storage is unavailable. You can still download your review.'); return ''; } }
function render() {
  if (!selected) return;
  const { input: c, record: r, source_record: original, roster } = selected;
  $('case-id').textContent = c.id; $('case-title').textContent = labels[c.family];
  $('policy').value = policy;
  const allowed = r.decisions[policy].review_record;
  $('verdict').textContent = allowed ? 'Approve in this saved case' : 'Do not approve this saved case';
  $('verdict').className = allowed ? 'verdict pass' : 'verdict fail';
  $('case-caption').textContent = `${c.source_subset.length} original signer${c.source_subset.length === 1 ? '' : 's'} from a ${roster.n}-member roster. ${c.family === 'honest' ? 'The signing context is unchanged.' : 'The saved mutation changes one part of this approval.'}`;
  $('source-context').textContent = `Epoch ${roster.source_envelope[2]} · security role: ${roster.members[roster.source_envelope[3].indexOf('security')].person} · artifact ${roster.source_envelope[1].slice(0, 12)}…`;
  $('current-context').textContent = `Epoch ${c.current_envelope[2]} · security role: ${roster.members[c.current_envelope[3].indexOf('security')].person} · artifact ${c.current_envelope[1].slice(0, 12)}…`;
  $('source-valid').textContent = `The original, unchanged approval's aggregate equation: ${original.gates.asm_equation ? 'valid' : 'invalid'}. The current case is checked separately below.`;
  const members = $('members'); members.replaceChildren();
  roster.members.forEach((member, i) => {
    const button = document.createElement('button'); button.type = 'button';
    button.className = `member ${c.source_subset.includes(i) ? 'signed' : ''}`;
    button.setAttribute('aria-pressed', 'false');
    const name = document.createElement('strong'); name.textContent = member.person;
    const role = document.createElement('span'); role.textContent = `${c.current_envelope[3][i]} · ${c.source_subset.includes(i) ? 'signed' : 'did not sign'}`;
    button.append(name, role); button.addEventListener('click', () => {
      members.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', 'false'));
      button.setAttribute('aria-pressed', 'true'); $('member-detail').textContent = `${member.person}: sorted index ${i}; ${c.claimed_subset.includes(i) ? 'claimed by the record' : 'not claimed'}. Public test key: ${member.public_key}`;
    }); members.append(button);
  });
  $('member-detail').textContent = 'Select a member above.';
  $('claim').textContent = `Claimed indices: ${JSON.stringify(c.claimed_subset)}. Original signing indices: ${JSON.stringify(c.source_subset)}.`;
  $('comparison').replaceChildren();
  Object.entries(r.decisions[policy]).forEach(([arm, value]) => {
    const tr = document.createElement('tr'); const th = document.createElement('th'); th.scope = 'row'; th.textContent = armLabels[arm];
    const td = document.createElement('td'); td.textContent = value ? 'Approves' : 'Rejects'; td.className = value ? 'pass' : 'fail'; tr.append(th, td); $('comparison').append(tr);
  });
  $('proof').textContent = JSON.stringify(r.proof, null, 2);
  $('proof-cost').textContent = `Aggregate proof: ${r.cost.asm_proof_bytes} bytes. Individual signatures: ${r.cost.individual_signature_bytes} bytes. This excludes the shared registry, signer description, context and setup.`;
  renderSteps(); whatIf();
}
function renderSteps() {
  if (!selected) return;
  const { input: c, record: r, roster } = selected;
  const majority = c.claimed_subset.length >= Math.floor(roster.n / 2) + 1;
  const role = policy === 'majority' || c.claimed_subset.some(i => c.current_envelope[3][i] === 'security');
  const steps = [ ['Distinct roster members', r.gates.distinct_members], ['Current signature equation', r.gates.asm_equation],
    [`Strict majority: ${Math.floor(roster.n / 2) + 1} of ${roster.n}`, majority], ['Required security role', role], ['Final approval', r.decisions[policy].review_record] ];
  $('gates').replaceChildren(); steps.forEach(([name, answer], i) => {
    const li = document.createElement('li'); li.className = i === step ? 'active' : '';
    li.textContent = `${i + 1}. ${name}: ${answer ? 'passes' : 'fails'}`; if (i === step) li.setAttribute('aria-current', 'step'); $('gates').append(li);
  });
  $('step-caption').textContent = `${step + 1} of ${steps.length}: ${steps[step][0]}. ${steps[step][1] ? 'Passes.' : 'Fails.'}`;
}
function whatIf() {
  if (!selected) return;
  const c = selected.input; const minimum = Number($('minimum').value);
  $('minimum-label').textContent = minimum;
  const enough = c.claimed_subset.length >= minimum;
  const role = !$('require-role').checked || c.claimed_subset.some(i => c.current_envelope[3][i] === 'security');
  const answer = selected.record.gates.distinct_members && selected.record.gates.asm_equation && enough && role;
  $('what-if-answer').textContent = `Hypothetical policy: ${answer ? 'would approve' : 'would reject'} this saved signature. The experiment's saved verdict above is unchanged.`;
}
function renderShelf() {
  if (!index) return;
  const query = $('search').value.trim().toLowerCase(), family = $('family').value;
  const rows = index.cases.filter(r => (!family || r.family === family) && `${r.id} ${labels[r.family]}`.toLowerCase().includes(query));
  const pages = Math.max(1, Math.ceil(rows.length / 24)); page = Math.min(page, pages - 1);
  $('result-count').textContent = `${rows.length} matching approvals · page ${page + 1} of ${pages}`;
  $('shelf').replaceChildren();
  for (const row of rows.slice(page * 24, page * 24 + 24)) {
    const button = document.createElement('button'); button.className = 'case-choice';
    const title = document.createElement('strong'); title.textContent = labels[row.family];
    const sub = document.createElement('span'); sub.textContent = `${row.signers} signer${row.signers === 1 ? '' : 's'} · roster of ${row.n} · ${row.id}`;
    button.append(title, sub); button.addEventListener('click', () => select(row.id, true)); $('shelf').append(button);
  }
  $('empty').hidden = rows.length > 0; $('previous').disabled = page === 0; $('next-page').disabled = page + 1 >= pages;
}
function download(filename, value) {
  const a = document.createElement('a'), url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2) + '\n'], { type: 'application/json' }));
  a.href = url; a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
document.addEventListener('click', event => {
  if (event.target.closest('.skip')) workspace('desk');
  const nav = event.target.closest('[data-nav]'); if (nav) workspace(nav.dataset.nav);
  if (event.target.closest('[data-open-desk]')) { workspace('desk'); $('desk-title').focus({ preventScroll: true }); $('desk-title').scrollIntoView({ block: 'start', behavior: 'instant' }); }
});
$('policy').addEventListener('change', event => { policy = event.target.value; stop(); render(); });
$('next-step').addEventListener('click', () => { stop(); step = (step + 1) % 5; renderSteps(); });
$('play').addEventListener('click', () => {
  if (timer) return stop();
  if ($('motion-off').checked || matchMedia('(prefers-reduced-motion: reduce)').matches) { step = (step + 1) % 5; renderSteps(); return; }
  step = 0; renderSteps(); $('play').textContent = 'Stop checks';
  timer = setInterval(() => { step++; if (step >= 5) { step = 4; stop(); } renderSteps(); }, 1100);
});
$('motion-off').addEventListener('change', () => { stop(); document.body.classList.toggle('motion-off', $('motion-off').checked); });
document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); });
new IntersectionObserver(entries => { if (!entries[0].isIntersecting) stop(); }).observe($('gates'));
$('minimum').addEventListener('input', whatIf); $('require-role').addEventListener('change', whatIf);
$('search').addEventListener('input', () => { page = 0; renderShelf(); });
$('family').addEventListener('change', () => { page = 0; renderShelf(); });
$('previous').addEventListener('click', () => { page--; renderShelf(); }); $('next-page').addEventListener('click', () => { page++; renderShelf(); });
$('clear-search').addEventListener('click', () => { $('search').value = ''; $('family').value = ''; page = 0; renderShelf(); });
$('save-note').addEventListener('click', () => { if (!selected) return; try { localStorage.setItem(`roster-room/note/${currentId}`, $('note').value); message('Review note saved on this browser.'); } catch { message('The note could not be saved locally. Download your review to retain it.'); } });
$('clear-note').addEventListener('click', () => { history = { id: currentId, note: $('note').value }; $('note').value = ''; try { localStorage.removeItem(`roster-room/note/${currentId}`); message('Note cleared. Undo is available.'); } catch { message('Local storage could not be cleared.'); } $('undo-note').disabled = false; });
$('undo-note').addEventListener('click', () => { if (!history) return; if (history.id !== currentId) { message('Open the original case to undo that note clear.'); return; } $('note').value = history.note; try { localStorage.setItem(`roster-room/note/${currentId}`, history.note); } catch {} history = undefined; $('undo-note').disabled = true; message('Review note restored.'); });
$('export').addEventListener('click', async () => { if (!selected) return; const row = index.cases.find(r => r.id === currentId); download(`${currentId}-review.json`, { schema: 1, saved_evidence: selected, saved_evidence_sha256: row.sha256, selected_policy: policy, local_note: $('note').value, hypothetical_policy: { minimum: Number($('minimum').value), require_security_role: $('require-role').checked }, scope: 'Local review; saved evidence is unchanged. No new cryptographic evaluation.' }); });
$('copy-proof').addEventListener('click', async () => { try { await navigator.clipboard.writeText($('proof').textContent); message('Proof bytes copied.'); } catch { message('Clipboard unavailable. Select the proof text or download your review.'); } });
$('theme').addEventListener('click', () => { document.body.classList.toggle('dark'); $('theme').setAttribute('aria-pressed', String(document.body.classList.contains('dark'))); });
function setShelfReady(ready) {
  for (const id of ['search', 'family', 'clear-search', 'previous', 'next-page']) $(id).disabled = !ready;
}
async function start() {
  $('retry').hidden = true;
  index = undefined;
  setShelfReady(false);
  try {
    index = await verified('data/index.json', document.querySelector('meta[name="evidence-sha256"]').content);
    if (index.cases.length !== 1248 || !index.validation.passed) throw Error('Incomplete saved evidence');
    setShelfReady(true); renderShelf(); await select(new URL(location.href).searchParams.get('case') || 'roster-20261215-4-s7-changed_epoch');
  } catch (error) { index = undefined; setShelfReady(false); message(`${error.message}. Retry the saved data.`); $('retry').hidden = false; }
}
$('retry').addEventListener('click', () => index && currentId ? select(currentId) : start());
start();

// Stop the saved-case replay before presentation editing.
for (const name of ["openEditor", "openSourceEditor"]) {
  const original = window[name];
  window[name] = function (...args) { stop(); return original.apply(this, args); };
}

downloadEdits = async function () {
    const content = document.getElementById("ui-content");
    const snapshot = document.querySelector("main").cloneNode(true);
    const liveControls = document.querySelector("main").querySelectorAll("input,select,textarea");
    snapshot.querySelectorAll("input,select,textarea").forEach((copy, i) => {
      const live = liveControls[i];
      if (copy.tagName === "TEXTAREA") copy.textContent = live.value;
      else if (copy.tagName === "SELECT") [...copy.options].forEach((option, j) => option.toggleAttribute("selected", live.options[j].selected));
      else { copy.setAttribute("value", live.value); copy.toggleAttribute("checked", live.checked); }
    });
    snapshot
      .querySelectorAll("button,input,select,textarea")
      .forEach((el) => (el.disabled = true));
    const notice = document.createElement("p");
    notice.textContent =
      "Static presentation snapshot. Controls are inactive; use the original application to change the review. Font files load from the original site.";
    snapshot.prepend(notice);
    snapshot.querySelectorAll("[contenteditable]").forEach(el => el.removeAttribute("contenteditable"));
    snapshot.querySelectorAll("script").forEach(el => el.remove());
    snapshot.querySelectorAll("*").forEach(el => { for (const a of Array.from(el.attributes)) if (a.name.startsWith("on")) el.removeAttribute(a.name); });
    const styleEl = document.getElementById("app-style");
    const html =
      '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<title>' +
      document.title +
      "</title>\n<style>\n" +
      (styleEl ? styleEl.textContent.replace(/url\(([^)]+)\)/g, (_match, raw) => { const path = raw.trim().replace(/^[\"\']|[\"\']$/g, ""); return `url("${new URL(path, location.href).href}")`; }) : "") +
      "\n</style>\n</head>\n<body class=\"" + (document.body.classList.contains("dark") ? "dark" : "") + "\" style=\"--font-scale:" + (document.documentElement.style.getPropertyValue("--font-scale") || "1") + "\">\n" +
      snapshot.innerHTML +
      "\n</body>\n</html>";
    const blob = new Blob([html], { type: "text/html" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download =
      (document.title || "page").replace(/[^a-z0-9-]/gi, "-").toLowerCase() +
      ".html";
    a.click();
    URL.revokeObjectURL(url);
  };

// Keep source editing within its dialog; restore the invoking control on close.
(() => {
  const open = window.openSourceEditor, close = window.closeSourceEditor;
  let focus, inert = [];
  window.openSourceEditor = function () {
    focus = document.activeElement;
    open();
    const modal = $('ui-editor-modal');
    inert = [...document.body.children].filter(el => el !== modal && !el.inert);
    inert.forEach(el => el.inert = true);
    $('editor-area').focus();
  };
  window.closeSourceEditor = function () {
    close(); inert.forEach(el => el.inert = false); inert = [];
    focus?.focus();
  };
  document.addEventListener('keydown', event => {
    const modal = $('ui-editor-modal');
    if (getComputedStyle(modal).display === 'none' || event.key !== 'Tab') return;
    const controls = [...modal.querySelectorAll('button,textarea,input,select,[tabindex="0"]')].filter(el => !el.disabled && el.getClientRects().length);
    const position = controls.indexOf(document.activeElement);
    event.preventDefault(); event.stopImmediatePropagation();
    controls[(position + (event.shiftKey ? -1 : 1) + controls.length) % controls.length]?.focus();
  }, true);
  document.querySelectorAll('#ui-edit-bar select').forEach(select => {
    select.setAttribute('aria-label', select.getAttribute('onchange')?.includes('applyFont') ? 'Presentation font' : 'Presentation heading');
  });
})();

// SVG coordinates stay fixed; labels retain a readable CSS-pixel size.
const costChart = document.querySelector('.cost-figure svg');
function sizeChartLabels() {
  const width = costChart.getBoundingClientRect().width;
  if (!width) return;
  const scale = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--font-scale')) || 1;
  costChart.querySelectorAll('text').forEach(text => text.style.fontSize = `${14 * scale * 700 / width}px`);
}
new ResizeObserver(sizeChartLabels).observe(costChart);

new MutationObserver(sizeChartLabels).observe(document.documentElement, {attributes:true,attributeFilter:['style']});
