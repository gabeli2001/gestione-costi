/* Gestione costi: legge i dati cifrati prodotti da sync/sibill_sync.py e ripartisce i costi
   tra due centri di costo con regole per singolo costo, fornitore, sottocategoria o categoria.
   Dati e regole stanno nel repository GitHub (rami costi-dati e costi-regole), cifrati con la
   stessa password (vedi sync/cifratura.py per il formato). */
"use strict";

const RAMO_DATI = "costi-dati";
const RAMO_REGOLE = "costi-regole";
const FILE_DATI = "dati.enc";
const FILE_REGOLE = "regole.enc";
const WORKFLOW = "gestione-costi.yml";
const MESI = ["gen", "feb", "mar", "apr", "mag", "giu", "lug", "ago", "set", "ott", "nov", "dic"];
const MESI_LUNGHI = ["Gennaio", "Febbraio", "Marzo", "Aprile", "Maggio", "Giugno", "Luglio", "Agosto",
  "Settembre", "Ottobre", "Novembre", "Dicembre"];
const TIPI_DOC = { INVOICE: "Fattura", BILL: "Fattura", RECEIPT: "Ricevuta", CREDIT_NOTE: "Nota di credito",
  DEBIT_NOTE: "Nota di debito", PAYROLL: "Cedolino", OTHER: "Documento", PARCEL: "Parcella", SELF_INVOICE: "Autofattura" };
const FONTI = { singolo: "singolo costo", fornitore: "fornitore", sub: "sottocategoria", cat: "categoria" };

const $ = (id) => document.getElementById(id);
const euro = new Intl.NumberFormat("it-IT", { style: "currency", currency: "EUR" });
const euroTondo = new Intl.NumberFormat("it-IT", { style: "currency", currency: "EUR", maximumFractionDigits: 0 });
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const S = {
  imp: JSON.parse(localStorage.getItem("gc_impostazioni") || "null"),
  password: localStorage.getItem("gc_password") || "",
  dati: null,
  regole: null,
  regoleSha: null,
  chiaveRegole: null,     // { key, salt, iter }
  opsNonSalvate: [],
  salvando: false,
  costi: [],
  indiceNomi: new Map(),
  vista: "riepilogo",
  limiteRighe: 200,
  apertiDaRipartire: new Set(),  // gruppi di "Da ripartire" con il dettaglio aperto
};

/* ---------- Cifratura (compatibile con sync/cifratura.py) ---------- */

const b64aByte = (s) => Uint8Array.from(atob(s.replace(/\s/g, "")), (c) => c.charCodeAt(0));
function byteAb64(b) {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
async function flusso(byte, trasformazione) {
  const stream = new Blob([byte]).stream().pipeThrough(trasformazione);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
async function derivaChiave(password, salt, iter) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, base,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function decifra(testo, password) {
  const f = JSON.parse(testo);
  const salt = b64aByte(f.salt);
  const key = await derivaChiave(password, salt, f.iter);
  let chiaro;
  try {
    chiaro = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64aByte(f.iv) }, key, b64aByte(f.data));
  } catch {
    throw new Error("PASSWORD");
  }
  const json = new TextDecoder().decode(await flusso(new Uint8Array(chiaro), new DecompressionStream("gzip")));
  return { oggetto: JSON.parse(json), chiave: { key, salt, iter: f.iter } };
}
async function cifra(oggetto, { key, salt, iter }) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const compresso = await flusso(new TextEncoder().encode(JSON.stringify(oggetto)), new CompressionStream("gzip"));
  const dati = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, compresso));
  return JSON.stringify({ v: 1, kdf: "PBKDF2-SHA256", iter, salt: byteAb64(salt), iv: byteAb64(iv), data: byteAb64(dati) });
}

/* ---------- GitHub ---------- */

class ErroreGitHub extends Error {
  constructor(stato, msg) { super(msg); this.stato = stato; }
}
async function gh(percorso, { metodo = "GET", corpo, accetta = "application/vnd.github+json" } = {}) {
  const r = await fetch("https://api.github.com" + percorso, {
    method: metodo,
    cache: "no-store",
    headers: {
      Authorization: "Bearer " + S.imp.token,
      Accept: accetta,
      "X-GitHub-Api-Version": "2022-11-28",
      ...(corpo ? { "Content-Type": "application/json" } : {}),
    },
    body: corpo ? JSON.stringify(corpo) : undefined,
  });
  if (!r.ok) {
    let msg = "";
    try { msg = (await r.json()).message || ""; } catch { /* vuoto */ }
    throw new ErroreGitHub(r.status, msg);
  }
  if (r.status === 204) return null;
  return accetta.includes("raw") ? r.text() : r.json();
}
const repo = () => "/repos/" + S.imp.repo;
const leggiDati = () => gh(`${repo()}/contents/${FILE_DATI}?ref=${RAMO_DATI}`, { accetta: "application/vnd.github.raw+json" });
async function leggiRegole() {
  const f = await gh(`${repo()}/contents/${FILE_REGOLE}?ref=${RAMO_REGOLE}`);
  return { testo: new TextDecoder().decode(b64aByte(f.content)), sha: f.sha };
}
function spiegaErrore(e) {
  if (e instanceof ErroreGitHub) {
    if (e.stato === 401) return "GitHub non accetta il token: controlla che sia giusto e non scaduto.";
    if (e.stato === 403) return "Il token non ha i permessi necessari (Contents: Read and write, Actions: Read and write) su questo repository.";
    if (e.stato === 404) return "Dati non trovati: controlla il nome del repository e che la sincronizzazione sia già stata eseguita almeno una volta (Actions > Gestione costi > Run workflow).";
    return `Errore GitHub ${e.stato}: ${e.message}`;
  }
  if (e.message === "PASSWORD") return "Password sbagliata.";
  return "Errore: " + e.message;
}

/* ---------- Regole di ripartizione ---------- */

function regoleVuote() {
  // doppioni: { "<costo>|<altro costo>": "escludi" | "conta" } = decisioni su "Da verificare".
  return { v: 1, centri: ["Hotel", "Ristorante"], fornitori: {}, categorie: {}, singoli: {}, doppioni: {} };
}
function normNome(s) {
  return String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/\b(s\s*\.?\s*r\s*\.?\s*l\s*\.?\s*s?|s\s*\.?\s*p\s*\.?\s*a|s\s*\.?\s*a\s*\.?\s*s|s\s*\.?\s*n\s*\.?\s*c|soc(ieta)?|coop(erativa)?|unipersonale|a\s+socio\s+unico)\b\.?/g, " ")
    .replace(/[^a-z0-9]+/g, " ").trim();
}
function costruisciIndiceNomi() {
  S.indiceNomi = new Map();
  for (const [chiave, r] of Object.entries(S.regole.fornitori)) if (r.norm) S.indiceNomi.set(r.norm, chiave);
}
// Una regola è una ripartizione { pct: % del primo centro } oppure un'esclusione { escluso: true }.
const ESCLUSO = "escluso";
const valoreRegola = (r) => (r.escluso ? ESCLUSO : r.pct);
function regolaPer(c) {
  const R = S.regole;
  const trovata = (r, fonte, chiave) => ({ pct: valoreRegola(r), escluso: !!r.escluso, fonte, chiave });
  if (R.singoli[c.k]) return trovata(R.singoli[c.k], "singolo", c.k);
  for (const ch of c.chiaviForn) if (R.fornitori[ch]) return trovata(R.fornitori[ch], "fornitore", ch);
  const perNome = c.norm && S.indiceNomi.get(c.norm);
  if (perNome && R.fornitori[perNome]) return trovata(R.fornitori[perNome], "fornitore", perNome);
  if (c.sub && R.categorie["sub:" + c.sub.id]) return trovata(R.categorie["sub:" + c.sub.id], "sub", "sub:" + c.sub.id);
  if (c.cat && R.categorie["cat:" + c.cat.id]) return trovata(R.categorie["cat:" + c.cat.id], "cat", "cat:" + c.cat.id);
  return null;
}

/** Applica una modifica alle regole, aggiorna la pagina e la salva su GitHub. */
function modificaRegole(op) {
  op(S.regole);
  S.regole.aggiornato = new Date().toISOString();
  S.opsNonSalvate.push(op);
  costruisciIndiceNomi();
  ricalcola();
  disegna();
  salvaRegole();
}
async function salvaRegole() {
  if (S.salvando || !S.opsNonSalvate.length) return;
  S.salvando = true;
  statoSalvataggio("Salvataggio…");
  const inVolo = S.opsNonSalvate.length;
  try {
    for (let tentativo = 0; ; tentativo++) {
      try {
        const testo = await cifra(S.regole, S.chiaveRegole);
        const r = await gh(`${repo()}/contents/${FILE_REGOLE}`, {
          metodo: "PUT",
          corpo: { message: "Gestione costi: aggiorna ripartizioni", content: btoa(testo), sha: S.regoleSha, branch: RAMO_REGOLE },
        });
        S.regoleSha = r.content.sha;
        break;
      } catch (e) {
        // Modificate nel frattempo da un altro dispositivo: riparto da quelle e rifaccio le mie modifiche.
        if (!(e instanceof ErroreGitHub) || ![409, 422].includes(e.stato) || tentativo >= 2) throw e;
        const remoto = await leggiRegole();
        const { oggetto } = await decifra(remoto.testo, S.password);
        S.opsNonSalvate.forEach((op) => op(oggetto));
        S.regole = normalizzaRegole(oggetto);
        S.regoleSha = remoto.sha;
        costruisciIndiceNomi();
        ricalcola();
        disegna();
      }
    }
    S.opsNonSalvate.splice(0, inVolo);
    statoSalvataggio(S.opsNonSalvate.length ? "Salvataggio…" : "Salvato ✓");
  } catch (e) {
    statoSalvataggio("Non salvato: " + spiegaErrore(e), true);
  } finally {
    S.salvando = false;
    if (S.opsNonSalvate.length && !$("stato-salvataggio").classList.contains("errore")) salvaRegole();
  }
}
function statoSalvataggio(testo, errore = false) {
  const el = $("stato-salvataggio");
  el.textContent = testo;
  el.classList.toggle("errore", errore);
  el.classList.toggle("secondario", !errore);
  el.title = errore ? "Tocca per riprovare" : "";
  el.onclick = errore ? () => { statoSalvataggio(""); salvaRegole(); } : null;
}
function normalizzaRegole(r) {
  const base = regoleVuote();
  r = Object.assign(base, r || {});
  for (const k of ["fornitori", "categorie", "singoli", "doppioni"]) r[k] = r[k] || {};
  if (!Array.isArray(r.centri) || r.centri.length !== 2) r.centri = base.centri;
  return r;
}

/* ---------- Costi ---------- */

function ricalcola() {
  const conIva = $("filtro-iva").value === "lordo";
  const costi = [];
  for (const f of S.dati.fatture) {
    const norm = normNome(f.forn.nome);
    costi.push({
      k: "f:" + f.id, fonte: "f", data: f.data, nome: f.forn.nome, norm,
      desc: `${TIPI_DOC[f.tipo] || "Documento"}${f.td ? " " + f.td : ""}${f.num ? " n. " + f.num : ""}${f.tipo === "SELF_INVOICE" ? " · solo imponibile" : ""}`,
      cat: f.cat, sub: f.sub, importo: conIva ? f.lordo : f.netto, orig: f,
      chiaviForn: [f.forn.piva ? "piva:" + f.forn.piva.toUpperCase() : null, norm ? "nome:" + norm : null].filter(Boolean),
    });
  }
  // Scadenze dei documenti "altro": come le fatture; senza controparte le raggruppa la descrizione.
  for (const x of S.dati.scadenze || []) {
    const norm = normNome(x.nome);
    const descNorm = normNome(x.desc).replace(/\b\d+\b/g, " ").replace(/\s+/g, " ").trim();
    costi.push({
      k: "s:" + x.id, fonte: "s", data: x.data, nome: x.nome || x.desc || "Scadenza", norm,
      desc: `Scadenza${x.nome && x.desc ? " · " + x.desc : ""}${x.pagata ? "" : " · da pagare"}`,
      cat: x.cat, sub: x.sub, importo: x.importo, orig: x, testoDesc: x.desc,
      chiaviForn: [x.piva ? "piva:" + x.piva.toUpperCase() : null, norm ? "nome:" + norm : null,
        !norm && descNorm ? "desc:" + descNorm : null].filter(Boolean),
    });
  }
  for (const m of S.dati.movimenti) {
    const norm = normNome(m.contro);
    // Senza controparte (es. commissioni bancarie) il "fornitore" è la descrizione, senza i numeri.
    const descNorm = normNome(m.desc).replace(/\b\d+\b/g, " ").replace(/\s+/g, " ").trim();
    costi.push({
      k: "m:" + m.id, fonte: "m", data: m.data, nome: m.contro || m.desc || "Movimento", norm,
      desc: m.desc, cat: m.cat, sub: m.sub, importo: m.importo, orig: m, testoDesc: m.desc,
      chiaviForn: norm ? ["nome:" + norm] : descNorm ? ["desc:" + descNorm] : [],
    });
  }
  // Possibili doppioni trovati dal sync: "certo" escluso in automatico, "dubbio" contato ma da verificare.
  const perCosto = new Map();
  for (const d of S.dati.doppioni || []) {
    if (!perCosto.has(d.a)) perCosto.set(d.a, []);
    perCosto.get(d.a).push(Object.assign({}, d, { chiave: d.a + "|" + d.b, decisione: S.regole.doppioni[d.a + "|" + d.b] || "" }));
  }
  for (const c of costi) {
    c.regola = regolaPer(c);
    c.escluso = !!c.regola?.escluso;
    const dd = perCosto.get(c.k) || [];
    c.doppio = dd.find((d) => d.decisione === "escludi" || (d.livello === "certo" && !d.decisione)) || null;
    c.daVerificare = c.doppio ? null : dd.find((d) => d.livello === "dubbio" && !d.decisione) || null;
    c.doppioni = dd;
    if (c.doppio) c.escluso = true;
    if (c.escluso) {
      c.q0 = c.q1 = c.na = 0;
    } else if (c.regola) {
      c.q0 = Math.round(c.importo * c.regola.pct) / 100;
      c.q1 = Math.round((c.importo - c.q0) * 100) / 100;
      c.na = 0;
    } else {
      c.q0 = c.q1 = 0;
      c.na = c.importo;
    }
  }
  costi.sort((a, b) => (b.data || "").localeCompare(a.data || ""));
  S.costi = costi;
}
/** Periodo scelto in alto: un anno (tutto, un mese o da un mese a un altro) oppure tutti gli anni. */
function periodo() {
  const anno = $("filtro-anno").value;
  return { anno, da: anno ? $("filtro-da").value || "01" : "01", a: anno ? $("filtro-a").value || "12" : "12" };
}
function nelPeriodo(c) {
  const { anno, da, a } = periodo();
  if (!anno) return true;
  if (!(c.data || "").startsWith(anno)) return false;
  const m = c.data.slice(5, 7);
  return m >= da && m <= a;
}
/** Totali dei costi; quelli esclusi dal calcolo sono solo contati a parte. */
function somma(costi) {
  const t = { tot: 0, q0: 0, q1: 0, na: 0, n: 0, nNa: 0, nEscl: 0, escl: 0 };
  for (const c of costi) {
    if (c.escluso) { t.nEscl++; t.escl += c.importo; continue; }
    t.n++;
    t.tot += c.importo; t.q0 += c.q0; t.q1 += c.q1; t.na += c.na;
    if (!c.regola) t.nNa++;
  }
  return t;
}
function raggruppa(costi, chiave) {
  const m = new Map();
  for (const c of costi) {
    const [k, nome] = chiave(c);
    if (!m.has(k)) m.set(k, { k, nome, costi: [] });
    m.get(k).costi.push(c);
  }
  return [...m.values()].map((g) => Object.assign(g, somma(g.costi)));
}

/* ---------- Disegno ---------- */

const centro = (i) => S.regole.centri[i];
function barretta(pct) {
  if (pct === ESCLUSO) return `<span class="barretta" aria-hidden="true"><i style="width:100%;background:repeating-linear-gradient(135deg,var(--series-na) 0 2px,transparent 2px 5px)"></i></span>`;
  if (pct == null) return `<span class="barretta" aria-hidden="true"><i style="width:100%;background:var(--series-na)"></i></span>`;
  return `<span class="barretta" aria-hidden="true">${pct > 0 ? `<i style="flex:${pct};background:var(--series-1)"></i>` : ""}${pct < 100 ? `<i style="flex:${100 - pct};background:var(--series-2)"></i>` : ""}</span>`;
}
function testoRipartizione(pct) {
  if (pct === ESCLUSO) return "Escluso dal calcolo";
  if (pct == null) return "Da ripartire";
  if (pct === 100) return centro(0);
  if (pct === 0) return centro(1);
  return `${pct}% / ${100 - pct}%`;
}
function cellaRipartizione(regola, c) {
  if (c?.doppio) return `<span class="ripart">${barretta(ESCLUSO)}<span>Doppione, escluso<br><span class="fonte">vedi Da verificare</span></span></span>`;
  const pct = regola ? regola.pct : null;
  return `<span class="ripart">${barretta(pct)}<span>${esc(testoRipartizione(pct))}${regola ? `<br><span class="fonte">per ${FONTI[regola.fonte]}</span>` : ""}</span></span>`;
}

const daRipartire = (c) => !c.regola && !c.escluso;
function disegna() {
  const da = S.costi.filter(daRipartire).length;
  const dv = S.costi.filter((c) => c.daVerificare).length;
  $("conta-da-verificare").textContent = dv;
  $("conta-da-verificare").style.background = dv ? "var(--series-2)" : "var(--series-na)";
  $("conta-da-ripartire").textContent = da;
  $("conta-da-ripartire").style.background = da ? "var(--series-2)" : "var(--series-na)";
  const gen = new Date(S.dati.generato);
  $("stato-dati").textContent = "Dati Sibill del " + gen.toLocaleString("it-IT", { dateStyle: "short", timeStyle: "short" });
  $("etichetta-pct0").textContent = centro(0);
  ({ riepilogo: disegnaRiepilogo, costi: disegnaCosti, daripartire: disegnaDaRipartire, verifica: disegnaVerifica, regole: disegnaRegole })[S.vista]();
}

function disegnaRiepilogo() {
  const nelPeriodoTutti = S.costi.filter(nelPeriodo);
  const t = somma(nelPeriodoTutti);
  const costi = nelPeriodoTutti.filter((c) => !c.escluso);
  const tessera = (etichetta, colore, valore, nota) => `<div class="tessera"><div class="etichetta">${colore ? `<span class="pallino" style="background:${colore}"></span>` : ""}${esc(etichetta)}</div><div class="valore">${euro.format(valore)}</div><div class="nota">${nota}</div></div>`;
  const nVer = nelPeriodoTutti.filter((c) => c.daVerificare).length;
  const perc = (v) => (t.tot ? Math.round((v / t.tot) * 100) : 0) + "% del totale";
  $("tessere").innerHTML =
    tessera("Totale costi", "", t.tot, `${t.n} costi` + (t.nEscl ? ` · <button class="link" data-vai="costi" data-esclusi="1">${t.nEscl} esclusi</button> (${euro.format(t.escl)})` : "") +
      (nVer ? ` · <button class="link" data-vai="verifica">${nVer} da verificare</button>` : "")) +
    tessera(centro(0), "var(--series-1)", t.q0, perc(t.q0)) +
    tessera(centro(1), "var(--series-2)", t.q1, perc(t.q1)) +
    tessera("Da ripartire", "var(--series-na)", t.na, t.nNa ? `${t.nNa} costi · <button class="link" data-vai="daripartire">ripartisci</button>` : "tutto ripartito");

  // Grafico per mese: i mesi scelti dell'anno oppure tutto il periodo.
  const { anno, da, a: al } = periodo();
  const base = nelPeriodoTutti.filter((c) => c.data && !c.escluso);
  let chiavi;
  if (anno) chiavi = MESI.map((_, i) => `${anno}-${String(i + 1).padStart(2, "0")}`).filter((k) => k.slice(5) >= da && k.slice(5) <= al);
  else {
    const tutte = [...new Set(base.map((c) => c.data.slice(0, 7)))].sort();
    chiavi = [];
    if (tutte.length) {
      let [a, m] = tutte[0].split("-").map(Number);
      const fine = tutte[tutte.length - 1];
      for (;;) {
        const k = `${a}-${String(m).padStart(2, "0")}`;
        chiavi.push(k);
        if (k >= fine) break;
        if (++m > 12) { m = 1; a++; }
      }
    }
  }
  const perMese = new Map(chiavi.map((k) => [k, { k, q0: 0, q1: 0, na: 0 }]));
  for (const c of base) {
    const g = perMese.get(c.data.slice(0, 7));
    if (g) { g.q0 += c.q0; g.q1 += c.q1; g.na += c.na; }
  }
  const mesi = [...perMese.values()].map((g) => {
    const [a, m] = g.k.split("-");
    return Object.assign(g, { etichetta: MESI[m - 1] + (anno ? "" : " " + a.slice(2)), titolo: `${MESI_LUNGHI[m - 1]} ${a}` });
  });
  $("legenda").innerHTML = [[centro(0), "var(--series-1)"], [centro(1), "var(--series-2)"], ["Da ripartire", "var(--series-na)"]]
    .map(([n, c]) => `<span><span class="pallino" style="background:${c}"></span>${esc(n)}</span>`).join("");
  graficoMesi($("grafico"), mesi);
  $("tabella-mesi").innerHTML = `<table><thead><tr><th>Mese</th><th class="num">${esc(centro(0))}</th><th class="num">${esc(centro(1))}</th><th class="num">Da ripartire</th><th class="num">Totale</th></tr></thead><tbody>${mesi.map((g) => `<tr><td>${g.titolo}</td><td class="num">${euro.format(g.q0)}</td><td class="num">${euro.format(g.q1)}</td><td class="num">${euro.format(g.na)}</td><td class="num">${euro.format(g.q0 + g.q1 + g.na)}</td></tr>`).join("")}</tbody></table>`;

  const tabella = (gruppi, titolo, limite) => {
    gruppi.sort((a, b) => b.tot - a.tot);
    const righe = gruppi.slice(0, limite);
    return `<table><thead><tr><th>${titolo}</th><th class="num">${esc(centro(0))}</th><th class="num">${esc(centro(1))}</th><th class="num nascondi-mobile">Da ripartire</th><th class="num">Totale</th></tr></thead><tbody>${righe.map((g) => `<tr><td>${esc(g.nome)}<div class="sotto">${g.n} costi</div></td><td class="num">${euro.format(g.q0)}</td><td class="num">${euro.format(g.q1)}</td><td class="num nascondi-mobile">${g.na ? euro.format(g.na) : "–"}</td><td class="num">${euro.format(g.tot)}</td></tr>`).join("")}</tbody>${limite >= gruppi.length ? `<tfoot><tr><td>Totale</td><td class="num">${euro.format(t.q0)}</td><td class="num">${euro.format(t.q1)}</td><td class="num nascondi-mobile">${euro.format(t.na)}</td><td class="num">${euro.format(t.tot)}</td></tr></tfoot>` : ""}</table>` +
      (gruppi.length > limite ? `<p class="secondario" style="font-size:13px;margin:8px 0 0">Primi ${limite} di ${gruppi.length}.</p>` : "");
  };
  $("tabella-categorie").innerHTML = costi.length
    ? tabella(raggruppa(costi, (c) => c.cat ? [c.cat.id, c.cat.nome] : ["", "Senza categoria"]), "Categoria", 1e9)
    : `<p class="secondario">Nessun costo nel periodo scelto.</p>`;
  $("tabella-fornitori").innerHTML = costi.length
    ? tabella(raggruppa(costi, (c) => [c.norm || c.chiaviForn[0] || c.k, c.nome]), "Fornitore", 15)
    : `<p class="secondario">Nessun costo nel periodo scelto.</p>`;
}

function scalaBella(max) {
  if (max <= 0) return { max: 100, passo: 25 };
  const grezzo = max / 4;
  const p = Math.pow(10, Math.floor(Math.log10(grezzo)));
  const passo = [1, 2, 2.5, 5, 10].map((x) => x * p).find((x) => x >= grezzo);
  return { max: passo * 4, passo };
}
function graficoMesi(el, mesi) {
  if (!mesi.length) { el.innerHTML = `<p class="secondario">Nessun dato.</p>`; return; }
  // Larghezza reale in pixel: le scritte restano leggibili anche sul telefono.
  const L = Math.max(300, Math.round(el.clientWidth || 860)), A = L < 600 ? 220 : 260, sx = 64, dx = 8, su = 10, giu = 26;
  const pw = L - sx - dx, ph = A - su - giu;
  const { max, passo } = scalaBella(Math.max(...mesi.map((g) => g.q0 + g.q1 + g.na)));
  const y = (v) => su + ph - (v / max) * ph;
  const banda = pw / mesi.length;
  const lb = Math.max(4, Math.min(36, banda * 0.62));
  const ogniN = Math.ceil(mesi.length / Math.max(4, Math.floor(pw / 46)));
  let svg = `<svg viewBox="0 0 ${L} ${A}" role="img" aria-label="Costi per mese divisi per centro di costo">`;
  for (let v = 0; v <= max + 1e-9; v += passo) {
    svg += `<line class="griglia" x1="${sx}" x2="${L - dx}" y1="${y(v)}" y2="${y(v)}"/><text class="asse" x="${sx - 8}" y="${y(v) + 4}" text-anchor="end">${euroTondo.format(v)}</text>`;
  }
  mesi.forEach((g, i) => {
    const x = sx + banda * i + (banda - lb) / 2;
    const tot = g.q0 + g.q1 + g.na;
    if (tot > 0) {
      const id = "b" + i;
      const cima = y(tot);
      svg += `<clipPath id="${id}"><path d="M${x},${y(0)} V${cima + 4} a4,4 0 0 1 4,-4 H${x + lb - 4} a4,4 0 0 1 4,4 V${y(0)} Z"/></clipPath><g clip-path="url(#${id})">`;
      let base = 0;
      for (const [v, col] of [[g.q0, "var(--series-1)"], [g.q1, "var(--series-2)"], [g.na, "var(--series-na)"]]) {
        if (v <= 0) continue;
        const y1 = y(base + v), y0 = y(base) - (base > 0 ? 2 : 0);
        if (y0 - y1 > 0.5) svg += `<rect x="${x}" y="${y1}" width="${lb}" height="${y0 - y1}" fill="${col}"/>`;
        base += v;
      }
      svg += `</g>`;
    }
    if (i % ogniN === 0) svg += `<text class="asse" x="${sx + banda * i + banda / 2}" y="${A - 8}" text-anchor="middle">${g.etichetta}</text>`;
    svg += `<rect class="bersaglio" data-i="${i}" x="${sx + banda * i}" y="${su}" width="${banda}" height="${ph}"/>`;
  });
  svg += `<line x1="${sx}" x2="${L - dx}" y1="${y(0)}" y2="${y(0)}" stroke="var(--text-secondary)" stroke-width="1"/></svg>`;
  el.innerHTML = svg + `<div class="tooltip nascosto"></div>`;
  const tip = el.querySelector(".tooltip");
  const mostra = (ev) => {
    const r = ev.target.closest(".bersaglio");
    el.querySelectorAll(".bersaglio.attivo").forEach((b) => b.classList.remove("attivo"));
    if (!r) { tip.classList.add("nascosto"); return; }
    r.classList.add("attivo");
    const g = mesi[+r.dataset.i];
    const riga = (n, c, v) => `<div class="riga"><span><span class="pallino" style="background:${c}"></span>${esc(n)}</span><span class="num">${euro.format(v)}</span></div>`;
    tip.innerHTML = `<strong>${g.titolo}</strong>${riga(centro(0), "var(--series-1)", g.q0)}${riga(centro(1), "var(--series-2)", g.q1)}${g.na ? riga("Da ripartire", "var(--series-na)", g.na) : ""}<div class="riga" style="border-top:1px solid var(--line);margin-top:4px;padding-top:4px"><span>Totale</span><span class="num">${euro.format(g.q0 + g.q1 + g.na)}</span></div>`;
    tip.classList.remove("nascosto");
    const box = el.getBoundingClientRect(), rb = r.getBoundingClientRect();
    let left = rb.left - box.left + rb.width / 2 + 10;
    if (left + tip.offsetWidth > box.width) left = rb.left - box.left + rb.width / 2 - tip.offsetWidth - 10;
    tip.style.left = Math.max(0, left) + "px";
    tip.style.top = "0px";
  };
  el.onpointermove = mostra;
  el.onclick = mostra;
  el.onpointerleave = () => { tip.classList.add("nascosto"); el.querySelectorAll(".bersaglio.attivo").forEach((b) => b.classList.remove("attivo")); };
}

function disegnaCosti() {
  const q = normNome($("cerca").value);
  const fonte = $("filtro-fonte").value, cen = $("filtro-centro").value;
  const costi = S.costi.filter((c) => {
    if (!nelPeriodo(c)) return false;
    if (fonte === "auto" ? c.orig.tipo !== "SELF_INVOICE" : fonte === "parc" ? c.orig.tipo !== "PARCEL" : fonte && c.fonte !== fonte) return false;
    if (cen === "na" && !daRipartire(c)) return false;
    if (cen === "dopp" && !c.doppio) return false;
    if (cen === "escl" && !c.escluso) return false;
    if (cen === "verif" && !c.daVerificare) return false;
    if (cen === "0" && !(c.regola && !c.escluso && c.regola.pct > 0)) return false;
    if (cen === "1" && !(c.regola && !c.escluso && c.regola.pct < 100)) return false;
    if (q) {
      const testo = normNome([c.nome, c.desc, c.cat?.nome, c.sub?.nome, c.orig.num].join(" "));
      if (!q.split(" ").every((p) => testo.includes(p))) return false;
    }
    return true;
  });
  const t = somma(costi);
  const righe = costi.slice(0, S.limiteRighe);
  $("tabella-costi").innerHTML = costi.length ? `<table><thead><tr><th>Data</th><th>Fornitore / descrizione</th><th class="nascondi-mobile">Categoria</th><th class="num">Importo</th><th>Ripartizione</th></tr></thead><tbody>${righe.map((c) => `<tr class="cliccabile${c.escluso ? " escluso" : ""}" data-k="${esc(c.k)}"><td style="white-space:nowrap">${dataBreve(c.data)}</td><td>${esc(c.nome)}<div class="sotto">${({ f: "📄 ", s: "📅 ", m: "🏦 " })[c.fonte]}${esc(c.desc)}</div></td><td class="nascondi-mobile">${esc(c.cat?.nome || "–")}${c.sub ? `<div class="sotto">${esc(c.sub.nome)}</div>` : ""}</td><td class="num">${euro.format(c.importo)}</td><td>${cellaRipartizione(c.regola, c)}${c.daVerificare ? `<br><span class="fonte avviso-doppio">⚠ possibile doppione</span>` : ""}</td></tr>`).join("")}</tbody><tfoot><tr><td colspan="2">${t.n} costi${t.nEscl ? ` <span class="secondario" style="font-weight:400">(+ ${t.nEscl} esclusi, ${euro.format(t.escl)}, non sommati)</span>` : ""}</td><td class="nascondi-mobile"></td><td class="num">${euro.format(t.tot)}</td><td></td></tr></tfoot></table>` +
    (costi.length > righe.length ? `<p><button id="pulsante-altri">Mostra altri ${Math.min(200, costi.length - righe.length)}</button></p>` : "")
    : `<p class="secondario">Nessun costo trovato.</p>`;
  const altri = $("pulsante-altri");
  if (altri) altri.onclick = () => { S.limiteRighe += 200; disegnaCosti(); };
}
const dataBreve = (d) => d ? `${d.slice(8, 10)}/${d.slice(5, 7)}/${d.slice(2, 4)}` : "";

function disegnaDaRipartire() {
  const per = $("raggruppa").value;
  const costi = S.costi.filter(daRipartire);
  const el = $("elenco-da-ripartire");
  if (!costi.length) { el.innerHTML = `<p>Tutti i costi sono ripartiti. 🎉</p>`; return; }
  const gruppi = per === "fornitore"
    ? raggruppa(costi, (c) => [c.chiaviForn[0] || c.k, nomeGruppoFornitore(c)])
    : raggruppa(costi, (c) => c.sub ? ["sub:" + c.sub.id, `${c.cat?.nome || ""} › ${c.sub.nome}`] : c.cat ? ["cat:" + c.cat.id, c.cat.nome] : ["", "Senza categoria"]);
  gruppi.sort((a, b) => b.tot - a.tot);
  el.innerHTML = gruppi.map((g, i) => {
    const ambito = ambitoGruppo(per, g);
    const azioni = ambito
      ? `<button class="piccolo" data-g="${i}" data-pct="100">${esc(centro(0))}</button><button class="piccolo" data-g="${i}" data-pct="0">${esc(centro(1))}</button><button class="piccolo" data-g="${i}" data-pct="50">50/50</button><button class="piccolo" data-g="${i}" data-pct="${ESCLUSO}" title="Non conteggiare questi costi (restano visibili in Costi)">Escludi</button><button class="piccolo" data-g="${i}" data-pct="">Altro…</button>`
      : `<button class="piccolo" data-vai="costi" data-cerca="${esc(g.costi[0].nome)}">Ripartisci uno per uno</button>`;
    const aperto = S.apertiDaRipartire.has(per + "|" + g.k);
    return `<div class="gruppo"><div><strong>${esc(g.nome)}</strong><div class="secondario" style="font-size:13px">${g.n} costi · ${euro.format(g.tot)} · <button class="link" data-dettaglio="${i}" aria-expanded="${aperto}">${aperto ? "Nascondi dettaglio" : "Mostra dettaglio"}</button></div></div><div class="azioni">${azioni}</div>${aperto ? dettaglioGruppo(g, per) : ""}</div>`;
  }).join("");
  el.onclick = (ev) => {
    const d = ev.target.closest("button[data-dettaglio]");
    if (d) {
      const chiave = per + "|" + gruppi[+d.dataset.dettaglio].k;
      if (!S.apertiDaRipartire.delete(chiave)) S.apertiDaRipartire.add(chiave);
      disegnaDaRipartire();
      return;
    }
    const riga = ev.target.closest("tr[data-k]");
    if (riga) { apriEditor(S.costi.find((c) => c.k === riga.dataset.k)); return; }
    const b = ev.target.closest("button[data-g]");
    if (!b) return;
    const g = gruppi[+b.dataset.g];
    const ambito = ambitoGruppo(per, g);
    if (b.dataset.pct === "") apriEditor(g.costi[0], ambito.tipo, g);
    else applicaRegola(ambito, b.dataset.pct === ESCLUSO ? ESCLUSO : +b.dataset.pct, g.costi[0]);
  };
}
/** Elenco dei costi di un gruppo di "Da ripartire": ogni riga si può ripartire da sola. */
function dettaglioGruppo(g, per) {
  const MAX = 100;
  const righe = g.costi.slice(0, MAX).map((c) => `<tr class="cliccabile" data-k="${esc(c.k)}"><td style="white-space:nowrap">${dataBreve(c.data)}</td><td>${per === "categoria" ? esc(c.nome) + "<div class=\"sotto\">" : "<div>"}${({ f: "📄 ", s: "📅 ", m: "🏦 " })[c.fonte]}${esc(c.desc)}</div></td><td class="nascondi-mobile">${per === "categoria" ? "" : esc(c.cat?.nome || "–")}</td><td class="num">${euro.format(c.importo)}</td></tr>`).join("");
  return `<div class="dettaglio tabella-wrap"><table><tbody>${righe}</tbody></table>` +
    `<p class="secondario" style="font-size:13px;margin:6px 0 0">${g.costi.length > MAX ? `Primi ${MAX} di ${g.costi.length}. ` : ""}Tocca una riga per ripartire solo quel costo.</p></div>`;
}
function nomeGruppoFornitore(c) {
  if (!c.chiaviForn.length) return `${c.nome} (senza fornitore)`;
  return c.chiaviForn[0].startsWith("desc:") ? `${c.testoDesc} (${c.fonte === "s" ? "scadenze" : "movimenti"} senza controparte)` : c.nome;
}
function ambitoGruppo(per, g) {
  const c = g.costi[0];
  if (per === "fornitore") return c.chiaviForn.length ? { tipo: "fornitore" } : null;
  if (c.sub) return { tipo: "sub" };
  if (c.cat) return { tipo: "cat" };
  return null;
}

/* ---------- Da verificare: possibili doppioni ---------- */

const ICONA = { f: "📄", s: "📅", m: "🏦" };
function descriviAltro(d) {
  const b = S.costi.find((x) => x.k === d.b);
  return b ? `${b.nome} · ${b.desc} · ${dataBreve(b.data)} · ${euro.format(b.importo)}` : d.b_desc;
}
function voceCosto(k, titolo, testoAlternativo) {
  const c = S.costi.find((x) => x.k === k);
  const corpo = c
    ? `<strong>${esc(c.nome)}</strong><div class="sotto">${ICONA[c.fonte]} ${esc(c.desc)}</div><div class="sotto">${dataBreve(c.data)} · <strong>${euro.format(c.importo)}</strong></div>`
    : `<div class="sotto">📄 ${esc(testoAlternativo || "costo fuori dal periodo scaricato")}</div>`;
  return `<div class="voce"><div class="etichetta-voce">${titolo}</div>${corpo}</div>`;
}
function disegnaVerifica() {
  const tutte = [];
  for (const c of S.costi) for (const d of c.doppioni) tutte.push({ c, d });
  const daDecidere = tutte.filter(({ c, d }) => c.daVerificare === d);
  const esclusi = tutte.filter(({ d }) => d.decisione === "escludi" || (d.livello === "certo" && !d.decisione));
  const contati = tutte.filter(({ d }) => d.decisione === "conta");
  const scheda = ({ c, d }, pulsanti) => `<div class="gruppo verifica"><div class="coppia">` +
    voceCosto(c.k, c.fonte === "m" ? "Uscita di conto" : "Questo costo") +
    voceCosto(d.b, "Possibile doppione di", d.b_desc) +
    `</div><p class="secondario motivo">${esc(d.motivo)}</p><div class="azioni">${pulsanti.map(([testo, val, classe]) => `<button class="piccolo${classe ? " " + classe : ""}" data-doppio="${esc(d.chiave)}" data-scelta="${val}">${testo}</button>`).join("")}</div></div>`;
  const contala = (c) => (c.fonte === "m" ? "Va bene, contali entrambi" : "Va bene, contala");
  $("verifica-dubbi").innerHTML = daDecidere.length
    ? daDecidere.map((x) => scheda(x, [["È un doppione, escludi", "escludi", "primario"], [contala(x.c), "conta"]])).join("")
    : `<p class="secondario">Nessun caso da decidere. 👍</p>`;
  $("titolo-esclusi").textContent = `Esclusi come doppioni (${esclusi.length})`;
  $("verifica-esclusi").innerHTML = esclusi.length
    ? esclusi.map((x) => scheda(x, x.d.decisione ? [["Annulla la scelta", ""]] : [["Non è un doppione, contala", "conta"]])).join("")
    : `<p class="secondario">Nessuno.</p>`;
  $("titolo-contati").textContent = `Contati dopo la verifica (${contati.length})`;
  $("verifica-contati").innerHTML = contati.length
    ? contati.map((x) => scheda(x, [["Annulla la scelta", ""]])).join("")
    : `<p class="secondario">Nessuno.</p>`;
  $("vista-verifica").onclick = (ev) => {
    const b = ev.target.closest("button[data-doppio]");
    if (!b) return;
    const chiave = b.dataset.doppio, scelta = b.dataset.scelta;
    modificaRegole((R) => { if (scelta) R.doppioni[chiave] = scelta; else delete R.doppioni[chiave]; });
  };
}

function contaCosti(test) { return S.costi.filter(test).length; }
function disegnaRegole() {
  $("nome-centro-0").value = centro(0);
  $("nome-centro-1").value = centro(1);
  const R = S.regole;
  const tabella = (voci, vuoto) => voci.length
    ? `<table><thead><tr><th>Nome</th><th>Ripartizione</th><th class="num">Costi</th><th></th></tr></thead><tbody>${voci.map((v) => `<tr><td>${esc(v.nome)}</td><td><span class="ripart">${barretta(v.pct)}<span>${esc(testoRipartizione(v.pct))}</span></span></td><td class="num">${v.n}</td><td class="num"><button class="piccolo" data-modifica="${esc(v.tipo)}|${esc(v.chiave)}">Modifica</button> <button class="piccolo" data-elimina="${esc(v.tipo)}|${esc(v.chiave)}">Elimina</button></td></tr>`).join("")}</tbody></table>`
    : `<p class="secondario">${vuoto}</p>`;
  const forn = Object.entries(R.fornitori).map(([chiave, r]) => ({ tipo: "fornitore", chiave, nome: r.nome, pct: valoreRegola(r),
    n: contaCosti((c) => c.regola && c.regola.chiave === chiave) })).sort((a, b) => a.nome.localeCompare(b.nome));
  const cat = Object.entries(R.categorie).map(([chiave, r]) => ({ tipo: chiave.startsWith("sub:") ? "sub" : "cat", chiave, nome: r.nome, pct: valoreRegola(r),
    n: contaCosti((c) => c.regola && c.regola.chiave === chiave) })).sort((a, b) => a.nome.localeCompare(b.nome));
  const sing = Object.entries(R.singoli).map(([chiave, r]) => {
    const c = S.costi.find((x) => x.k === chiave);
    return { tipo: "singolo", chiave, nome: c ? `${dataBreve(c.data)} ${c.nome} · ${euro.format(c.importo)}` : `${r.nome || ""} (${chiave.startsWith("m:") ? "movimento poi collegato a una fattura: ora conta la fattura" : "costo non più presente"})`, pct: valoreRegola(r), n: c ? 1 : 0 };
  });
  $("regole-fornitori").innerHTML = tabella(forn, "Nessuna regola per fornitore.");
  $("regole-categorie").innerHTML = tabella(cat, "Nessuna regola per categoria.");
  $("regole-singoli").innerHTML = tabella(sing, "Nessun costo ripartito singolarmente.");
}

/* ---------- Finestra di ripartizione ---------- */

let editor = null;
function ambitiDisponibili(c) {
  const a = [{ tipo: "singolo", etichetta: "Solo questo costo" }];
  if (c.chiaviForn.length) a.push({ tipo: "fornitore", etichetta: c.chiaviForn[0].startsWith("desc:")
    ? `Tutti i ${c.fonte === "s" ? "costi" : "movimenti"} con descrizione <strong>${esc(c.testoDesc)}</strong>, anche futuri`
    : `Tutti i costi di <strong>${esc(c.nome)}</strong>, anche futuri` });
  if (c.sub) a.push({ tipo: "sub", etichetta: `Tutta la sottocategoria <strong>${esc(c.sub.nome)}</strong>, anche futuri` });
  if (c.cat) a.push({ tipo: "cat", etichetta: `Tutta la categoria <strong>${esc(c.cat.nome)}</strong>, anche futuri` });
  return a;
}
function chiaveRegola(tipo, c) {
  if (tipo === "singolo") return ["singoli", c.k];
  if (tipo === "fornitore") {
    // Se il fornitore ha già una regola (anche trovata per nome) la riuso, altrimenti la creo sulla chiave migliore.
    if (c.regola?.fonte === "fornitore") return ["fornitori", c.regola.chiave];
    const perNome = c.norm && S.indiceNomi.get(c.norm);
    return ["fornitori", perNome || c.chiaviForn[0]];
  }
  if (tipo === "sub") return ["categorie", "sub:" + c.sub.id];
  return ["categorie", "cat:" + c.cat.id];
}
function regolaEsistente(tipo, c) {
  const [gruppo, chiave] = chiaveRegola(tipo, c);
  return S.regole[gruppo][chiave];
}
function applicaRegola({ tipo }, pct, c) {
  const [gruppo, chiave] = chiaveRegola(tipo, c);
  const nome = tipo === "fornitore" ? (c.chiaviForn[0]?.startsWith("desc:") && !c.norm ? "Descrizione: " + c.testoDesc : c.nome) : tipo === "sub" ? `${c.cat?.nome || ""} › ${c.sub.nome}` : tipo === "cat" ? c.cat.nome : `${c.data} ${c.nome}`;
  const voce = pct === ESCLUSO ? { escluso: true, nome } : { pct, nome };
  if (tipo === "fornitore" && c.norm) voce.norm = c.norm;
  modificaRegole((R) => { R[gruppo][chiave] = voce; });
}
/** Finestra di ripartizione per un costo, oppure per un gruppo intero di "Da ripartire" (gruppo). */
function apriEditor(c, tipoPredefinito, gruppo) {
  // Per un gruppo non ha senso "Solo questo costo": riguarderebbe uno solo dei costi del gruppo.
  const ambiti = ambitiDisponibili(c).filter((a) => !gruppo || a.tipo !== "singolo");
  const tipo = tipoPredefinito || c.regola?.fonte || (c.chiaviForn.length ? "fornitore" : c.cat ? "cat" : "singolo");
  editor = { c, ambiti };
  if (gruppo) {
    const date = gruppo.costi.map((x) => x.data).filter(Boolean).sort();
    $("finestra-titolo").textContent = gruppo.nome;
    $("finestra-dettagli").innerHTML = `<strong>${gruppo.n} costi da ripartire · ${euro.format(gruppo.tot)}</strong>` +
      (date.length ? `<br>Dal ${dataBreve(date[0])} al ${dataBreve(date[date.length - 1])}` : "") +
      `<br>Per vederli uno per uno usa "Mostra dettaglio" nell'elenco.`;
  } else {
    $("finestra-titolo").textContent = c.nome;
    $("finestra-dettagli").innerHTML = `${dataBreve(c.data)} · ${esc(c.desc || "")} · <strong>${euro.format(c.importo)}</strong>` +
      (c.cat ? `<br>Categoria Sibill: ${esc(c.cat.nome)}${c.sub ? " › " + esc(c.sub.nome) : ""}` : "<br>Senza categoria su Sibill") +
      (c.doppio ? `<br><strong>Escluso come doppione</strong> di: ${esc(descriviAltro(c.doppio))}. Per contarlo usa la scheda "Da verificare".`
        : c.daVerificare ? `<br><strong>⚠ Possibile doppione</strong> di: ${esc(descriviAltro(c.daVerificare))}. Decidi nella scheda "Da verificare".` : "");
  }
  $("ambito").innerHTML = `<strong style="font-size:14px">Applica a</strong>` + ambiti.map((a) => `<label><input type="radio" name="ambito" value="${a.tipo}" ${a.tipo === tipo ? "checked" : ""}><span>${a.etichetta}</span></label>`).join("");
  $("rapidi").innerHTML = [[100, centro(0) + " 100%"], [0, centro(1) + " 100%"], [50, "50 / 50"], [70, "70 / 30"], [30, "30 / 70"]]
    .map(([p, t]) => `<button type="button" class="piccolo" data-pct="${p}">${esc(t)}</button>`).join("");
  aggiornaAmbitoEditor();
  $("finestra").showModal();
}
function impostaPct(p) {
  p = Math.max(0, Math.min(100, Math.round(+p || 0)));
  $("cursore-pct").value = p;
  $("pct0").value = p;
  $("cursore-testo").textContent = `${centro(0)} ${p}% · ${centro(1)} ${100 - p}%`;
  $("cursore-pct").style.background = "";
}
function impostaEscluso(si) {
  $("escludi").checked = si;
  for (const id of ["blocco-pct", "rapidi"]) $(id).classList.toggle("nascosto", si);
}
function aggiornaAmbitoEditor() {
  const tipo = document.querySelector('input[name="ambito"]:checked')?.value || "singolo";
  const esistente = regolaEsistente(tipo, editor.c);
  const pctNoto = [esistente?.pct, editor.c.regola?.pct].find((x) => typeof x === "number");
  impostaPct(pctNoto ?? 50);
  impostaEscluso(esistente ? !!esistente.escluso : editor.c.escluso);
  $("pulsante-rimuovi").classList.toggle("nascosto", !esistente);
  const n = tipo === "singolo" ? 1 : S.costi.filter((x) => {
    if (tipo === "fornitore") return x.chiaviForn.some((k) => editor.c.chiaviForn.includes(k)) || (x.norm && x.norm === editor.c.norm);
    if (tipo === "sub") return x.sub && x.sub.id === editor.c.sub.id;
    return x.cat && x.cat.id === editor.c.cat.id;
  }).length;
  const sovrascritti = tipo === "singolo" ? "" : " I costi con una regola più specifica (singolo costo o fornitore) la mantengono.";
  $("finestra-avviso").textContent = tipo === "singolo" ? "Vale solo per questo costo." : `Riguarda ${n} costi presenti e quelli nuovi che arriveranno.${sovrascritti}`;
}

/* ---------- Avvio e eventi ---------- */

function mostraSchermata(id) {
  for (const s of ["schermata-github", "schermata-password", "app"]) $(s).classList.toggle("nascosto", s !== id);
}
async function entra() {
  $("errore-password").textContent = "";
  $("pulsante-entra").disabled = true;
  $("pulsante-entra").textContent = "Apertura…";
  try {
    const [testoDati, regoleRemote] = await Promise.all([leggiDati(), leggiRegole().catch((e) => (e.stato === 404 ? null : Promise.reject(e)))]);
    const { oggetto: dati } = await decifra(testoDati, S.password);
    S.dati = dati;
    if (regoleRemote) {
      const r = await decifra(regoleRemote.testo, S.password);
      S.regole = normalizzaRegole(r.oggetto);
      S.chiaveRegole = r.chiave;
      S.regoleSha = regoleRemote.sha;
    } else {
      throw new Error("Il file delle regole non c'è ancora: esegui la sincronizzazione (Actions > Gestione costi > Run workflow) e riprova.");
    }
    costruisciIndiceNomi();
    preparaFiltri();
    ricalcola();
    mostraSchermata("app");
    disegna();
  } catch (e) {
    if (e.message === "PASSWORD") localStorage.removeItem("gc_password");
    $("errore-password").textContent = spiegaErrore(e);
    mostraSchermata("schermata-password");
    if (e instanceof ErroreGitHub && [401, 403, 404].includes(e.stato)) $("errore-password").innerHTML += ' <button type="button" class="link" onclick="document.getElementById(\'pulsante-cambia-github\').click()">Cambia repository o token</button>';
  } finally {
    $("pulsante-entra").disabled = false;
    $("pulsante-entra").textContent = "Apri";
  }
}
function preparaFiltri() {
  const anni = [...new Set([...S.dati.fatture, ...(S.dati.scadenze || []), ...S.dati.movimenti].map((x) => (x.data || "").slice(0, 4)).filter(Boolean))].sort().reverse();
  const corrente = String(new Date().getFullYear());
  const scelto = $("filtro-anno").value || (anni.includes(corrente) ? corrente : anni[0] || "");
  $("filtro-anno").innerHTML = anni.map((a) => `<option>${a}</option>`).join("") + `<option value="">Tutti</option>`;
  $("filtro-anno").value = scelto;
  if (!$("filtro-da").options.length) {
    const opzioni = MESI_LUNGHI.map((m, i) => `<option value="${String(i + 1).padStart(2, "0")}">${m}</option>`).join("");
    $("filtro-da").innerHTML = opzioni;
    $("filtro-a").innerHTML = opzioni;
    $("filtro-da").value = "01";
    $("filtro-a").value = "12";
  }
  aggiornaFiltriMese();
}
function aggiornaFiltriMese() {
  const tutti = !$("filtro-anno").value;
  for (const id of ["filtro-da", "filtro-a"]) $(id).disabled = tutti;
}

async function aggiornaDaSibill() {
  const b = $("pulsante-aggiorna");
  b.disabled = true;
  try {
    const ramo = await gh(`${repo()}/branches/${RAMO_DATI}`).then((r) => r.commit.sha);
    const info = await gh(repo());
    await gh(`${repo()}/actions/workflows/${WORKFLOW}/dispatches`, { metodo: "POST", corpo: { ref: info.default_branch } });
    b.textContent = "Scarico da Sibill…";
    for (let i = 0; i < 24; i++) {
      await new Promise((r) => setTimeout(r, 10000));
      const ora = await gh(`${repo()}/branches/${RAMO_DATI}`).then((r) => r.commit.sha);
      if (ora !== ramo) {
        const { oggetto } = await decifra(await leggiDati(), S.password);
        S.dati = oggetto;
        preparaFiltri();
        ricalcola();
        disegna();
        b.textContent = "Aggiornato ✓";
        return;
      }
    }
    b.textContent = "Ancora in corso: controlla in Actions";
  } catch (e) {
    alert("Non sono riuscito ad avviare l'aggiornamento. " + spiegaErrore(e));
    b.textContent = "Aggiorna da Sibill";
  } finally {
    b.disabled = false;
    setTimeout(() => { b.textContent = "Aggiorna da Sibill"; }, 8000);
  }
}

function collegaEventi() {
  $("schermata-github").onsubmit = (ev) => {
    ev.preventDefault();
    S.imp = { repo: $("campo-repo").value.trim().replace(/^https?:\/\/github\.com\//, "").replace(/\/+$/, ""), token: $("campo-token").value.trim() };
    if (!/^[\w.-]+\/[\w.-]+$/.test(S.imp.repo)) { $("errore-github").textContent = "Scrivi il repository come utente/nome."; return; }
    localStorage.setItem("gc_impostazioni", JSON.stringify(S.imp));
    mostraSchermata("schermata-password");
    $("campo-password").focus();
  };
  $("pulsante-cambia-github").onclick = () => {
    $("campo-repo").value = S.imp?.repo || "";
    $("campo-token").value = "";
    mostraSchermata("schermata-github");
  };
  $("schermata-password").onsubmit = (ev) => {
    ev.preventDefault();
    S.password = $("campo-password").value;
    if ($("campo-ricorda").checked) localStorage.setItem("gc_password", S.password);
    entra();
  };
  $("pulsante-esci").onclick = () => {
    if (S.opsNonSalvate.length && !confirm("Ci sono ripartizioni non ancora salvate su GitHub. Uscire lo stesso?")) return;
    localStorage.removeItem("gc_password");
    S.password = ""; S.dati = null; S.regole = null; S.opsNonSalvate = [];
    $("campo-password").value = "";
    mostraSchermata("schermata-password");
  };
  $("pulsante-aggiorna").onclick = aggiornaDaSibill;
  document.querySelectorAll(".schede button").forEach((b) => { b.onclick = () => vaiA(b.dataset.vista); });
  document.body.addEventListener("click", (ev) => {
    const v = ev.target.closest("[data-vai]");
    if (!v) return;
    if (v.dataset.esclusi) {
      $("cerca").value = "";
      $("filtro-fonte").value = "";
      $("filtro-centro").value = "escl";
    }
    if (v.dataset.cerca !== undefined) {
      $("cerca").value = v.dataset.cerca;
      $("filtro-anno").value = "";
      aggiornaFiltriMese();
    }
    vaiA(v.dataset.vai);
  });
  for (const id of ["filtro-anno", "filtro-da", "filtro-a"]) $(id).onchange = (ev) => {
    // "Dal" dopo "Al": sposto l'altro, così il periodo resta valido.
    if ($("filtro-da").value > $("filtro-a").value) $(ev.target.id === "filtro-a" ? "filtro-da" : "filtro-a").value = ev.target.value;
    aggiornaFiltriMese();
    S.limiteRighe = 200;
    disegna();
  };
  $("filtro-iva").onchange = () => { ricalcola(); disegna(); };
  for (const id of ["filtro-fonte", "filtro-centro"]) $(id).onchange = () => { S.limiteRighe = 200; disegnaCosti(); };
  let timer;
  $("cerca").oninput = () => { clearTimeout(timer); timer = setTimeout(() => { S.limiteRighe = 200; disegnaCosti(); }, 150); };
  $("raggruppa").onchange = disegnaDaRipartire;
  $("pulsante-tabella-mesi").onclick = () => {
    const t = $("tabella-mesi");
    t.classList.toggle("nascosto");
    $("pulsante-tabella-mesi").textContent = t.classList.contains("nascosto") ? "Mostra tabella" : "Nascondi tabella";
  };
  $("tabella-costi").onclick = (ev) => {
    const tr = ev.target.closest("tr[data-k]");
    if (tr) apriEditor(S.costi.find((c) => c.k === tr.dataset.k));
  };
  $("vista-regole").onclick = (ev) => {
    const b = ev.target.closest("button[data-modifica],button[data-elimina]");
    if (!b) return;
    const [tipo, chiave] = (b.dataset.modifica || b.dataset.elimina).split("|");
    const gruppo = tipo === "fornitore" ? "fornitori" : tipo === "singolo" ? "singoli" : "categorie";
    if (b.dataset.elimina) {
      if (confirm("Eliminare questa regola? I costi interessati torneranno da ripartire (o useranno una regola meno specifica).")) {
        modificaRegole((R) => { delete R[gruppo][chiave]; });
      }
      return;
    }
    const c = S.costi.find((x) => x.regola && x.regola.chiave === chiave) || S.costi.find((x) => x.k === chiave);
    if (c) apriEditor(c, tipo);
    else {
      const p = prompt(`Percentuale per ${centro(0)} (0-100):`, S.regole[gruppo][chiave].pct);
      if (p !== null && p !== "") modificaRegole((R) => { delete R[gruppo][chiave].escluso; R[gruppo][chiave].pct = Math.max(0, Math.min(100, Math.round(+p || 0))); });
    }
  };
  $("pulsante-salva-centri").onclick = () => {
    const nomi = [$("nome-centro-0").value.trim(), $("nome-centro-1").value.trim()];
    if (nomi.some((n) => !n)) return;
    modificaRegole((R) => { R.centri = nomi; });
  };
  // Finestra
  $("cursore-pct").oninput = (ev) => impostaPct(ev.target.value);
  $("pct0").oninput = (ev) => impostaPct(ev.target.value);
  $("rapidi").onclick = (ev) => { const b = ev.target.closest("button[data-pct]"); if (b) impostaPct(b.dataset.pct); };
  $("ambito").onchange = aggiornaAmbitoEditor;
  $("escludi").onchange = (ev) => impostaEscluso(ev.target.checked);
  $("pulsante-rimuovi").onclick = () => {
    const tipo = document.querySelector('input[name="ambito"]:checked').value;
    const [gruppo, chiave] = chiaveRegola(tipo, editor.c);
    modificaRegole((R) => { delete R[gruppo][chiave]; });
    $("finestra").close();
  };
  $("finestra").onclose = () => {
    if ($("finestra").returnValue === "ok" && editor) {
      const tipo = document.querySelector('input[name="ambito"]:checked').value;
      applicaRegola({ tipo }, $("escludi").checked ? ESCLUSO : +$("pct0").value, editor.c);
    }
    $("finestra").returnValue = "";
    editor = null;
  };
  let ridimensiona;
  window.addEventListener("resize", () => {
    clearTimeout(ridimensiona);
    ridimensiona = setTimeout(() => { if (S.dati && S.vista === "riepilogo") disegnaRiepilogo(); }, 200);
  });
  window.addEventListener("beforeunload", (ev) => { if (S.opsNonSalvate.length) { ev.preventDefault(); ev.returnValue = ""; } });
}
function vaiA(vista) {
  S.vista = vista;
  document.querySelectorAll(".schede button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.vista === vista)));
  document.querySelectorAll("section.vista").forEach((s) => s.classList.toggle("nascosto", s.id !== "vista-" + vista));
  disegna();
  window.scrollTo(0, 0);
}

collegaEventi();
if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
if (!S.imp) {
  mostraSchermata("schermata-github");
} else if (S.password) {
  $("campo-password").value = S.password;
  $("campo-ricorda").checked = true;
  mostraSchermata("schermata-password");
  entra();
} else {
  mostraSchermata("schermata-password");
}
