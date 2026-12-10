'use strict';
// efaturad's local page: configures AT credentials in memory only, inspects each prepared SOAP Body XML,
// and confirms or cancels it before anything reaches AT. The approver token lives only in this page's
// memory. Every text shown on the page goes in as plain text, never as markup.

const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text != null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

const OPS = {
  registarSerie: 'Registar série (ATCUD)',
  finalizarSerie: 'Finalizar série',
  anularSerie: 'Anular série',
  RegisterInvoice: 'Comunicar fatura',
  ChangeInvoiceStatus: 'Alterar estado de fatura',
  DeleteInvoice: 'Eliminar fatura',
  RegisterWork: 'Comunicar documento de conferência',
  ChangeWorkStatus: 'Alterar estado de documento de conferência',
  DeleteWork: 'Eliminar documento de conferência',
  RegisterPayment: 'Comunicar recibo (IVA de caixa)',
  ChangePaymentStatus: 'Alterar estado de recibo',
  DeletePayment: 'Eliminar recibo',
  envioDocumentoTransporte: 'Comunicar documento de transporte',
};

const SENDING = 'A enviar para a AT… Pode demorar até um minuto. Não termine o efaturad.';

let token = null; // approver token in memory only
let user = '';
let state = null;
let busy = false;
let ended = false;
let atKeyBase64 = '';
const cards = new Map();

function show(id) {
  for (const s of ['ended', 'connect', 'work']) $(s).hidden = s !== id;
  $('quit').hidden = id !== 'work';
  $('account').hidden = id !== 'work';
}

function drop() {
  token = null;
  user = '';
  for (const c of cards.values()) c.el.remove();
  cards.clear();
}

async function api(method, path) {
  const r = await fetch(path, {method, headers: {Authorization: 'Bearer ' + token}, cache: 'no-store'});
  if (r.status === 401) {
    drop();
    throw new Error('closed');
  }
  return r;
}

function button(text, cls, run) {
  const b = el('button', text, cls);
  b.type = 'button';
  b.addEventListener('click', run);
  return b;
}

function save(text, name) {
  const a = el('a');
  a.href = URL.createObjectURL(new Blob([text], {type: 'application/xml; charset=utf-8'}));
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

function quoted(path) {
  if (/^[\w/.:-]+$/.test(path) || /^([A-Za-z]:\\|\\\\)[\w\\/.:-]+$/.test(path)) return path;
  if (/^[A-Za-z]:\\/.test(path) || path.startsWith('\\\\')) return '"' + path + '"';
  return "'" + path.replace(/'/g, "'\\''") + "'";
}

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 8192;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function describeEnv(st) {
  if (!st) return {text: '', bad: false};
  if (st.env === 'prod') {
    if (st.customTarget) {
      return {text: 'Atenção: ambiente de PRODUÇÃO via endereço personalizado (' + st.target + '). Confirme o destino antes de enviar.', bad: true};
    }
    return {text: 'Atenção: ambiente de PRODUÇÃO da AT. Cada confirmação transmite documentos fiscais reais.', bad: true};
  }
  if (st.localTest) {
    return {text: 'Este efaturad aponta para um servidor de teste local (' + st.target + '), não para a AT verdadeira.', bad: false};
  }
  if (st.customTarget) {
    return {text: 'Ambiente de testes da AT com endereço personalizado (' + st.target + ').', bad: false};
  }
  return {text: 'Ambiente de testes da AT (portas 722, 723 e 701).', bad: false};
}

async function refresh() {
  if (busy || ended) return;
  busy = true;
  try {
    if (token) {
      const r = await api('GET', '/v1/app').catch((e) => { if (e.message !== 'closed') throw e; });
      if (r && !r.ok) throw new Error(String(r.status));
      if (r) {
        const a = await r.json();
        user = a.user;
        const envDesc = describeEnv(state);
        let where;
        if (a.env === 'prod' || (state && state.env === 'prod')) {
          where = state && state.customTarget ? 'Na AT (PRODUÇÃO · ' + a.target + ')' : 'Na AT (produção)';
        } else if (state && state.localTest) {
          where = 'No servidor de teste local (' + a.target + ')';
        } else if (state && state.customTarget) {
          where = 'Na AT (testes · ' + a.target + ')';
        } else {
          where = 'Na AT (testes)';
        }
        $('who').textContent = where + ' como ' + user;
        $('work-env').textContent = envDesc.text;
        $('work-env').className = 'notice' + (envDesc.bad ? ' bad' : '');
        $('work-env').hidden = !envDesc.text;
        $('desktop').textContent = JSON.stringify({mcpServers: {efatura: {command: a.program, args: ['mcp']}}}, null, 2);
        $('code').textContent = 'claude mcp add efatura -- ' + quoted(a.program) + ' mcp';
        $('codex').textContent = 'codex mcp add efatura -- ' + quoted(a.program) + ' mcp';
        render(a.submissions || []);
        show('work');
      }
    }
    if (!token) {
      const r = await fetch('/app/state', {cache: 'no-store'});
      if (!r.ok) throw new Error(String(r.status));
      state = await r.json();
      $('version').textContent = 'efaturad ' + state.efaturad;
      const envDesc = describeEnv(state);
      $('env-banner').textContent = envDesc.text;
      $('env-banner').className = 'notice' + (envDesc.bad ? ' bad' : '');
      $('env-banner').hidden = !envDesc.text;
      $('again').hidden = !state.connected;
      $('cert-fields').hidden = state.connected;
      show('connect');
    }
    $('offline').hidden = true;
  } catch (e) {
    $('offline').hidden = false;
  } finally {
    busy = false;
  }
}

function render(list) {
  const seen = new Set();
  const order = {pending: [], done: []};
  for (const p of list) {
    seen.add(p.id);
    let c = cards.get(p.id);
    if (!c) {
      c = card();
      cards.set(p.id, c);
    }
    update(c, p);
    order[p.status === 'pending' || p.status === 'sending' ? 'pending' : 'done'].push(c.el);
  }
  for (const [id, c] of cards) {
    if (!seen.has(id)) {
      c.el.remove();
      cards.delete(id);
    }
  }
  for (const where of ['pending', 'done']) {
    const box = $(where);
    const same = box.children.length === order[where].length && order[where].every((e, i) => box.children[i] === e);
    if (!same) box.replaceChildren(...order[where]);
  }
  $('none').hidden = order.pending.length > 0;
  $('done-head').hidden = order.done.length === 0;
}

function card() {
  const e = el('article', null, 'card');
  const c = {el: e, title: el('h3'), meta: el('p', null, 'meta'), body: el('div'), actions: el('div', null, 'actions'), status: null, xml: ''};
  e.append(c.title, c.meta, c.body, c.actions);
  return c;
}

function update(c, p) {
  if (c.status === p.status || c.confirming) return;
  c.status = p.status;
  c.title.textContent = (OPS[p.operation] || p.operation) + ' · ' + p.service;
  c.meta.textContent = 'Ambiente: ' + p.environment + ' · SHA-256: ' + p.sha256.slice(0, 16) + '… · ID: ' + p.id.slice(0, 12);
  if (p.status === 'pending') {
    loadXML(c, p);
  } else if (p.status === 'sending') {
    c.actions.replaceChildren(el('p', SENDING, 'warn'));
  } else {
    showAnswer(c, p);
  }
}

async function loadXML(c, p) {
  c.body.replaceChildren(el('p', 'A ler o XML validado…', 'small'));
  c.actions.replaceChildren();
  let xmlText = null;
  try {
    const r = await api('GET', p.xmlUrl);
    if (r.ok) xmlText = await r.text();
  } catch (e) { /* handled below */ }
  if (c.status !== 'pending' || !token) return;
  if (xmlText == null) {
    c.body.replaceChildren(el('p', 'Não foi possível mostrar o XML desta comunicação. Sem o ler, não se confirma.', 'notice bad'));
    c.actions.replaceChildren(button('Tentar de novo', 'quiet', () => loadXML(c, p)));
    return;
  }
  c.xml = xmlText;
  const pre = el('pre', xmlText, 'xml-box');
  c.body.replaceChildren(pre);
  waiting(c, p);
}

function waiting(c, p) {
  c.actions.replaceChildren(
    button('Descarregar XML', 'quiet', () => save(c.xml, p.operation + '-' + p.id.slice(0, 8) + '.xml')),
    button('Cancelar comunicação', 'quiet', () => cancelSub(c, p)),
    button('Confirmar…', '', () => ask(c, p)),
  );
}

function ask(c, p) {
  c.confirming = true;
  let target;
  if (p.environment === 'prod' || (state && state.env === 'prod')) {
    target = state && state.customTarget
      ? 'a AT de PRODUÇÃO (' + state.target + ')'
      : 'a AT de PRODUÇÃO';
  } else if (state && state.localTest) {
    target = 'o servidor de teste local (' + state.target + ')';
  } else if (state && state.customTarget) {
    target = 'o ambiente de testes (' + state.target + ')';
  } else if (p.environment === 'test') {
    target = 'a AT de testes';
  } else {
    target = 'o ambiente «' + p.environment + '»';
  }
  const text = 'Vai enviar «' + (OPS[p.operation] || p.operation) + '» (' + p.service + ') para ' + target +
    ', na conta ' + user + '. O efaturad verifica o SHA-256 e envia exatamente este XML. Não pode ser desfeito automaticamente.';
  c.actions.replaceChildren(
    el('p', text, 'warn'),
    button('Enviar para a AT', 'danger', () => send(c, p)),
    button('Voltar', 'quiet', () => { c.confirming = false; waiting(c, p); }),
  );
}

async function cancelSub(c, p) {
  try {
    const r = await api('DELETE', '/v1/submissions/' + p.id);
    if (r.ok) refresh();
  } catch (e) {
    if (e.message === 'closed') refresh();
  }
}

async function send(c, p) {
  c.actions.replaceChildren(el('p', SENDING, 'warn'));
  let said;
  try {
    const r = await api('POST', p.confirmUrl);
    if (r.ok) {
      c.confirming = false;
      update(c, await r.json());
      refresh();
      return;
    }
    const why = {404: 'o efaturad já não a tem', 409: 'já foi enviada, está a ser enviada, ou não há ligação à AT'};
    said = 'Não foi enviada: ' + (why[r.status] || 'erro ' + r.status) + '.';
  } catch (e) {
    if (e.message === 'closed') return void refresh();
    said = 'O efaturad não respondeu, e não se sabe se chegou à AT. Verifique no Portal das Finanças antes de repetir.';
  }
  c.confirming = false;
  c.status = null;
  c.body.replaceChildren();
  c.actions.replaceChildren(el('p', said, 'warn'));
  refresh();
}

function showAnswer(c, p) {
  c.body.replaceChildren();
  c.actions.replaceChildren();
  if (p.status === 'failed') {
    c.body.append(
      el('p', 'Falhou. O efaturad disse: «' + (p.error || 'sem explicação') + '»', 'notice bad'),
      el('p', 'Pode ter chegado à AT. Verifique no Portal das Finanças antes de preparar de novo.', 'small'),
    );
    return;
  }
  if (p.seriesResponse) {
    const sr = p.seriesResponse;
    const msg = 'Código ' + sr.result.code + ': ' + sr.result.message;
    const extra = sr.series && sr.series.validationCode ? ' · Código de validação (ATCUD): ' + sr.series.validationCode : '';
    c.body.append(el('p', 'Enviada. AT respondeu: «' + msg + '»' + extra, 'notice ok'));
  } else if (p.fatcoreResponse) {
    const fr = p.fatcoreResponse;
    const ok = fr.code === 0;
    c.body.append(el('p', 'Enviada. AT respondeu (código ' + fr.code + '): «' + fr.message + '»', ok ? 'notice ok' : 'notice bad'));
  } else if (p.transportResponse) {
    const tr = p.transportResponse;
    const extra = tr.atDocCodeID ? ' · ATDocCodeID: ' + tr.atDocCodeID : '';
    const first = tr.status && tr.status[0] ? tr.status[0].returnMessage + ' (código ' + tr.status[0].returnCode + ')' : 'sem detalhe';
    c.body.append(el('p', 'Enviada. AT respondeu: «' + first + '»' + extra, 'notice ok'));
  } else {
    c.body.append(el('p', 'Enviada à AT.', 'notice ok'));
  }
}

$('pick-at-key').addEventListener('click', () => $('at-key-file').click());
$('at-key-file').addEventListener('change', async () => {
  const f = $('at-key-file').files && $('at-key-file').files[0];
  if (!f) return;
  const buf = new Uint8Array(await f.arrayBuffer());
  const text = new TextDecoder('utf-8', {fatal: false}).decode(buf);
  if (text.includes('-----BEGIN ')) {
    atKeyBase64 = '';
    $('at-key').value = text;
    $('at-key-name').textContent = f.name + ' (PEM)';
  } else {
    atKeyBase64 = bytesToBase64(buf);
    $('at-key').value = '';
    $('at-key-name').textContent = f.name + ' (DER binário carregado)';
  }
  $('at-key-file').value = '';
});
$('at-key').addEventListener('input', () => {
  if ($('at-key').value.trim()) {
    atKeyBase64 = '';
    $('at-key-name').textContent = '';
  }
});

$('pick-cli-cert').addEventListener('click', () => $('cli-cert-file').click());
$('cli-cert-file').addEventListener('change', async () => {
  const f = $('cli-cert-file').files && $('cli-cert-file').files[0];
  if (f) $('cli-cert').value = await f.text();
  $('cli-cert-file').value = '';
});
$('pick-cli-key').addEventListener('click', () => $('cli-key-file').click());
$('cli-key-file').addEventListener('change', async () => {
  const f = $('cli-key-file').files && $('cli-key-file').files[0];
  if (f) $('cli-key').value = await f.text();
  $('cli-key-file').value = '';
});

$('form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const err = $('connect-error');
  err.hidden = true;
  $('enter').disabled = true;
  try {
    const body = {
      user: $('user').value.trim(),
      password: $('password').value,
    };
    if (!state || !state.connected) {
      if (atKeyBase64) body.atPublicKeyBase64 = atKeyBase64;
      else body.atPublicKeyPEM = $('at-key').value;
      if ($('cli-cert').value.trim()) body.clientCertPEM = $('cli-cert').value;
      if ($('cli-key').value.trim()) body.clientKeyPEM = $('cli-key').value;
    }
    const r = await fetch('/app/connect', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Efaturad-App': '1'},
      cache: 'no-store',
      body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.token) {
      token = j.token;
      $('password').value = '';
      $('cli-key').value = '';
      atKeyBase64 = '';
      await refresh();
    } else {
      if (j.at) err.textContent = 'A AT recusou as credenciais: «' + j.at + '»';
      else if (r.status === 429) err.textContent = 'Demasiadas tentativas falhadas. Aguarde um minuto antes de tentar novamente.';
      else if (r.status === 409) {
        err.textContent = 'O efaturad não está ligado ou mudou de estado. Escolha a chave pública da AT e tente novamente.';
        void refresh();
      } else err.textContent = j.detail || ('Não foi possível ligar (erro ' + r.status + ').');
      err.hidden = false;
    }
  } catch (e) {
    err.textContent = 'O efaturad não respondeu.';
    err.hidden = false;
  } finally {
    $('enter').disabled = false;
  }
});

$('disconnect').addEventListener('click', async () => {
  const waits = [...cards.values()].some((c) => c.status === 'pending');
  if (waits && !confirm('Desligar da AT? As credenciais são apagadas da memória e as comunicações à espera perdem-se.')) return;
  try {
    const r = await api('POST', '/v1/app/disconnect');
    if (r.ok) drop();
    else alert(r.status === 409 ? 'Há uma comunicação a caminho da AT. Espere que termine.' : 'Não foi possível desligar (erro ' + r.status + ').');
  } catch (e) { /* handled on refresh */ }
  refresh();
});

$('clear-done').addEventListener('click', async () => {
  try {
    const r = await api('DELETE', '/v1/submissions?completed=true');
    if (r.ok) refresh();
  } catch (e) { /* handled on refresh */ }
});

$('quit').addEventListener('click', async () => {
  if (!confirm('Terminar o efaturad? Apaga as credenciais da memória e deixa de responder à sua IA.')) return;
  try {
    const r = await api('POST', '/v1/app/quit');
    if (r.ok) {
      ended = true;
      drop();
      show('ended');
    }
  } catch (e) { /* page shows offline */ }
});

for (const b of document.querySelectorAll('[data-copy]')) {
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($(b.dataset.copy).textContent);
      b.textContent = 'Copiado';
      setTimeout(() => { b.textContent = 'Copiar'; }, 2000);
    } catch (e) { /* text stays selectable */ }
  });
}

refresh();
setInterval(() => { if (document.visibilityState === 'visible') refresh(); }, 3000);
