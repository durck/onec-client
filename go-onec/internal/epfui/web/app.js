'use strict';
const $ = id => document.getElementById(id);
let busy = false, closing = false, uncertain = false, contextState = null;
let methodCount = 0, serverMethodCount = 0, completedCalls = 0, lastResultText = '';
const pendingEdits = new Map(), fieldInputs = new Map(), fieldOriginals = new Map();
const methodInfo = new Map(), argumentRows = [];
let nextInputID = 0;

const STRING_TYPE = '9B6ABF8B-0173-48E5-B0A0-83B21FCF63C5';
const NUMBER_TYPE = 'B0BE78F2-0EE6-4D31-A3BB-77DD32BA5BEC';
const BOOLEAN_TYPE = '5D4125AD-F6E7-4313-BE32-F71D0AB60915';
const DATE_TYPE = 'AAE38C48-A877-411C-A6D3-FBAA1F83C4BD';

const typeMeta = {
  [STRING_TYPE]: {label: 'String', placeholder: 'Text value'},
  [NUMBER_TYPE]: {label: 'Number', placeholder: '12.50', inputMode: 'decimal'},
  [BOOLEAN_TYPE]: {label: 'Boolean'},
  [DATE_TYPE]: {label: 'Date', placeholder: '2026-10-23T12:00:00'},
};

const node = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

async function api(path, body) {
  const response = await fetch(path, body === undefined
    ? {cache: 'no-store'}
    : {method: 'POST', headers: {'Content-Type': 'application/json', 'X-EPF-Request': '1'}, body: JSON.stringify(body), cache: 'no-store'});
  if (!response.ok) {
    let data = {};
    try { data = await response.json(); } catch {}
    const error = new Error(data.error || 'Session is unavailable or the request was rejected.');
    error.data = data;
    throw error;
  }
  return response.json();
}

function valueText(value) {
  if (!value) return 'Unsupported value';
  if (value.value === undefined) return '';
  return typeof value.value === 'string' ? value.value : JSON.stringify(value.value);
}

function setStatus(text, state = '') {
  $('status').textContent = text;
  $('status').className = 'status' + (state ? ' ' + state : '');
}

function setResult(text, label, state = '') {
  lastResultText = text;
  $('result').textContent = text;
  $('result-state').textContent = label;
  $('result-state').className = 'result-state' + (state ? ' ' + state : '');
  $('copy-result').hidden = !text || state === '';
  $('copy-result').textContent = 'Copy';
}

function updateCallButtonLabel() {
  if (busy) {
    $('call').textContent = 'Running…';
    return;
  }
  const selected = methodInfo.get($('method').value);
  if (contextState && pendingEdits.size > 0) {
    if (selected?.context === 'server') {
      $('call').textContent = 'Call & send ' + pendingEdits.size + (pendingEdits.size === 1 ? ' edit' : ' edits');
      return;
    }
    if (selected?.context === 'no-context') {
      $('call').textContent = 'Call (no-context)';
      return;
    }
  }
  $('call').textContent = 'Call function';
}

function controlsLocked() {
  return busy || closing || uncertain || !!(contextState && !contextState.usable);
}

function updateDraftCount() {
  const hasEdits = pendingEdits.size > 0;
  $('draft-count').hidden = !hasEdits;
  $('draft-count').textContent = 'Unsent edits: ' + pendingEdits.size;
  $('reset-edits').hidden = !hasEdits;
  $('reset-edits').disabled = !hasEdits || controlsLocked();
  updateCallButtonLabel();
}

function decodeArgumentDraft(raw) {
  if (!Array.isArray(raw) || raw.length > 32) throw new Error('Expected a JSON array of at most 32 arguments.');
  return raw.map(value => {
    if (typeof value === 'string') return {type: 'string', value};
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join(',') !== 'type,value') {
      throw new Error('Each typed argument must contain only "type" and "value".');
    }
    const type = typeof value.type === 'string' ? value.type.toLowerCase() : '';
    if (!['string', 'number', 'boolean', 'date'].includes(type) || typeof value.value !== (type === 'boolean' ? 'boolean' : 'string')) {
      throw new Error('Supported types: string, number (text), boolean, and date (text).');
    }
    return {type, value: value.value};
  });
}

function fieldArguments() {
  return argumentRows.map(item => item.type.value === 'string' ? item.read() : {type: item.type.value, value: item.read()});
}

function argumentsAreEmpty() {
  return argumentRows.every(item => item.type.value === 'string' && item.read() === '');
}

function syncArgumentCountUI() {
  const selected = methodInfo.get($('method').value);
  const badge = $('arg-count-badge');
  const matchBtn = $('match-arguments');
  if (!selected) {
    badge.hidden = true;
    matchBtn.hidden = true;
    return;
  }
  const expected = selected.parameter_count || 0;
  const json = $('argument-mode').value === 'json';
  let actual = argumentRows.length;
  if (json) {
    try {
      const draft = JSON.parse($('arguments').value);
      actual = Array.isArray(draft) ? draft.length : null;
    } catch {
      actual = null;
    }
  }
  badge.hidden = false;
  badge.textContent = (actual ?? '?') + ' / ' + expected;
  badge.className = 'badge ' + (actual === expected ? 'success' : 'warning');
  matchBtn.hidden = json || actual === expected || expected > 32;
  matchBtn.textContent = 'Match expected (' + expected + ')';
}

function setArgumentRowCount(targetCount) {
  const bounded = Math.max(0, Math.min(32, targetCount));
  while (argumentRows.length > bounded) {
    const removed = argumentRows.pop();
    removed.row.remove();
  }
  while (argumentRows.length < bounded) {
    addArgument('string', '', true);
  }
  refreshArgumentLabels();
}

function refreshArgumentLabels() {
  argumentRows.forEach((item, index) => {
    item.label.textContent = 'Argument ' + (index + 1);
    item.type.setAttribute('aria-label', 'Argument ' + (index + 1) + ' type');
    item.remove.setAttribute('aria-label', 'Remove argument ' + (index + 1));
  });
  $('arguments-empty').hidden = argumentRows.length > 0;
  syncArgumentCountUI();
  updateControls();
}

function addArgument(type = 'string', value = '', silent = false) {
  if (argumentRows.length >= 32) return;
  const row = node('div', undefined, 'argument-row'), head = node('div', undefined, 'argument-row-head');
  const label = node('label'), remove = node('button', 'Remove', 'secondary');
  remove.type = 'button';
  const inputs = node('div', undefined, 'argument-inputs'), selector = node('select'), valueBox = node('div');
  for (const [key, title] of [['string', 'String'], ['number', 'Number'], ['boolean', 'Boolean'], ['date', 'Date']]) {
    const option = node('option', title);
    option.value = key;
    selector.append(option);
  }
  selector.value = type;
  const id = 'argument-value-' + (++nextInputID);
  label.htmlFor = id;
  let input;
  const renderValue = initial => {
    input = node(selector.value === 'boolean' ? 'select' : 'input');
    input.id = id;
    if (selector.value === 'boolean') {
      for (const [key, title] of [['false', 'False'], ['true', 'True']]) {
        const option = node('option', title);
        option.value = key;
        input.append(option);
      }
      input.value = String(initial === true);
    } else {
      input.value = typeof initial === 'string' ? initial : '';
      input.placeholder = selector.value === 'number' ? '12.50' : selector.value === 'date' ? '2026-10-23T12:00:00' : 'Value';
      if (selector.value === 'number') input.inputMode = 'decimal';
    }
    valueBox.replaceChildren(input);
  };
  renderValue(value);
  const item = {row, label, type: selector, remove, read: () => selector.value === 'boolean' ? input.value === 'true' : input.value};
  selector.addEventListener('change', () => renderValue(''));
  remove.addEventListener('click', () => {
    argumentRows.splice(argumentRows.indexOf(item), 1);
    row.remove();
    refreshArgumentLabels();
    $('add-argument').focus();
  });
  head.append(label, remove);
  inputs.append(selector, valueBox);
  row.append(head, inputs);
  argumentRows.push(item);
  $('argument-list').append(row);
  if (!silent) refreshArgumentLabels();
}

function updateMethodNote(autoScaffold = false) {
  const method = methodInfo.get($('method').value);
  if (!method) {
    $('method-note').textContent = 'No exported server functions are available for this form.';
    syncArgumentCountUI();
    updateCallButtonLabel();
    return;
  }
  const suffix = contextState && method.context === 'no-context'
    ? ' No-context function: unsent form edits are kept locally and not submitted.'
    : '';
  $('method-note').textContent = 'Expected parameters: ' + method.parameter_count + '. Values are passed explicitly.' + suffix;
  if (autoScaffold && $('argument-mode').value === 'fields' && argumentsAreEmpty() && argumentRows.length !== method.parameter_count) {
    setArgumentRowCount(method.parameter_count);
  } else {
    syncArgumentCountUI();
  }
  updateCallButtonLabel();
}

function updateControls() {
  const locked = controlsLocked();
  $('call').disabled = locked || !methodCount;
  updateDraftCount();
  $('method').disabled = locked || !methodCount;
  $('function-panel').setAttribute('aria-busy', String(busy));
  for (const input of $('argument-controls').querySelectorAll('input, select, textarea, button')) {
    input.disabled = locked || !methodCount;
  }
  $('add-argument').disabled = locked || !methodCount || argumentRows.length >= 32;
  for (const inputs of fieldInputs.values()) {
    for (const input of inputs) {
      input.readOnly = locked || !contextState?.usable || !serverMethodCount;
      if (input.type === 'checkbox') input.disabled = input.readOnly;
    }
  }
}

function renderElement(element, parent) {
  if (!element.visible) return;
  const box = node('div', undefined, 'element ' + element.kind);
  const canonical = contextState?.editable_fields?.find(name => name.toUpperCase() === (element.data_path || '').toUpperCase());
  const editable = !!canonical && !element.read_only && element.enabled && contextState.usable && serverMethodCount > 0;
  if (element.kind === 'field') {
    const label = node('label', element.title || element.name);
    const input = node('input');
    input.id = 'form-field-' + (++nextInputID);
    label.htmlFor = input.id;
    const typeKey = (element.value?.type || '').toUpperCase();
    const meta = typeMeta[typeKey];
    const isBoolean = typeKey === BOOLEAN_TYPE;
    if (isBoolean) {
      input.type = 'checkbox';
      input.checked = Boolean(element.value?.value);
      input.disabled = !editable;
      label.className = 'boolean-field';
      label.prepend(input);
      if (editable && meta) {
        const head = node('div', undefined, 'field-head');
        head.append(label, node('span', meta.label, 'type-tag'));
        box.append(head);
      } else {
        box.append(label);
      }
    } else {
      input.value = valueText(element.value);
      if (editable && meta) {
        if (meta.placeholder) input.placeholder = meta.placeholder;
        if (meta.inputMode) input.inputMode = meta.inputMode;
        const head = node('div', undefined, 'field-head');
        head.append(label, node('span', meta.label, 'type-tag'));
        box.append(head, input);
      } else {
        box.append(label, input);
      }
    }
    input.readOnly = !editable;
    input.setAttribute('aria-label', element.title || element.name);
    if (editable) {
      const inputs = fieldInputs.get(canonical) || [];
      inputs.push(input);
      fieldInputs.set(canonical, inputs);
      const readValue = () => isBoolean ? String(input.checked) : input.value;
      const original = readValue();
      fieldOriginals.set(canonical, {value: original, isBoolean});
      input.addEventListener('input', () => {
        const value = readValue();
        if (value === original) pendingEdits.delete(canonical);
        else pendingEdits.set(canonical, value);
        for (const other of fieldInputs.get(canonical)) {
          if (other !== input) {
            other.value = value;
            if (isBoolean) other.checked = input.checked;
          }
        }
        updateDraftCount();
        setStatus(
          pendingEdits.size ? 'Unsent edits recorded. They will be sent on the next context function call.' : 'Form state is synchronized.',
          pendingEdits.size ? 'warning' : 'success'
        );
      });
      box.append(node('p', 'Edits are submitted on the next context function call.', 'hint'));
    }
  } else if (element.kind === 'button') {
    const button = node('button', element.title || element.name, 'secondary');
    button.disabled = true;
    button.title = 'Requires the 1C client runtime';
    box.append(button);
  } else if (element.kind === 'decoration') {
    box.append(node('p', element.title || element.name, 'decoration-label'));
  } else {
    box.append(node('div', element.title || element.name || element.kind, 'element-title'));
  }
  const unsupported = (element.unsupported || []).filter(text => !editable || text !== 'Field editing and client validation are disabled.');
  if (unsupported.length) box.append(node('p', unsupported.join(' · '), 'hint'));
  for (const child of element.children || []) renderElement(child, box);
  parent.append(box);
}

function renderSnapshot(snapshot) {
  pendingEdits.clear();
  fieldInputs.clear();
  fieldOriginals.clear();
  $('form').replaceChildren();
  $('warnings').replaceChildren();
  $('form-title').textContent = snapshot.title || 'Managed Form';
  const system = node('details', undefined, 'system-elements');
  system.append(node('summary', 'System form elements'));
  for (const element of snapshot.elements || []) {
    renderElement(element, ['AutoCommandBar', 'Navigator'].includes(element.variant) ? system : $('form'));
  }
  if (system.children.length > 1) $('form').append(system);
  if (!$('form').children.length) $('form').append(node('p', 'No supported form elements were found.'));
  const notes = node('details');
  notes.append(node('summary', 'Form support notes'));
  for (const warning of snapshot.warnings || []) notes.append(node('p', warning));
  if (snapshot.warnings?.length) $('warnings').append(notes);
  $('mode-badge').textContent = contextState
    ? (contextState.usable ? 'Edit mode · rev ' + contextState.revision : 'State unconfirmed')
    : 'Read-only';
  $('mode-badge').className = 'badge ' + (contextState?.usable ? 'editable' : 'warning');
  updateControls();
}

function acceptState(state) {
  contextState = state;
  renderSnapshot(state.snapshot);
}

function resetEdits() {
  for (const [canonical, orig] of fieldOriginals.entries()) {
    for (const input of fieldInputs.get(canonical) || []) {
      if (orig.isBoolean) input.checked = orig.value === 'true';
      else input.value = orig.value;
    }
  }
  pendingEdits.clear();
  updateDraftCount();
  setStatus('Unsent edits reset to the last confirmed server state.', 'success');
}

async function init() {
  try {
    const model = await api('api/state');
    contextState = model.context || null;
    if (contextState) {
      $('call-description').textContent = 'Unsent form edits are submitted only when calling a context function.';
      $('scope-note').textContent = 'Supports String, Number, Boolean and Date fields plus scalar arguments of exported server functions. Supported title, visibility and enabled changes are applied. Client BSL handlers, original buttons, tables and exact layout are not executed.';
      $('state-note').textContent = 'After a confirmed context call, server updates are applied. On an uncertain outcome, further calls are disabled with no automatic retry.';
    }
    $('method').replaceChildren();
    $('methods').replaceChildren();
    $('method-total').textContent = (model.methods || []).length;
    methodCount = 0;
    serverMethodCount = 0;
    methodInfo.clear();
    for (const method of model.methods || []) {
      const available = method.exported && method.kind === 'function' && (method.context === 'no-context' || (!!contextState && method.context === 'server'));
      const scope = contextState ? (method.context === 'server' ? ' · context' : ' · no-context') : '';
      if (available) {
        // The same name can occur in both call scopes. Keep the descriptor
        // bound to its own option and send only its original name on the wire.
        const optionValue = String(methodCount++);
        const option = node('option', method.name + scope);
        option.value = optionValue;
        methodInfo.set(optionValue, method);
        $('method').append(option);
        if (method.context === 'server') serverMethodCount++;

        const row = node('button', undefined, 'method-row');
        row.type = 'button';
        row.append(node('code', method.name));
        row.append(node('span', 'args: ' + method.parameter_count + scope, 'available'));
        row.addEventListener('click', () => {
          $('method').value = optionValue;
          updateMethodNote(true);
          $('method').focus?.();
        });
        $('methods').append(row);
      } else {
        const row = node('div', undefined, 'method-row');
        row.append(node('code', method.name));
        row.append(node('span', method.context + ' / ' + method.kind, 'hint'));
        $('methods').append(row);
      }
    }
    if (!methodCount) {
      $('method').append(node('option', 'No available functions'));
    } else if (!$('method').value) {
      $('method').value = '0';
    }
    renderSnapshot(model.snapshot);
    updateMethodNote(true);
    if (contextState && !contextState.usable) setStatus('Form state is unconfirmed. Close this session.', 'error');
    else setStatus('Session opened. Form loaded from server.', 'success');
  } catch (error) {
    setStatus(error.message, 'error');
  }
}

$('method').addEventListener('change', () => updateMethodNote(true));
$('add-argument').addEventListener('click', () => {
  addArgument();
  argumentRows.at(-1)?.row.querySelector('input')?.focus();
});
$('match-arguments').addEventListener('click', () => {
  const selected = methodInfo.get($('method').value);
  if (selected) setArgumentRowCount(selected.parameter_count || 0);
});
$('reset-edits').addEventListener('click', resetEdits);
$('copy-result').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(lastResultText);
    $('copy-result').textContent = 'Copied';
  } catch {
    $('copy-result').textContent = 'Select & copy';
  }
});
$('arguments').addEventListener('input', syncArgumentCountUI);
$('argument-mode').addEventListener('change', () => {
  const json = $('argument-mode').value === 'json';
  if (json) {
    $('arguments').value = JSON.stringify(fieldArguments(), null, 2);
  } else {
    try {
      const values = decodeArgumentDraft(JSON.parse($('arguments').value));
      argumentRows.length = 0;
      $('argument-list').replaceChildren();
      for (const value of values) addArgument(value.type, value.value, true);
      refreshArgumentLabels();
    } catch (error) {
      $('argument-mode').value = 'json';
      setResult('Cannot switch to fields: ' + error.message, 'Check arguments', 'error');
      return;
    }
  }
  $('argument-fields').hidden = json;
  $('argument-json').hidden = !json;
  syncArgumentCountUI();
});
for (const link of document.querySelectorAll('.nav-link')) {
  link.addEventListener('click', () => {
    for (const other of document.querySelectorAll('.nav-link')) {
      other.classList.remove('active');
      other.removeAttribute('aria-current');
    }
    link.classList.add('active');
    link.setAttribute('aria-current', 'location');
    if (link.getAttribute('href') === '#session-details') $('session-details').open = true;
  });
}

async function invokeSelected() {
  if (controlsLocked() || !methodCount) return;
  const selected = methodInfo.get($('method').value);
  if (!selected) return;
  let args;
  try {
    args = $('argument-mode').value === 'json' ? JSON.parse($('arguments').value) : fieldArguments();
    decodeArgumentDraft(args);
  } catch (error) {
    setResult('Check arguments: ' + error.message, 'Not sent', 'error');
    return;
  }
  if (args.length !== (selected.parameter_count || 0)) {
    setResult('Expected ' + (selected.parameter_count || 0) + ' argument(s), got ' + args.length + '. No call was sent.', 'Not sent', 'error');
    return;
  }
  const body = {method: selected.name, arguments: args};
  let path;
  if (contextState && selected.context === 'server') {
    body.revision = contextState.revision;
    body.changes = Array.from(pendingEdits, ([name, value]) => ({name, value}));
    path = 'api/context-call';
  } else if (selected.context === 'no-context') {
    path = 'api/call';
  } else {
    return;
  }
  busy = true;
  updateControls();
  setResult('Waiting for server response…', 'Running');
  setStatus('Calling ' + selected.name + '…');
  try {
    const result = await api(path, body);
    completedCalls++;
    $('call-count').textContent = 'Calls: ' + completedCalls;
    if (result.state) acceptState(result.state);
    setResult(valueText(result.value), 'Done', 'success');
    if (!closing) {
      if (result.state) setStatus('Call completed. Server state changes applied.', 'success');
      else if (pendingEdits.size) setStatus('Call completed. Unsent form edits remain in the form.', 'warning');
      else setStatus('Call completed.', 'success');
    }
  } catch (error) {
    if (error.data?.state) {
      const state = error.data.state;
      // A local rejection at the same revision must not discard the draft.
      if (error.data.submitted === false && contextState?.revision === state.revision && state.usable) contextState = state;
      else acceptState(state);
    } else if (error.data?.submitted !== false) {
      uncertain = true;
      if (contextState) contextState.usable = false;
      $('mode-badge').textContent = 'Outcome unconfirmed';
      $('mode-badge').className = 'badge warning';
    }
    setResult(error.message, error.data?.submitted === false ? 'Not sent' : 'Call failed', 'error');
    if (!closing) {
      setStatus(
        error.data?.recovered
          ? 'Method raised an exception. Form state recovered; you can continue.'
          : uncertain ? error.message + ' Retry disabled; close this session.' : error.message,
        'error'
      );
    }
  } finally {
    busy = false;
    updateControls();
  }
}

$('call').addEventListener('click', invokeSelected);
document.addEventListener?.('keydown', event => {
  if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
    event.preventDefault?.();
    if (!event.repeat) invokeSelected();
  }
});
$('close').addEventListener('click', async () => {
  if (closing) return;
  closing = true;
  $('close').disabled = true;
  updateControls();
  $('close').textContent = 'Closing…';
  try {
    await api('api/close', {});
    setStatus('Closing session. Final form-close and logout confirmation will appear in the CLI report.');
  } catch {
    setStatus('Session is already closing or unavailable. Check the CLI report for cleanup confirmation.', 'warning');
  }
});
init();
