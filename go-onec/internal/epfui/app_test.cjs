'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const appSource = fs.readFileSync(path.join(__dirname, 'web', 'app.js'), 'utf8');

// Exercise the embedded UI's event handlers with a local form model and no network.
class Element {
  children = [];
  handlers = {};
  value = '';
  className = '';
  hidden = false;
  append(...items) { this.children.push(...items); }
  prepend(...items) { this.children.unshift(...items); }
  replaceChildren(...items) { this.children = items; }
  remove() { this.removed = true; }
  addEventListener(event, handler) { this.handlers[event] = handler; }
  setAttribute() {}
  querySelectorAll() { return []; }
  querySelector() { return null; }
}

function makeEnv() {
  const elements = {};
  const document = {
    getElementById: id => elements[id] ??= new Element(),
    createElement: () => new Element(),
    querySelectorAll: () => [],
  };
  document.getElementById('argument-mode').value = 'fields';
  return {elements, document};
}

async function checkMethods(contexts) {
  const {elements, document} = makeEnv();
  const snapshot = {elements: [{kind:'field', visible:true, enabled:true, data_path:'Text', value:{type:'9B6ABF8B-0173-48E5-B0A0-83B21FCF63C5', value:'init'}}]};
  const context = {usable:true, revision:1, editable_fields:['Text'], snapshot};
  const methods = contexts.map(scope => ({
    name:'Update', context:scope, kind:'function', exported:true, parameter_count:0,
  }));
  const calls = [];
  const fetch = async (reqPath, options) => {
    if (reqPath === 'api/state') return {ok:true, json:async () => ({snapshot, context, methods})};
    calls.push({path:reqPath, body:JSON.parse(options.body)});
    const result = {value:{value:'done'}};
    if (reqPath === 'api/context-call') result.state = {...context, revision:2};
    return {ok:true, json:async () => result};
  };
  await vm.runInNewContext(appSource, {document, fetch});
  const options = elements.method.children;
  assert.equal(options.length, 2);
  assert.notEqual(options[0].textContent, options[1].textContent);
  const input = elements.form.children[0].children.find(child => child.handlers.input);
  input.value = 'draft';
  input.handlers.input();
  assert.equal(elements['reset-edits'].hidden, false);

  for (const scope of ['no-context', 'server']) {
    elements.method.value = options[contexts.indexOf(scope)].value;
    elements.method.handlers.change();
    await elements.call.handlers.click();
    assert.equal(elements['draft-count'].hidden, scope === 'server');
    assert.equal(elements.status.className, scope === 'server' ? 'status success' : 'status warning');
  }
  assert.equal(elements['call-count'].textContent, 'Calls: 2');
  assert.deepEqual(calls, [
    {path:'api/call', body:{method:'Update', arguments:[]}},
    {path:'api/context-call', body:{method:'Update', revision:1, arguments:[], changes:[{name:'Text', value:'draft'}]}},
  ]);
}

async function checkAutoScaffoldAndReset() {
  const {elements, document} = makeEnv();
  const snapshot = {elements: [{kind:'field', visible:true, enabled:true, data_path:'Count', value:{type:'B0BE78F2-0EE6-4D31-A3BB-77DD32BA5BEC', value:'1'}}]};
  const context = {usable:true, revision:1, editable_fields:['Count'], snapshot};
  const methods = [
    {name:'TwoArgs', context:'server', kind:'function', exported:true, parameter_count:2},
    {name:'ZeroArgs', context:'no-context', kind:'function', exported:true, parameter_count:0},
  ];
  const fetch = async () => ({ok:true, json:async () => ({snapshot, context, methods})});
  await vm.runInNewContext(appSource, {document, fetch});
  // Initial method expects 2 arguments: auto-scaffolded to 2 rows.
  assert.equal(elements['argument-list'].children.length, 2);
  assert.equal(elements['arg-count-badge'].textContent, '2 / 2');

  // Edit field, then reset edits restores original value.
  const input = elements.form.children[0].children.find(child => child.handlers.input);
  assert.equal(input.placeholder, '12.50');
  input.value = '99';
  input.handlers.input();
  assert.equal(elements['draft-count'].hidden, false);
  elements['reset-edits'].handlers.click();
  assert.equal(input.value, '1');
  assert.equal(elements['draft-count'].hidden, true);

  // Clicking the second method row in All Methods switches dropdown and scaffolds to 0 args.
  elements.methods.children[1].handlers.click();
  assert.equal(elements.method.value, '1');
  assert.equal(elements['arg-count-badge'].textContent, '0 / 0');
  assert.equal(elements['arguments-empty'].hidden, false);
}

async function checkNoServerMethodsLocksHints() {
  const {elements, document} = makeEnv();
  const snapshot = {elements: [{kind:'field', visible:true, enabled:true, data_path:'Text'}]};
  const context = {usable:true, revision:1, editable_fields:['Text'], snapshot};
  const methods = [{name:'Ping', context:'no-context', kind:'function', exported:true, parameter_count:0}];
  const fetch = async () => ({ok:true, json:async () => ({snapshot, context, methods})});
  await vm.runInNewContext(appSource, {document, fetch});
  const fieldChildren = elements.form.children[0].children;
  const input = fieldChildren.find(child => child.readOnly !== undefined);
  assert.equal(input.readOnly, true);
  assert.equal(input.handlers.input, undefined);
  assert.equal(fieldChildren.some(child => child.className === 'hint'), false);
}

Promise.all([
  checkMethods(['server', 'no-context']),
  checkMethods(['no-context', 'server']),
  checkAutoScaffoldAndReset(),
  checkNoServerMethodsLocksHints(),
]).catch(error => { console.error(error); process.exitCode = 1; });
