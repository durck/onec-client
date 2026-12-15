'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

// Exercise the embedded UI's event handlers with a local form model and no network.
class Element {
  children = [];
  handlers = {};
  value = '';
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  addEventListener(event, handler) { this.handlers[event] = handler; }
  setAttribute() {}
  querySelectorAll() { return []; }
}

async function checkMethods(contexts) {
  const elements = {};
  const document = {
    getElementById: id => elements[id] ??= new Element(),
    createElement: () => new Element(),
    querySelectorAll: () => [],
  };
  const snapshot = {elements: [{kind:'field', visible:true, enabled:true, data_path:'Text'}]};
  const context = {usable:true, revision:1, editable_fields:['Text'], snapshot};
  const methods = contexts.map(scope => ({
    name:'Update', context:scope, kind:'function', exported:true, parameter_count:0,
  }));
  const calls = [];
  const fetch = async (path, options) => {
    if (path === 'api/state') return {ok:true, json:async () => ({snapshot, context, methods})};
    calls.push({path, body:JSON.parse(options.body)});
    const result = {value:{value:'done'}};
    if (path === 'api/context-call') result.state = {...context, revision:2};
    return {ok:true, json:async () => result};
  };
  await vm.runInNewContext(fs.readFileSync('web/app.js', 'utf8'), {document, fetch});
  const options = elements.method.children;
  assert.equal(options.length, 2);
  assert.notEqual(options[0].textContent, options[1].textContent);
  const input = elements.form.children[0].children.find(child => child.handlers.input);
  input.value = 'draft';
  input.handlers.input();

  for (const scope of ['no-context', 'server']) {
    elements.method.value = options[contexts.indexOf(scope)].value;
    elements.method.handlers.change();
    await elements.call.handlers.click();
    assert.equal(elements['draft-count'].hidden, scope === 'server');
    assert.equal(elements.status.className, scope === 'server' ? 'status success' : 'status warning');
  }
  assert.deepEqual(calls, [
    {path:'api/call', body:{method:'Update', arguments:[]}},
    {path:'api/context-call', body:{method:'Update', revision:1, arguments:[], changes:[{name:'Text', value:'draft'}]}},
  ]);
}

Promise.all([checkMethods(['server','no-context']), checkMethods(['no-context','server'])])
  .catch(error => { console.error(error); process.exitCode = 1; });
