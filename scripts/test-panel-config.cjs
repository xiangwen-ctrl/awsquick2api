const assert = require("node:assert/strict");
const test = require("node:test");

test("the config tab preserves stale drafts and sends only edited quick settings", async (t) => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) {
      const listeners = {};
      const classes = new Set();
      elements.set(id, {
        value: "", textContent: "", checked: false, style: {}, dataset: {},
        classList: {
          add: (name) => classes.add(name),
          remove: (name) => classes.delete(name),
          contains: (name) => classes.has(name),
          toggle: () => {},
        },
        addEventListener: (event, listener) => { listeners[event] = listener; },
        click: () => listeners.click?.(),
        focus: () => {},
        setAttribute: () => {},
      });
    }
    return elements.get(id);
  };
  const nav = element("config-tab");
  nav.dataset.tab = "config";
  const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  const writes = [];
  let revision = 1;
  let config = { pool: { max_rotate: 3 }, features: { strict_privacy_dlp: true } };
  let allowDiscard = false;
  const response = (data, status = 200) => new Response(JSON.stringify(data), {
    status,
    headers: { ETag: '"' + revision + '"' },
  });
  const browserGlobals = {
    document: {
      getElementById: element,
      querySelectorAll: (selector) => selector === ".nav-item" ? [nav] : [],
      body: element("body"),
    },
    localStorage: storage,
    sessionStorage: storage,
    setTimeout: () => 0,
    clearTimeout: () => {},
    confirm: () => allowDiscard,
    fetch: async (url, opts) => {
      if (url === "/panel/api/overview") return response({});
      assert.equal(url, "/panel/api/config");
      if (!opts.method) return response({ config });
      const body = JSON.parse(opts.body);
      writes.push({ method: opts.method, match: opts.headers["If-Match"], body });
      if (opts.method === "PUT") {
        if (opts.headers["If-Match"] !== '"' + revision + '"') {
          return response({ error: "configuration changed" }, 412);
        }
        config = body;
      } else {
        for (const [section, values] of Object.entries(body)) {
          config[section] = { ...config[section], ...values };
        }
      }
      revision++;
      return response({ ok: true });
    },
  };

  for (const [name, value] of Object.entries(browserGlobals)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
    t.after(() => {
      if (original) {
        Object.defineProperty(globalThis, name, original);
      } else {
        delete globalThis[name];
      }
    });
  }
  require("../internal/panel/web/app.js");

  nav.click();
  await new Promise(setImmediate);
  const editor = element("config-editor");
  const draft = editor.value.replace('"max_rotate": 3', '"max_rotate": 9');
  editor.value = draft;
  assert.notEqual(draft, "");
  assert.equal(element("qcfg-max-rotate").value, "3");

  config.features.strict_privacy_dlp = false;
  revision++;
  await element("btn-save-config").click();
  assert.equal(writes[0].method, "PUT");
  assert.equal(writes[0].match, '"1"');
  assert.equal(editor.value, draft);
  assert.match(element("config-err").textContent, /草稿/);

  nav.click();
  await new Promise(setImmediate);
  assert.equal(editor.value, draft);
  await element("btn-reload-config").click();
  assert.equal(editor.value, draft);

  editor.value = "{ incomplete draft";
  element("qcfg-max-rotate").value = "7";
  await element("btn-save-quick-cfg").click();
  assert.deepEqual(writes[1], { method: "PATCH", match: undefined, body: { pool: { max_rotate: 7 } } });
  assert.equal(editor.value, "{ incomplete draft");
  assert.equal(config.features.strict_privacy_dlp, false);

  editor.value = draft;
  await element("btn-save-config").click();
  assert.equal(writes[2].match, '"1"');
  assert.equal(editor.value, draft);

  allowDiscard = true;
  await element("btn-reload-config").click();
  assert.equal(JSON.parse(editor.value).features.strict_privacy_dlp, false);
  assert.equal(JSON.parse(editor.value).pool.max_rotate, 7);
  editor.value = editor.value.replace('"max_rotate": 7', '"max_rotate": 9');
  await element("btn-save-config").click();
  assert.equal(writes[3].match, '"3"');
  assert.equal(config.pool.max_rotate, 9);
  assert.equal(config.features.strict_privacy_dlp, false);
  assert.equal(element("qcfg-max-rotate").value, "9");
});
