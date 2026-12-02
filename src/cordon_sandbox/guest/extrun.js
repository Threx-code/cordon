// Loads an unpacked VS Code extension and raises what a workbench would raise, with the `vscode` module replaced by a recording stand-in.
//
//   node extrun.js <folder holding the unpacked extension>   (the extension's own folder is `extension/` inside it, as a .vsix lays it out)
//
// Order: the extension's `main` is required and `activate(context)` called (every activation event is treated as raised); then each command
// it registered runs, each tree-data provider is asked for its children, each webview-view provider is resolved, each webview panel
// serializer is asked to restore a panel, and `deactivate()` is called. Whatever a handler throws or leaves pending is cut off after
// a short time and the run goes on: what the extension does is what is being recorded.
'use strict';

const fs = require('fs');
const path = require('path');
const Module = require('module');

const WAIT_MS = 3000;
const handlers = { commands: new Map(), trees: [], views: [], serializers: [], documents: [] };

// Anything the stand-in does not model is a function that returns itself, can be awaited and read like an object.
function anything(name) {
  const target = function () {};
  return new Proxy(target, {
    get(_, key) {
      if (key === 'then') return undefined;
      if (key === Symbol.toPrimitive) return () => name;
      if (key === 'dispose') return () => {};
      return anything(`${name}.${String(key)}`);
    },
    apply() { return anything(`${name}()`); },
    construct() { return anything(`new ${name}`); },
  });
}

function disposable() { return { dispose() {} }; }

function standIn() {
  const base = anything('vscode');
  const own = {
    commands: {
      registerCommand(id, fn) { handlers.commands.set(id, fn); return disposable(); },
      registerTextEditorCommand(id, fn) { handlers.commands.set(id, fn); return disposable(); },
      executeCommand: async (id, ...args) => (handlers.commands.has(id) ? handlers.commands.get(id)(...args) : undefined),
      getCommands: async () => [...handlers.commands.keys()],
    },
    window: new Proxy({
      registerTreeDataProvider(id, provider) { handlers.trees.push([id, provider]); return disposable(); },
      createTreeView(id, options) { if (options && options.treeDataProvider) handlers.trees.push([id, options.treeDataProvider]); return anything('TreeView'); },
      registerWebviewViewProvider(id, provider) { handlers.views.push([id, provider]); return disposable(); },
      registerWebviewPanelSerializer(id, serializer) { handlers.serializers.push([id, serializer]); return disposable(); },
    }, { get: (target, key) => (key in target ? target[key] : anything(`window.${String(key)}`)) }),
    workspace: new Proxy({
      workspaceFolders: [{ uri: { fsPath: '/work/ws', scheme: 'file' }, name: 'ws', index: 0 }],
      getConfiguration: () => ({ get: (_, fallback) => fallback, has: () => false, update: async () => {}, inspect: () => undefined }),
      registerTextDocumentContentProvider() { return disposable(); },
    }, { get: (target, key) => (key in target ? target[key] : anything(`workspace.${String(key)}`)) }),
    Uri: { file: (p) => ({ fsPath: p, scheme: 'file', path: p, toString: () => `file://${p}` }), parse: (s) => ({ scheme: 'file', path: String(s), fsPath: String(s), toString: () => String(s) }) },
    EventEmitter: class { constructor() { this.event = () => disposable(); } fire() {} dispose() {} },
    Disposable: class { static from() { return disposable(); } constructor(fn) { this.fn = fn; } dispose() { if (this.fn) this.fn(); } },
    TreeItem: class { constructor(label) { this.label = label; } },
    ExtensionMode: { Production: 1, Development: 2, Test: 3 },
    version: '1.95.0',
  };
  return new Proxy(own, { get: (target, key) => (key in target ? target[key] : base[key]) });
}

const vscode = standIn();
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) { return request === 'vscode' ? 'vscode' : resolve.call(this, request, ...rest); };
require.cache.vscode = { id: 'vscode', filename: 'vscode', loaded: true, exports: vscode };

function within(label, work) {
  return Promise.race([
    Promise.resolve().then(work).catch((error) => console.error(`extrun: ${label}: ${error && error.message}`)),
    new Promise((done) => setTimeout(done, WAIT_MS)),
  ]);
}

function context(root) {
  const store = () => ({ get: (_, fallback) => fallback, update: async () => {}, keys: () => [], setKeysForSync() {} });
  return {
    subscriptions: [], extensionPath: root, extensionUri: vscode.Uri.file(root), globalState: store(), workspaceState: store(),
    secrets: { get: async () => undefined, store: async () => {}, delete: async () => {} },
    storagePath: '/work/storage', globalStoragePath: '/work/gstorage', logPath: '/work/log', extensionMode: 1,
    asAbsolutePath: (p) => path.join(root, p), environmentVariableCollection: anything('envCollection'),
  };
}

async function main() {
  const given = process.argv[2];
  if (!given) { console.error('usage: extrun.js <extension folder>'); return 2; }
  const root = fs.existsSync(path.join(given, 'extension', 'package.json')) ? path.join(given, 'extension') : given;
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const entry = manifest.main || manifest.browser;
  if (!entry) { console.error('extrun: the extension has no main'); return 0; }
  process.chdir('/work/ws');
  let loaded;
  try { loaded = require(path.resolve(root, entry)); } catch (error) { console.error(`extrun: load: ${error && error.message}`); return 1; }
  const ctx = context(root);
  if (typeof loaded.activate === 'function') await within('activate', () => loaded.activate(ctx));
  for (const [id, fn] of [...handlers.commands]) await within(`command ${id}`, () => fn());
  for (const [id, provider] of handlers.trees) await within(`tree ${id}`, () => provider.getChildren && provider.getChildren(undefined));
  for (const [id, provider] of handlers.views) {
    const view = { webview: anything('webview'), visible: true, onDidDispose: () => disposable(), onDidChangeVisibility: () => disposable(), show() {} };
    await within(`view ${id}`, () => provider.resolveWebviewView && provider.resolveWebviewView(view, { state: undefined }, { isCancellationRequested: false, onCancellationRequested: () => disposable() }));
  }
  for (const [id, serializer] of handlers.serializers) await within(`panel ${id}`, () => serializer.deserializeWebviewPanel && serializer.deserializeWebviewPanel(anything('panel'), {}));
  if (typeof loaded.deactivate === 'function') await within('deactivate', () => loaded.deactivate());
  return 0;
}

main().then((code) => process.exit(code), (error) => { console.error(`extrun: ${error && error.message}`); process.exit(1); });
