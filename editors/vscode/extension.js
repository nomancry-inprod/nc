'use strict';
const vscode = require('vscode');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { LanguageClient } = require('vscode-languageclient/node');

let client;
let pending = Promise.resolve();

function compiler() {
  const exe = vscode.workspace.getConfiguration('nc').get('executablePath', 'nc').trim();
  if (exe === 'nc' || path.isAbsolute(exe)) return exe;
  throw new Error('Set nc.executablePath to nc or an absolute file path.');
}

class NomancryDebugAdapterDescriptorFactory {
  createDebugAdapterDescriptor(_session) {
    return new vscode.DebugAdapterExecutable(compiler(), ['dap']);
  }
}

class NomancryDebugConfigurationProvider {
  resolveDebugConfiguration(folder, config) {
    if (!config.type && !config.request && !config.name) {
      const editor = vscode.window.activeTextEditor;
      if (editor && editor.document.languageId === 'nc') {
        config.type = 'nc';
        config.name = 'Nomancry: Debug (Native DAP)';
        config.request = 'launch';
        config.program = editor.document.fileName;
        config.stopOnEntry = true;
      }
    }
    if (!config.program && config.request !== 'attach') {
      return vscode.window.showInformationMessage('Open an Nomancry (.nc) file to debug.').then(() => undefined);
    }
    if (!config.backend) {
      config.backend = vscode.workspace.getConfiguration('nc').get('debug.backend', 'auto');
    }
    if (!config.cwd) {
      config.cwd = folder ? folder.uri.fsPath : path.dirname(config.program || '.');
    }
    return config;
  }
}

function provideFormattingEdits(document) {
  const cfg = vscode.workspace.getConfiguration('nc');
  if (!vscode.workspace.isTrusted || !cfg.get('fmt.enable', true) || cfg.get('languageServer.enabled', true)) {
    return Promise.resolve([]);
  }
  return new Promise((resolve) => {
    const exe = compiler();
    execFile(exe, ['fmt', '--stdout', document.fileName], { maxBuffer: 10 * 1024 * 1024 }, (err, stdout) => {
      if (err || !stdout) return resolve([]);
      const fullRange = new vscode.Range(
        document.positionAt(0),
        document.positionAt(document.getText().length)
      );
      resolve([vscode.TextEdit.replace(fullRange, stdout)]);
    });
  });
}

function restart() {
  pending = pending.then(async () => {
    if (client?.needsStop()) await client.stop();
    client = undefined;
    if (!vscode.workspace.isTrusted ||
        !vscode.workspace.getConfiguration('nc').get('languageServer.enabled', true)) return;
    client = new LanguageClient('nc', 'Nomancry Language Server',
      { command: compiler(), args: ['lsp'], options: { shell: false } },
      { documentSelector: [{ language: 'nc', scheme: 'file' }, { language: 'nc', scheme: 'untitled' }],
        initializationFailedHandler: () => false });
    await client.start();
  }).catch(() => {
    vscode.window.showWarningMessage('Could not start nc lsp. Install Nomancry or set nc.executablePath, then restart the language server.',
      'Settings', 'Download Nomancry').then(choice => {
      if (choice === 'Settings') vscode.commands.executeCommand('workbench.action.openSettings', 'nc.executablePath');
      if (choice === 'Download Nomancry') vscode.env.openExternal(vscode.Uri.parse('https://nomancry-inprod.github.io/nomancry/download'));
    });
  });
  return pending;
}

async function run(command, extraArgs = []) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'nc' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Nomancry file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const exec = new vscode.ProcessExecution(compiler(), [command, doc.fileName, ...extraArgs], { cwd });
  const task = new vscode.Task({ type: 'nc', command }, folder || vscode.TaskScope.Global,
    command, 'Nomancry', exec);
  return vscode.tasks.executeTask(task);
}

async function debugCurrentFile() {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'nc' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Nomancry file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const backend = vscode.workspace.getConfiguration('nc').get('debug.backend', 'auto');
  return vscode.debug.startDebugging(folder, {
    type: 'nc',
    request: 'launch',
    name: 'Nomancry: Debug (Native DAP)',
    program: doc.fileName,
    stopOnEntry: true,
    backend
  });
}

function activate(context) {
  const formatter = { provideDocumentFormattingEdits: provideFormattingEdits };
  const debugFactory = new NomancryDebugAdapterDescriptorFactory();
  const debugProvider = new NomancryDebugConfigurationProvider();

  context.subscriptions.push(
    vscode.debug.registerDebugAdapterDescriptorFactory('nc', debugFactory),
    vscode.debug.registerDebugConfigurationProvider('nc', debugProvider),
    vscode.languages.registerDocumentFormattingEditProvider({ language: 'nc', scheme: 'file' }, formatter),
    vscode.commands.registerCommand('nc.check', () => run('check')),
    vscode.commands.registerCommand('nc.audit', () => run('audit')),
    vscode.commands.registerCommand('nc.formatDocument', () =>
      vscode.commands.executeCommand('editor.action.formatDocument')),
    vscode.commands.registerCommand('nc.generateDocs', () =>
      run('doc', ['--format', 'html', '--out-dir', 'docs'])),
    vscode.commands.registerCommand('nc.runBenchmarks', () => run('bench')),
    vscode.commands.registerCommand('nc.buildWasm', () => {
      const target = vscode.workspace.getConfiguration('nc').get('wasm.defaultTarget', 'wasm32-wasi');
      return run('build', ['--target', target]);
    }),
    vscode.commands.registerCommand('nc.debugCurrentFile', debugCurrentFile),
    vscode.commands.registerCommand('nc.restart', restart),
    vscode.commands.registerCommand('nc.showSuggestedPatch', async (patch) => {
      const text = typeof patch === 'string' && patch ? patch : 'No suggested patch provided.';
      await vscode.window.showInformationMessage(text, { modal: false });
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(restart),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('nc.executablePath') ||
          event.affectsConfiguration('nc.languageServer.enabled')) restart();
    }));
  return restart();
}

async function deactivate() {
  await pending;
  if (client?.needsStop()) await client.stop();
}

module.exports = {
  activate,
  deactivate,
  NomancryDebugAdapterDescriptorFactory,
  NomancryDebugConfigurationProvider
};
