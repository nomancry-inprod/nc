'use strict';

const path = require('node:path');
const vscode = require('vscode');

function getNomancryBinary() {
  const cfg = vscode.workspace.getConfiguration('nc');
  const val = (cfg.get('lsp.path', 'nc') || 'nc').trim();
  return val || 'nc';
}

class NomancryDebugAdapterDescriptorFactory {
  createDebugAdapterDescriptor(_session) {
    return new vscode.DebugAdapterExecutable(getNomancryBinary(), ['dap']);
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
      return vscode.window
        .showInformationMessage('Open an Nomancry (.nc) file to debug.')
        .then(() => undefined);
    }
    if (!config.backend) {
      config.backend = vscode.workspace
        .getConfiguration('nc')
        .get('debug.backend', 'auto');
    }
    if (!config.cwd) {
      config.cwd = folder ? folder.uri.fsPath : path.dirname(config.program || '.');
    }
    return config;
  }
}

function runNomancryTask(subcommand, extraArgs = []) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || !doc || doc.languageId !== 'nc' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Nomancry file in a trusted workspace.');
  }
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const exec = new vscode.ProcessExecution(getNomancryBinary(), [subcommand, doc.fileName, ...extraArgs], { cwd });
  const task = new vscode.Task(
    { type: 'nc', command: subcommand },
    folder || vscode.TaskScope.Global,
    subcommand,
    'Nomancry',
    exec
  );
  return vscode.tasks.executeTask(task);
}

function registerDapAndDx(context) {
  context.subscriptions.push(
    vscode.debug.registerDebugAdapterDescriptorFactory('nc', new NomancryDebugAdapterDescriptorFactory()),
    vscode.debug.registerDebugConfigurationProvider('nc', new NomancryDebugConfigurationProvider()),
    vscode.commands.registerCommand('nc.generateDocs', () =>
      runNomancryTask('doc', ['--format', 'html', '--out-dir', 'docs'])
    ),
    vscode.commands.registerCommand('nc.runBenchmarks', () =>
      runNomancryTask('bench')
    ),
    vscode.commands.registerCommand('nc.buildWasm', () => {
      const target = vscode.workspace.getConfiguration('nc').get('wasm.defaultTarget', 'wasm32-wasi');
      return runNomancryTask('build', ['--target', target]);
    }),
    vscode.commands.registerCommand('nc.debugCurrentFile', () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (!vscode.workspace.isTrusted || !doc || doc.languageId !== 'nc' || doc.uri.scheme !== 'file') {
        return vscode.window.showInformationMessage('Open a saved Nomancry file in a trusted workspace.');
      }
      const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
      const backend = vscode.workspace.getConfiguration('nc').get('debug.backend', 'auto');
      return vscode.debug.startDebugging(folder, {
        type: 'nc',
        request: 'launch',
        name: 'Nomancry: Debug (Native DAP)',
        program: doc.fileName,
        stopOnEntry: true,
        backend,
      });
    })
  );
}

module.exports = {
  NomancryDebugAdapterDescriptorFactory,
  NomancryDebugConfigurationProvider,
  registerDapAndDx,
};
