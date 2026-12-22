import * as path from 'path';
import * as vscode from 'vscode';
import { analyzeConfig, detectServerType } from './analyzer';
import { DIAGNOSTIC_SOURCE, HardenerCodeActionProvider } from './codeActions';
import { generateHardenedConfig, PRO_PRESETS_NOTICE } from './generator';
import { DEFAULT_RULE_CONFIG, RuleConfig, RuleSeverity, ServerType } from './types';

let diagnosticCollection: vscode.DiagnosticCollection;
let outputChannel: vscode.OutputChannel;

function getRuleConfig(): RuleConfig {
  const config = vscode.workspace.getConfiguration('nginxCaddyHardener.rules');
  return {
    NH001: config.get<boolean>('NH001', DEFAULT_RULE_CONFIG.NH001),
    NH002: config.get<boolean>('NH002', DEFAULT_RULE_CONFIG.NH002),
    NH003: config.get<boolean>('NH003', DEFAULT_RULE_CONFIG.NH003),
    NH004: config.get<boolean>('NH004', DEFAULT_RULE_CONFIG.NH004),
    NH005: config.get<boolean>('NH005', DEFAULT_RULE_CONFIG.NH005),
    NH006: config.get<boolean>('NH006', DEFAULT_RULE_CONFIG.NH006),
  };
}

function toVsCodeSeverity(severity: RuleSeverity): vscode.DiagnosticSeverity {
  switch (severity) {
    case 'Error':
      return vscode.DiagnosticSeverity.Error;
    case 'Warning':
      return vscode.DiagnosticSeverity.Warning;
    case 'Info':
      return vscode.DiagnosticSeverity.Information;
  }
}

function auditDocument(document: vscode.TextDocument): void {
  const serverType = detectServerType(document.fileName);
  if (!serverType) {
    diagnosticCollection.delete(document.uri);
    return;
  }

  const findings = analyzeConfig(document.getText(), serverType, getRuleConfig());
  const diagnostics = findings.map((finding) => {
    const range = new vscode.Range(
      finding.line,
      finding.startCol,
      finding.line,
      finding.endCol
    );
    const diag = new vscode.Diagnostic(
      range,
      finding.message,
      toVsCodeSeverity(finding.severity)
    );
    diag.code = finding.code;
    diag.source = DIAGNOSTIC_SOURCE;
    return diag;
  });

  diagnosticCollection.set(document.uri, diagnostics);
}

async function generateBasicConfigCommand(): Promise<void> {
  const serverPick = await vscode.window.showQuickPick(
    [
      { label: 'Nginx', description: 'Generate hardened Nginx server block', server: 'nginx' as ServerType },
      { label: 'Caddy', description: 'Generate hardened Caddyfile site block', server: 'caddy' as ServerType },
    ],
    {
      placeHolder: 'Select target web server',
      title: 'Nginx & Caddy Hardener: Generate Basic Config (1/4)',
    }
  );
  if (!serverPick) {
    return;
  }

  const presetPick = await vscode.window.showQuickPick(
    [
      {
        label: 'Reverse Proxy (HTTP -> localhost:3000)',
        description: 'Free baseline preset — TLS 1.2/1.3, HSTS, security headers, gzip & timeouts',
      },
    ],
    {
      placeHolder: 'Select configuration preset',
      title: 'Nginx & Caddy Hardener: Select Preset (2/4)',
    }
  );
  if (!presetPick) {
    return;
  }

  const domain = await vscode.window.showInputBox({
    title: 'Nginx & Caddy Hardener: Domain Name (3/4)',
    prompt: 'Enter the domain name for this server block',
    value: 'app.example.com',
    validateInput: (val) => (val.trim().length === 0 ? 'Domain cannot be empty' : undefined),
  });
  if (domain === undefined) {
    return;
  }

  const portInput = await vscode.window.showInputBox({
    title: 'Nginx & Caddy Hardener: Upstream Port (4/4)',
    prompt: 'Enter the upstream application port',
    value: '3000',
    validateInput: (val) => {
      const parsed = Number(val.trim());
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
        return 'Enter a valid port number (1-65535)';
      }
      return undefined;
    },
  });
  if (portInput === undefined) {
    return;
  }

  const content = generateHardenedConfig(
    serverPick.server,
    domain,
    Number(portInput.trim())
  );

  const doc = await vscode.workspace.openTextDocument({ content });
  await vscode.window.showTextDocument(doc);

  vscode.window.showInformationMessage(
    `Generated hardened ${serverPick.label} config for ${domain.trim()}. ${PRO_PRESETS_NOTICE}`
  );
}

function showSummaryCommand(): void {
  vscode.workspace.textDocuments.forEach(auditDocument);

  let totalErrors = 0;
  let totalWarnings = 0;
  let totalInfos = 0;
  let auditedFiles = 0;

  outputChannel.clear();
  outputChannel.appendLine('=== Nginx & Caddy Hardener: Security Audit Summary ===');
  outputChannel.appendLine('');

  for (const [uri, diagnostics] of diagnosticCollection) {
    auditedFiles++;
    let errors = 0;
    let warnings = 0;
    let infos = 0;

    for (const diag of diagnostics) {
      if (diag.severity === vscode.DiagnosticSeverity.Error) {
        errors++;
      } else if (diag.severity === vscode.DiagnosticSeverity.Warning) {
        warnings++;
      } else {
        infos++;
      }
    }

    totalErrors += errors;
    totalWarnings += warnings;
    totalInfos += infos;

    const fileName = path.basename(uri.fsPath || uri.path);
    outputChannel.appendLine(
      `${fileName}: ${errors} error(s), ${warnings} warning(s), ${infos} info`
    );
    for (const diag of diagnostics) {
      outputChannel.appendLine(
        `  [${diag.code}] Line ${diag.range.start.line + 1}: ${diag.message}`
      );
    }
  }

  if (auditedFiles === 0) {
    outputChannel.appendLine('No open Nginx or Caddy configuration files found.');
  } else {
    outputChannel.appendLine('');
    outputChannel.appendLine(
      `Total (${auditedFiles} file(s)): ${totalErrors} error(s), ${totalWarnings} warning(s), ${totalInfos} info`
    );
  }

  outputChannel.show(true);
  vscode.window.showInformationMessage(
    `Nginx & Caddy Hardener: ${totalErrors} error(s), ${totalWarnings} warning(s), ${totalInfos} info across ${auditedFiles} file(s).`
  );
}

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('nginx-caddy-hardener');
  outputChannel = vscode.window.createOutputChannel('Nginx & Caddy Hardener');

  context.subscriptions.push(diagnosticCollection, outputChannel);

  vscode.workspace.textDocuments.forEach(auditDocument);

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(auditDocument),
    vscode.workspace.onDidSaveTextDocument(auditDocument),
    vscode.workspace.onDidChangeTextDocument((event) => auditDocument(event.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => diagnosticCollection.delete(doc.uri)),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('nginxCaddyHardener')) {
        vscode.workspace.textDocuments.forEach(auditDocument);
      }
    })
  );

  const selector: vscode.DocumentSelector = [
    { pattern: '**/nginx.conf' },
    { pattern: '**/*.conf' },
    { pattern: '**/Caddyfile' },
    { pattern: '**/*.caddyfile' },
  ];

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      selector,
      new HardenerCodeActionProvider(),
      {
        providedCodeActionKinds: HardenerCodeActionProvider.providedCodeActionKinds,
      }
    )
  );

  context.subscriptions.push(
    vscode.commands.registerCommand(
      'nginxCaddyHardener.generateBasicConfig',
      generateBasicConfigCommand
    ),
    vscode.commands.registerCommand(
      'nginxCaddyHardener.showSummary',
      showSummaryCommand
    )
  );
}

export function deactivate(): void {
  diagnosticCollection?.dispose();
  outputChannel?.dispose();
}
