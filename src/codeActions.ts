import * as vscode from 'vscode';
import { detectServerType } from './analyzer';
import { ServerType } from './types';

export const DIAGNOSTIC_SOURCE = 'Nginx & Caddy Hardener';

export class HardenerCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [
    vscode.CodeActionKind.QuickFix,
  ];

  public provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const serverType = detectServerType(document.fileName);
    if (!serverType) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];

    for (const diagnostic of context.diagnostics) {
      if (diagnostic.source !== DIAGNOSTIC_SOURCE) {
        continue;
      }

      if (diagnostic.code === 'NH001' && serverType === 'nginx') {
        actions.push(this.createServerTokensFix(document, diagnostic));
      } else if (diagnostic.code === 'NH002') {
        actions.push(this.createSecurityHeadersFix(document, diagnostic, serverType));
      }
    }

    return actions;
  }

  private createServerTokensFix(
    document: vscode.TextDocument,
    diagnostic: vscode.Diagnostic
  ): vscode.CodeAction {
    const action = new vscode.CodeAction(
      'Add server_tokens off;',
      vscode.CodeActionKind.QuickFix
    );
    action.diagnostics = [diagnostic];
    action.isPreferred = true;

    const edit = new vscode.WorkspaceEdit();
    const lineText = document.lineAt(diagnostic.range.start.line).text;

    if (/\bserver_tokens\s+on\s*;/i.test(lineText)) {
      const replaced = lineText.replace(/\bserver_tokens\s+on\s*;/i, 'server_tokens off;');
      edit.replace(
        document.uri,
        document.lineAt(diagnostic.range.start.line).range,
        replaced
      );
    } else {
      const { insertPos, indent } = this.findBlockInsertionPoint(document, 'nginx');
      edit.insert(document.uri, insertPos, `${indent}server_tokens off;\n`);
    }

    action.edit = edit;
    return action;
  }

  private createSecurityHeadersFix(
    document: vscode.TextDocument,
    diagnostic: vscode.Diagnostic,
    serverType: ServerType
  ): vscode.CodeAction {
    const action = new vscode.CodeAction(
      'Insert baseline security headers',
      vscode.CodeActionKind.QuickFix
    );
    action.diagnostics = [diagnostic];
    action.isPreferred = true;

    const text = document.getText();
    const { insertPos, indent } = this.findBlockInsertionPoint(document, serverType);
    const lines: string[] = [];

    if (serverType === 'nginx') {
      if (!/\bX-Content-Type-Options\b[^\n#]*\bnosniff\b/i.test(text)) {
        lines.push(`${indent}add_header X-Content-Type-Options "nosniff" always;`);
      }
      if (!/\bX-Frame-Options\b/i.test(text)) {
        lines.push(`${indent}add_header X-Frame-Options "SAMEORIGIN" always;`);
      }
      if (!/\bReferrer-Policy\b/i.test(text)) {
        lines.push(`${indent}add_header Referrer-Policy "strict-origin-when-cross-origin" always;`);
      }
    } else {
      const innerIndent = `${indent}    `;
      const caddyHeaders: string[] = [];
      if (!/\bX-Content-Type-Options\b[^\n#]*\bnosniff\b/i.test(text)) {
        caddyHeaders.push(`${innerIndent}X-Content-Type-Options "nosniff"`);
      }
      if (!/\bX-Frame-Options\b/i.test(text)) {
        caddyHeaders.push(`${innerIndent}X-Frame-Options "SAMEORIGIN"`);
      }
      if (!/\bReferrer-Policy\b/i.test(text)) {
        caddyHeaders.push(`${innerIndent}Referrer-Policy "strict-origin-when-cross-origin"`);
      }
      if (caddyHeaders.length > 0) {
        lines.push(`${indent}header {`);
        lines.push(...caddyHeaders);
        lines.push(`${indent}}`);
      }
    }

    if (lines.length > 0) {
      const edit = new vscode.WorkspaceEdit();
      edit.insert(document.uri, insertPos, `${lines.join('\n')}\n`);
      action.edit = edit;
    }

    return action;
  }

  private findBlockInsertionPoint(
    document: vscode.TextDocument,
    serverType: ServerType
  ): { insertPos: vscode.Position; indent: string } {
    const lineCount = document.lineCount;
    const blockPattern = serverType === 'nginx' ? /^\s*(?:server|http)\s*\{/i : /\{/;

    for (let i = 0; i < lineCount; i++) {
      const line = document.lineAt(i).text;
      if (blockPattern.test(line)) {
        const leadingSpaces = line.match(/^\s*/)?.[0] ?? '';
        const insertLine = Math.min(i + 1, lineCount);
        return {
          insertPos: new vscode.Position(insertLine, 0),
          indent: `${leadingSpaces}    `,
        };
      }
    }

    return {
      insertPos: new vscode.Position(0, 0),
      indent: '',
    };
  }
}
