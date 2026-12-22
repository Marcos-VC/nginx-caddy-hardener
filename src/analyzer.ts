import * as path from 'path';
import {
  AuditFinding,
  DEFAULT_RULE_CONFIG,
  RuleConfig,
  ServerType,
} from './types';

/**
 * Determines whether a file path is a supported Nginx or Caddy configuration
 * and returns its server type, or null if unsupported.
 */
export function detectServerType(filePathOrName: string): ServerType | null {
  const baseName = path.basename(filePathOrName).toLowerCase();

  if (baseName === 'nginx.conf' || baseName.endsWith('.conf')) {
    return 'nginx';
  }
  if (baseName === 'caddyfile' || baseName.endsWith('.caddyfile')) {
    return 'caddy';
  }
  return null;
}

/**
 * Strips `#` line comments while preserving `#` characters inside single or double quotes.
 */
export function stripComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

function findFirstMatchingLine(lines: string[], pattern: RegExp): number {
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      return i;
    }
  }
  return -1;
}

function lineSpan(rawLine: string): { startCol: number; endCol: number } {
  const trimmedStart = rawLine.search(/\S/);
  const startCol = trimmedStart === -1 ? 0 : trimmedStart;
  const endCol = Math.max(startCol + 1, rawLine.trimEnd().length);
  return { startCol, endCol };
}

function getAnchorLine(lines: string[], serverType: ServerType): number {
  if (serverType === 'nginx') {
    const serverIdx = findFirstMatchingLine(lines, /^\s*server\s*\{/i);
    if (serverIdx !== -1) {
      return serverIdx;
    }
    const httpIdx = findFirstMatchingLine(lines, /^\s*http\s*\{/i);
    if (httpIdx !== -1) {
      return httpIdx;
    }
  } else {
    const blockIdx = findFirstMatchingLine(lines, /\{/);
    if (blockIdx !== -1) {
      return blockIdx;
    }
  }
  const firstNonEmpty = findFirstMatchingLine(lines, /\S/);
  return firstNonEmpty === -1 ? 0 : firstNonEmpty;
}

function hasTlsOrHttps(cleanLines: string[], serverType: ServerType): number {
  if (serverType === 'nginx') {
    return findFirstMatchingLine(
      cleanLines,
      /(?:\blisten\b[^;]*\bssl\b|\bssl_certificate\b|https:\/\/)/i
    );
  }

  return findFirstMatchingLine(
    cleanLines,
    /(?:https:\/\/|^\s*tls(?:\s|$)|^\s*[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:\s*,\s*[^\s{]+)*\s*\{)/i
  );
}

/**
 * Runs all enabled security audit rules against an Nginx or Caddy configuration.
 */
export function analyzeConfig(
  content: string,
  serverType: ServerType,
  rules: RuleConfig = DEFAULT_RULE_CONFIG
): AuditFinding[] {
  const rawLines = content.split(/\r?\n/);
  const cleanLines = rawLines.map(stripComment);
  const fullClean = cleanLines.join('\n');
  const findings: AuditFinding[] = [];
  const anchorLine = getAnchorLine(cleanLines, serverType);

  // NH001 (Warning): Missing server_tokens off; (Nginx)
  if (rules.NH001 && serverType === 'nginx') {
    const hasOff = /\bserver_tokens\s+off\s*;/i.test(fullClean);
    if (!hasOff) {
      const onLine = findFirstMatchingLine(cleanLines, /\bserver_tokens\s+on\s*;/i);
      const targetLine = onLine !== -1 ? onLine : anchorLine;
      const { startCol, endCol } = lineSpan(rawLines[targetLine] ?? '');
      findings.push({
        code: 'NH001',
        severity: 'Warning',
        message:
          "Missing 'server_tokens off;' — Nginx exposes its version number in headers and error pages.",
        line: targetLine,
        startCol,
        endCol,
      });
    }
  }

  // NH002 (Warning): Missing security headers (Nginx & Caddy)
  if (rules.NH002) {
    const missing: string[] = [];
    if (!/\bX-Content-Type-Options\b[^\n#]*\bnosniff\b/i.test(fullClean)) {
      missing.push('X-Content-Type-Options: nosniff');
    }
    if (!/\bX-Frame-Options\b/i.test(fullClean)) {
      missing.push('X-Frame-Options');
    }
    if (!/\bReferrer-Policy\b/i.test(fullClean)) {
      missing.push('Referrer-Policy');
    }

    if (missing.length > 0) {
      const { startCol, endCol } = lineSpan(rawLines[anchorLine] ?? '');
      findings.push({
        code: 'NH002',
        severity: 'Warning',
        message: `Missing baseline security headers: ${missing.join(', ')}.`,
        line: anchorLine,
        startCol,
        endCol,
      });
    }
  }

  // NH003 (Warning): Missing Strict-Transport-Security (HSTS) on SSL/TLS or HTTPS
  if (rules.NH003) {
    const tlsLine = hasTlsOrHttps(cleanLines, serverType);
    if (tlsLine !== -1 && !/\bStrict-Transport-Security\b/i.test(fullClean)) {
      const { startCol, endCol } = lineSpan(rawLines[tlsLine] ?? '');
      findings.push({
        code: 'NH003',
        severity: 'Warning',
        message:
          'Missing Strict-Transport-Security (HSTS) header on SSL/TLS or HTTPS configuration.',
        line: tlsLine,
        startCol,
        endCol,
      });
    }
  }

  // NH004 (Info): Missing rate limiting (Nginx)
  if (rules.NH004 && serverType === 'nginx') {
    const proxyLine = findFirstMatchingLine(cleanLines, /\bproxy_pass\b/i);
    if (proxyLine !== -1 && !/\blimit_req\b/i.test(fullClean)) {
      const { startCol, endCol } = lineSpan(rawLines[proxyLine] ?? '');
      findings.push({
        code: 'NH004',
        severity: 'Info',
        message: "Missing rate limiting: 'proxy_pass' is configured without 'limit_req'.",
        line: proxyLine,
        startCol,
        endCol,
      });
    }
  }

  // NH005 (Error): Wildcard CORS with credentials (Nginx & Caddy)
  if (rules.NH005) {
    const wildcardOriginLine = findFirstMatchingLine(
      cleanLines,
      /\bAccess-Control-Allow-Origin\b[^\n;]*?(?:['"]\*['"]|\s\*(?:\s|;|$))/i
    );
    const credentialsTrueLine = findFirstMatchingLine(
      cleanLines,
      /\bAccess-Control-Allow-Credentials\b[^\n;]*?\btrue\b/i
    );

    if (wildcardOriginLine !== -1 && credentialsTrueLine !== -1) {
      const { startCol, endCol } = lineSpan(rawLines[credentialsTrueLine] ?? '');
      findings.push({
        code: 'NH005',
        severity: 'Error',
        message:
          "Wildcard CORS ('Access-Control-Allow-Origin: *') combined with 'Access-Control-Allow-Credentials: true' is insecure and rejected by browsers.",
        line: credentialsTrueLine,
        startCol,
        endCol,
      });
    }
  }

  // NH006 (Info): Weak TLS protocols (Nginx)
  if (rules.NH006 && serverType === 'nginx') {
    for (let i = 0; i < cleanLines.length; i++) {
      if (
        /\bssl_protocols\b/i.test(cleanLines[i]) &&
        /\bTLSv1(?:\.0|\.1)?(?![.\d])/i.test(cleanLines[i])
      ) {
        const { startCol, endCol } = lineSpan(rawLines[i] ?? '');
        findings.push({
          code: 'NH006',
          severity: 'Info',
          message:
            "Weak TLS protocol detected in 'ssl_protocols' (TLSv1 / TLSv1.1). Use TLSv1.2 and TLSv1.3 only.",
          line: i,
          startCol,
          endCol,
        });
      }
    }
  }

  return findings;
}
