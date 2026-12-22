import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { analyzeConfig, detectServerType, stripComment } from '../src/analyzer';
import { generateHardenedConfig } from '../src/generator';
import { DEFAULT_RULE_CONFIG } from '../src/types';

test('detectServerType identifies supported Nginx and Caddy filenames', () => {
  assert.equal(detectServerType('/etc/nginx/nginx.conf'), 'nginx');
  assert.equal(detectServerType('/etc/nginx/conf.d/app.conf'), 'nginx');
  assert.equal(detectServerType('/srv/Caddyfile'), 'caddy');
  assert.equal(detectServerType('/srv/sites/api.caddyfile'), 'caddy');
  assert.equal(detectServerType('/srv/package.json'), null);
});

test('stripComment ignores # inside quotes', () => {
  assert.equal(stripComment('add_header X-Test "foo#bar"; # real comment'), 'add_header X-Test "foo#bar"; ');
  assert.equal(stripComment("  # server_tokens off;"), '  ');
});

test('sample.nginx.conf triggers all 6 rules NH001-NH006', () => {
  const samplePath = path.resolve(__dirname, '../../test/sample.nginx.conf');
  const content = fs.readFileSync(samplePath, 'utf8');
  const findings = analyzeConfig(content, 'nginx');
  const codes = findings.map((f) => f.code).sort();

  assert.deepEqual(codes, ['NH001', 'NH002', 'NH003', 'NH004', 'NH005', 'NH006']);
  assert.equal(findings.find((f) => f.code === 'NH005')?.severity, 'Error');
  assert.equal(findings.find((f) => f.code === 'NH001')?.severity, 'Warning');
  assert.equal(findings.find((f) => f.code === 'NH004')?.severity, 'Info');
});

test('sample.Caddyfile triggers NH002, NH003, and NH005', () => {
  const samplePath = path.resolve(__dirname, '../../test/sample.Caddyfile');
  const content = fs.readFileSync(samplePath, 'utf8');
  const findings = analyzeConfig(content, 'caddy');
  const codes = findings.map((f) => f.code).sort();

  assert.deepEqual(codes, ['NH002', 'NH003', 'NH005']);
});

test('NH006 does not flag TLSv1.2 and TLSv1.3', () => {
  const content = `
server {
    listen 443 ssl;
    server_tokens off;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=63072000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
}
`;
  const findings = analyzeConfig(content, 'nginx');
  assert.equal(findings.length, 0);
});

test('NH001 ignores commented server_tokens off', () => {
  const content = `
server {
    # server_tokens off;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
}
`;
  const findings = analyzeConfig(content, 'nginx');
  assert.deepEqual(
    findings.map((f) => f.code),
    ['NH001']
  );
});

test('rule configuration toggles individual rules off', () => {
  const content = 'server { listen 443 ssl; }';
  const findings = analyzeConfig(content, 'nginx', {
    ...DEFAULT_RULE_CONFIG,
    NH001: false,
    NH002: false,
    NH003: false,
  });
  assert.equal(findings.length, 0);
});

test('generateHardenedConfig produces zero-finding Nginx and Caddy configs', () => {
  const nginxConfig = generateHardenedConfig('nginx', 'api.example.com', 8080);
  assert.match(nginxConfig, /server_name api\.example\.com;/);
  assert.match(nginxConfig, /proxy_pass http:\/\/127\.0\.0\.1:8080;/);
  assert.match(nginxConfig, /Pro Presets/);
  assert.deepEqual(analyzeConfig(nginxConfig, 'nginx'), []);

  const caddyConfig = generateHardenedConfig('caddy', 'api.example.com', 8080);
  assert.match(caddyConfig, /api\.example\.com \{/);
  assert.match(caddyConfig, /reverse_proxy 127\.0\.0\.1:8080/);
  assert.match(caddyConfig, /Pro Presets/);
  assert.deepEqual(analyzeConfig(caddyConfig, 'caddy'), []);
});
