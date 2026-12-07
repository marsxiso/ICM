const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const serverPath = path.resolve(__dirname, '..', 'mic2-server.js');
const appPath = path.resolve(__dirname, '..', '..', 'mic2-web', 'src', 'App.jsx');
const designSystemPath = path.resolve(__dirname, '..', '..', 'mic2-web', 'src', 'design-system.css');

test('GET fly-control derives schedule state without database writes', () => {
  const source = fs.readFileSync(serverPath, 'utf8');
  const start = source.indexOf("app.get('/api/qc/fly-control',");
  const end = source.indexOf("app.get('/api/qc/fly-control/:id'", start);

  assert.notEqual(start, -1, 'fly-control read route should exist');
  assert.notEqual(end, -1, 'fly-control detail route should follow the read route');

  const route = source.slice(start, end);
  assert.match(route, /schedule_rows AS/i, 'read route should derive virtual schedule rows');
  assert.match(route, /JOIN\s+mic2\.qc_inspections\s+fi\s+ON\s+fi\.id=f0\.inspection_id/i, 'fly-control events should resolve cycles through their inspection');
  assert.doesNotMatch(route, /f0\.cycle_id/i, 'fly-control events do not store a cycle_id column');
  assert.match(route, /THEN 'pending'/i, 'read route should calculate the current due state');
  assert.doesNotMatch(
    route,
    /\b(?:INSERT\s+INTO|UPDATE\s+[\w.]+\s+SET|DELETE\s+FROM)\b/i,
    'opening fly-control must not write schedule state',
  );
});

test('QC history loads independently from fly-control', () => {
  const source = fs.readFileSync(appPath, 'utf8');
  assert.doesNotMatch(
    source,
    /page==='qc-history'\s*\?await Promise\.all\(\[req\(endpoint\),req\('\/api\/qc\/fly-control'\)\]\)/,
    'an unrelated fly-control failure must not block QC history',
  );
});

test('desktop navigation button has a compact sidebar state', () => {
  const source = fs.readFileSync(appPath, 'utf8');
  const styles = fs.readFileSync(designSystemPath, 'utf8');
  assert.match(source, /setSidebarCollapsed\(open=>!open\)/);
  assert.match(styles, /@media\s*\(min-width:\s*901px\)[\s\S]*?\.layout\.sidebarCollapsed\s*\{/);
});
