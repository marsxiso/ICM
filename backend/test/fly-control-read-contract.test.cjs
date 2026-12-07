const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const serverPath = path.resolve(__dirname, '..', 'mic2-server.js');

test('GET fly-control derives schedule state without database writes', () => {
  const source = fs.readFileSync(serverPath, 'utf8');
  const start = source.indexOf("app.get('/api/qc/fly-control',");
  const end = source.indexOf("app.get('/api/qc/fly-control/:id'", start);

  assert.notEqual(start, -1, 'fly-control read route should exist');
  assert.notEqual(end, -1, 'fly-control detail route should follow the read route');

  const route = source.slice(start, end);
  assert.match(route, /schedule_rows AS/i, 'read route should derive virtual schedule rows');
  assert.match(route, /THEN 'pending'/i, 'read route should calculate the current due state');
  assert.doesNotMatch(
    route,
    /\b(?:INSERT\s+INTO|UPDATE\s+[\w.]+\s+SET|DELETE\s+FROM)\b/i,
    'opening fly-control must not write schedule state',
  );
});
