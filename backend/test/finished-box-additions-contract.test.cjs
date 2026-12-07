const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const migrationPath = path.resolve(__dirname, '..', 'migrations', '002_mic2_integrity.sql');
const serverPath = path.resolve(__dirname, '..', 'mic2-server.js');

test('finished-box additions update the authoritative quantity through the database trigger', () => {
  const migration = fs.readFileSync(migrationPath, 'utf8');
  const server = fs.readFileSync(serverPath, 'utf8');
  const routeStart = server.indexOf("app.post('/api/qc/finished-boxes/:boxId/refill'");
  const routeEnd = server.indexOf("app.post('/api/bins'", routeStart);

  assert.notEqual(routeStart, -1, 'finished-box refill route should exist');
  assert.notEqual(routeEnd, -1, 'finished-box refill route should end before bin creation');

  assert.match(migration, /CREATE\s+TRIGGER\s+finished_box_additions_apply\s+BEFORE\s+INSERT\s+ON\s+mic2\.finished_box_additions/i);
  assert.match(migration, /UPDATE\s+mic2\.finished_boxes\s+SET\s+quantity\s*=\s*quantity\s*\+\s*NEW\.quantity/i);

  const refillRoute = server.slice(routeStart, routeEnd);
  assert.match(refillRoute, /INSERT\s+INTO\s+mic2\.finished_box_additions/i);
  assert.doesNotMatch(refillRoute, /UPDATE\s+mic2\.finished_boxes\s+SET\s+quantity\s*=/i);
});
