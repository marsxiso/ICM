const assert = require('node:assert/strict');
const { test } = require('node:test');
const migrationChecksum = require('../mic2-migration-checksum');

test('migration checksums ignore platform line endings', () => {
  const source = '-- migration\nCREATE TABLE mic2.sample (id bigint);\n';
  const windowsSource = source.replace(/\n/g, '\r\n');
  const legacyMacSource = source.replace(/\n/g, '\r');

  assert.equal(migrationChecksum(windowsSource), migrationChecksum(source));
  assert.equal(migrationChecksum(legacyMacSource), migrationChecksum(source));
});

test('migration checksums still change when SQL content changes', () => {
  assert.notEqual(
    migrationChecksum('CREATE TABLE mic2.sample (id bigint);\n'),
    migrationChecksum('CREATE TABLE mic2.sample (id integer);\n'),
  );
});
