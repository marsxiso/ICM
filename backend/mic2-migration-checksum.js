const crypto = require('node:crypto');

function migrationChecksum(source) {
  const canonicalSource = source.replace(/\r\n?/g, '\n');
  return crypto.createHash('sha256').update(canonicalSource, 'utf8').digest('hex');
}

module.exports = migrationChecksum;
