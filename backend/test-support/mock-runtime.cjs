const Module = require('node:module');

class MockPool {
  on() {
    return this;
  }

  async query() {
    return { rows: [], rowCount: 0 };
  }

  async end() {}
}

const originalLoad = Module._load;
Module._load = function loadWithMockedDatabase(request, parent, isMain) {
  if (request === 'pg') return { Pool: MockPool };
  if (request === 'bcrypt') {
    return { compare: async () => false, hash: async () => 'test-only-hash' };
  }
  return originalLoad.call(this, request, parent, isMain);
};
