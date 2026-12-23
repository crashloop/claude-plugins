// Opt-in live A/B: with CREED_AB=1, sessions whose id hashes odd run with creed fully off.
const { createHash } = require('crypto');

module.exports = sessionId => !!process.env.CREED_AB &&
  createHash('sha256').update(String(sessionId)).digest()[0] % 2 === 1;
