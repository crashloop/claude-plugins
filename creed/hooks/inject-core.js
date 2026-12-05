#!/usr/bin/env node
// Prints the plugin file named in argv (default: the core) as hook context,
// unless this session is in the A/B off arm.
const fs = require('fs');
const path = require('path');

let input = {};
try { input = JSON.parse(fs.readFileSync(0, 'utf8') || '{}'); } catch { /* inject anyway */ }
if (!require('./ab')(input.session_id)) {
  const file = path.basename(process.argv[2] || 'OPERATING_CORE.md');
  process.stdout.write(fs.readFileSync(path.join(__dirname, '..', file)));
}
