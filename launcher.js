'use strict';

// Resolve a real Python on Windows; Microsoft Store execution aliases are not interpreters.
const fs = require('node:fs');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

function python() {
  if (process.platform !== 'win32') return 'python3';
  const candidates = [];
  for (const hive of ['HKCU', 'HKLM']) {
    try {
      const keys = execFileSync('reg.exe', ['query', `${hive}\\SOFTWARE\\Python\\PythonCore`], { encoding: 'utf8', windowsHide: true });
      for (const key of keys.split(/\r?\n/).filter((value) => /^HKEY_.*\\PythonCore\\[^\\]+$/.test(value.trim())).reverse()) {
        try {
          const value = execFileSync('reg.exe', ['query', `${key.trim()}\\InstallPath`, '/v', 'ExecutablePath'], { encoding: 'utf8', windowsHide: true });
          const match = value.match(/ExecutablePath\s+REG_SZ\s+(.+)/);
          if (match) candidates.push(match[1].trim());
        } catch (_) {}
      }
    } catch (_) {}
  }
  return candidates.find((candidate) => fs.existsSync(candidate)) || 'python';
}

const child = spawn(python(), ['-B', path.join(__dirname, 'connector.py')], {
  stdio: 'inherit', windowsHide: true,
  env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONDONTWRITEBYTECODE: '1' },
});
child.once('error', (error) => { process.stderr.write(`WireGuard Python runtime: ${error.message}\n`); process.exit(1); });
child.once('exit', (code) => process.exit(code ?? 1));
process.once('SIGTERM', () => child.kill());
