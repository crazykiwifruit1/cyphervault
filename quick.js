const { spawn } = require('child_process');
const path = require('path');

function run(mode, data, signal) {
  if (process.platform !== 'win32') return Promise.reject(new Error('Windows is required.'));
  return new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'quick-native.ps1'), '-Mode', mode], { signal, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.resume();
    child.on('error', () => reject(new Error('Unable to start Windows helper.')));
    child.stdin.on('error', () => {});
    child.on('close', code => {
      if (code !== 0) return reject(new Error(mode === 'verify' ? 'Windows Hello verification failed or was cancelled.' : 'Windows operation failed.'));
      try { resolve(JSON.parse(output.trim())); } catch { reject(new Error('Invalid Windows helper response.')); }
    });
    child.stdin.end(data === undefined ? '' : JSON.stringify(data));
  });
}

async function capture() { return run('capture'); }
async function verify() {
  if (await run('verify') !== true) throw new Error('Windows Hello verification failed.');
}
async function insert(target, password, signal) {
  if (!target || typeof password !== 'string' || !password.length || /[\r\n\0]/.test(password)) throw new Error('Invalid insertion data.');
  if (await run('insert', { target, password }, signal) !== true) throw new Error('Insertion failed.');
}
module.exports = { capture, verify, insert };
