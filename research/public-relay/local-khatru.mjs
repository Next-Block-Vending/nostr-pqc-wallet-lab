import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';

const assets = {
  win32: ['nak-v0.22.3-windows-amd64.exe', '6b65b6648b29e609e50122200da9275e9e8c3df0d31acc7bac124a147b8e58f9'],
  linux: ['nak-v0.22.3-linux-amd64', '2eb9a16f86c865275983459b2c705d22d5dfbcf527026a279449cbf204d164fe'],
};

export async function startKhatru() {
  assert.ok(process.arch === 'x64' && Object.hasOwn(assets, process.platform));
  const [asset, sha256] = assets[process.platform];
  const executable = process.env.NAK_BIN;
  assert.ok(executable, 'Set NAK_BIN to the public pinned relay or run python verify.py');
  assert.equal(createHash('sha256').update(readFileSync(executable)).digest('hex'), sha256, 'Use the pinned official NAK release asset');
  const version = spawnSync(executable, ['--version'], { encoding: 'utf8', timeout: 5000 });
  assert.equal(version.status, 0);
  assert.match(version.stdout, /\bv0\.22\.3\b/);

  const listener = net.createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  const base = '127.0.0.1:' + port;
  const proc = spawn(executable, ['serve', '--hostname', '127.0.0.1', '--port', String(port)],
    { windowsHide: true, stdio: 'ignore' });
  const closed = once(proc, 'close');
  async function stop() { proc.kill(); await closed; }
  try {
    let info;
    for (let attempt = 0; attempt < 40 && !info; attempt++) {
      if (proc.exitCode !== null || proc.signalCode !== null) throw Error('Local relay exited');
      try {
        const res = await fetch('http://' + base, { redirect: 'error', headers: { Accept: 'application/nostr+json' }, signal: AbortSignal.timeout(1000) });
        if (res.ok) info = await res.json();
      } catch { /* Wait for the first bind. */ }
      if (!info) await delay(100);
    }
    assert.equal(info?.name, 'nak serve');
    assert.equal(info.software, 'https://github.com/fiatjaf/nak');
    assert.equal(info.version, 'v0.22.3');
    return { info, base, asset, sha256, stop };
  } catch (err) { await stop(); throw err; }
}
