// Real Desktop command server and bundled Portal, with a local Loom peer.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { mkdtemp, mkdir, readFile, writeFile, rm, realpath } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { WebSocketServer } from 'ws';
import { build } from 'esbuild';

const folder = await realpath(await mkdtemp(path.join(os.tmpdir(), 'town-resource-access-')));
const entry = path.join(folder, 'commands.cjs');
const profile = path.join(folder, 'client.json');
const config = path.join(folder, 'portal.toml');
const server = new WebSocketServer({ host: '127.0.0.1', port: 0 });
await once(server, 'listening');
const endpoint = 'http://127.0.0.1:' + server.address().port + '/approval';
let engine, commands, socket, access;
const replies = [];
async function until(condition) {
  const start = Date.now();
  while (!condition()) {
    if (Date.now() - start > 12000) throw Error('Timed out waiting for ' + String(condition));
    await delay(30);
  }
}
try {
  await build({
    stdin: {
      contents: ['portal/access', 'portal/client-server']
        .map((name) => "export * from './desktop/main/" + name + "'")
        .join(';'),
      resolveDir: process.cwd(),
    },
    bundle: true,
    platform: 'node',
    outfile: entry,
  });
  const {
    default: { ResourceAccess, ClientCommandServer },
  } = await import(pathToFileURL(entry));
  const workspace = path.join(folder, 'workspace'),
    external = path.join(folder, 'external'),
    state = path.join(folder, 'state');
  for (const dir of [workspace, external, state]) await mkdir(dir);
  await writeFile(path.join(external, 'input.txt'), 'outside');
  const owner = { subject: 'a'.repeat(64), workspace, mode: 'supervised' };
  const turn = new AbortController().signal;
  const cards = [];
  access = new ResourceAccess(
    state,
    () => owner,
    async (input) => {
      cards.push(input.resource);
      input.chooseAccess('request');
      return true;
    },
  );
  commands = new ClientCommandServer(
    profile,
    () => endpoint,
    {
      'resource-access': (request, signal) =>
        access.handle(request, signal, async () => ({ turn, signal })),
    },
    undefined,
    () => owner.subject,
  );
  await commands.start();
  server.on('connection', (peer) =>
    peer.on('message', (bytes) => {
      const message = JSON.parse(bytes);
      if (message.loom_token) {
        socket = peer;
        peer.send(JSON.stringify({ ok: true, relay_keepalive: 'text-v1' }));
      } else if (message.type === 'keepalive') peer.send(JSON.stringify({ type: 'keepalive_ack' }));
      else if (message.id) replies.push(message);
    }),
  );
  await writeFile(
    config,
    'name = "approval"\nworkspace = ' +
      JSON.stringify(workspace) +
      '\nkits_enabled = false\n[subagent]\nenabled = false\n',
  );
  engine = spawn(
    process.env.PORTAL_SANDBOX_BINARY ||
      path.resolve('resources', process.platform === 'win32' ? 'heart-portal.exe' : 'heart-portal'),
    [
      '--config',
      config,
      '--connect',
      endpoint + '/?token=test-approval',
      '--permission-mode',
      'supervised',
    ],
    {
      cwd: folder,
      windowsHide: true,
      stdio: 'ignore',
      env: {
        ...process.env,
        HOME: folder,
        USERPROFILE: folder,
        HEART_PORTAL_ACCESS_SUBJECT: owner.subject,
        HEART_PORTAL_CLIENT_MANAGED: '1',
        HEART_PORTAL_SUPERVISED: '1',
        HEART_PORTAL_CLIENT_FILE: profile,
      },
    },
  );
  await until(() => socket);
  let next = 0;
  async function call(name, args) {
    const id = ++next;
    socket.send(
      JSON.stringify({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name, arguments: args, _meta: { scene_id: 'fixture' } },
      }),
    );
    await until(() => replies.some((r) => r.id === id));
    const response = replies.find((r) => r.id === id);
    assert(!response.error && !response.result?.isError, JSON.stringify(response));
    return response.result;
  }
  const file = path.join(workspace, 'result.txt');
  await call('portal_file_write', { path: file, content: 'first' });
  await call('portal_file_write', { path: file, content: 'second' });
  assert.equal(await readFile(file, 'utf8'), 'second');
  const result = await call('portal_exec', { command: 'echo scoped_command' });
  assert.match(JSON.stringify(result), /scoped_command/);
  assert.equal(cards.length, 0);
  await call('portal_file_list', { path: external });
  await call('portal_file_read', { path: path.join(external, 'input.txt') });
  assert.equal(cards.length, 1);
  await call('portal_file_write', { path: path.join(external, 'output.txt'), content: 'extra' });
  assert.equal(cards.length, 2);
  await call('portal_file_write', { path: path.join(external, 'output.txt'), content: 'updated' });
  await call('portal_file_read', { path: path.join(external, 'output.txt') });
  assert.equal(cards.length, 2);
  owner.mode = 'full-access';
  await call('portal_file_write', { path: path.join(external, 'different.txt'), content: 'full' });
  assert.equal(cards.length, 2);
  owner.mode = 'supervised';
  await call('portal_file_read', { path: path.join(external, 'input.txt') });
  assert.equal(cards.length, 2);
  console.log('PASS workspace create + replace, inherited read, upgrade, full access and restore');
} finally {
  engine?.kill();
  for (const client of server.clients) client.terminate();
  server.close();
  await commands?.close();
  access?.close();
  await rm(folder, { recursive: true, force: true, maxRetries: 3 });
}
