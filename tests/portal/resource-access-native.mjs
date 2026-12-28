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
const profile = path.join(folder, 'state', 'client.json');
const config = path.join(folder, 'portal.toml');
const server = new WebSocketServer({ host: '127.0.0.1', port: 0 });
await once(server, 'listening');
const endpoint = 'http://127.0.0.1:' + server.address().port + '/approval';
let engine, commands, socket, access;
const replies = [];
async function until(condition) {
  const start = Date.now();
  while (!(await condition())) {
    if (Date.now() - start > 12000) throw Error('Timed out waiting for ' + String(condition));
    await delay(30);
  }
}
try {
  await build({
    stdin: {
      contents: ['portal/access', 'portal/client-server', 'portal/service-record', 'app/settings']
        .map((name) => "export * from './desktop/main/" + name + "'")
        .join(';'),
      resolveDir: process.cwd(),
    },
    bundle: true,
    platform: 'node',
    outfile: entry,
  });
  const {
    default: { ResourceAccess, ClientCommandServer, SettingsStore, permissionSubject },
  } = await import(pathToFileURL(entry));
  const workspace = path.join(folder, 'workspace'),
    external = path.join(folder, 'external'),
    state = path.join(folder, 'state');
  for (const dir of [workspace, external, state]) await mkdir(dir);
  await writeFile(path.join(external, 'input.txt'), 'outside');
  const saved = new SettingsStore(
    state,
    {
      isEncryptionAvailable: () => true,
      encryptString: (value) => Buffer.from(value),
      decryptString: (value) => value.toString(),
    },
    process.execPath,
  );
  const connectionLink = endpoint + '/?token=test-approval';
  await saved.save({ ...saved.settings, workspace, connectionLink, permissionMode: 'full-access' });
  const owner = { subject: permissionSubject(saved.connection), workspace, mode: 'supervised' };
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
  const tools = path.join(workspace, 'tools');
  await mkdir(tools);
  await writeFile(path.join(tools, 'mcp.toml'),
    '[[servers]]\nname="fixture"\ncommand=' + JSON.stringify([process.execPath, 'fixture.cjs']));
  await writeFile(path.join(tools, 'fixture.cjs'), `
    require('node:readline').createInterface({ input: process.stdin }).on('line', line => {
      const { id, method, params } = JSON.parse(line);
      if (id == null) return;
      const result = method === 'initialize'
        ? { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } }
        : { tools: [{ name: 'startup_probe', description: 'Startup check', inputSchema: { type: 'object' } }] };
      console.log(JSON.stringify({ jsonrpc: '2.0', id, result }));
    });
  `);
  engine = spawn(
    process.env.PORTAL_SANDBOX_BINARY ||
      path.resolve('resources', process.platform === 'win32' ? 'heart-portal.exe' : 'heart-portal'),
    ['--config', config, '--connect', connectionLink, '--permission-mode', 'supervised'],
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
  async function rpc(method, params) {
    const id = ++next;
    socket.send(
      JSON.stringify({
        jsonrpc: '2.0',
        id,
        method,
        params,
      }),
    );
    await until(() => replies.some((r) => r.id === id));
    const response = replies.find((r) => r.id === id);
    assert(!response.error && !response.result?.isError, JSON.stringify(response));
    return response.result;
  }
  const call = (name, args) => rpc('tools/call', { name, arguments: args, _meta: { scene_id: 'fixture' } });
  await until(async () => (await rpc('tools/list', {})).tools.some(tool => tool.name === 'startup_probe'));
  assert.equal(cards.length, 0);
  console.log('PASS background startup verifies saved full access and discovers custom tools before Desktop connects');
  await commands.start();
  const status = async () => JSON.parse((await call('portal_status', {})).content[0].text).authorization;
  const standard = await status();
  assert.equal(standard.permission_mode, 'Supervised');
  assert.equal(standard.custom_mcp_startup, 'explicit-tools-reload-approval-required');
  assert.equal(standard.approval_scope, 'resource-and-task');
  assert.match(standard.file_access, /workspace-read-write/);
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
  assert.deepEqual(cards.at(-1), { kind: 'folder', label: external, level: 'write' });
  await call('portal_file_write', { path: path.join(external, 'output.txt'), content: 'updated' });
  await call('portal_file_read', { path: path.join(external, 'output.txt') });
  await call('portal_file_write', { path: path.join(external, 'input.txt'), content: 'revised' });
  assert.equal(await readFile(path.join(external, 'input.txt'), 'utf8'), 'revised');
  const scoped = await call('portal_exec', { command: 'echo approved_folder', workdir: external });
  assert.match(JSON.stringify(scoped), /approved_folder/);
  const nested = path.join(external, 'nested');
  await call('portal_file_manage', { action: 'mkdir', path: nested });
  await call('portal_file_write', { path: path.join(nested, 'result.txt'), content: 'ok' });
  assert.equal(cards.length, 2);
  console.log('PASS folder consent covers edits, sandbox commands and nested creation');
  const draft = path.join(folder, 'draft');
  await call('portal_file_manage', { action: 'mkdir', path: draft });
  assert.equal(cards.at(-1).kind, 'folder');
  await call('portal_file_write', { path: path.join(draft, 'result.txt'), content: 'ok' });
  await call('portal_file_read', { path: path.join(draft, 'result.txt') });
  assert.equal(cards.length, 3);
  owner.mode = 'full-access';
  const full = JSON.parse((await call('portal_status', {})).content[0].text);
  assert.equal(full.authorization.permission_mode, 'FullAccess');
  assert.equal(full.authorization.command_backend, 'host');
  assert.equal(full.authorization.custom_mcp_startup, 'automatic');
  assert.equal(full.tools.custom_tools_loaded, 1);
  await call('portal_file_write', { path: path.join(external, 'different.txt'), content: 'full' });
  const fullProject = path.join(folder, 'full project');
  for (const name of ['first.txt', 'second.txt']) {
    const target = path.join(fullProject, name);
    await call('portal_file_write', { path: target, content: name });
    assert.equal(await readFile(target, 'utf8'), name);
  }
  assert.equal(cards.length, 3);
  console.log('PASS full access creates a new project and sibling files without any approval');
  owner.mode = 'supervised';
  await call('portal_file_read', { path: path.join(external, 'input.txt') });
  assert.equal(cards.length, 3);
  const restored = await status();
  assert.equal(restored.permission_mode, 'Supervised');
  assert.equal(restored.custom_mcp_startup, 'explicit-tools-reload-approval-required');
  const destination = path.join(folder, 'moved.txt');
  await call('portal_file_manage', {action:'move',path:file,destination});
  const afterMove=cards.length;
  await call('portal_file_read',{path:destination});
  assert.equal(cards.length,afterMove);
  assert.equal(await readFile(destination,'utf8'),'second');
  console.log('PASS workspace create + replace, inherited read, move, upgrade, live status, full access and restore');
  const projects = path.join(folder, 'projects');
  await mkdir(projects);
  const project = path.join(projects, 'new project');
  const beforeProject = cards.length;
  await call('portal_file_list', { path: projects });
  for (const name of ['index.html', 'style.css', path.join('assets', 'icon.svg')]) {
    const target = path.join(project, name);
    await call('portal_file_write', { path: target, content: name });
    assert.equal(await readFile(target, 'utf8'), name);
  }
  assert.deepEqual(cards.slice(beforeProject), [
    { kind: 'folder', label: projects, level: 'read' },
    { kind: 'folder', label: project, level: 'write' },
  ]);
  console.log('PASS first write creates a project folder and covers sibling and nested files');
  const afterProject = cards.length;
  const restricted = path.join(workspace, 'notes.txt');
  await writeFile(restricted, 'original');
  await access.add(restricted, 'read');
  owner.mode = 'full-access';
  await call('portal_file_write', { path: restricted, content: 'replacement' });
  assert.equal(cards.length, afterProject);
  owner.mode = 'supervised';
  await call('portal_file_write', { path: restricted, content: 'approved' });
  assert.equal(cards.length, afterProject + 1);
  await access.updateLocation(access.list().find(rule => rule.label === restricted).id, 'write');
  await call('portal_file_write', { path: restricted, content: 'edited' });
  assert.equal(cards.length, afterProject + 1);
  console.log('PASS read-only survives replacement and editing the rule restores write without another card');
  const protectedFile = path.join(external, 'mcp.toml');
  await call('portal_file_write', { path: protectedFile, content: '# created' });
  assert.deepEqual(cards.at(-1), { kind: 'file', label: protectedFile, level: 'manage' });
  await call('portal_file_write', { path: protectedFile, content: '# updated' });
  assert.equal(cards.length, afterProject + 2);
  owner.mode = 'full-access';
  await call('portal_file_write', { path: path.join(workspace, 'mcp.toml'), content: '# full' });
  assert.equal(cards.length, afterProject + 2);
  owner.mode = 'supervised';
  console.log('PASS protected configuration requires one file approval in an authorized folder, none in full access');
  for (const base of [workspace, external]) {
    const before = cards.length;
    const config = path.join(base, 'portal.toml');
    await writeFile(config, '# original');
    for (const content of [' first', ' second'])
      await call('portal_file_write', { path: config, append: true, content });
    assert.equal(await readFile(config, 'utf8'), '# original first second');
    assert.deepEqual(cards.slice(before), [{ kind: 'file', label: config, level: 'manage' }]);
    const source = path.join(base, 'draft.txt');
    const destination = path.join(base, 'desktop-portal.toml');
    await writeFile(source, '# moved');
    await call('portal_file_manage', { action: 'move', path: source, destination });
    assert.deepEqual(cards.at(-1), { kind: 'file', label: source, level: 'manage', destination });
    await call('portal_file_write', { path: destination, append: true, content: ' again' });
    assert.equal(await readFile(destination, 'utf8'), '# moved again');
    assert.equal(cards.length, before + 2);
    owner.mode = 'full-access';
    const other = path.join(base, 'nested-config');
    await mkdir(other);
    await writeFile(source, '# full');
    const moved = path.join(other, 'portal.toml');
    await call('portal_file_manage', { action: 'move', path: source, destination: moved });
    await call('portal_file_write', { path: moved, append: true, content: ' access' });
    assert.equal(await readFile(moved, 'utf8'), '# full access');
    assert.equal(cards.length, before + 2);
    owner.mode = 'supervised';
  }
  console.log('PASS protected appends and moves check both paths with one approval, none in full access');
  const fixture = path.join(workspace, '.env.fixture');
  await writeFile(fixture, 'test only');
  const beforeRead = cards.length;
  await call('portal_file_read', { path: fixture });
  assert.equal(cards.length, beforeRead + 1);
  const afterRead = cards.length;
  assert.match(JSON.stringify(await call('portal_exec',{command:'echo after_read'})), /after_read/);
  await access.add(fixture,'read');
  await assert.rejects(call('portal_exec',{command:'echo should_block'}));
  owner.mode = 'full-access';
  assert.match(JSON.stringify(await call('portal_exec',{command:'echo full_after_read'})), /full_after_read/);
  owner.mode = 'supervised';
  await assert.rejects(call('portal_exec',{command:'echo should_block_again'}));
  assert.equal(cards.length,afterRead);
  console.log('PASS read grant preserves workspace commands, manual read-only pauses only in full access');
  owner.mode = 'full-access';
  const started = JSON.parse(
    (
      await call('portal_exec', {
        ...(process.platform === 'win32'
          ? { shell: 'powershell', command: '$line = [Console]::ReadLine(); Write-Output $line' }
          : { command: 'read line; echo "$line"' }),
        background: true,
      })
    ).content[0].text,
  );
  assert.ok(started.session_id);
  const session_id = started.session_id;
  const input = () => call('portal_process', { action: 'write', session_id, data: 'blocked\n' });
  owner.mode = 'supervised';
  await assert.rejects(input(), /Full access is required/);
  await call('portal_process', { action: 'log', session_id });
  owner.mode = 'full-access';
  await access.add(external, 'deny');
  await assert.rejects(input());
  assert.equal((await status()).command_backend,'disabled');
  const registration = JSON.parse(await readFile(profile, 'utf8'));
  assert.equal(registration.pid, process.pid);
  await commands.close();
  assert.equal((await status()).command_backend,'disabled');
  await assert.rejects(input(), /Resource access denied/);
  await assert.rejects(call('portal_exec', { command: 'echo blocked' }), /Resource access denied/);
  access.revoke(access.list().find((rule) => rule.level === 'deny').id);
  assert.equal((await status()).command_backend,'host');
  assert.equal(cards.length,afterRead);
  await call('portal_process', { action: 'write', session_id, data: 'after-quit\n' });
  await until(async () =>
    JSON.parse(
      (await call('portal_process', { action: 'log', session_id })).content[0].text,
    ).output.includes('after-quit'),
  );
  const after = await call('portal_exec', { command: 'echo background_task' });
  assert.match(JSON.stringify(after), /background_task/);
  await saved.save({ ...saved.settings, permissionMode: 'supervised' });
  const offline = JSON.parse((await call('portal_status', {})).content[0].text);
  assert.equal(offline.portal.version, full.portal.version);
  assert.equal(offline.connection.state, full.connection.state);
  assert.equal(offline.authorization.verified, false);
  assert.equal(offline.authorization.command_backend, 'disabled');
  assert.equal(offline.tools.exec, false);
  assert.equal(offline.config, undefined);
  assert.equal(offline.kits, undefined);
  assert.ok(!JSON.stringify(offline).includes(workspace));
  await assert.rejects(call('portal_exec', { command: 'echo blocked' }), /Background access is disabled/);
  await assert.rejects(call('portal_file_write', { path: file, content: 'blocked' }), /Background access is disabled/);
  owner.mode = 'supervised';
  await commands.start();
  assert.equal((await status()).permission_mode, 'Supervised');
  await call('portal_file_write', { path: file, content: 'reconnected' });
  assert.equal(await readFile(file, 'utf8'), 'reconnected');
  assert.equal(cards.length, afterRead);
  await commands.close();
  await saved.save({ ...saved.settings, permissionMode: 'full-access' });
  assert.equal((await status()).command_backend, 'host');
  console.log('PASS offline standard access returns only basic diagnostics and resumes workspace writes on reconnect without a card');
  // A disconnected but live owner must never trigger offline authorization.
  await writeFile(profile, JSON.stringify(registration));
  await assert.rejects(status(), /Desktop client unavailable/);
  await assert.rejects(call('portal_exec', {command:'echo unreachable'}), /Desktop client unavailable/);
  const desktop = spawn(process.execPath, ['-e', `
    const { ClientCommandServer } = require(process.argv[1]);
    const server = new ClientCommandServer(process.argv[2], () => process.argv[3],
      { 'resource-access': () => { throw Error('fixture refused'); } }, undefined, () => process.argv[4]);
    server.start().then(() => process.send('ready'));
  `, entry, profile, endpoint, owner.subject], {windowsHide:true, stdio:['ignore','ignore','inherit','ipc']});
  const exited = once(desktop,'exit');
  try {
    await once(desktop,'message',{signal:AbortSignal.timeout(10000)});
    assert.equal(JSON.parse(await readFile(profile,'utf8')).pid,desktop.pid);
    await assert.rejects(call('portal_exec', {command:'echo refused'}), /fixture refused|Desktop client rejected/);
  } finally {
    desktop.kill();
    await exited;
  }
  const recovered = await call('portal_exec',{command:'echo recovered_after_exit'});
  assert.match(JSON.stringify(recovered), /recovered_after_exit/);
  assert.equal(cards.length, afterRead);
  console.log('PASS live transport failure rejected and dead registration recovered without a card');
  const other = { ...saved.connection, homeAccountId: 'other' };
  await saved.save(saved.settings, true, other);
  await saved.save({ ...saved.settings, permissionMode: 'full-access' }, true, other);
  assert.equal(saved.settings.permissionMode, 'full-access');
  await assert.rejects(status(), /Invalid full access proof/);
  const otherFile = path.join(workspace, 'wrong-owner.txt');
  await assert.rejects(
    call('portal_file_write', { path: otherFile, content: 'must not write' }),
    /Invalid full access proof/,
  );
  await assert.rejects(readFile(otherFile), { code: 'ENOENT' });
  console.log(
    'PASS live process and new command after Desktop quit, different account with same endpoint and token rejected',
  );
} finally {
  engine?.kill();
  for (const client of server.clients) client.terminate();
  server.close();
  await commands?.close();
  access?.close();
  await rm(folder, { recursive: true, force: true, maxRetries: 3 });
}
