// Packaged Electron, a disposable profile, and a local approval requester.
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { pathToFileURL } from 'node:url';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { desktopExecutable, waitForChatReady } from '../support/desktop.mjs';
import { launchDesktop } from '../support/electron-lifecycle.mjs';
const executablePath = await desktopExecutable();
const temporary = await mkdtemp(path.join(os.tmpdir(), 'portal-approval-e2e-'));
const profile = path.join(temporary, 'profile');
let app;
let chatAvailable = false;
let activeReply;
let liveReply;
const server = createServer((request, response) => {
  if (!chatAvailable) {
    response.writeHead(503);
    response.end();
    return;
  }
  if (request.method === 'POST' && request.url.split('?')[0].endsWith('/api/chat/stream')) {
    request.resume();
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write('event: meta\ndata: {"stream_id":"segments"}\n\n');
    liveReply = response;
    return;
  }
  response.writeHead(200, { 'content-type': 'application/json' });
  if (activeReply && request.url.split('?')[0].endsWith('/api/stream/active')) {
    response.end(JSON.stringify(activeReply));
    return;
  }
  response.end(JSON.stringify({ being_name: 'approval-fixture', messages: [] }));
});
async function waitFor(predicate, message) {
  const deadline = Date.now() + 10000;
  do {
    if (await predicate()) return;
    await delay(50);
  } while (Date.now() < deadline);
  assert.fail(message);
}

try {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const launch = () =>
    launchDesktop({ executablePath, env: { ...process.env, PORTAL_DESKTOP_USER_DATA: profile } });
  const endpoint = 'http://127.0.0.1:' + server.address().port + '/approval-fixture';
  app = await launch();
  await (await app.firstWindow()).getByRole('button', { name: '连接我的 Being' }).waitFor();
  const credential = await app.evaluate(({ safeStorage }, link) => {
    return safeStorage.encryptString(JSON.stringify({ link })).toString('base64');
  }, endpoint + '/?token=approval-test-token');
  await app.close();
  app = undefined;
  await mkdir(path.join(temporary, 'workspace'));
  await writeFile(
    path.join(profile, 'connection.json'),
    JSON.stringify({
      version: 1,
      credential,
      settings: {
        workspace: path.join(temporary, 'workspace'),
        portalName: 'approval-fixture',
        autoStart: false,
        backgroundEnabled: false,
        allowExec: process.platform === 'darwin',
        kitsEnabled: false,
        permissionMode: 'supervised',
      },
    }),
  );
  // A saved connection remains usable by the shell when the startup check
  // fails. Exercise the real approval IPC without starting a Rust engine.
  app = await launch();
  const page = await app.firstWindow();
  await waitFor(async () => {
    const log = await readFile(path.join(profile, 'logs/client-errors.log'), 'utf8').catch(
      () => '',
    );
    return log.includes('[startup-connection]');
  }, 'The Portal startup check did not finish');
  chatAvailable = true;
  await page.reload();
  await waitForChatReady(page);
  const module = path.join(temporary, 'scope.cjs');
  await build({
    stdin: {
      resolveDir: process.cwd(),
      contents:
        "export {permissionSubject} from './desktop/main/portal/service-record';export {parseConnection} from './desktop/main/chat/connection';",
    },
    platform: 'node',
    bundle: true,
    outfile: module,
  });
  const {
    default: { permissionSubject, parseConnection },
  } = await import(pathToFileURL(module));
  const accessSubject = permissionSubject(
    parseConnection(endpoint + '/?token=approval-test-token'),
  );
  const { port, token, resourceAccess } = JSON.parse(
    await readFile(path.join(profile, '.portal-client.json'), 'utf8'),
  );
  assert.equal(resourceAccess, 1);
  const work = async (command) => {
    const response = await fetch('http://127.0.0.1:' + port + '/command', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token },
      body: JSON.stringify({
        endpoint,
        accessSubject,
        verb: 'capability',
        call: { capability: 'work', command, allowExec: true, supervised: true },
      }),
      signal: AbortSignal.timeout(18000),
    });
    const reply = await response.json();
    assert.equal(reply.error, undefined, JSON.stringify(reply));
    return JSON.parse(reply.text);
  };
  const legacy = async (subject = accessSubject, target = 'draft.txt') => {
    const response = await fetch('http://127.0.0.1:' + port + '/command', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token },
      body: JSON.stringify({
        endpoint,
        accessSubject: subject,
        verb: 'security-approve',
        args: JSON.stringify({
          tool: 'portal_file_write',
          workspace: temporary,
          livePermissionMode: true,
          arguments: { path: target },
        }),
      }),
      signal: AbortSignal.timeout(18000),
    });
    return response.json();
  };
  await page.evaluate(() => {
    window.publishedApprovals = [];
    window.beings.onToolApproval((value) => {
      if (value) window.publishedApprovals.push(value.id);
    });
  });
  const published = () => page.evaluate(() => window.publishedApprovals.length);
  const accessWarning = page.getByRole('dialog', { name: '开启完全访问？', exact: true });
  const enable = accessWarning.getByRole('button', { name: '开启完全访问', exact: true });
  const changeToFullAccess = async () => {
    const change = page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'full-access'));
    await enable.click();
    await change;
  };
  const resource = async (args, subject, sceneId) => {
    const result = await fetch('http://127.0.0.1:' + port + '/command', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token },
      body: JSON.stringify({
        endpoint,
        accessSubject: subject,
        sceneId,
        verb: 'resource-access',
        args: JSON.stringify(args),
      }),
      signal: AbortSignal.timeout(18000),
    });
    return [result.status, await result.json()];
  };
  const request = (file, taskId, subject = accessSubject, sceneId) =>
    resource({ tool: 'portal_file_read', taskId, targets: [{ path: file, level: 'read' }] }, subject, sceneId);
  page.setDefaultTimeout(10000);
  const file = path.join(temporary, 'report.txt');
  await writeFile(file, 'example');
  assert.equal((await request(file, 'sub_first', 'wrong'))[0], 409);
  const dialog = page.locator('dialog[open]');
  async function checkApprovalLayout(card) {
    await card.locator('[data-approval-action="allow"]').waitFor();
    const pending = await page.evaluate(() => window.beings.toolApprovalPending());
    assert.equal(await card.getByRole('heading').textContent(), pending.message);
    const buttons = card.locator('footer [data-approval-action]');
    assert.deepEqual(await buttons.evaluateAll(nodes => nodes.map(node => node.dataset.approvalAction)),
      ['settings', 'deny', 'allow']);
    assert.equal(await buttons.first().textContent(), '标准访问');
  }
  const first = request(file, 'sub_first');
  const select = dialog.locator('select');
  await select.waitFor();
  await checkApprovalLayout(dialog);
  assert.match(await dialog.innerText(), /仅限此文件/);
  assert.doesNotMatch(await dialog.innerText(), /sub_first|portal_file|scene_id/);
  assert.match(await dialog.innerText(), /读取/);
  assert.deepEqual(await select.locator('option:not([disabled])').allTextContents(), [
    '任务内允许',
    '每次询问',
    '始终允许',
  ]);
  await dialog.getByRole('button', { name: '任务内允许' }).click();
  assert.deepEqual(await first, [200, { text: 'supervised' }]);
  assert.deepEqual(await request(file, 'sub_first'), [200, { text: 'supervised' }]);
  const once = request(file, 'sub_once');
  await select.selectOption('request');
  assert.deepEqual(await once, [200, { text: 'supervised' }]);
  assert.deepEqual(await request(file, 'sub_once'), [200, { text: 'supervised' }]);
  assert.deepEqual(await page.evaluate(() => window.beings.resourceGrants()), []);
  const destination = path.join(temporary, 'destination.toml');
  const move = () => resource({
    tool: 'portal_file_manage', taskId: 'sub_move',
    targets: [file, destination].map(path => ({ path, level: 'manage' })),
  }, accessSubject);
  const beforeMove = await published();
  const moving = move();
  await checkApprovalLayout(dialog);
  const heading = await dialog.getByRole('heading').innerText();
  for (const target of [file, destination]) assert.ok(heading.includes(path.basename(target)));
  assert.doesNotMatch(await dialog.innerText(), /仅限此文件/);
  await select.selectOption('request');
  assert.equal(JSON.parse((await moving)[1].text).mode, 'supervised');
  assert.equal(JSON.parse((await move())[1].text).mode, 'supervised');
  assert.equal(await published(), beforeMove + 1);
  console.log('PASS a protected move presents both paths in one card and reuses consent');
  const second = request(file, 'sub_second');
  await select.selectOption('always');
  assert.deepEqual(await second, [200, { text: 'supervised' }]);
  const grants = await page.evaluate(() => window.beings.resourceGrants());
  assert.equal(grants.length, 1);
  assert.deepEqual(await request(file, 'sub_other'), [200, { text: 'supervised' }]);
  await page.locator('#options-trigger').click();
  await page.locator('#client-settings-button').click();
  await page.getByRole('tab', { name: 'Portal', exact: true }).click();
  await page.getByRole('button', { name: '本机配置', exact: true }).click();
  const portal = page.locator('#settings-panel-portal');
  await portal.locator('#workspace-input').waitFor();
  assert.doesNotMatch(await portal.innerText(), /文件与搜索|每条命令执行前询问|扩展工具|访问权限/);
  assert.equal(await portal.getByRole('radio').count(), 0);
  await page.getByRole('tab', { name: '权限管理', exact: true }).click();
  const permissions = page.locator('#settings-panel-permissions');
  await permissions.getByText(grants[0].label, { exact: true }).waitFor();
  const locationLevel = label => permissions.getByRole('combobox', { name: '访问权限 · ' + label, exact: true });
  const fileLevel = locationLevel(grants[0].label);
  assert.equal(await fileLevel.locator('option:checked').textContent(), '允许读取');
  await fileLevel.selectOption('read');
  await waitFor(async () => (await page.evaluate(() => window.beings.resourceGrants()))[0]?.readOnly,
    'Saved reading grant did not become explicitly read-only');
  await fileLevel.selectOption('write');
  await waitFor(async () => (await fileLevel.inputValue()) === 'write', 'File permission was not updated');
  assert.match(await permissions.innerText(), /默认可读写/);
  assert.doesNotMatch(
    await permissions.innerText(),
    /屏幕查看与控制|屏幕捕获|鼠标与键盘控制|音视频|网站权限|系统应用/,
  );
  assert.equal(await permissions.getByRole('switch').count(), 1);
  assert.equal(await permissions.locator('#kits-input').count(), 0);
  await page.locator('#toast').waitFor({ state: 'hidden' });
  await page.locator('#client-settings-dialog').screenshot({
    path: 'test-results/permission-management.png',
    animations: 'disabled',
  });
  const originalSize = await page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
  await page.setViewportSize({ width: 435, height: 746 });
  assert.ok(await permissions.evaluate((el) => el.scrollWidth <= el.clientWidth));
  await page.setViewportSize(originalSize);
  const fullAccess = permissions.getByRole('radio', { name: /^完全访问/ });
  await fullAccess.click();
  await accessWarning.waitFor();
  assert.match(await accessWarning.innerText(), /工作目录外/);
  await accessWarning.getByRole('button', { name: '取消', exact: true }).click();
  await accessWarning.waitFor({ state: 'hidden' });
  assert.equal((await page.evaluate(() => window.beings.snapshot())).settings.permissionMode, 'supervised');
  await fullAccess.click();
  await enable.click();
  await permissions
    .locator('[role=radio][aria-checked=true]')
    .filter({ hasText: '完全访问' })
    .waitFor();
  assert.equal(
    (await page.evaluate(() => window.beings.snapshot())).settings.permissionMode,
    'full-access',
  );
  await permissions.getByRole('radio', { name: /^标准访问/ }).click();
  await permissions
    .locator('[role=radio][aria-checked=true]')
    .filter({ hasText: '标准访问' })
    .waitFor();
  await permissions.getByRole('button', { name: '撤销', exact: true }).click();
  await permissions.getByText(grants[0].label, { exact: true }).waitFor({ state: 'hidden' });
  assert.deepEqual(await page.evaluate(() => window.beings.resourceGrants()), []);
  const folder = path.join(temporary, 'shared files');
  await mkdir(folder);
  const nested = path.join(folder, 'notes.txt');
  await writeFile(nested, 'example');
  // Only replace the OS picker. Use the packaged client to persist and enforce the rule.
  await app.evaluate(({ dialog }, selected) => {
    dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [selected] });
  }, folder);
  const addFolder = permissions.getByRole('button', { name: '添加文件夹', exact: true });
  await addFolder.click();
  const revoke = permissions.getByRole('button', { name: '撤销', exact: true });
  await revoke.waitFor();
  assert.deepEqual(await request(nested, 'sub_folder'), [200, { text: 'supervised' }]);
  const [savedFolder] = await page.evaluate(() => window.beings.resourceGrants());
  const folderLevel = locationLevel(savedFolder.label);
  assert.equal(await folderLevel.inputValue(), 'read');
  await folderLevel.selectOption('write');
  await waitFor(async () => (await folderLevel.inputValue()) === 'write', 'Folder edit did not persist');
  const beforeEdit = await published();
  const write = await resource({ tool: 'portal_file_write', targets: [{ path: nested, level: 'write' }] }, accessSubject);
  assert.equal(JSON.parse(write[1].text).mode, 'supervised');
  assert.equal(await published(), beforeEdit);
  await permissions.getByRole('button', { name: '刷新', exact: true }).click();
  assert.equal(await folderLevel.inputValue(), 'write');
  await folderLevel.selectOption('deny');
  const unblock = permissions.getByRole('button', { name: '解除禁止' });
  await unblock.waitFor();
  assert.equal(await folderLevel.inputValue(), 'deny');
  await folderLevel.selectOption('read');
  await revoke.waitFor();
  assert.equal((await page.evaluate(() => window.beings.resourceGrants()))[0].id, savedFolder.id);
  await folderLevel.selectOption('deny');
  await unblock.waitFor();
  assert.equal(await revoke.count(), 0);
  assert.ok((await request(nested, 'sub_blocked'))[1].error);
  const beforeBlock = await published();
  assert.ok((await legacy(accessSubject, nested)).error);
  await changeToFullAccess();
  assert.ok((await legacy(accessSubject, nested)).error);
  assert.ok((await request(nested, 'sub_full_blocked'))[1].error);
  assert.equal(await published(), beforeBlock);
  await page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'supervised'));
  console.log('PASS blocked folder in both modes and both protocols without publishing a card');
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  await unblock.click();
  await unblock.waitFor({ state: 'hidden' });
  assert.deepEqual(await page.evaluate(() => window.beings.resourceGrants()), []);
  const locations = Array.from({ length: 10 }, (_, i) => path.join(folder, '项目资料 ' + (i + 1)));
  await Promise.all(locations.map(directory => mkdir(directory)));
  await app.evaluate(({ dialog }, paths) => {
    dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [paths.shift()] });
  }, locations);
  await permissions.getByRole('combobox', { name: '访问权限', exact: true }).selectOption('write');
  const list = permissions.locator('[aria-labelledby="locations-heading"] .settings-section-card > .settings-section-card');
  for (const directory of locations) {
    await addFolder.click();
    await list.getByText(path.basename(directory), { exact: false }).first().waitFor();
  }
  for (const size of [originalSize, { width: 435, height: 746 }]) {
    await page.setViewportSize(size);
    await list.scrollIntoViewIfNeeded();
    const y = (await addFolder.boundingBox()).y;
    assert.ok(await list.evaluate(el => el.scrollHeight > el.clientHeight && el.scrollWidth <= el.clientWidth));
    assert.ok(await permissions.evaluate(el => el.scrollWidth <= el.clientWidth));
    await list.evaluate(el => { el.scrollTop = el.scrollHeight; });
    assert.ok(await list.evaluate(el => el.scrollTop > 0));
    assert.equal((await addFolder.boundingBox()).y, y);
    await list.evaluate(el => { el.scrollTop = 0; });
    await permissions.locator('[aria-labelledby="locations-heading"]').screenshot({
      path: 'test-results/saved-locations-' + size.width + '.png', animations: 'disabled',
    });
  }
  await page.setViewportSize(originalSize);
  await page.evaluate(async () => {
    for (const rule of await window.beings.resourceGrants()) await window.beings.editResourceGrant({ revoke: rule.id });
  });
  await permissions.getByRole('button', { name: '刷新', exact: true }).click();
  await list.waitFor({ state: 'hidden' });
  console.log('PASS in-place edits, rule identity, vertical scrolling and narrow settings layout');
  for (const runtime of ['本地', '云端']) {
    await permissions.getByRole('button', { name: '应用 · ' + runtime }).click();
    await page.locator('#settings-panel-apps').waitFor();
    await page.getByRole('button', { name: '返回权限管理' }).click();
    await permissions.waitFor();
  }
  await page.getByRole('tab', { name: 'Portal', exact: true }).click();
  await page.getByRole('button', { name: '本机配置', exact: true }).click();
  await portal.locator('#kits-input').check();
  await page.getByRole('tab', { name: '权限管理', exact: true }).click();
  assert.ok(await permissions.locator('#exec-input').isDisabled());
  await permissions.getByRole('button', { name: '查看未保存的配置' }).click();
  await portal.getByRole('button', { name: '放弃修改' }).click();
  assert.equal(await portal.locator('#kits-input').isChecked(), false);
  await page.locator('#close-client-settings').click();
  await page.locator('#client-settings-dialog').waitFor({ state: 'hidden' });

  const beforeUnverified = await published();
  for (const subject of [null, 'another-account']) assert.ok((await legacy(subject)).error);
  assert.equal(await published(), beforeUnverified);
  const current = legacy();
  await checkApprovalLayout(dialog);
  const beforeSettings = await published();
  const queuedLegacy = legacy();
  const queuedResource = request(file, 'sub_queued');
  await changeToFullAccess();
  assert.deepEqual(await current, { text: 'allow-once' });
  assert.deepEqual(await queuedLegacy, { text: 'allow-once' });
  assert.deepEqual(await queuedResource, [200, { text: 'full-access' }]);
  await dialog.waitFor({ state: 'hidden' });
  assert.equal(await published(), beforeSettings);
  await page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'supervised'));
  const pending = request(file, 'sub_third');
  await select.waitFor();
  const beforeCard = await published();
  const queued = request(path.join(temporary, 'other.txt'), 'sub_other_pending');
  const pendingId = await page.evaluate(async () => (await window.beings.toolApprovalPending()).id);
  await dialog.locator('[data-approval-action="settings"]').click();
  await page.getByRole('menuitemradio', { name: /完全访问/ }).click();
  await accessWarning.waitFor();
  await page.keyboard.press('Escape');
  await accessWarning.waitFor({ state: 'hidden' });
  assert.equal((await page.evaluate(() => window.beings.snapshot())).settings.permissionMode, 'supervised');
  assert.equal((await page.evaluate(() => window.beings.toolApprovalPending())).id, pendingId);
  assert.equal(await published(), beforeCard);
  await dialog.locator('[data-approval-action="settings"]').click();
  await page.getByRole('menuitemradio', { name: /完全访问/ }).click();
  await enable.click();
  assert.deepEqual(await pending, [200, { text: 'full-access' }]);
  assert.deepEqual(await queued, [200, { text: 'full-access' }]);
  assert.deepEqual(await move(), [200, { text: 'full-access' }]);
  assert.deepEqual(await legacy(), { text: 'allow-once' });
  assert.ok((await legacy(null)).error);
  await dialog.waitFor({ state: 'hidden' });
  assert.deepEqual(await request(path.join(temporary, 'last.txt'), 'sub_next'), [
    200,
    { text: 'full-access' },
  ]);
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  const goal = await work('create-goal ' + JSON.stringify({ title: '验收目标' }));
  const remove = 'delete-goal ' + JSON.stringify({ goal_id: goal.id, deleteProjects: true });
  const deleting = work(remove);
  const confirm = page.getByRole('dialog', { name: '删除目标', exact: true });
  await confirm.waitFor();
  const content = await confirm.innerText();
  assert.match(content, /验收目标/);
  assert.match(content, /项目及其任务/);
  assert.doesNotMatch(content, /goal_id|deleteProjects|始终允许|完全访问/);
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  await confirm.getByRole('button', { name: '取消', exact: true }).click();
  assert.deepEqual(await deleting, { cancelled: true });
  assert.equal((await work('delete-goal ' + JSON.stringify({ goal_id: goal.id }))).id, goal.id);
  assert.equal(await published(), beforeCard);
  console.log(
    'PASS full access: 0 new approval events from settings and card, Work cancellation preserved the goal',
  );
  // Return through Settings so both the renderer and Portal see the mode change.
  await page.locator('#options-trigger').click();
  await page.locator('#client-settings-button').click();
  await page.getByRole('tab', { name: '权限管理', exact: true }).click();
  await permissions.getByRole('radio', { name: /^标准访问/ }).click();
  await permissions.getByRole('radio', { name: /^标准访问/, checked: true }).waitFor();
  assert.equal((await page.evaluate(() => window.beings.snapshot())).settings.permissionMode, 'supervised');
  await page.locator('#close-client-settings').click();
  await page.locator('#client-settings-dialog').waitFor({ state: 'hidden' });
  const retry = request(file, 'sub_after');
  await checkApprovalLayout(dialog);
  const beforeDenial = await published();
  await dialog.locator('[data-approval-action="deny"]').click();
  assert.ok((await retry)[1].error);
  assert.ok((await request(file, 'sub_after'))[1].error);
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  assert.equal(await published(), beforeDenial);
  console.log(
    'PASS permission settings, folder grants, blocks, revocation, task reuse and access modes',
  );
  const { selected, background } = await page.evaluate(async endpoint => {
    const selected = (await window.beings.snapshot()).chatScene.scene_id;
    const added = await window.beings.changeChatSession('create', 'Background', endpoint);
    return { selected, background: added.chatScene.scene_id };
  }, endpoint);
  activeReply = { scene_id: background, stream_id: 'wake', finished: false };
  const wake = () => request(file, undefined, accessSubject, background);
  const childRead = async taskId => {
    const bind = await resource({ tool: 'portal_subagent_spawn', taskId, targets: [] }, accessSubject, background);
    assert.deepEqual(bind, [200, { text: 'bound' }]);
    return request(file, taskId, accessSubject, background);
  };
  const beforeWake = await published();
  const asking = wake();
  await select.selectOption('request');
  assert.deepEqual(await asking, [200, { text: 'supervised' }]);
  await page.evaluate(({ selected, endpoint }) => window.beings.changeChatSession('select', selected, endpoint), { selected, endpoint });
  assert.deepEqual(await childRead('sub_wake'), [200, { text: 'supervised' }]);
  assert.deepEqual(await wake(), [200, { text: 'supervised' }]);
  assert.equal(await published(), beforeWake + 1);
  activeReply.stream_id = 'next';
  const denying = wake();
  await dialog.locator('[data-approval-action="deny"]').click();
  assert.ok((await denying)[1].error);
  assert.ok((await childRead('sub_denied'))[1].error);
  assert.ok((await wake())[1].error);
  assert.equal(await published(), beforeWake + 2);
  await changeToFullAccess();
  assert.deepEqual(await wake(), [200, { text: 'full-access' }]);
  assert.deepEqual(await childRead('sub_full'), [200, { text: 'full-access' }]);
  assert.equal(await published(), beforeWake + 2);
  assert.notEqual((await page.evaluate(() => window.beings.snapshot())).chatScene.scene_id, background);
  console.log('PASS background replies reuse allow and deny only within their own stream, zero new cards in full access');
  activeReply = undefined;
  await page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'supervised'));
  await page.locator('#chat-frame #input').fill('检查同一轮的分段回复');
  await page.locator('#chat-frame #send-btn').click();
  await waitFor(() => liveReply, 'Missing chat stream');
  const inlineCard = page.getByRole('region', { name: '此操作需要你的允许' });
  for (const [duration, receipt] of [
    ['task', '已允许本任务'], ['request', '已允许本次请求'], ['always', '已始终允许'],
  ]) {
    const directory = path.join(temporary, 'shared-' + duration);
    const newFolder = duration === 'task';
    if (!newFolder) await mkdir(directory);
    const create = name => resource({
      tool: 'portal_file_write', targets: [{ path: path.join(directory, name), level: 'write', create: true }],
    }, accessSubject, selected);
    const before = await published();
    const creating = create('first.txt');
    await checkApprovalLayout(inlineCard);
    const heading = await inlineCard.getByRole('heading').textContent();
    assert(heading.includes(path.basename(directory)) && heading.includes('first.txt'));
    assert.equal(heading.includes('创建文件夹'), newFolder);
    assert.match(await inlineCard.innerText(), /包含子文件夹/);
    await inlineCard.locator('select').selectOption(duration);
    const { mode, previous } = JSON.parse((await creating)[1].text);
    assert.equal(mode, 'supervised');
    if (newFolder) {
      const first = path.join(directory, 'first.txt');
      await mkdir(directory);
      await writeFile(first, 'first');
      assert.deepEqual(await resource({ committed: { previous, path: first } }, accessSubject, selected),
        [200, { text: 'updated' }]);
    }
    await inlineCard.waitFor({ state: 'hidden' });
    const summary = page.locator('details[data-approved="true"] summary').filter({ hasText: path.basename(directory) });
    await summary.waitFor();
    assert((await summary.innerText()).includes(receipt));
    assert.equal(JSON.parse((await create('another.txt'))[1].text).mode, 'supervised');
    assert.equal(await published(), before + 1);
  }
  console.log('PASS inline creation scope and receipts match all three durations');
  const readSegment = () => request(file, undefined, accessSubject, selected);
  const firstRead = readSegment();
  await checkApprovalLayout(inlineCard);
  await inlineCard.locator('select').selectOption('request');
  assert.deepEqual(await firstRead, [200, { text: 'supervised' }]);
  const beforeContinuation = await published();
  liveReply.write('event: message_stop\ndata: {}\n\nevent: meta\ndata: {"continuation":true}\n\nevent: content_block_delta\ndata: {"delta":{"text":"继续核对同一文件"}}\n\n');
  await page.getByText('继续核对同一文件').first().waitFor();
  assert.deepEqual(await readSegment(), [200, { text: 'supervised' }]);
  await changeToFullAccess();
  assert.deepEqual(await readSegment(), [200, { text: 'full-access' }]);
  assert.equal(await published(), beforeContinuation);
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  console.log('PASS no second card across message segments or after switching to full access');
  await page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'supervised'));
  await page.evaluate(() => window.beings.language('en'));
  const switching = page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'full-access'));
  const warning = page.getByRole('dialog', { name: 'Enable full access?', exact: true });
  await warning.waitFor();
  assert.match(await warning.innerText(), /outside the workspace/);
  await warning.getByRole('button', { name: 'Cancel', exact: true }).click();
  await switching;
  assert.equal((await page.evaluate(() => window.beings.snapshot())).settings.permissionMode, 'supervised');
  console.log('PASS full access confirmation in Chinese and English, cancel and Escape preserve standard access');
} finally {
  liveReply?.end('event: message_stop\ndata: {}\n\n');
  await app?.close();
  server.close();
  await rm(temporary, { recursive: true, force: true, maxRetries: 3 });
}
