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
const server = createServer((request, response) => {
  if (!chatAvailable) {
    response.writeHead(503);
    response.end();
    return;
  }
  response.writeHead(200, { 'content-type': 'application/json' });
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
  const request = async (file, taskId, subject = accessSubject) => {
    const result = await fetch('http://127.0.0.1:' + port + '/command', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token },
      body: JSON.stringify({
        endpoint,
        accessSubject: subject,
        verb: 'resource-access',
        args: JSON.stringify({
          tool: 'portal_file_read',
          taskId,
          targets: [{ path: file, level: 'read' }],
        }),
      }),
      signal: AbortSignal.timeout(18000),
    });
    return [result.status, await result.json()];
  };
  page.setDefaultTimeout(10000);
  const file = path.join(temporary, 'report.txt');
  await writeFile(file, 'example');
  assert.equal((await request(file, 'sub_first', 'wrong'))[0], 409);
  const dialog = page.locator('dialog[open]');
  const first = request(file, 'sub_first');
  const select = dialog.locator('select');
  await select.waitFor();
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
  const second = request(file, 'sub_second');
  await select.selectOption('always');
  assert.deepEqual(await second, [200, { text: 'supervised' }]);
  const grants = await page.evaluate(() => window.beings.resourceGrants());
  assert.equal(grants.length, 1);
  assert.deepEqual(await request(file, 'sub_other'), [200, { text: 'supervised' }]);
  assert.deepEqual(
    await page.evaluate((revoke) => window.beings.editResourceGrant({ revoke }), grants[0].id),
    [],
  );

  const pending = request(file, 'sub_third');
  await dialog.locator('[data-approval-action="settings"]').click();
  await page.getByRole('menuitemradio', { name: /完全访问/ }).click();
  assert.deepEqual(await pending, [200, { text: 'full-access' }]);
  await dialog.waitFor({ state: 'hidden' });
  assert.deepEqual(await request(path.join(temporary, 'last.txt'), 'sub_next'), [
    200,
    { text: 'full-access' },
  ]);
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  await page.evaluate(() => window.beings.setToolApprovalMode(undefined, 'supervised'));
  const retry = request(file, 'sub_after');
  await dialog.locator('[data-approval-action="deny"]').click();
  assert.ok((await retry)[1].error);
  assert.ok((await request(file, 'sub_after'))[1].error);
  assert.equal(await page.evaluate(() => window.beings.toolApprovalPending()), null);
  console.log(
    'PASS packaged resource dialog, task reuse, permanent grants and switching to full access',
  );
} finally {
  await app?.close();
  server.close();
  await rm(temporary, { recursive: true, force: true, maxRetries: 3 });
}
