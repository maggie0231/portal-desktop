import assert from 'node:assert/strict';

// Run with node tests/connectors/connectors-navigation.mjs --calendar-permissions.
export async function verifyCalendarPermissions(page, setup) {
  for (const en of [false, true]) {
    if (en) {
      await page.addInitScript(() => {
        window.beings = { locale: 'en' };
      });
      await page.setViewportSize({ width: 520, height: 790 });
      await page.reload();
    }
    await setup();
    await page.evaluate(async (en) => {
      const f = window.connectorFixture,
        app = window.fixtureApp;
      f.authenticated = true;
      app.homeState = await app.api.home.state();
      app.snapshot.settings.hasToken = true;
      app.api.platform = en ? 'darwin' : 'win32';
      app.api.devicePermissions = async () => ({
        scope: 'fixture',
        revision: 1,
        sites: {},
        enabled: [],
      });
      app.api.changeDevicePermission = async () => {
        f.deviceWrite = true;
        throw new Error('Unexpected device change');
      };
      const release = f.kits.at(-1).release_id;
      f.kits.at(-1).name = 'Team planner';
      f.addAccount(release, 'first', 'Personal');
      f.addAccount(release, 'second', 'Office');
      const api = app.api.home.connectors;
      const tools = api.tools;
      api.tools = async (id) => {
        const rows = await tools(id);
        const operations = [
          'list_calendars',
          en ? 'list_events' : 'list_calendar_view',
          'create_event',
        ];
        if (id === 'github-account-install') {
          if (en) rows[0].component_id = 'different-component';
          else operations[0] = 'list_projects';
        }
        return rows.map((row, i) => ({
          ...row,
          export: en ? operations[i] : row.export,
          action: en ? row.action : 'scheduler.' + operations[i],
        }));
      };
      app.openLocalPermissions();
    }, en);
    const panel = page.locator('#settings-panel-permissions');
    const cloud = panel.getByRole('region', { name: en ? 'Cloud calendars' : '云端日历' });
    const local = panel.getByRole('switch', { name: en ? 'Reminders' : '提醒事项', exact: true });
    const office = cloud.getByRole('button', { name: /Office/ });
    const access = cloud.getByRole('switch', { name: /Office/ });
    const personal = cloud.getByRole('switch', { name: /Personal/ });
    await office.waitFor();
    assert.equal(await cloud.getByRole('button').count(), 2);
    assert.equal(
      await cloud
        .getByText(en ? /2 of 3 actions enabled · Read only/ : /已启用 2\/3 个操作 · 只读/)
        .count(),
      2,
    );
    assert.equal(await panel.getByRole('switch', { name: /^(Calendar|日历)/ }).count(), 0);
    assert(!(await local.isChecked()));
    assert(await cloud.evaluate((el) => el.scrollWidth <= el.clientWidth + 1));
    assert(await access.isChecked());
    await access.click();
    await cloud.getByText(en ? /Being access paused/ : /Being 访问已暂停/).waitFor();
    assert(!(await access.isChecked()));
    assert(await personal.isChecked());
    assert.deepEqual(await page.evaluate(() => window.connectorFixture.accessWrites), [
      { id: 'second-install', enabled: false, revision: 1 },
    ]);
    await office.click();
    const settings = page.locator('#client-settings-dialog');
    await settings
      .getByText(en ? 'Selected account · Office' : '当前账号 · Office', { exact: true })
      .waitFor();
    assert.deepEqual(
      await page.evaluate(() => {
        const f = window.connectorFixture;
        return [...f.opened, ...f.previews, ...(f.toolUpdates || []), ...f.lifecycleCalls];
      }),
      [],
    );
    const detailAccess = settings
      .locator('#settings-panel-apps')
      .getByRole('switch', { name: /Willow/ });
    assert(!(await detailAccess.isChecked()));
    await detailAccess.click();
    await detailAccess.and(page.locator('input:enabled:checked')).waitFor();
    await settings.locator('.settings-page-back').click();
    assert(await access.isChecked());
    assert.deepEqual(await page.evaluate(() => window.connectorFixture.accessWrites.at(-1)), {
      id: 'second-install',
      enabled: true,
      revision: 2,
    });
    await page.evaluate(() => {
      window.connectorFixture.accesses['second-install'].revision++;
    });
    await access.click();
    await cloud.getByRole('alert').waitFor();
    await access.and(page.locator('input:enabled:checked')).waitFor();
    assert.equal(await page.evaluate(() => window.connectorFixture.accessWrites.length), 2);
    await page.evaluate(() => {
      window.connectorFixture.failTools = true;
    });
    await office.click();
    await settings.locator('#settings-panel-apps .connector-detail-heading').waitFor();
    await settings.locator('.settings-page-back').click();
    const retry = cloud.getByRole('button', { name: en ? 'Retry' : '重试' });
    await retry.waitFor();
    assert(!(await local.isChecked()));
    await page.evaluate(() => {
      const f = window.connectorFixture;
      f.failTools = false;
      f.toolRows[2].enabled = true;
    });
    await retry.click();
    await office.waitFor();
    assert.equal(await cloud.getByText(en ? /Includes write actions/ : /包含写入操作/).count(), 2);
    await page.evaluate(() => {
      const f = window.connectorFixture;
      f.installed.find((item) => item.id === 'second-install').desired_state = 'removed';
    });
    await office.click();
    await settings.locator('#settings-panel-apps').getByRole('alert').waitFor();
    assert.equal(await settings.locator('#settings-panel-apps').getByRole('switch').count(), 0);
    await settings.locator('.settings-page-back').click();
    await personal.waitFor();
    assert.equal(await access.count(), 0);
    assert.equal(await page.evaluate(() => !!window.connectorFixture.deviceWrite), false);
    console.log('PASS calendar permissions, navigation and return', en ? 'en' : 'zh');
  }
}
