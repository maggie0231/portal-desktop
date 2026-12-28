import { showConfirmation } from '../app/confirmation';
import type { RegisterHandler } from '../app/ipc';
import { t } from '../locales/kits';
import { dialog, shell, type BrowserWindow } from 'electron';
import { mkdir } from 'node:fs/promises';
import type { KitInstaller } from './install';
import { deleteLocalKit, importLocalKit, kitLocation, localKits, readKit } from './catalog';
import type { SettingsStore } from '../app/settings';
import type { HomeKitPreparation } from '../../shared/home/api';
import type { HomeConnectors } from '../home/connectors';
import path from 'node:path';
import { permissionSubject } from '../portal/service-record';
import { portalCapability } from '../work/portal';
import type { WorkEndpoint } from '../work/runtime';
import type { KitAccess, KitInstallInput } from '../../shared/host/tools';

export interface KitsIpcOptions {
  currentRuntime: () => WorkEndpoint;
  handle: RegisterHandler;
  exclusive: <T>(operation: () => Promise<T>) => Promise<T>;
  window: () => BrowserWindow | null;
  store: SettingsStore;
  kitInstaller: KitInstaller;
  homeConnectors: HomeConnectors;
}

function isKitAccess(value: unknown): value is KitAccess {
  return (
    !!value &&
    typeof value === 'object' &&
    'id' in value &&
    typeof value.id === 'string' &&
    !!value.id &&
    'revision' in value &&
    Number.isSafeInteger(value.revision) &&
    'enabled' in value &&
    typeof value.enabled === 'boolean'
  );
}

export function registerKitsIpc(options: KitsIpcOptions) {
  const { handle, exclusive, window, store, kitInstaller } = options;
  handle('beings:kit-access', (directory: string, change?: KitAccess) =>
    exclusive(async () => {
      if (!store.connection) throw new Error(t('connectFirst'));
      if (
        typeof directory !== 'string' ||
        !path.isAbsolute(directory) ||
        (change !== undefined && !isKitAccess(change))
      )
        throw new Error(t('kitAccessUnavailable'));
      const subject = permissionSubject(store.connection);
      const runtime = options.currentRuntime();
      const capability = await portalCapability(runtime);
      const current = () =>
        store.connection &&
        permissionSubject(store.connection) === subject &&
        options.currentRuntime().pid === runtime.pid;
      if (!capability || !current()) throw new Error(t('kitAccessUnavailable'));
      const body = change
        ? {
            action: 'setLocalTool',
            kind: 'kit',
            id: change.id,
            revision: change.revision,
            enabled: change.enabled,
          }
        : { action: 'localTools', kind: 'kit' };
      const response = await fetch(`http://127.0.0.1:${capability.port}/api/permissions`, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(15000),
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${capability.token}`,
          'X-Portal-Subject': subject,
        },
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error(t('kitAccessUnavailable'));
      const rows = await response.json();
      const choice =
        Array.isArray(rows) &&
        rows.find(
          (row) =>
            typeof row?.directory === 'string' &&
            path.relative(
              directory,
              path.resolve(runtime.workspace || runtime.directory, row.directory),
            ) === '',
        )?.choice;
      if (!current() || !isKitAccess(choice) || (change && choice.id !== change.id))
        throw new Error(t('kitAccessUnavailable'));
      return { id: choice.id, revision: choice.revision, enabled: choice.enabled };
    }),
  );
  handle('beings:kits', () => localKits(store.settings));
  handle('beings:kit-delete', (name: string) =>
    exclusive(async () => {
      const library = await localKits(store.settings);
      const kit = library.kits.find((item) => item.name === name);
      if (!kit) return { deleted: false, name };
      await deleteLocalKit(store.settings, name);
      return { deleted: true, name };
    }),
  );
  handle('beings:kit-prepare', (id: string) =>
    exclusive(async () => {
      if (!store.connection) throw new Error(t('connectFirst'));
      return kitInstaller.prepare(id, store.settings);
    }),
  );
  handle('beings:kit-prepare-home', (input: Omit<HomeKitPreparation, 'detail'>) =>
    exclusive(async () => {
      if (!store.connection) throw new Error(t('connectFirst'));
      const detail = options.homeConnectors.localKitSource(input.releaseId);
      return kitInstaller.prepare(input.sourceId, store.settings, { ...input, detail });
    }),
  );
  handle('beings:kit-install', (input: KitInstallInput) =>
    exclusive(() => kitInstaller.install(input, store.settings)),
  );
  handle('beings:kit-discard', (ticket: string) => exclusive(() => kitInstaller.discard(ticket)));
  handle('beings:kits-open', async () => {
    const { directory } = await kitLocation(store.settings);
    await mkdir(directory, { recursive: true });
    const error = await shell.openPath(directory);
    if (error) throw new Error(error);
  });
  handle('beings:kit-import', () =>
    exclusive(async () => {
      const currentWindow = window();
      if (!currentWindow) return { installed: false };
      const choice = await dialog.showOpenDialog(currentWindow, {
        title: t('chooseDirectory'),
        properties: ['openDirectory'],
      });
      if (choice.canceled) return { installed: false };
      const kit = await readKit(choice.filePaths[0]);
      const { directory } = await kitLocation(store.settings);
      if (!kit.compatible) throw new Error(t('unsupportedPlatform'));
      const review = await showConfirmation(currentWindow, {
        title: t('importTitle'),
        message: t('confirmImport', { name: kit.name, version: kit.version }),
        detail: t('importDetails', {
          description: kit.description,
          toolCount: kit.tools.length,
          command: kit.command.join(' '),
          directory,
          startup: kit.eager ? t('prewarm') : t('runAsUser'),
        }),
        buttons: [t('cancel'), t('import')],
      });
      if (review.response !== 1) return { installed: false };
      const installed = await importLocalKit(choice.filePaths[0], directory);
      return { installed: true, name: installed.name };
    }),
  );
}
