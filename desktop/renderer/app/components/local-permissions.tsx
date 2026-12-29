import { useEffect, useState } from 'react';
import type {
  LocationLevel,
  PermissionMode,
  ResourceGrant,
  ResourceGrantEdit,
} from '../../../shared/security';
import { t } from '../../locales/app';
import { t as commonText } from '../../shared/locales/common';
import { PermissionPicker } from '../../shared/components/permission-picker';
import { SettingsItem } from '../../shared/components/settings-surface';
import type { AppModel } from '../models/app';
import { PortalComputerPermissions } from './portal-computer-permissions';
import styles from './local-permissions.module.scss';

export function LocalPermissions({
  app,
  busy,
  onOpenApps,
}: {
  app: AppModel;
  busy: boolean;
  onOpenApps: (runtime: 'local' | 'cloud') => void;
}) {
  const { api } = app;
  const settings = app.snapshot?.settings;
  const [saving, setSaving] = useState(false);
  const mode = settings?.permissionMode ?? 'supervised';
  const apply = async (next: PermissionMode) => {
    if (!settings || next === mode || saving || !api.setToolApprovalMode) return;
    setSaving(true);
    try {
      await app.changePermissionMode(next);
    } catch (error) {
      app.toastError(String(error));
    } finally {
      setSaving(false);
    }
  };
  const changeCommands = async (allowExec: boolean) => {
    if (!settings || !app.hasToken || app.hasConnectionDraft || busy || saving) return;
    const scope = app.snapshot?.deliveryScope;
    app.saving = true;
    app.changed();
    try {
      const next = await api.save({ ...settings, allowExec });
      if (app.snapshot?.deliveryScope === scope) app.applySnapshot(next);
    } catch (error) {
      app.toastError(String(error));
    } finally {
      app.saving = false;
      app.changed();
    }
  };
  return (
    <>
      <section className="settings-group" aria-labelledby="permissions-heading">
        <h3 id="permissions-heading">{t('permissions')}</h3>
        <PermissionPicker
          value={mode}
          onChange={apply}
          disabled={!app.hasToken || !api.setToolApprovalMode || busy || saving}
        />
        <p className="permission-note">
          {app.hasToken ? t('theMainAssistantSubagentsAndRoutine') : t('signInAndConnectYourBeing')}
        </p>
      </section>
      {app.hasToken && api.resourceGrants && api.editResourceGrant && <SavedAccess app={app} />}
      {api.platform === 'darwin' &&
        api.computerHostAccess &&
        api.computerPermissionStatus &&
        api.requestComputerPermission && (
          <PortalComputerPermissions
            readHostAccess={api.computerHostAccess}
            check={api.computerPermissionStatus}
            request={api.requestComputerPermission}
          />
        )}
      <section className="settings-group" aria-labelledby="tools-heading">
        <h3 id="tools-heading">{t('commandsAndTools')}</h3>
        <div className="settings-section-card">
          <SettingsItem
            label={t('allowCommandExecution')}
            description={t('permissionScope')}
            htmlFor="exec-input"
          >
            <input
              id="exec-input"
              type="checkbox"
              role="switch"
              disabled={!app.hasToken || busy || saving || app.hasConnectionDraft}
              checked={!!settings?.allowExec}
              onChange={(event) => void changeCommands(event.target.checked)}
            />
          </SettingsItem>
          {app.hasConnectionDraft && (
            <SettingsItem label={t('finishDraft')}>
              <button
                type="button"
                onClick={() => app.openConnectionSettings(app.connectionSettingsSection)}
              >
                {t('reviewDraft')}
              </button>
            </SettingsItem>
          )}
          {api.home?.connectors && (
            <>
              <SettingsItem label={t('localApplications')}>
                <button type="button" disabled={busy} onClick={() => onOpenApps('local')}>
                  {t('localApps')}
                </button>
              </SettingsItem>
              <SettingsItem label={t('cloudApplications')}>
                <button type="button" disabled={busy} onClick={() => onOpenApps('cloud')}>
                  {t('cloudApps')}
                </button>
              </SettingsItem>
            </>
          )}
        </div>
      </section>
    </>
  );
}

function SavedAccess({ app }: { app: AppModel }) {
  const { api } = app;
  const [rules, setRules] = useState<ResourceGrant[]>();
  const [level, setLevel] = useState<LocationLevel>('read');
  const [pending, setPending] = useState(true);
  useEffect(() => {
    let current = true;
    void api.resourceGrants!()
      .then((data) => {
        if (current) setRules(data);
      })
      .catch((error) => {
        if (current) app.toastError(String(error));
      })
      .finally(() => {
        if (current) setPending(false);
      });
    return () => {
      current = false;
    };
  }, [api, app]);
  const edit = async (change?: ResourceGrantEdit) => {
    setPending(true);
    try {
      setRules(await (change ? api.editResourceGrant!(change) : api.resourceGrants!()));
    } catch (error) {
      app.toastError(String(error));
    } finally {
      setPending(false);
    }
  };
  const saved = rules?.filter((rule) => rule.level !== 'deny') ?? [];
  const locations = saved.filter((rule) => rule.kind === 'file' || rule.kind === 'folder');
  const apps = saved.filter((rule) => rule.kind === 'app');
  const operations = saved.filter((rule) => rule.kind === 'work' || rule.kind === 'tool');
  const blocked = rules?.filter((rule) => rule.level === 'deny') ?? [];
  const locationSelect = (rule?: ResourceGrant) => {
    const current =
      rule?.level === 'manage'
        ? t('grantManage')
        : rule?.level === 'read' && !rule.readOnly
          ? t('allowReading')
          : undefined;
    return (
      <select
        aria-label={rule ? t('permissions') + ' · ' + rule.label : t('permissions')}
        disabled={pending}
        value={current ? '' : (rule?.level ?? level)}
        onChange={(event) => {
          const next = event.currentTarget.value as LocationLevel;
          if (rule) void edit({ update: rule.id, level: next });
          else setLevel(next);
        }}
      >
        {current && (
          <option value="" disabled>
            {current}
          </option>
        )}
        <option value="read">{t('grantRead')}</option>
        <option value="write">{t('grantWrite')}</option>
        <option value="deny">{t('grantDeny')}</option>
      </select>
    );
  };
  const row = (rule: ResourceGrant) => {
    const location = rule.kind === 'file' || rule.kind === 'folder';
    const access =
      rule.level === 'deny'
        ? t('grantDeny')
        : rule.kind === 'app'
          ? t(rule.level === 'read' ? 'grantView' : 'grantControl')
          : t(
              rule.level === 'read'
                ? 'allowReading'
                : rule.level === 'manage'
                  ? 'grantManage'
                  : 'grantWrite',
            );
    const scope =
      rule.kind === 'folder'
        ? t('grantDescendants')
        : rule.kind === 'tool'
          ? t('toolOperation')
          : rule.kind === 'work'
            ? t('workOperation')
            : '';
    return (
      <SettingsItem
        key={rule.id}
        label={rule.label}
        description={location ? scope : scope ? scope + ' · ' + access : access}
      >
        {location && locationSelect(rule)}
        <button type="button" disabled={pending} onClick={() => void edit({ revoke: rule.id })}>
          {t(rule.level === 'deny' ? 'removeBlock' : 'grantRemove')}
        </button>
      </SettingsItem>
    );
  };
  return (
    <div className={styles.resources}>
      <section className="settings-group" aria-labelledby="locations-heading">
        <h3 id="locations-heading" className={styles.heading}>
          {t('filesAndFolders')}
          <button type="button" disabled={pending} onClick={() => void edit()}>
            {pending && !rules ? commonText('loading') : commonText('refresh')}
          </button>
        </h3>
        <div className="settings-section-card">
          <SettingsItem
            label={t('workingDirectory')}
            description={app.snapshot?.settings.workspace}
          >
            {t('defaultReadWrite')}
          </SettingsItem>
          <SettingsItem label={t('addLocation')} description={t('folderScope')}>
            {locationSelect()}
            <button
              type="button"
              disabled={pending}
              onClick={() => void edit({ pick: 'file', level })}
            >
              {t('grantFile')}
            </button>
            <button
              type="button"
              disabled={pending}
              onClick={() => void edit({ pick: 'folder', level })}
            >
              {t('grantFolder')}
            </button>
          </SettingsItem>
          {!!locations.length && (
            <div className={`settings-section-card ${styles.savedLocations}`}>
              {locations.map(row)}
            </div>
          )}
        </div>
      </section>
      {!!apps.length && (
        <section className="settings-group">
          <h3>{t('savedAppGrants')}</h3>
          <div className="settings-section-card">{apps.map(row)}</div>
        </section>
      )}
      {!!operations.length && (
        <section className="settings-group">
          <h3>{t('savedOperations')}</h3>
          <div className="settings-section-card">{operations.map(row)}</div>
        </section>
      )}
      {!!blocked.length && (
        <section className="settings-group">
          <h3>{t('blockedActions')}</h3>
          <div className="settings-section-card">{blocked.map(row)}</div>
        </section>
      )}
    </div>
  );
}
