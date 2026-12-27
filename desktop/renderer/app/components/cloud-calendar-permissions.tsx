import { useCallback, useEffect, useRef, useState } from 'react';
import type { HomeConnectorAPI } from '../../../shared/home/api';
import type { AppModel } from '../models/app';
import type { ConnectorAccountTarget } from '../../connectors/models/catalog';
import { toggleAccountAccess } from '../../connectors/services/account-access';
import {
  calendarPermissions,
  type CalendarPermission,
} from '../../connectors/services/calendar-permissions';
import { t } from '../../locales/app';
import { t as home } from '../../locales/home';
import { SettingsItem } from '../../shared/components/settings-surface';
import { t as common } from '../../shared/locales/common';

function status(row: CalendarPermission) {
  switch (row.status) {
    case 'ambiguous':
      return home('accountBindingUnclear');
    case 'expired':
      return home('reconnectRequired');
    case 'unavailable':
      return t('cloudCalendarUnavailable');
    case 'paused':
      return t('cloudCalendarPaused');
    case 'active':
      return t('cloudCalendarActive');
  }
}

export function CloudCalendarPermissions({
  api,
  app,
  pending,
  onManage,
}: {
  api: HomeConnectorAPI;
  app: AppModel;
  pending: boolean;
  onManage: (target: ConnectorAccountTarget) => void;
}) {
  const profile = app.homeState?.beingProfileId;
  const [saving, setSaving] = useState(false);
  const [saveFailed, setSaveFailed] = useState(false);
  const request = useRef<symbol | null>(null);
  const [result, setResult] = useState<Awaited<ReturnType<typeof calendarPermissions>> | null>(
    null,
  );
  const load = useCallback(
    async (current: () => boolean) => {
      const value = await calendarPermissions(api, profile, current).catch(() => ({
        rows: [],
        failed: true,
      }));
      if (current()) setResult(value);
    },
    [api, profile],
  );
  useEffect(() => {
    const id = Symbol();
    request.current = id;
    void load(() => id === request.current);
    return () => {
      request.current = null;
    };
  }, [load]);
  async function toggle(row: CalendarPermission) {
    const id = Symbol();
    request.current = id;
    const state = app.homeState;
    const current = () =>
      request.current === id &&
      state?.sessionVersion === app.homeState?.sessionVersion &&
      state?.contextVersion === app.homeState?.contextVersion &&
      state?.accountId === app.homeState?.accountId &&
      profile === app.homeState?.beingProfileId &&
      !!app.homeState?.authenticated;
    setSaving(true);
    setSaveFailed(false);
    try {
      await toggleAccountAccess(api, row.target, row.access, current);
    } catch {
      if (current()) setSaveFailed(true);
    } finally {
      if (current()) await load(current);
      if (current()) setSaving(false);
    }
  }
  if (result === undefined) return null;
  return (
    <section aria-label={t('cloudCalendars')}>
      <h3>{t('cloudCalendars')}</h3>
      {saveFailed && <p role="alert">{t('deviceSaveFailed')}</p>}
      {result === null && <p role="status">{common('loading')}</p>}
      {result?.failed && (
        <p role="status">
          {home('couldntUpdateTheConnectionStatusTry')}{' '}
          <button
            type="button"
            disabled={saving}
            onClick={() => {
              setSaveFailed(false);
              setResult(null);
              const id = Symbol();
              request.current = id;
              void load(() => request.current === id);
            }}
          >
            {common('retry')}
          </button>
        </p>
      )}
      {result && !result.failed && !result.rows.length && <p>{t('cloudCalendarEmpty')}</p>}
      {!!result?.rows.length && <p>{t('cloudCalendarScope')}</p>}
      {result?.rows.map((row) => (
        <SettingsItem
          key={JSON.stringify(row.target)}
          label={
            <>
              <bdi>{row.name}</bdi> · <bdi>{row.account}</bdi>
            </>
          }
          description={
            <>
              {status(row)}
              {row.status === 'active' && (
                <>
                  <br />
                  {row.enabled
                    ? t('cloudCalendarTools', {
                        enabled: row.enabled,
                        total: row.total,
                        mode: row.writes ? t('cloudCalendarWrites') : home('readOnly'),
                      })
                    : home('noAccountOperations')}
                  {!!row.unavailable && (
                    <>
                      <br />
                      {row.unavailable === row.enabled
                        ? home('enabledButCurrentlyUnavailable')
                        : home('someEnabledToolsAreUnavailableCheck')}
                    </>
                  )}
                </>
              )}
            </>
          }
        >
          <button
            type="button"
            disabled={pending || saving}
            aria-label={t('manageCloudCalendar', { app: row.name, account: row.account })}
            onClick={() => onManage(row.target)}
          >
            {t('appManage')}
          </button>
          {row.status !== 'ambiguous' && (
            <input
              type="checkbox"
              role="switch"
              aria-label={t('cloudCalendarSwitch', { app: row.name, account: row.account })}
              checked={row.access.enabled}
              disabled={pending || saving || (!row.access.enabled && row.status !== 'paused')}
              onChange={() => void toggle(row)}
            />
          )}
        </SettingsItem>
      ))}
    </section>
  );
}
