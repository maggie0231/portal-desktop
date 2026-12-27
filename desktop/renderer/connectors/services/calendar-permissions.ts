import type {
  HomeConnectorAPI,
  HomeConnectorBeingAccess,
  HomeConnectorTool,
} from '../../../shared/home/api';
import {
  accountInstallation,
  hasRemoteRuntime,
  independentAccess,
  isLocalKit,
  loadConnectorCatalog,
  usableAccount,
  type ConnectorAccountTarget,
} from '../models/catalog';

// Home tool operations are scoped to a component and a connection. The action
// may include a namespace, while the export is usually unqualified.
const calendarList = 'list_calendars';
const eventQueries = new Set(['list_calendar_view', 'list_events']);

function calendarAccounts(tools: HomeConnectorTool[]) {
  const accounts = new Set<string>();
  const components = new Map<string, Set<string>>();
  for (const tool of tools) {
    if (!tool.read_only || !tool.connection_id || !tool.component_id) continue;
    const key = JSON.stringify([tool.connection_id, tool.component_id]);
    const operations = components.get(key) ?? new Set<string>();
    components.set(key, operations);
    const operation = [tool.action, tool.export]
      .map((name) => name?.split('.').at(-1))
      .find((name) => name && (name === calendarList || eventQueries.has(name)));
    if (!operation) continue;
    operations.add(operation);
    if (operations.has(calendarList) && [...eventQueries].some((name) => operations.has(name)))
      accounts.add(tool.connection_id);
  }
  return accounts;
}

export interface CalendarPermission {
  target: ConnectorAccountTarget;
  access: HomeConnectorBeingAccess;
  name: string;
  account: string;
  status: 'active' | 'paused' | 'expired' | 'unavailable' | 'ambiguous';
  enabled: number;
  total: number;
  writes: boolean;
  unavailable: number;
}

export async function calendarPermissions(
  api: Pick<HomeConnectorAPI, 'catalog' | 'installations' | 'tools' | 'beingAccess' | 'detail'>,
  profile: string | undefined,
  current: () => boolean,
) {
  const [catalog, installations] = await loadConnectorCatalog(api, '', current);
  if (!catalog.enabled || !current()) return;
  const cloud = catalog.items.filter((kit) => hasRemoteRuntime(kit) && !isLocalKit(kit));
  const results = await Promise.allSettled(
    installations
      .filter((item) => item.desired_state !== 'removed')
      .map(async (item) => {
        const kit = cloud.find((entry) => entry.release_id === item.root_release_id);
        if (!kit) return [];
        const tools = await api.tools(item.id);
        const matches = calendarAccounts(tools);
        if (!matches.size || !current()) return [];
        const [detail, access] = await Promise.all([
          api.detail(kit.release_id),
          api.beingAccess(item.id),
        ]);
        if (
          !access.being_profile_id ||
          (profile && profile !== access.being_profile_id) ||
          typeof access.enabled !== 'boolean' ||
          !Number.isSafeInteger(access.revision)
        )
          throw new Error('Invalid connector access');
        const rows: CalendarPermission[] = [];
        for (const account of detail.accounts) {
          if (
            !matches.has(account.id) ||
            accountInstallation(account, installations)?.id !== item.id
          )
            continue;
          const operations = tools.filter((tool) => tool.connection_id === account.id);
          const enabled = operations.filter((tool) => tool.enabled);
          let status: CalendarPermission['status'] = 'active';
          if (!independentAccess(account, detail.accounts, installations)) status = 'ambiguous';
          else if (
            account.grant_revoked ||
            account.status === 'reauth_required' ||
            item.status === 'needs_auth'
          )
            status = 'expired';
          else if (!usableAccount(account, item)) status = 'unavailable';
          else if (!access.enabled) status = 'paused';
          rows.push({
            access,
            target: { releaseId: kit.release_id, installationId: item.id, accountId: account.id },
            name: kit.name,
            account: account.display_name || account.id,
            status,
            enabled: enabled.length,
            total: operations.length,
            writes: enabled.some((tool) => !tool.read_only),
            unavailable: enabled.filter((tool) => !tool.account_authorized || !tool.available)
              .length,
          });
        }
        return rows;
      }),
  );
  return {
    rows: results.flatMap((result) => (result.status === 'fulfilled' ? result.value : [])),
    failed: results.some((result) => result.status === 'rejected'),
  };
}
