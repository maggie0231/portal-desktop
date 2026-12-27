import type { HomeConnectorAPI, HomeConnectorBeingAccess } from '../../../shared/home/api';
import { t } from '../../locales/home';
import { independentAccess, usableAccount, type ConnectorAccountTarget } from '../models/catalog';

// Both settings surfaces edit the same installation-scoped Being permission.
export async function toggleAccountAccess(
  api: Pick<HomeConnectorAPI, 'detail' | 'installation' | 'beingAccess' | 'setBeingAccess'>,
  { releaseId, installationId, accountId }: ConnectorAccountTarget,
  expected: HomeConnectorBeingAccess,
  current: () => boolean,
) {
  const [detail, installation, access] = await Promise.all([
    api.detail(releaseId),
    api.installation(installationId),
    api.beingAccess(installationId),
  ]);
  if (!current()) return;
  const account = detail.accounts.find((item) => item.id === accountId);
  if (
    !account ||
    installation.id !== installationId ||
    !independentAccess(account, detail.accounts, [installation]) ||
    access.being_profile_id !== expected.being_profile_id ||
    access.revision !== expected.revision ||
    access.enabled !== expected.enabled ||
    (!access.enabled && !usableAccount(account, installation))
  )
    throw new Error(t('toolStatusChangedReviewTheLatest'));
  const next = await api.setBeingAccess(installationId, !expected.enabled, expected.revision);
  if (!current()) return;
  if (next.being_profile_id !== expected.being_profile_id || next.enabled !== !expected.enabled)
    throw new Error(t('toolStatusChangedReviewTheLatest'));
  return next;
}
