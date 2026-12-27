import type { PermissionMode } from '../../shared/security';
import type { CapabilityPlan, InvocationContext } from './runtime';
import type { ToolApproval } from '../chat/tool-approval';
import { t } from '../locales/chat';

export async function authorizeCapability(
  request: InvocationContext,
  plan: CapabilityPlan,
  toolApproval: ToolApproval,
  settings: { allowExec: boolean; permissionMode: PermissionMode },
  authorizeResource?: (key: string, label: string) => Promise<unknown>,
) {
  if (plan.effect === 'discover') return;
  if (plan.effect === 'execute' && (!plan.allowExec || !settings.allowExec))
    throw new Error(t('executionDisabled'));
  const supervised = settings.permissionMode === 'supervised';
  if (authorizeResource) {
    if (plan.businessConfirmation === 'domain')
      return supervised ? undefined : ('full-access' as const);
    // Work validates actual resource changes at the operation boundary.
    if (!supervised || plan.capability === 'work' || plan.capability === 'context') return;
    const input = plan.input as Record<string, unknown> | undefined;
    if (plan.capability === 'plugins' && typeof input?.plugin === 'string') {
      await authorizeResource(JSON.stringify([plan.capability, input.plugin]), input.plugin);
    } else if (plan.effect === 'destructive') {
      const id = String(input?.scene_id ?? request.sceneId);
      await authorizeResource(JSON.stringify([plan.operation, id]), id);
    }
    return;
  }
  if (plan.businessConfirmation === 'domain')
    return !supervised && !plan.supervised ? ('full-access' as const) : undefined;
  if (!supervised && !plan.supervised) return;
  if (supervised && plan.businessConfirmation) return;
  const { tool } = plan;
  const detail = JSON.stringify(
    {
      capability: plan.capability,
      operation: plan.operation,
      effect: plan.effect,
      scene: request.sceneId,
      input: plan.input,
    },
    null,
    2,
  );
  const allowed = await toolApproval.confirm({
    tool,
    title: t('toolApproval'),
    message: t('allowToolToRunThisOperation', { tool: plan.operation || tool }),
    detail,
    sceneId: request.sceneId,
    signal: request.signal,
    conversation: request.sceneId
      ? { endpoint: request.endpoint, sceneId: request.sceneId }
      : undefined,
  });
  if (!allowed)
    throw new Error(
      JSON.stringify({ error: 'approval_denied', operation: plan.operation, retryable: false }),
    );
}
