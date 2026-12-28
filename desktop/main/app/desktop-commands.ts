import { ResourceAccess, type AccessContext } from '../portal/access';
import { permissionSubject } from '../portal/service-record';
import { ClientCapabilityRuntime } from '../capabilities/runtime';
import { PortalComputer } from '../computer/capability';
import { computerDriver } from '../computer/native';
import { ComputerPreview } from '../computer/preview';
import { nativeResource } from './resources';
import { workCapability } from '../work/capability';
import { contextCapability } from '../chat/context-capability';
import { pluginCapability } from '../plugins/capability';
import { t } from '../locales/chat';
import { sendDesktopEvent } from './events';
import { app, powerMonitor, shell, type BrowserWindow } from 'electron';
import { authorizeCapability } from '../capabilities/policy';
import { trashFile } from '../chat/file-trash';
import path from 'node:path';
import { permissionMode } from '../../shared/security';
import { type ClientErrorLog } from './error-log';
import type { Exclusive } from './mutations';
import { windowPresentation } from './window-presentation';
import { type SettingsStore } from './settings';
import { type PluginRegistry } from '../plugins/registry';
import { ApprovalDialogs } from '../chat/approval-dialogs';
import { ClientContextReader } from '../chat/client-context';
import { ClientCommandServer, type HostCommands } from '../portal/client-server';
import { type ChatSessions } from '../chat/scene';
import { createSceneCapability } from '../chat/scene-commands';
import { ToolApproval, type ApprovalPrompt } from '../chat/tool-approval';

export async function createDesktopCommands(options: {
  chatCacheScope(endpoint: string): string;
  computerTurn(endpoint: string, sceneId: string): AbortSignal | undefined;
  resourceTurn(endpoint: string, sceneId: string): AbortSignal | undefined;
  recoverResourceTurn(sceneId: string, signal: AbortSignal): Promise<AbortSignal | undefined>;
  superviseComputerTask(): boolean;
  approvalContext?(
    endpoint: string,
    taskId: string,
  ): Promise<
    Pick<ApprovalPrompt, 'taskTitle' | 'sceneId'> &
      Pick<AccessContext, 'deliveryInputs'> & { accessTask?: string }
  >;
  sceneContext(endpoint: string, sceneId: string, id: string): string;
  checkWorkdir(endpoint: string, args: string): Promise<string>;
  workContext?(
    id: string,
    signal: AbortSignal,
    sceneId?: string,
    workInput?: Record<string, unknown>,
  ): Promise<string>;
  homeWeb(args: string, signal: AbortSignal): Promise<string>;
  directory: string;
  store: SettingsStore;
  plugins: PluginRegistry;
  chatSessions?: ChatSessions;
  exclusive: Exclusive;
  closePluginSessions(): void;
  errorLog: ClientErrorLog;
  shellURL(): string;
  window(): BrowserWindow | null;
}) {
  const {
    directory,
    store,
    plugins,
    chatSessions,
    exclusive,
    errorLog,
    shellURL,
    window: getWindow,
  } = options;
  let startupNotice: string | undefined;
  const clientContext = new ClientContextReader(shellURL(), options.chatCacheScope);
  const logApproval = (entry: object) => errorLog.info('approval', JSON.stringify(entry));
  const approvalDialogs = new ApprovalDialogs(
    (request) => {
      const window = getWindow();
      if (!window || window.isDestroyed() || window.webContents.isDestroyed()) {
        if (request)
          logApproval({ event: 'publish-skipped', id: request.id, reason: 'window-unavailable' });
        return;
      }
      sendDesktopEvent(window.webContents, 'beings:tool-approval', request);
      if (request)
        logApproval({
          event: 'publish-sent',
          id: request.id,
          loading: window.webContents.isLoadingMainFrame(),
          visible: window.isVisible(),
        });
    },
    logApproval,
    () => (store.connection ? permissionSubject(store.connection) : ''),
  );
  app.once('before-quit', () => approvalDialogs.cancel('quit'));
  const toolApproval = new ToolApproval(
    () => permissionMode(store.settings.permissionMode),
    async (input) => {
      const endpoint = store.connection?.endpoint;
      const context =
        endpoint && input.taskId
          ? await options.approvalContext?.(endpoint, input.taskId).catch(() => undefined)
          : undefined;
      const sceneId = input.sceneId || context?.sceneId;
      const taskTitle =
        context?.taskTitle ??
        (endpoint && sceneId && !input.taskId
          ? chatSessions?.list(endpoint).find((scene) => scene.scene_id === sceneId)?.scene_meta
              .scene_label
          : undefined);
      if (input.signal.aborted || endpoint !== store.connection?.endpoint)
        throw new Error(t('approvalCancelled'));
      if (
        (input.portal || input.resource || input.computer?.followsPortal()) &&
        store.settings.permissionMode === 'full-access'
      )
        return true;
      const window = getWindow();
      if (!window || window.isDestroyed()) throw new Error(t('approvalWindowUnavailable'));
      windowPresentation(window).show();
      return approvalDialogs.request({ ...input, taskTitle, sceneId });
    },
  );
  const access = new ResourceAccess(
    directory,
    () =>
      store.connection
        ? {
            subject: permissionSubject(store.connection),
            workspace: store.workspaceRoot,
            allowExec: store.settings.allowExec,
            mode: permissionMode(store.settings.permissionMode),
          }
        : undefined,
    (input) =>
      toolApproval.confirm({
        ...input,
        conversation:
          input.sceneId && store.connection
            ? { endpoint: store.connection.endpoint, sceneId: input.sceneId }
            : undefined,
      }),
    options.recoverResourceTurn,
  );
  const accessContext = async (
    endpoint: string,
    sceneId: string | undefined,
    signal: AbortSignal,
    taskId?: string,
  ) => {
    if (
      taskId != null &&
      (typeof taskId !== 'string' || !/^sub_[a-zA-Z0-9_-]{1,160}$/.test(taskId))
    )
      throw new Error(t('invalidToolApprovalRequest'));
    const owner = taskId ? await options.approvalContext?.(endpoint, taskId) : undefined;
    return {
      signal,
      sceneId,
      taskId: taskId ?? undefined,
      task: owner?.accessTask,
      deliveryInputs: owner?.deliveryInputs,
      askPerRequest: !!taskId && options.superviseComputerTask(),
      turn: !taskId && sceneId ? options.resourceTurn(endpoint, sceneId) : undefined,
    };
  };
  const driver = computerDriver(nativeResource());
  const preview = new ComputerPreview(
    (frame) => {
      const window = getWindow();
      if (!window || window.isDestroyed()) return;
      const canPublish =
        !window.webContents.isDestroyed() &&
        (!frame ||
          (window.isVisible() &&
            !window.isMinimized() &&
            frame.endpoint === store.connection?.endpoint &&
            frame.sceneId === chatSessions?.current(frame.endpoint).scene_id));
      if (canPublish) sendDesktopEvent(window.webContents, 'beings:computer-preview', frame);
    },
    process.platform === 'darwin' ? driver?.watchWindow.bind(driver) : undefined,
    (entry) => errorLog.info('computer-preview', JSON.stringify(entry)),
  );
  const computer =
    driver &&
    chatSessions &&
    new PortalComputer(
      driver,
      toolApproval,
      ({ endpoint, sceneId }) =>
        endpoint === store.connection?.endpoint &&
        chatSessions.current(endpoint).scene_id === sceneId,
      () => store.settings.allowExec,
      preview,
      {
        turn: options.computerTurn,
        superviseTask: options.superviseComputerTask,
        authorize: async (key, label, level, context) =>
          access.authorize(
            { key, label, level, kind: 'app', processOnly: context.processOnly },
            await accessContext(context.endpoint, context.sceneId, context.signal, context.taskId),
          ),
      },
    );
  const scene = createSceneCapability(
    chatSessions,
    exclusive,
    () => store.connection?.endpoint,
    (endpoint, open, activeChanged) => {
      if (activeChanged) {
        computer?.close();
        options.closePluginSessions();
      }
      const window = getWindow();
      if (window && !window.isDestroyed() && !window.webContents.isDestroyed())
        sendDesktopEvent(window.webContents, 'beings:chat-sessions-changed', endpoint, open);
    },
    options.sceneContext,
  );
  const clientCommands = new ClientCommandServer(
    path.join(directory, '.portal-client.json'),
    () => store.connection?.endpoint,
    {
      'file-trash': (request, signal) =>
        trashFile(
          request,
          signal,
          toolApproval,
          () => permissionMode(store.settings.permissionMode),
          shell.trashItem,
          async (file, taskId) =>
            access.file(
              file,
              'manage',
              await accessContext(request.endpoint, request.sceneId, signal, taskId),
            ),
        ),
      'resource-access': (request, signal) => access.handle(request, signal, accessContext),
      'security-approve': (request, signal) => toolApproval.request(request, signal, access),
      'home-web': (request, signal) => options.homeWeb(request.args, signal),
      'workdir-check': ({ endpoint, args }) => options.checkWorkdir(endpoint, args),
    } satisfies HostCommands,
    new ClientCapabilityRuntime(
      [
        ...(options.workContext ? [workCapability(options.workContext)] : []),
        ...(chatSessions ? [scene] : []),
        contextCapability((request) =>
          clientContext.execute({ ...request, scenes: chatSessions?.list(request.endpoint) }),
        ),
        pluginCapability(plugins),
        ...(computer ? [computer.capability()] : []),
      ],
      async (context, plan) => {
        const decision = await authorizeCapability(
          context,
          plan,
          toolApproval,
          {
            allowExec: store.settings.allowExec,
            permissionMode: permissionMode(store.settings.permissionMode),
          },
          async (key, id) => {
            const plugin = plan.capability === 'plugins';
            const label = plugin
              ? (await plugins.list()).plugins.find((p) => p.enabled && p.manifest.id === id)
                  ?.manifest.name
              : chatSessions?.list(context.endpoint).find((scene) => scene.scene_id === id)
                  ?.scene_meta.scene_label || t('selectedConversation');
            if (!label) throw new Error(t('operationBlocked'));
            return access.authorize(
              {
                kind: 'tool',
                key,
                label,
                message: t(
                  plugin
                    ? plan.effect === 'read'
                      ? 'readPlugin'
                      : 'writePlugin'
                    : 'removeConversationGrant',
                  { target: label },
                ),
                level:
                  plan.effect === 'read'
                    ? 'read'
                    : plan.effect === 'destructive'
                      ? 'manage'
                      : 'write',
              },
              await accessContext(
                context.endpoint,
                context.sceneId,
                context.signal,
                context.taskId,
              ),
            );
          },
        );
        if (context.endpoint !== store.connection?.endpoint)
          throw new Error(t('connectionChanged'));
        if (plan.effect === 'execute' && !store.settings.allowExec)
          throw new Error(t('executionDisabled'));
        return decision;
      },
    ),
    () => (store.connection ? permissionSubject(store.connection) : undefined),
  );
  try {
    await clientCommands.start();
  } catch (error) {
    startupNotice = errorLog.report('client-commands', error, t('couldNotStartTheChatHistory'));
  }
  const releaseComputer = () => computer?.close();
  if (computer) {
    powerMonitor.on('lock-screen', releaseComputer);
    powerMonitor.on('suspend', releaseComputer);
  }
  app.once('will-quit', () => {
    if (computer) {
      powerMonitor.off('lock-screen', releaseComputer);
      powerMonitor.off('suspend', releaseComputer);
      releaseComputer();
    }
    access.close();
    clientContext.close();
    void clientCommands.close().catch((error) => errorLog.report('client-commands-close', error));
  });
  return {
    approvalDialogs,
    access,
    preview,
    releaseComputer,
    endComputerTask: (endpoint: string, taskId: string) => {
      computer?.endTask(endpoint, taskId);
      if (store.connection?.endpoint === endpoint) access.endTask(taskId);
    },
    revokeComputerApprovals: () => computer?.revokeApprovals(),
    invalidateCalls: () => {
      computer?.close();
      access.clear();
      clientCommands.invalidate();
    },
    confirmOperation: (input: ApprovalPrompt) =>
      toolApproval.confirm({ ...input, focusDialog: true }),
    startupNotice,
  };
}
