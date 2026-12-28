import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import path from 'node:path';
import { readFile, realpath, stat } from 'node:fs/promises';
import type {
  LocationLevel,
  ResourceGrant,
  ResourceLevel,
  PermissionMode,
  AccessDuration,
} from '../../shared/security';
import type { ClientCommandRequest } from '../../shared/capabilities/types';
import type { ApprovalPrompt } from '../chat/tool-approval';
import { t } from '../locales/chat';

export interface AccessContext {
  sceneId?: string;
  taskId?: string;
  task?: string;
  deliveryInputs?: readonly { path: string; sha256: string }[];
  askPerRequest?: boolean;
  turn?: AbortSignal;
  signal: AbortSignal;
}
interface Owner {
  subject: string;
  workspace: string;
  mode: PermissionMode;
  allowExec?: boolean;
}
type Target = Omit<ResourceGrant, 'id' | 'level'> & {
  key: string;
  level: ResourceLevel;
  sensitive?: boolean;
  mount?: boolean;
  contentWrite?: boolean;
  createIn?: { label: string; key: string; kind: 'folder'; exists: boolean };
  processOnly?: boolean;
  message?: string;
};
type Rule = ResourceGrant & {
  key: string;
  scope: string;
  refused?: ResourceLevel;
  contentWrite?: boolean;
  duration?: AccessDuration;
  runId?: string;
};
const rank = { deny: -1, read: 1, write: 2, manage: 3 };
const contentWriteTools = ['portal_file_write', 'portal_file_edit'];

function refusedFileManagement(rule: Rule) {
  return rule.kind === 'file' && rule.refused === 'manage' && !rule.contentWrite;
}

// ToolChoice::permit binds one execution to the current revision. An "always"
// decision follows the verified installation, including grants saved by older clients.
function permanentKey(key: string) {
  if (!key.startsWith('["installation",')) return key;
  const [, permit] = JSON.parse(key);
  return JSON.stringify(['installation', permit.replace(/:\d+$/, '')]);
}

function inside(root: string, target: string) {
  const part = path.relative(root, target);
  return !path.isAbsolute(part) && part !== '..' && !part.startsWith('..' + path.sep);
}
async function locate(file: string, creating?: 'file' | 'folder') {
  let parent = file;
  while (true) {
    try {
      const actual = await realpath(parent);
      const info = await stat(actual, { bigint: true });
      const relative = path.relative(parent, file);
      const identity = [actual, String(info.dev), String(info.ino)];
      const label = path.join(actual, relative);
      const directory = path.dirname(label);
      return {
        label,
        key: JSON.stringify([...identity, relative]),
        exists: parent === file,
        // A missing directory has the same provisional identity as an explicit mkdir.
        createIn:
          creating === 'file' && relative && info.isDirectory()
            ? {
                label: directory,
                key: JSON.stringify([...identity, path.relative(actual, directory)]),
                kind: 'folder' as const,
                exists: parent === path.dirname(file),
              }
            : undefined,
        kind: (parent === file ? info.isDirectory() : creating === 'folder')
          ? ('folder' as const)
          : ('file' as const),
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || path.dirname(parent) === parent)
        throw error;
      parent = path.dirname(parent);
    }
  }
}

// The process that owns the approval dialog serializes decisions, not operations.
// Request grants have no disk representation. A persisted task scope is never a scene ID.
export class ResourceAccess {
  private db?: DatabaseSync;
  private transient = new Map<string, Rule[]>();
  private turns = new WeakMap<AbortSignal, string>();
  private delegated = new Map<string, string>();
  private activeTurns = new Set<string>();
  private queue = Promise.resolve();
  private revision = 0;
  private edits = 0;
  private evaluating = new Map<AbortController, Target[]>();
  constructor(
    private directory: string,
    private owner: () => Owner | undefined,
    private prompt: (input: ApprovalPrompt) => Promise<boolean>,
    private recoverTurn?: (
      sceneId: string,
      signal: AbortSignal,
    ) => Promise<AbortSignal | undefined>,
  ) {}
  private database() {
    if (!this.db) {
      const db = new DatabaseSync(path.join(this.directory, 'resource-access.sqlite'));
      db.exec(
        'CREATE TABLE IF NOT EXISTS grants (subject TEXT, scope TEXT, id TEXT, kind TEXT, label TEXT, key TEXT, level TEXT, readOnly INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(subject,scope,kind,key))',
      );
      // Older saved reads have no origin. Keep their existing restriction in standard mode.
      if (!db.prepare("SELECT 1 FROM pragma_table_info('grants') WHERE name='readOnly'").get())
        db.exec('ALTER TABLE grants ADD COLUMN readOnly INTEGER NOT NULL DEFAULT 1');
      this.db = db;
    }
    return this.db;
  }
  clear() {
    this.revision++;
    this.transient.clear();
    this.delegated.clear();
    this.activeTurns.clear();
    this.turns = new WeakMap();
  }
  close() {
    this.clear();
    this.db?.close();
    this.db = undefined;
  }
  private current() {
    const owner = this.owner();
    if (!owner) throw new Error(t('approvalCancelled'));
    return owner;
  }
  private rules(subject: string, scope: string) {
    const rows = this.database()
      .prepare(
        'SELECT id,kind,label,key,level,scope,readOnly FROM grants WHERE subject=? AND scope=?',
      )
      .all(subject, scope);
    return rows.map(({ readOnly, ...row }) => ({
      ...row,
      ...(readOnly &&
      !scope &&
      row.level === 'read' &&
      (row.kind === 'file' || row.kind === 'folder')
        ? { readOnly: true }
        : {}),
    })) as Rule[];
  }
  private hostMode(mode: PermissionMode, saved: Rule[]) {
    // A host process is not confined to its working directory.
    if (mode === 'full-access' && saved.some((rule) => rule.level === 'deny'))
      throw new Error(t('operationBlocked'));
    return mode;
  }
  private async fileBlocked(
    target: Pick<Target, 'label' | 'kind'>,
    workspace: string,
    rules: Rule[],
    deliveryRead = false,
  ) {
    const profile = await realpath(this.directory);
    const nestedWorkspace = inside(profile, workspace) && !inside(workspace, profile);
    return (
      (!deliveryRead &&
        inside(profile, target.label) &&
        !(nestedWorkspace && inside(workspace, target.label))) ||
      (target.kind === 'folder' && inside(target.label, profile)) ||
      rules.some(
        (rule) =>
          rule.level === 'deny' &&
          !rule.refused &&
          (rule.kind === 'file' || rule.kind === 'folder') &&
          (inside(rule.label, target.label) ||
            (target.kind === 'folder' && inside(target.label, rule.label))),
      )
    );
  }
  // Legacy approvals are single-call decisions. Never create grants from their arguments.
  async checkLegacy(
    value: {
      tool: string;
      target?: unknown;
      destination?: unknown;
      workspace: string;
      arguments: Record<string, unknown>;
    },
    signal: AbortSignal,
  ) {
    const { subject, workspace } = this.current();
    const revision = this.revision;
    const edits = this.edits;
    const rules = this.rules(subject, '');
    if (
      [
        'portal_file_read',
        'portal_file_list',
        'portal_search',
        ...contentWriteTools,
        'portal_file_manage',
        'portal_file_copy',
      ].includes(value.tool)
    ) {
      const paths = [value.target ?? value.arguments.path];
      if (value.tool === 'portal_file_copy' || value.arguments.action === 'move')
        paths.push(value.destination ?? value.arguments.destination);
      const root = await realpath(workspace);
      for (const file of paths) {
        if (typeof file !== 'string' || !file || !path.isAbsolute(value.workspace))
          throw new Error(t('invalidToolApprovalRequest'));
        if (await this.fileBlocked(await locate(path.resolve(value.workspace, file)), root, rules))
          throw new Error(t('operationBlocked'));
      }
    } else if (rules.some((rule) => rule.level === 'deny')) {
      // The old protocol cannot attest the bounds of an unrestricted operation.
      throw new Error(t('operationBlocked'));
    }
    return () => {
      signal.throwIfAborted();
      const current = this.current();
      if (
        current.subject !== subject ||
        current.workspace !== workspace ||
        revision !== this.revision ||
        edits !== this.edits
      )
        throw new Error(t('permissionsChanged'));
    };
  }
  list(): ResourceGrant[] {
    return this.rules(this.current().subject, '').map(({ id, kind, label, level, readOnly }) => ({
      id,
      kind,
      label,
      level,
      readOnly,
    }));
  }
  revoke(id: string) {
    const subject = this.current().subject;
    const rule = this.rules(subject, '').find((r) => r.id === id);
    if (!rule) return;
    this.database()
      .prepare("DELETE FROM grants WHERE subject=? AND scope='' AND id=?")
      .run(subject, id);
    this.invalidate(rule);
  }
  async updateLocation(id: string, level: LocationLevel) {
    const { subject } = this.current();
    const rule = this.rules(subject, '').find((r) => r.id === id);
    if (!rule || (rule.kind !== 'file' && rule.kind !== 'folder'))
      throw new Error(t('permissionsChanged'));
    // A path restriction survives replacement. Bind a write grant to the current object.
    let key = rule.key;
    if (level === 'write') {
      const current = await locate(rule.label);
      if (
        subject !== this.current().subject ||
        !current.exists ||
        current.kind !== rule.kind ||
        path.relative(rule.label, current.label) !== ''
      )
        throw new Error(t('permissionsChanged'));
      key = current.key;
    }
    const db = this.database();
    db.exec('BEGIN');
    try {
      this.removeOtherLocationGrants(subject, rule, id);
      const result = db
        .prepare(
          "UPDATE OR IGNORE grants SET key=?, level=?, readOnly=? WHERE subject=? AND scope='' AND id=?",
        )
        .run(key, level, Number(level === 'read'), subject, id);
      if (!result.changes) throw new Error(t('permissionsChanged'));
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    this.invalidate({ ...rule, key, level });
  }
  private removeOtherLocationGrants(
    subject: string,
    target: Pick<Rule, 'kind' | 'label'>,
    id: string,
  ) {
    // Replacements change the object key. Keep independent blocks on the same canonical path.
    this.database()
      .prepare(
        "DELETE FROM grants WHERE subject=? AND scope='' AND kind=? AND label=? AND id<>? AND level<>'deny'",
      )
      .run(subject, target.kind, target.label, id);
  }
  private invalidate(change: Pick<Rule, 'key' | 'kind' | 'label' | 'level'>) {
    this.edits++;
    const file = change.kind === 'file' || change.kind === 'folder';
    const affected = (target: Pick<Rule, 'kind' | 'key' | 'label'>) =>
      file
        ? (target.kind === 'file' || target.kind === 'folder') && inside(change.label, target.label)
        : target.kind === change.kind && permanentKey(target.key) === permanentKey(change.key);
    // A previous task grant must not override an explicit change to the same resource.
    const { subject } = this.current();
    const db = this.database();
    const tasks = db
      .prepare("SELECT id,kind,key,label FROM grants WHERE subject=? AND scope<>''")
      .all(subject);
    const remove = db.prepare("DELETE FROM grants WHERE subject=? AND scope<>'' AND id=?");
    for (const row of tasks)
      if (affected(row as Pick<Rule, 'kind' | 'key' | 'label'>)) remove.run(subject, row.id);
    for (const [request, rules] of this.transient)
      this.transient.set(
        request,
        rules.filter((rule) => !affected(rule)),
      );
    for (const [controller, targets] of this.evaluating) {
      if (
        targets.some(
          (target) =>
            affected(target) ||
            (file &&
              target.kind === 'folder' &&
              (inside(target.label, change.label) || (target.mount && change.level === 'deny'))),
        )
      )
        controller.abort(new Error(t('permissionsChanged')));
    }
  }
  private save(subject: string, scope: string, target: Target, level: Rule['level']) {
    const id = randomUUID();
    this.database()
      .prepare(
        'INSERT OR REPLACE INTO grants (subject,scope,id,kind,label,key,level,readOnly) VALUES (?,?,?,?,?,?,?,?)',
      )
      .run(
        subject,
        scope,
        id,
        target.kind,
        target.label,
        target.key,
        level,
        Number(!!target.readOnly),
      );
    if (!scope && (target.kind === 'file' || target.kind === 'folder'))
      this.removeOtherLocationGrants(subject, target, id);
  }
  async add(file: string, level: Rule['level']) {
    const { subject } = this.current();
    const target = await locate(file);
    if (subject !== this.current().subject) throw new Error(t('approvalCancelled'));
    this.save(subject, '', { ...target, level: 'read', readOnly: level === 'read' }, level);
    this.invalidate({ ...target, level });
  }
  delegate(taskId: string, turn: AbortSignal | undefined) {
    if (!turn || turn.aborted) return;
    const request = this.requestScope(turn);
    this.delegated.set(taskId, request);
    for (const grant of this.transient.get(request) ?? []) {
      if (grant.duration === 'task' && grant.level !== 'deny')
        this.save(
          this.current().subject,
          'task:' + taskId,
          { ...grant, level: grant.level },
          grant.level,
        );
    }
  }
  private requestScope(turn: AbortSignal) {
    let scope = this.turns.get(turn);
    if (!scope) {
      scope = 'request:' + randomUUID();
      this.turns.set(turn, scope);
      this.activeTurns.add(scope);
      turn.addEventListener(
        'abort',
        () => {
          this.activeTurns.delete(scope!);
          this.cleanup(scope!);
        },
        { once: true },
      );
    }
    return scope;
  }
  private cleanup(request: string) {
    if (!this.activeTurns.has(request) && ![...this.delegated.values()].includes(request))
      this.transient.delete(request);
  }
  endTask(task: string) {
    const owner = this.owner();
    if (!owner) return;
    this.database()
      .prepare('DELETE FROM grants WHERE subject=? AND scope=?')
      .run(owner.subject, 'task:' + task);
    const request = this.delegated.get(task);
    this.delegated.delete(task);
    if (request) this.cleanup(request);
    this.transient.delete('request:' + task);
  }
  private async refreshIdentity(
    file: string,
    previous: string,
    subject: string,
    signal: AbortSignal,
  ) {
    const { key, label, kind, exists } = await locate(file);
    signal.throwIfAborted();
    if (subject !== this.current().subject) throw new Error(t('permissionsChanged'));
    this.database()
      .prepare(
        "UPDATE OR IGNORE grants SET key=? WHERE subject=? AND label=? AND key=? AND kind=? AND level IN ('write','manage')",
      )
      .run(key, subject, label, previous, kind);
    for (const rules of this.transient.values())
      for (const rule of rules)
        if (
          rule.kind === kind &&
          rule.label === label &&
          rule.key === previous &&
          (rank[rule.level] >= rank.write || refusedFileManagement(rule))
        )
          rule.key = key;
    // A first write can create its parent as well. Reconstruct only that
    // directory's provisional key from the file identity echoed by Portal.
    if (exists && kind === 'file') {
      const [root, device, inode, relative] = JSON.parse(previous);
      if (relative && path.basename(relative) !== relative && path.join(root, relative) === label) {
        const folderKey = JSON.stringify([root, device, inode, path.dirname(relative)]);
        await this.refreshIdentity(path.dirname(label), folderKey, subject, signal);
      }
    }
  }
  async projectDirectory(file: string, create: boolean, context: AccessContext) {
    const { subject } = this.current();
    const target = await locate(file, create ? 'folder' : undefined);
    if (subject !== this.current().subject) throw new Error(t('permissionsChanged'));
    await this.authorize(
      {
        ...target,
        level: 'write',
        message: create ? t('createDirectoryGrant', { target: target.label }) : undefined,
      },
      context,
    );
    if (create) return () => this.refreshIdentity(file, target.key, subject, context.signal);
  }
  async handle(
    { endpoint, sceneId, args }: ClientCommandRequest,
    signal: AbortSignal,
    accessContext: (
      endpoint: string,
      sceneId: string | undefined,
      signal: AbortSignal,
      taskId?: string,
    ) => Promise<AccessContext>,
  ) {
    const { taskId, targets, tool, committed, setup, applications = [] } = JSON.parse(args);
    // Atomic writes replace the file identity. Refresh only a grant for
    // the exact previous object, after the engine has reported success.
    if (committed) {
      if (
        typeof committed.previous !== 'string' ||
        typeof committed.path !== 'string' ||
        !path.isAbsolute(committed.path)
      )
        throw new Error(t('invalidToolApprovalRequest'));
      const subject = this.current().subject;
      await this.refreshIdentity(committed.path, committed.previous, subject, signal);
      return 'updated';
    }
    if (
      typeof tool !== 'string' ||
      !Array.isArray(targets) ||
      targets.length > 2 ||
      (taskId != null && (typeof taskId !== 'string' || !/^sub_[a-zA-Z0-9_-]{1,160}$/.test(taskId)))
    )
      throw new Error(t('invalidToolApprovalRequest'));
    if (tool === 'portal_subagent_spawn' && taskId && sceneId) {
      const revision = this.revision;
      let { turn } = await accessContext(endpoint, sceneId, signal);
      if (!turn && this.current().mode !== 'full-access')
        turn = await this.recoverTurn?.(sceneId, signal);
      if (revision === this.revision && !signal.aborted) this.delegate(taskId, turn);
      return 'bound';
    }
    if (tool === 'portal_status' && !targets.length) {
      const { mode, subject, allowExec } = this.current();
      const blocked =
        mode === 'full-access' && this.rules(subject, '').some((rule) => rule.level === 'deny');
      return JSON.stringify({ mode, allowExec: allowExec !== false && !blocked });
    }
    const context = await accessContext(endpoint, sceneId, signal, taskId);
    if (tool === 'portal_process' && !targets.length) {
      const { mode, subject } = this.current();
      return this.hostMode(mode, this.rules(subject, ''));
    }
    if (!Array.isArray(applications)) throw new Error(t('invalidToolApprovalRequest'));
    if (!targets.length && applications.length) {
      let mode: PermissionMode = 'supervised';
      for (const app of applications) {
        if (
          !Array.isArray(app) ||
          typeof app[0] !== 'string' ||
          !app[0].trim() ||
          typeof app[1] !== 'string' ||
          !app[1]
        )
          throw new Error(t('invalidToolApprovalRequest'));
        const [label, permit] = app;
        mode = await this.authorize(
          {
            kind: 'app',
            key: JSON.stringify(['installation', permit]),
            label,
            level: 'write',
            message: t('useLocalApplication', { target: label }),
          },
          context,
        );
      }
      return mode;
    }
    if (!targets.length) {
      if (tool === 'portal_subagent_setup') {
        const label =
          setup === 'install'
            ? t('installTaskRuntime')
            : setup === 'configure'
              ? t('configureTaskModel')
              : setup === 'install-and-configure'
                ? t('installAndConfigureTaskRuntime')
                : undefined;
        if (!label) throw new Error(t('invalidToolApprovalRequest'));
        return this.authorize(
          {
            kind: 'tool',
            label,
            key: JSON.stringify([tool, setup]),
            level: 'write',
            message: label,
          },
          context,
        );
      }
      const label =
        tool === 'portal_restart'
          ? t('restartService')
          : tool === 'portal_oauth_authorize'
            ? t('signInService')
            : undefined;
      if (!label) {
        if (this.current().mode === 'full-access') return 'full-access';
        throw new Error(t('invalidToolApprovalRequest'));
      }
      return this.authorize(
        { kind: 'tool', label, key: tool, level: 'write', message: label },
        context,
      );
    }
    let mode: string = 'supervised';
    let previous: string | undefined;
    const resolveTargets = targets.map((target) => {
      if (
        typeof target?.path !== 'string' ||
        !path.isAbsolute(target.path) ||
        !['read', 'write', 'manage'].includes(target.level)
      )
        throw new Error(t('invalidToolApprovalRequest'));
      return async (): Promise<Target> => {
        const mkdir = target.directory === true && target.level === 'write';
        const create =
          target.level === 'write' && target.create === true && target.sensitive !== true;
        const resource = await locate(target.path, mkdir ? 'folder' : create ? 'file' : undefined);
        // A mount authorizes a sandbox boundary. Only a committed write refreshes file identity.
        if (
          target.mount !== true &&
          (target.level === 'write' || (target.level === 'manage' && !target.sensitive))
        )
          previous = resource.key;
        return {
          ...resource,
          message: mkdir ? t('createDirectoryGrant', { target: resource.label }) : undefined,
          level: target.level,
          contentWrite: contentWriteTools.includes(tool),
          sensitive: target.sensitive === true,
          mount: target.mount === true,
        };
      };
    });
    // A move into protected configuration requires management of both paths.
    if (targets.length === 2 && targets.every((target) => target.level === 'manage')) {
      mode = await this.authorize(resolveTargets[0], context, resolveTargets[1]);
    } else {
      for (const resolve of resolveTargets) mode = await this.authorize(resolve, context);
    }
    return previous && mode === 'supervised' ? JSON.stringify({ mode, previous }) : mode;
  }
  async file(
    file: string,
    level: ResourceLevel,
    context: AccessContext,
    options: { sensitive?: boolean; mount?: boolean } = {},
  ) {
    return this.authorize(async () => ({ ...(await locate(file)), ...options, level }), context);
  }
  async authorize(
    input: Target | (() => Promise<Target>),
    context: AccessContext,
    moveTo?: () => Promise<Target>,
  ) {
    const owner = this.current();
    const revision = this.revision;
    const evaluation = new AbortController();
    let turn = context.turn;
    const verify = () => {
      context.signal.throwIfAborted();
      evaluation.signal.throwIfAborted();
      turn?.throwIfAborted();
      const active = this.current();
      if (
        active.subject !== owner.subject ||
        active.workspace !== owner.workspace ||
        revision !== this.revision
      )
        throw new Error(t('permissionsChanged'));
      return active.mode;
    };
    // Preserve arrival order before asynchronous path resolution. A child
    // path may resolve before its parent, whose grant can cover both.
    const previous = this.queue;
    const run = async (queued: boolean): Promise<PermissionMode> => {
      verify();
      const source = typeof input === 'function' ? await input() : input;
      const targets = moveTo ? [source, await moveTo()] : [source];
      this.evaluating.set(evaluation, targets);
      const request =
        (context.taskId && this.delegated.get(context.taskId)) ||
        (turn ? this.requestScope(turn) : 'request:' + (context.taskId || randomUUID()));
      const task = context.task || context.taskId;
      const scope = task ? 'task:' + task : request;
      const saved = this.rules(owner.subject, '');
      const effectiveMode = () => (source.mount ? this.hostMode(verify(), saved) : verify());
      const rules = [
        ...saved,
        ...(task ? this.rules(owner.subject, scope) : []),
        ...(this.transient.get(request) ?? []),
      ];
      const file = source.kind === 'file' || source.kind === 'folder';
      const workspace = file ? await realpath(owner.workspace) : '';
      const pending: Target[] = [];
      let closest: Rule | undefined;
      for (const target of targets) {
        const matches: Rule[] = [];
        let needsExistingGrant = false;
        const delivery =
          context.taskId &&
          target.kind === 'file' &&
          target.level === 'read' &&
          !target.sensitive &&
          !target.mount &&
          context.deliveryInputs?.find(
            (input) =>
              path.relative(
                path.toNamespacedPath(input.path),
                path.toNamespacedPath(target.label),
              ) === '',
          );
        if (file && (await this.fileBlocked(target, workspace, rules, !!delivery)))
          throw new Error(t('operationBlocked'));
        if (delivery) {
          if (
            createHash('sha256')
              .update(await readFile(target.label))
              .digest('hex') !== delivery.sha256
          )
            throw new Error(t('operationBlocked'));
          continue;
        }
        for (const rule of rules) {
          if (file && rule.level === 'deny' && !rule.refused) continue;
          // Manual restrictions survive atomic saves and folder rebuilds at the canonical path.
          const exact =
            rule.kind === target.kind &&
            (rule.key === target.key ||
              (rule.readOnly && path.relative(rule.label, target.label) === '') ||
              (rule.kind === 'app' &&
                !rule.scope &&
                permanentKey(rule.key) === permanentKey(target.key)));
          const parent = file && rule.kind === 'folder' && inside(rule.label, target.label);
          const child =
            file &&
            target.kind === 'folder' &&
            (rule.kind === 'file' || rule.kind === 'folder') &&
            inside(target.label, rule.label);
          if (!exact && !parent && !child) continue;
          if (!exact && !rule.readOnly && (await locate(rule.label)).key !== rule.key) continue;
          if (rule.refused) {
            if (
              (exact || parent) &&
              rank[rule.refused] <= rank[target.level] &&
              verify() !== 'full-access'
            ) {
              // A declined move or trash must not cancel an already authorized edit.
              if (exact && refusedFileManagement(rule) && target.contentWrite && !target.sensitive)
                needsExistingGrant = true;
              else throw new Error(t('operationBlocked'));
            }
            continue;
          }
          if (
            rule.level === 'deny' ||
            (child && !exact && target.mount && rule.readOnly && verify() !== 'full-access')
          )
            throw new Error(t('operationBlocked'));
          // Granting a read never narrows existing write access or the workspace default.
          if (file && rule.level === 'read' && !rule.readOnly && target.level !== 'read') continue;
          if (context.askPerRequest) {
            const sameRequest = rule.scope === request;
            const sameWork = task !== context.taskId && rule.scope === scope;
            if (file && rule.level === 'manage') {
              // A shared chat turn can span several Pi runs. Only the approving run may
              // reuse management for a move or trash, even after a successful content edit.
              const content = target.level === 'read' || target.contentWrite;
              if (sameRequest) {
                if (!content && rule.runId !== context.taskId) continue;
              } else if (
                !content ||
                !exact ||
                target.kind !== 'file' ||
                target.sensitive ||
                target.mount ||
                (rule.scope && !sameWork)
              )
                continue;
            } else if (!sameRequest) {
              const write =
                rule.level === 'write' &&
                (sameWork || (!rule.scope && !target.sensitive && !target.mount));
              if (!file || (rule.level !== 'read' && !write)) continue;
            }
          }
          if (exact || (parent && !target.sensitive)) matches.push(rule);
        }
        const mode = effectiveMode();
        if (mode === 'full-access') continue;
        // Only paths have a most-specific ancestor. Other resources already matched by identity.
        const match = file
          ? matches.sort((a, b) => b.label.length - a.label.length)[0]
          : matches[0];
        if (
          match &&
          matches.some(
            (r) => (!file || r.label === match.label) && rank[r.level] >= rank[target.level],
          )
        )
          continue;
        if (needsExistingGrant) throw new Error(t('operationBlocked'));
        if (
          !match &&
          file &&
          (!context.askPerRequest || target.level === 'read') &&
          !target.sensitive &&
          target.level !== 'manage' &&
          inside(workspace, target.label)
        )
          continue;
        closest ??= match;
        pending.push(target);
      }
      if (!pending.length) return effectiveMode();
      // Only decisions wait for earlier prompts. Check the target and grants
      // again at the front of the queue, after any prior answer or mode change.
      if (!queued) {
        await previous;
        // A background reply can request access before the renderer recovers its stream.
        if (!turn && !task && context.sceneId && this.recoverTurn && verify() !== 'full-access')
          turn = await this.recoverTurn(context.sceneId, context.signal);
        return run(true);
      }
      // Match and revalidate the file. Only broaden the scope presented for consent.
      const [target, destination] = pending;
      let grant = target;
      if (
        target.createIn &&
        !closest?.readOnly &&
        !(await this.fileBlocked(target.createIn, workspace, rules))
      ) {
        grant = {
          ...target.createIn,
          level: 'write',
          message: t(target.createIn.exists ? 'createFileGrant' : 'createFileInNewFolderGrant', {
            target: target.createIn.label,
            name: path.basename(target.label),
          }),
        };
        this.evaluating.set(evaluation, [grant]);
      }
      const { label, kind, level } = grant;
      let duration: AccessDuration = 'task';
      if (effectiveMode() === 'full-access') return 'full-access';
      const accepted = await this.prompt({
        title: t(closest ? 'upgradeResource' : 'toolApproval'),
        message: destination
          ? t('manageMove', { source: label, destination: destination.label })
          : (grant.message ??
            t(
              file
                ? level === 'read'
                  ? 'readResource'
                  : level === 'manage'
                    ? 'manageResource'
                    : 'writeResource'
                : kind === 'app'
                  ? level === 'read'
                    ? 'viewApplication'
                    : 'controlApplication'
                  : 'accessResource',
              { target: label },
            )),
        detail: pending.map((item) => item.label).join('\n'),
        sceneId: context.sceneId,
        taskId: context.taskId,
        signal: AbortSignal.any([evaluation.signal, context.signal, ...(turn ? [turn] : [])]),
        livePermissionMode: true,
        resource: { label, kind, level, ...(destination && { destination: destination.label }) },
        scope: target.processOnly ? 'turn' : undefined,
        chooseAccess: (choice) => {
          duration = choice;
        },
      });
      const next = effectiveMode();
      if (!accepted) {
        if (context.taskId || turn)
          this.transient.set(request, [
            ...(this.transient.get(request) ?? []),
            // Refuse the attempted operation, not the wider folder offered for consent.
            ...pending.map((item) => ({
              ...item,
              id: randomUUID(),
              scope: request,
              level: 'deny' as const,
              refused: item.level,
            })),
          ]);
        throw new Error(t('operationBlocked'));
      }
      if (file) {
        for (const item of targets)
          if ((await locate(item.label)).key !== item.key) throw new Error(t('permissionsChanged'));
      }
      if (effectiveMode() === 'full-access') return 'full-access';
      const choice = target.processOnly ? 'request' : (duration as AccessDuration);
      const persist = choice === 'always' || (choice === 'task' && task);
      const grants = destination ? pending : [grant];
      if (persist)
        for (const item of grants)
          this.save(owner.subject, choice === 'always' ? '' : scope, item, item.level);
      if (
        (!persist ||
          context.askPerRequest ||
          (context.taskId && this.delegated.has(context.taskId))) &&
        (context.taskId || turn)
      )
        this.transient.set(request, [
          ...(this.transient.get(request) ?? []),
          ...grants.map((item) => ({
            ...item,
            id: randomUUID(),
            scope: request,
            duration: choice,
            runId: context.taskId,
          })),
        ]);
      return next;
    };
    const result = run(false).finally(() => this.evaluating.delete(evaluation));
    const settled = result.then(
      () => {},
      () => {},
    );
    this.queue = previous.then(() => settled);
    return result;
  }
}
