import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { realpath, stat } from 'node:fs/promises';
import type {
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
  askPerRequest?: boolean;
  turn?: AbortSignal;
  signal: AbortSignal;
}
interface Owner {
  subject: string;
  workspace: string;
  mode: PermissionMode;
}
type Target = Omit<ResourceGrant, 'id' | 'level'> & {
  key: string;
  level: ResourceLevel;
  sensitive?: boolean;
  mount?: boolean;
  detail?: string;
};
type Rule = ResourceGrant & {
  key: string;
  scope: string;
  refused?: ResourceLevel;
  duration?: AccessDuration;
};
const rank = { deny: -1, read: 1, write: 2, manage: 3 };

function inside(root: string, target: string) {
  const part = path.relative(root, target);
  return !path.isAbsolute(part) && part !== '..' && !part.startsWith('..' + path.sep);
}
async function locate(file: string) {
  let parent = file;
  while (true) {
    try {
      const actual = await realpath(parent);
      const info = await stat(actual, { bigint: true });
      const label = path.join(actual, path.relative(parent, file));
      return {
        label,
        key: JSON.stringify([
          actual,
          String(info.dev),
          String(info.ino),
          path.relative(parent, file),
        ]),
        kind: parent === file && info.isDirectory() ? ('folder' as const) : ('file' as const),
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
  constructor(
    private directory: string,
    private owner: () => Owner | undefined,
    private prompt: (input: ApprovalPrompt) => Promise<boolean>,
  ) {}
  private database() {
    if (!this.db) {
      const db = new DatabaseSync(path.join(this.directory, 'resource-access.sqlite'));
      db.exec(
        'CREATE TABLE IF NOT EXISTS grants (subject TEXT, scope TEXT, id TEXT, kind TEXT, label TEXT, key TEXT, level TEXT, PRIMARY KEY(subject,scope,kind,key))',
      );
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
    return this.database()
      .prepare('SELECT id,kind,label,key,level,scope FROM grants WHERE subject=? AND scope=?')
      .all(subject, scope) as unknown as Rule[];
  }
  list(): ResourceGrant[] {
    return this.rules(this.current().subject, '').map(({ id, kind, label, level }) => ({
      id,
      kind,
      label,
      level,
    }));
  }
  revoke(id: string) {
    this.database()
      .prepare("DELETE FROM grants WHERE subject=? AND scope='' AND id=?")
      .run(this.current().subject, id);
    this.clear();
  }
  private save(subject: string, scope: string, target: Target, level: Rule['level']) {
    this.database()
      .prepare('INSERT OR REPLACE INTO grants VALUES (?,?,?,?,?,?,?)')
      .run(subject, scope, randomUUID(), target.kind, target.label, target.key, level);
  }
  async add(file: string, level: Rule['level']) {
    const { subject } = this.current();
    const target = await locate(file);
    if (subject !== this.current().subject) throw new Error(t('approvalCancelled'));
    this.save(subject, '', { ...target, level: 'read' }, level);
    this.clear();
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
    const { taskId, targets, tool, committed } = JSON.parse(args);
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
      const { key, label } = await locate(committed.path);
      signal.throwIfAborted();
      if (subject !== this.current().subject) throw new Error(t('permissionsChanged'));
      this.database()
        .prepare(
          "UPDATE OR IGNORE grants SET key=? WHERE subject=? AND label=? AND key=? AND kind='file' AND level IN ('write','manage')",
        )
        .run(key, subject, label, committed.previous);
      for (const rules of this.transient.values())
        for (const rule of rules)
          if (
            rule.kind === 'file' &&
            rule.label === label &&
            rule.key === committed.previous &&
            rank[rule.level] >= rank.write
          )
            rule.key = key;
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
      this.delegate(taskId, (await accessContext(endpoint, sceneId, signal)).turn);
      return 'bound';
    }
    const context = await accessContext(endpoint, sceneId, signal, taskId);
    if (!targets.length)
      return this.authorize({ kind: 'tool', label: tool, key: tool, level: 'write' }, context);
    let mode: string = 'supervised';
    let previous: string | undefined;
    for (const target of targets) {
      if (
        typeof target?.path !== 'string' ||
        !path.isAbsolute(target.path) ||
        !['read', 'write', 'manage'].includes(target.level)
      )
        throw new Error(t('invalidToolApprovalRequest'));
      mode = await this.authorize(async () => {
        const resource = await locate(target.path);
        if (
          target.level === 'write' &&
          resource.kind === 'file' &&
          (tool === 'portal_file_write' || tool === 'portal_file_edit')
        )
          previous = resource.key;
        return {
          ...resource,
          level: target.level,
          sensitive: target.sensitive === true,
          mount: target.mount === true,
        };
      }, context);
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
  async authorize(input: Target | (() => Promise<Target>), context: AccessContext) {
    const owner = this.current();
    const revision = this.revision;
    const verify = () => {
      context.signal.throwIfAborted();
      context.turn?.throwIfAborted();
      const active = this.current();
      if (
        active.subject !== owner.subject ||
        active.workspace !== owner.workspace ||
        revision !== this.revision
      )
        throw new Error(t('permissionsChanged'));
      return active.mode;
    };
    const run = async () => {
      verify();
      const target = typeof input === 'function' ? await input() : input;
      const turn = context.turn;
      const request =
        (context.taskId && this.delegated.get(context.taskId)) ||
        (turn ? this.requestScope(turn) : 'request:' + (context.taskId || randomUUID()));
      const task = context.task || context.taskId;
      const scope = task ? 'task:' + task : request;
      const saved = this.rules(owner.subject, '');
      const rules = [
        ...saved,
        ...(task ? this.rules(owner.subject, scope) : []),
        ...(this.transient.get(request) ?? []),
      ];
      const file = target.kind === 'file' || target.kind === 'folder';
      const matches: Rule[] = [];
      const workspace = file ? await realpath(owner.workspace) : '';
      if (file) {
        const profile = await realpath(this.directory);
        if (
          (inside(profile, target.label) && !inside(workspace, target.label)) ||
          (target.kind === 'folder' && inside(target.label, profile))
        )
          throw new Error(t('operationBlocked'));
      }
      for (const rule of rules) {
        const exact = rule.kind === target.kind && rule.key === target.key;
        const parent = file && rule.kind === 'folder' && inside(rule.label, target.label);
        const child =
          file &&
          target.kind === 'folder' &&
          (rule.kind === 'file' || rule.kind === 'folder') &&
          inside(target.label, rule.label);
        if (!exact && !parent && !child) continue;
        if (!exact && (await locate(rule.label)).key !== rule.key) continue;
        if (rule.refused) {
          if (
            (exact || parent) &&
            rank[rule.refused] <= rank[target.level] &&
            verify() !== 'full-access'
          )
            throw new Error(t('operationBlocked'));
          continue;
        }
        if (rule.level === 'deny' || (child && !exact && target.mount && rule.level === 'read'))
          throw new Error(t('operationBlocked'));
        if (context.askPerRequest && rule.scope !== request && !(file && rule.level === 'read'))
          continue;
        if (exact || (parent && !target.sensitive)) matches.push(rule);
      }
      const mode = verify();
      if (mode === 'full-access') {
        if (target.mount && saved.some((r) => r.level === 'deny'))
          throw new Error(t('operationBlocked'));
        return mode;
      }
      const closest = matches.sort((a, b) => b.label.length - a.label.length)[0];
      if (
        closest &&
        matches.some((r) => r.label === closest.label && rank[r.level] >= rank[target.level])
      )
        return mode;
      if (
        !closest &&
        file &&
        (!context.askPerRequest || target.level === 'read') &&
        !target.sensitive &&
        target.level !== 'manage' &&
        inside(workspace, target.label)
      )
        return verify();
      const { label, kind, level } = target;
      let duration: AccessDuration = 'task';
      if (verify() === 'full-access') return 'full-access';
      const accepted = await this.prompt({
        title: t('toolApproval'),
        message: t(closest ? 'upgradeResource' : 'accessResource', { target: label }),
        detail: target.detail ?? label,
        sceneId: context.sceneId,
        taskId: context.taskId,
        signal: context.turn ? AbortSignal.any([context.turn, context.signal]) : context.signal,
        livePermissionMode: true,
        resource: { label, kind, level },
        chooseAccess: (choice) => {
          duration = choice;
        },
      });
      const next = verify();
      if (!accepted) {
        if (context.taskId || turn)
          this.transient.set(request, [
            ...(this.transient.get(request) ?? []),
            { ...target, id: randomUUID(), scope: request, level: 'deny', refused: level },
          ]);
        throw new Error(t('operationBlocked'));
      }
      if (file && (await locate(label)).key !== target.key)
        throw new Error(t('permissionsChanged'));
      if (verify() === 'full-access') return 'full-access';
      const choice = duration as AccessDuration;
      const persist = choice === 'always' || (choice === 'task' && task);
      if (persist) this.save(owner.subject, choice === 'always' ? '' : scope, target, level);
      if (
        (!persist ||
          context.askPerRequest ||
          (context.taskId && this.delegated.has(context.taskId))) &&
        (context.taskId || turn)
      )
        this.transient.set(request, [
          ...(this.transient.get(request) ?? []),
          { ...target, id: randomUUID(), scope: request, duration: choice },
        ]);
      return next;
    };
    const result = this.queue.then(run);
    this.queue = result.then(
      () => {},
      () => {},
    );
    return result;
  }
}
