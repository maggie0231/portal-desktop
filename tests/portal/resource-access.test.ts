import { mkdtemp, mkdir, writeFile, rm, rename } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { expect, it, vi } from 'vitest';
import { ResourceAccess } from '../../desktop/main/portal/access';
import { WorkNetwork } from '../../desktop/main/work/network';
import { setWorkStage } from '../../desktop/main/work/execution';
import type { SceneTask } from '../../desktop/shared/subagent/tasks';
import { WorkItems } from '../../desktop/main/work/items';
import { archiveWorkDelivery } from '../../desktop/main/work/deliveries';
import { ToolApproval, type ApprovalPrompt } from '../../desktop/main/chat/tool-approval';
import type { AccessDuration, PermissionMode } from '../../desktop/shared/security';

it('checks legacy files before prompting and after releasing a pending card', async () => {
  const f = await fixture();
  try {
    let release!: (ok: boolean) => void;
    const prompt = vi.fn(() => new Promise<boolean>(resolve => { release = resolve; }));
    const approval = new ToolApproval(() => f.owner.mode, prompt);
    const request = (file:string, destination?:string) => approval.request({
      endpoint:'fixture', verb:'security-approve', args:JSON.stringify({
        tool: destination ? 'portal_file_manage':'portal_file_read', workspace:f.workspace,livePermissionMode:true,
        arguments: {path:file, ...(destination && {action:'move',destination})},
      }),
    }, f.ctx.signal, f.access);
    const waiting = request(f.child);
    await vi.waitFor(() => expect(prompt).toHaveBeenCalledOnce());
    await f.access.add(f.child,'deny');
    f.owner.mode='full-access';
    release(true);
    await expect(waiting).rejects.toThrow();
    await expect(request(f.child)).rejects.toThrow();
    await expect(request('other',f.child)).rejects.toThrow();
    await expect(request(f.profile)).rejects.toThrow();
    expect(await request('other')).toBe('allow-once');
    f.owner.mode='supervised';
    await expect(request(f.child)).rejects.toThrow();
    expect(prompt).toHaveBeenCalledOnce();
  } finally {await f.close();}
});
async function fixture(recover?: ConstructorParameters<typeof ResourceAccess>[3]) {
  const directory = await mkdtemp(path.join(tmpdir(), 'portal-grants-'));
  const workspace = path.join(directory, 'workspace');
  const folder = path.join(directory, 'project');
  const child = path.join(folder, 'nested', 'input');
  await mkdir(workspace);
  await mkdir(path.dirname(child), { recursive: true });
  await writeFile(child, 'test');
  const owner = { subject: 'a', workspace, mode: 'supervised' as PermissionMode };
  const choice = { duration: 'request' as AccessDuration, allow: true };
  const prompt = vi.fn(async (input: ApprovalPrompt) => {
    input.chooseAccess!(choice.duration);
    return choice.allow;
  });
  const profile = path.join(directory, 'profile');
  await mkdir(profile);
  const access = new ResourceAccess(profile, () => owner, prompt, recover);
  const ctx = { turn: new AbortController().signal, signal: new AbortController().signal };
  return {
    access,
    profile,
    owner,
    choice,
    workspace,
    folder,
    child,
    prompt,
    ctx,
    async close() {
      access.close();
      await rm(directory, { force: true, recursive: true });
    },
  };
}
it.each(['supervised', 'full-access'] as const)(
  'keeps blocks on replaced and missing paths in %s',
  async (mode) => {
    const f = await fixture();
    try {
      f.owner.mode = mode;
      f.owner.workspace = f.folder;
      await f.access.add(f.child, 'deny');
      await rename(f.child, f.child + '-previous');
      await expect(f.access.file(f.child, 'write', f.ctx)).rejects.toThrow();
      await writeFile(f.child, 'replacement');
      await expect(f.access.file(f.child, 'read', f.ctx)).rejects.toThrow();
      const sibling = f.child + '-other';
      await f.access.file(sibling, 'write', f.ctx);
      await f.access.add(path.dirname(f.child), 'deny');
      await rename(path.dirname(f.child), f.folder + '-previous');
      await mkdir(path.dirname(f.child));
      await expect(f.access.file(sibling, 'write', f.ctx)).rejects.toThrow();
      expect(f.prompt).not.toHaveBeenCalled();
    } finally {
      await f.close();
    }
  },
);
it('protects the profile even inside a broad workspace and allows a dedicated nested workspace', async () => {
  const f = await fixture();
  try {
    const privateFile = path.join(f.profile, 'private');
    const nested = path.join(f.profile, 'projects');
    await mkdir(nested);
    for (const mode of ['supervised', 'full-access'] as const) {
      f.owner.mode = mode;
      for (const workspace of [f.workspace, path.dirname(f.profile), f.profile, nested]) {
        f.owner.workspace = workspace;
        await expect(f.access.file(privateFile, 'read', f.ctx)).rejects.toThrow();
      }
      await f.access.file(path.join(nested, 'report'), 'write', f.ctx);
    }
    expect(f.prompt).not.toHaveBeenCalled();
  } finally {
    await f.close();
  }
});
it('defaults only the active workspace to read/write and shares concurrent requests until the next turn', async () => {
  const f = await fixture();
  try {
    await f.access.file(path.join(f.workspace, 'new'), 'write', f.ctx);
    expect(f.prompt).not.toHaveBeenCalled();
    await Promise.all(
      [f.folder, f.child, f.folder].map((file) => f.access.file(file, 'read', f.ctx)),
    );
    expect(f.prompt).toHaveBeenCalledTimes(1);
    await f.access.file(f.child, 'write', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    await f.access.file(f.child, 'read', { ...f.ctx, turn: new AbortController().signal });
    expect(f.prompt).toHaveBeenCalledTimes(3);
    f.owner.workspace = f.folder;
    await f.access.file(f.workspace, 'write', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(4);
  } finally {
    await f.close();
  }
});
it('persists task and permanent grants separately, checks ownership, replacement and revocation', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'task';
    await f.access.file(f.folder, 'write', { ...f.ctx, task: 'root', taskId: 'one' });
    f.access.close();
    await f.access.file(f.child, 'read', { ...f.ctx, task: 'root', taskId: 'two' });
    expect(f.prompt).toHaveBeenCalledTimes(1);
    f.choice.duration = 'always';
    await f.access.file(f.folder, 'read', { ...f.ctx, task: 'other', taskId: 'another' });
    f.access.close();
    await f.access.file(f.child, 'read', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    f.owner.subject = 'b';
    expect(f.access.list()).toHaveLength(0);
    f.owner.subject = 'a';
    await rename(f.folder, f.folder + '-old');
    await mkdir(f.folder);
    await f.access.file(f.folder, 'read', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(3);
    for (const rule of f.access.list()) f.access.revoke(rule.id);
    expect(f.access.list()).toHaveLength(0);
  } finally {
    await f.close();
  }
});
it('refuses retries and honors explicit prohibitions even in full access', async () => {
  const f = await fixture();
  try {
    f.choice.allow = false;
    for (let i = 0; i < 2; i++)
      await expect(f.access.file(f.folder, 'read', f.ctx)).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(1);
    await f.access.add(f.folder, 'deny');
    f.owner.mode = 'full-access';
    await expect(f.access.file(f.child, 'write', f.ctx)).rejects.toThrow();
    await expect(f.access.file(f.workspace, 'manage', f.ctx)).resolves.toBe('full-access');
    expect(f.prompt).toHaveBeenCalledTimes(1);
  } finally {
    await f.close();
  }
});

it.each([true,false])('preserves unrelated decisions (%s) and delegation when a rule changes', async allow=>{
  const f=await fixture();
  try {
    f.choice.allow=allow;
    const op=async()=>{const call=f.access.file(f.child,'read',f.ctx);if(allow) await call;else await expect(call).rejects.toThrow();};
    await op();
    f.access.delegate('sub_child',f.ctx.turn);
    await f.access.add(f.workspace,'read');
    await op();
    f.access.revoke(f.access.list()[0].id);
    await op();
    const delegated=f.access.file(f.child,'read',{signal:f.ctx.signal,taskId:'sub_child'});
    if(allow)await delegated;else await expect(delegated).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledOnce();
  } finally {await f.close();}
});
it('invalidates a saved task write when the user makes its folder read-only',async()=>{
  const f=await fixture();
  try {
    f.choice.duration='task';
    const ctx={...f.ctx,taskId:'sub_task'};
    const other=path.join(f.folder,'other');
    await f.access.file(f.child,'write',ctx);
    await f.access.file(other,'write',ctx);
    f.access.close();
    await f.access.add(path.dirname(f.child),'read');
    await f.access.file(other,'write',ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    await f.access.file(f.child,'write',ctx);
    expect(f.prompt).toHaveBeenCalledTimes(3);
    await f.access.file(f.child,'write',ctx);
    expect(f.prompt).toHaveBeenCalledTimes(3);
  }finally{await f.close();}
});
it('edits a saved location in place, invalidates task access and keeps the change after reopening', async () => {
  const f = await fixture();
  try {
    await f.access.add(f.folder, 'read');
    const [folder] = f.access.list();
    const ctx = { ...f.ctx, taskId: 'sub_edit' };
    await f.access.updateLocation(folder.id, 'write');
    await f.access.file(f.child, 'write', ctx);
    expect(f.prompt).not.toHaveBeenCalled();
    await f.access.updateLocation(folder.id, 'read');
    f.choice.duration = 'task';
    await f.access.file(f.child, 'write', ctx);
    expect(f.prompt).toHaveBeenCalledOnce();
    await f.access.updateLocation(folder.id, 'deny');
    f.access.close();
    expect(f.access.list()).toEqual([{ ...folder, level: 'deny', readOnly: undefined }]);
    f.owner.mode = 'full-access';
    await expect(f.access.file(f.child, 'read', ctx)).rejects.toThrow();
    await f.access.updateLocation(folder.id, 'read');
    await f.access.file(f.child, 'write', ctx);
    expect(f.prompt).toHaveBeenCalledOnce();
    f.owner.mode = 'supervised';
    await f.access.file(f.child, 'write', ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    expect(f.access.list()).toEqual([folder]);
  } finally { await f.close(); }
});

it.each(['read', 'deny'] as const)('binds a %s rule to the current file or folder when granting write', async level => {
  const f = await fixture();
  try {
    for (const location of [f.child, path.dirname(f.child)]) {
      await f.access.add(location, level);
      const [rule] = f.access.list();
      await rename(location, location + '-old');
      if (rule.kind === 'folder') await mkdir(location);
      await writeFile(f.child, 'replacement');
      await f.access.updateLocation(rule.id, 'write');
      f.access.close();
      expect(f.access.list()).toEqual([{ ...rule, level: 'write', readOnly: undefined }]);
      await f.access.file(f.child, 'write', f.ctx);
      f.access.revoke(rule.id);
    }
    expect(f.prompt).not.toHaveBeenCalled();
  } finally { await f.close(); }
});

it('keeps one permanent location after a replacement is approved again', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'always';
    const write = () => f.access.file(f.child, 'write', { ...f.ctx, turn: new AbortController().signal });
    await write();
    await rename(f.child, f.child + '-old');
    await writeFile(f.child, 'replacement');
    await write();
    f.access.close();
    expect(f.access.list()).toHaveLength(1);
    await write();
    expect(f.prompt).toHaveBeenCalledTimes(2);
    const [rule] = f.access.list();
    await f.access.updateLocation(rule.id, 'deny');
    await f.access.updateLocation(rule.id, 'write');
    await write();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it.each(['write', 'deny'] as const)('edits an older rule alongside a current %s rule', async level => {
  const f = await fixture();
  try {
    await f.access.add(f.folder, 'write');
    const [original] = f.access.list();
    await rename(f.folder, f.folder + '-old');
    await mkdir(f.folder);
    f.owner.subject = 'b';
    await f.access.add(f.folder, level);
    const [other] = f.access.list();
    f.access.close();
    // Recreate a pre-existing duplicate using the real replacement directory identity.
    const db = new DatabaseSync(path.join(f.profile, 'resource-access.sqlite'));
    db.prepare('INSERT INTO grants SELECT ?,scope,id,kind,label,key,level,readOnly FROM grants WHERE subject=?')
      .run('a', 'b');
    db.close();
    f.owner.subject = 'a';
    expect(f.access.list()).toHaveLength(2);
    await f.access.updateLocation(original.id, 'deny');
    const edit = f.access.updateLocation(original.id, 'write');
    if (level === 'deny') {
      await expect(edit).rejects.toThrow();
      expect(f.access.list()).toHaveLength(2);
      f.owner.mode = 'full-access';
      await expect(f.access.file(f.folder, 'read', f.ctx)).rejects.toThrow();
    } else {
      await edit;
      f.access.close();
      expect(f.access.list()).toEqual([original]);
      await f.access.file(f.folder, 'write', f.ctx);
    }
    f.owner.subject = 'b';
    expect(f.access.list()).toEqual([other]);
    expect(f.prompt).not.toHaveBeenCalled();
  } finally { await f.close(); }
});

it('only edits file and folder rules belonging to the current account and Being', async () => {
  const f = await fixture();
  try {
    await f.access.add(f.child, 'write');
    f.choice.duration = 'always';
    await f.access.authorize({ kind: 'app', label: 'Editor', key: 'app', level: 'read' }, f.ctx);
    const rules = f.access.list();
    const file = rules.find(rule => rule.kind === 'file')!;
    const app = rules.find(rule => rule.kind === 'app')!;
    await expect(f.access.updateLocation(app.id, 'write')).rejects.toThrow();
    const subject = f.owner.subject;
    f.owner.subject = 'other';
    await expect(f.access.updateLocation(file.id, 'deny')).rejects.toThrow();
    f.owner.subject = subject;
    expect(f.access.list()).toEqual(rules);
    f.access.revoke(file.id);
    await expect(f.access.updateLocation(file.id, 'write')).rejects.toThrow();
  } finally { await f.close(); }
});

it('cancels pending approvals only for affected paths',async()=>{
  const f=await fixture();
  try {
    f.prompt.mockImplementationOnce(async input=>{
      await f.access.add(f.workspace,'deny');
      expect(input.signal.aborted).toBe(false);
      return true;
    });
    await f.access.file(f.child,'read',f.ctx);
    f.prompt.mockImplementationOnce(async input=>{
      await f.access.add(f.folder,'deny');
      expect(input.signal.aborted).toBe(true);
      return true;
    });
    await expect(f.access.file(f.child,'write',f.ctx)).rejects.toThrow();
    await expect(f.access.file(f.child,'read',f.ctx)).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  }finally{await f.close();}
});
it('remembers a background refusal until the verified reply ends', async () => {
  let turn = new AbortController();
  const recover = vi.fn(async () => turn.signal);
  const f = await fixture(recover);
  try {
    const ctx = { signal: f.ctx.signal, sceneId: 'background' };
    f.choice.allow = false;
    const read = () => f.access.file(f.child, 'read', ctx);
    await expect(read()).rejects.toThrow();
    await expect(read()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(1);
    turn.abort();
    turn = new AbortController();
    f.choice.allow = true;
    f.choice.duration = 'task';
    await read();
    await read();
    expect(f.prompt).toHaveBeenCalledTimes(2);
    f.owner.mode = 'full-access';
    recover.mockClear();
    await f.access.file(f.child, 'write', ctx);
    expect(recover).not.toHaveBeenCalled();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});
it('recovers a verified wake-up scope only before a standard approval',async()=>{
  const turn=new AbortController();
  const recover=vi.fn(async()=>turn.signal);
  const f=await fixture(recover);
  try {
    const ctx={signal:f.ctx.signal,sceneId:'room'};
    await f.access.file(f.workspace,'write',ctx);
    f.owner.mode='full-access';
    await f.access.file(f.child,'write',ctx);
    expect(recover).not.toHaveBeenCalled();
    expect(f.prompt).not.toHaveBeenCalled();
    f.owner.mode='supervised';
    await Promise.all([f.child,f.child].map(file=>f.access.file(file,'read',ctx)));
    expect(f.prompt).toHaveBeenCalledOnce();
    turn.abort();
    recover.mockResolvedValue(new AbortController().signal);
    await f.access.file(f.child,'read',ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
  }finally{await f.close();}
});
it.each([true, false])('binds background Pi to the verified parent decision (%s) only within its stream', async allow => {
  const parent = new AbortController();
  const recover = vi.fn(async () => parent.signal);
  const f = await fixture(recover);
  try {
    const { signal } = f.ctx;
    const bind = (taskId: string) => f.access.handle({
      endpoint: 'local', verb: 'resource-access', sceneId: 'background',
      args: JSON.stringify({ tool: 'portal_subagent_spawn', taskId, targets: [] }),
    }, signal, async () => ({ signal }));
    f.choice.allow = allow;
    const read = (taskId?: string) => f.access.file(f.child, 'read',
      taskId ? { signal, taskId, askPerRequest: true } : { signal, turn: parent.signal });
    if (allow) await read();
    else await expect(read()).rejects.toThrow();
    f.choice.allow = true;
    for (const id of ['sub_first', 'sub_continued', 'sub_retried']) {
      await bind(id);
      if (allow) await read(id);
      else await expect(read(id)).rejects.toThrow();
      f.access.endTask(id);
    }
    expect(recover).toHaveBeenCalledWith('background', signal);
    expect(f.prompt).toHaveBeenCalledOnce();
    parent.abort();
    recover.mockResolvedValue(new AbortController().signal);
    await bind('sub_next');
    await read('sub_next');
    expect(f.prompt).toHaveBeenCalledTimes(2);
    f.owner.mode = 'full-access';
    recover.mockClear();
    await bind('sub_full');
    await read('sub_full');
    expect(recover).not.toHaveBeenCalled();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});
it('reuses an always-allowed file across supervised Pi runs and Work items until revoked', async () => {
  const f = await fixture();
  try {
    const first = {
      signal: f.ctx.signal,
      askPerRequest: true,
      task: 'work_item',
      taskId: 'sub_first',
    };
    f.choice.duration = 'always';
    await f.access.file(f.child, 'write', first);
    expect(f.prompt).toHaveBeenCalledOnce();
    f.access.endTask(first.taskId);
    f.access.close();
    f.choice.duration = 'request';
    await f.access.file(f.child, 'write', { ...first, taskId: 'sub_resumed' });
    const other = { ...first, task: 'other_item', taskId: 'sub_other' };
    await f.access.file(f.child, 'read', other);
    await f.access.file(f.child, 'write', other);
    expect(f.prompt).toHaveBeenCalledOnce();
    const [saved] = f.access.list();
    expect(saved.level).toBe('write');
    f.access.revoke(saved.id);
    await f.access.file(f.child, 'write', other);
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally {
    await f.close();
  }
});
function piFiles(f: Awaited<ReturnType<typeof fixture>>, taskId: string, task?: string) {
  const context = { signal: f.ctx.signal, taskId, task, askPerRequest: true };
  const invoke = (tool: string, ...targets: object[]) => f.access.handle({
    endpoint: 'fixture', verb: 'resource-access', args: JSON.stringify({ tool, taskId, targets }),
  }, context.signal, async () => context);
  const target = { path: f.child, level: 'manage' };
  return {
    write: () => invoke('portal_file_write', target),
    edit: () => invoke('portal_file_edit', target),
    read: () => f.access.file(f.child, 'read', context),
    trash: () => f.access.file(f.child, 'manage', context),
    move: () => invoke('portal_file_manage', target, { path: f.child + '-moved', level: 'manage' }),
  };
}

it.each(['always', 'task'] as const)('reuses %s Pi management only for content across runs', async duration => {
  const f = await fixture();
  try {
    f.choice.duration = duration;
    const work = duration === 'task' ? 'item' : undefined;
    await piFiles(f, 'sub_first', work).write();
    f.access.endTask('sub_first');
    f.access.close();
    const next = piFiles(f, 'sub_next', work);
    await next.read();
    if (!work) expect(f.access.list()[0].level).toBe('manage');
    await next.write();
    await next.edit();
    expect(f.prompt).toHaveBeenCalledOnce();
    f.choice.allow = false;
    await expect(next.trash()).rejects.toThrow();
    await next.edit();
    await next.write();
    await expect(next.trash()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(2);
    if (work) {
      await expect(piFiles(f, 'sub_other', 'other').write()).rejects.toThrow();
      expect(f.prompt).toHaveBeenCalledTimes(3);
    }
  } finally { await f.close(); }
});

it.each(['move', 'trash'] as const)('asks for %s again when Pi runs share a chat turn', async operation => {
  const f = await fixture();
  try {
    f.choice.duration = 'task';
    f.access.delegate('sub_first', f.ctx.turn);
    const first = piFiles(f, 'sub_first');
    await first.write();
    await first.trash();
    f.access.endTask('sub_first');
    f.access.delegate('sub_follow', f.ctx.turn);
    const follow = piFiles(f, 'sub_follow');
    await follow.write();
    expect(f.prompt).toHaveBeenCalledOnce();
    f.choice.allow = false;
    await expect(follow[operation]()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(2);
    expect(f.prompt.mock.calls[1][0].resource?.label).toBe(f.child);
    await follow.edit();
    f.access.endTask('sub_follow');
    f.access.delegate('sub_retry', f.ctx.turn);
    const retry = piFiles(f, 'sub_retry');
    await retry.write();
    await expect(retry[operation]()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(2);
    f.owner.mode = 'full-access';
    await retry.move();
    await retry.trash();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it.each(['trash', 'edit'] as const)('does not grant new content access after refusing %s', async operation => {
  const f = await fixture();
  try {
    const pi = piFiles(f, 'sub_denied');
    f.choice.allow = false;
    await expect(pi[operation]()).rejects.toThrow();
    f.choice.allow = true;
    await expect(pi.write()).rejects.toThrow();
    await expect(pi.trash()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledOnce();
  } finally { await f.close(); }
});

it('keeps a trash refusal through a committed save but not an external replacement', async () => {
  const f = await fixture();
  try {
    const taskId = 'sub_save';
    const pi = piFiles(f, taskId);
    const invoke = (args: object) => f.access.handle({
      endpoint: 'fixture', verb: 'resource-access', args: JSON.stringify(args),
    }, f.ctx.signal, async () => ({ signal: f.ctx.signal, taskId, askPerRequest: true }));
    await f.access.add(f.child, 'write');
    f.choice.allow = false;
    await expect(pi.trash()).rejects.toThrow();
    const { previous } = JSON.parse(await invoke({
      tool: 'portal_file_edit', taskId, targets: [{ path: f.child, level: 'write' }],
    }));
    await rename(f.child, f.child + '-original');
    await writeFile(f.child, 'edited');
    await invoke({ committed: { path: f.child, previous } });
    await expect(pi.trash()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledOnce();
    await rename(f.child, f.child + '-edited');
    await writeFile(f.child, 'external');
    await expect(pi.trash()).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it('keeps sensitive content consent within the current Pi request', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'always';
    const update = (taskId: string) => f.access.handle({
      endpoint: 'fixture', verb: 'resource-access', args: JSON.stringify({
        tool: 'portal_file_edit', taskId,
        targets: [{ path: f.child, level: 'manage', sensitive: true }],
      }),
    }, f.ctx.signal, async () => ({ signal: f.ctx.signal, taskId, askPerRequest: true }));
    f.access.delegate('sub_first', f.ctx.turn);
    await update('sub_first');
    f.access.delegate('sub_follow', f.ctx.turn);
    await update('sub_follow');
    expect(f.prompt).toHaveBeenCalledOnce();
    await update('sub_new');
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it('honors a manually granted folder for ordinary supervised Pi file writes only', async () => {
  const f = await fixture();
  try {
    await f.access.add(f.folder, 'write');
    const ctx = { signal: f.ctx.signal, taskId: 'sub_independent', askPerRequest: true };
    await f.access.file(f.child, 'write', ctx);
    expect(f.prompt).not.toHaveBeenCalled();
    await f.access.file(f.folder, 'write', { ...ctx, taskId: 'sub_command' }, { mount: true });
    expect(f.prompt).toHaveBeenCalledOnce();
    await f.access.add(f.child, 'write');
    await f.access.file(f.child, 'write', ctx, { sensitive: true });
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally {
    await f.close();
  }
});
it.each(['write', 'read'] as const)(
  'reuses a supervised Pi write grant for %s when the same Work item resumes',
  async (level) => {
    const f = await fixture();
    try {
      f.choice.duration = 'task';
      const item = { signal: f.ctx.signal, task: 'work_item', askPerRequest: true };
      const first = { ...item, taskId: 'sub_first' };
      await f.access.file(f.child, 'write', first);
      expect(f.prompt).toHaveBeenCalledOnce();
      f.access.endTask(first.taskId);
      await f.access.file(f.child, level, { ...item, taskId: 'sub_resumed' });
      expect(f.prompt).toHaveBeenCalledOnce();
      await f.access.file(f.child, level, { ...item, task: 'other_item', taskId: 'sub_other' });
      expect(f.prompt).toHaveBeenCalledTimes(2);
    } finally {
      await f.close();
    }
  },
);
it.each(['read', 'write'] as const)('expires a standalone Pi follow-up task grant for %s at the next chat turn', async level => {
  const f = await fixture();
  try {
    const endpoint = 'local';
    const network = new WorkNetwork(() => 'beings://desktop/', () => ({ directory: f.profile, endpoint }));
    const root = { id: 'sub_root', sceneId: 'chat', createdAt: 1, status: 'done' as const };
    const follow = { ...root, id: 'sub_follow', parentTaskId: root.id };
    const next = { ...root, id: 'sub_next', parentTaskId: follow.id };
    network.readTasks = async () => ({ endpoint, tasks: [root, follow, next] });
    f.choice.duration = 'task';
    const visit = async (taskId: string, turn: AbortSignal) => {
      f.access.delegate(taskId, turn);
      const { accessTask } = await network.approvalContext(endpoint, taskId);
      const context = { signal: f.ctx.signal, taskId, task: accessTask };
      await f.access.file(f.child, level, context);
      await f.access.file(f.child, level, context);
      f.access.endTask(taskId);
    };
    const first = new AbortController();
    f.access.endTask(root.id);
    await visit(follow.id, first.signal);
    expect(f.prompt).toHaveBeenCalledOnce();
    first.abort();
    await visit(next.id, new AbortController().signal);
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});
it.each([
  ['supervised', 'done'], ['supervised', 'cancelled'],
  ['full-access', 'done'], ['full-access', 'cancelled'],
] as const)(
  'allows only the running Work recipient to read the assigned snapshot in %s until %s',
  async (mode, close) => {
    const f = await fixture();
    try {
      f.owner.mode = mode;
      const endpoint = 'fixture';
      const projects = path.join(f.profile, 'work-projects');
      const archive = path.join(projects, 'deliveries');
      const source = path.join(f.folder, 'minutes.md');
      await writeFile(source, 'test');
      const copy = await archiveWorkDelivery(archive, f.folder, source);
      const sibling = path.join(path.dirname(copy.path), 'other');
      await writeFile(sibling, 'test');
      const store = new WorkItems(path.join(projects, 'items'));
      await store.create(endpoint, { title: 'Review', description: '', projectId: '', executor: 'internal',
        stage: 'todo', priority: 'none', labels: [], dueDate: '', parentId: '' });
      const recipient = 'sub_review';
      const other = 'sub_other';
      await store.update(endpoint, data => {
        const item = data.items[0];
        item.runIds = [recipient, other];
        item.launches = [{ id: 'review', sceneId: 'scene', status: 'started', taskId: recipient,
          recovery: { executor: 'internal', key: 'request', submittedAt: Date.now(), planVersion: 1,
            promptHash: 'fixture', deliveryInputs: [{ path: copy.path, sha256: copy.sha256 }] } }];
      });
      const tasks: SceneTask[] = [recipient, other].map(id => ({ id, sceneId: 'scene', status: 'running', createdAt: 1 }));
      const context = async (taskId: string) => {
        // Reload the launches and continuation records persisted by the fixture's WorkItems.
        const network = new WorkNetwork(() => 'beings://desktop/', () => ({ directory: f.profile, endpoint }));
        network.readTasks = async () => ({ endpoint, tasks });
        const owner = await network.approvalContext(endpoint, taskId);
        return { taskId, task: owner.accessTask, deliveryInputs: owner.deliveryInputs,
          askPerRequest: true, signal: f.ctx.signal };
      };
      const ctx = await context(recipient);
      await f.access.file(copy.path, 'read', ctx);
      await expect(f.access.file(copy.path, 'read', await context(other))).rejects.toThrow();
      await expect(f.access.file(copy.path, 'read', f.ctx)).rejects.toThrow();
      await expect(f.access.file(copy.path, 'read', ctx, { sensitive: true })).rejects.toThrow();
      await expect(f.access.file(copy.path, 'write', ctx)).rejects.toThrow();
      await expect(f.access.file(copy.path, 'manage', ctx)).rejects.toThrow();
      await expect(f.access.file(sibling, 'read', ctx)).rejects.toThrow();
      await expect(f.access.file(path.dirname(copy.path), 'read', ctx)).rejects.toThrow();
      expect(f.access.list()).toEqual([]);
      await f.access.add(copy.path, 'deny');
      await expect(f.access.file(copy.path, 'read', ctx)).rejects.toThrow();
      f.access.revoke(f.access.list()[0].id);
      tasks.shift();
      await expect(f.access.file(copy.path, 'read', await context(recipient))).rejects.toThrow();
      for (const id of ['sub_retry', 'sub_follow']) {
        tasks.push({ id, sceneId: 'scene', status: 'running', createdAt: 2 });
        await store.update(endpoint, data => {
          const item = data.items[0];
          (item.runRoots ??= {})[id] = recipient;
          item.activeRun = { taskId: id };
        });
        const resumed = await context(id);
        await f.access.file(copy.path, 'read', resumed);
        await expect(f.access.file(copy.path, 'write', resumed)).rejects.toThrow();
        await expect(f.access.file(sibling, 'read', resumed)).rejects.toThrow();
      }
      await expect(f.access.file(copy.path, 'read', await context('sub_retry'))).rejects.toThrow();
      // A chat continuation and its retry can both precede the next Work collection.
      tasks.push({ id: 'sub_chat', parentTaskId: 'sub_follow', sceneId: 'scene', status: 'failed', createdAt: 3 });
      tasks.push({ id: 'sub_chat_retry', parentTaskId: 'sub_chat', sceneId: 'scene', status: 'running', createdAt: 4 });
      tasks.push({ id: 'sub_unrelated', parentTaskId: other, sceneId: 'scene', status: 'running', createdAt: 4 });
      const retry = await context('sub_chat_retry');
      await f.access.file(copy.path, 'read', retry);
      await expect(f.access.file(copy.path, 'read', await context('sub_unrelated'))).rejects.toThrow();
      await expect(f.access.file(sibling, 'read', retry)).rejects.toThrow();
      await expect(f.access.file(copy.path, 'write', retry)).rejects.toThrow();
      await store.update(endpoint, data => setWorkStage(data.items[0], close));
      await expect(f.access.file(copy.path, 'read', await context('sub_chat_retry'))).rejects.toThrow();
      await store.update(endpoint, data => setWorkStage(data.items[0], 'in_progress'));
      await expect(f.access.file(copy.path, 'read', await context('sub_follow'))).rejects.toThrow();
      await writeFile(copy.path, 'changed');
      await expect(f.access.file(copy.path, 'read', retry)).rejects.toThrow();
      expect(f.prompt).not.toHaveBeenCalled();
    } finally { await f.close(); }
  },
);

it('propagates only delegated task grants and does not turn a rejected upgrade into a read ban', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'task';
    await f.access.file(f.folder, 'read', f.ctx);
    f.access.delegate('child', f.ctx.turn);
    f.access.close();
    const child = { signal: f.ctx.signal, taskId: 'child' };
    await f.access.file(f.child, 'read', child);
    expect(f.prompt).toHaveBeenCalledTimes(1);
    f.choice.allow = false;
    await expect(f.access.file(f.child, 'write', child)).rejects.toThrow();
    await f.access.file(f.child, 'read', child);
    await expect(f.access.file(f.child, 'read', { ...child, taskId: 'other' })).rejects.toThrow();
    f.access.endTask('child');
    await expect(f.access.file(f.child, 'read', child)).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(4);
  } finally {
    await f.close();
  }
});

it('shares app access across windows until a new app or control requires consent', async () => {
  const f = await fixture();
  try {
    const app = { kind: 'app' as const, key: 'one', label: 'Editor', level: 'read' as const };
    await f.access.authorize(app, f.ctx);
    await f.access.authorize(app, f.ctx);
    await f.access.authorize({ ...app, level: 'write' }, f.ctx);
    await f.access.authorize({ ...app, level: 'write' }, f.ctx);
    await f.access.authorize({ ...app, key: 'two' }, f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(3);
    f.owner.mode = 'full-access';
    await f.access.authorize(
      { ...app, key: 'three', level: 'write' },
      { ...f.ctx, askPerRequest: true },
    );
    expect(f.prompt).toHaveBeenCalledTimes(3);
  } finally {
    await f.close();
  }
});

it.each(['app', 'tool', 'work'] as const)(
  'matches %s operations by identity and level independently of display names',
  async kind => {
    const f = await fixture();
    try {
      const act = (key: string, label: string, level: 'read' | 'write' | 'manage') =>
        f.access.authorize({ kind, key, label, level }, f.ctx);
      await act('first', 'Original', 'read');
      await act('first', 'Renamed', 'read');
      expect(f.prompt).toHaveBeenCalledOnce();
      await act('first', 'Renamed', 'write');
      await act('first', 'Original', 'write');
      await act('first', 'Original', 'read');
      expect(f.prompt).toHaveBeenCalledTimes(2);
      await act('second', 'Original', 'write');
      expect(f.prompt).toHaveBeenCalledTimes(3);
      f.owner.mode = 'full-access';
      await act('first', 'Renamed', 'manage');
      await act('third', 'Other', 'write');
      expect(f.prompt).toHaveBeenCalledTimes(3);
    } finally { await f.close(); }
  },
);

it('does not persist process-only approvals or share them with another process', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'always';
    const target = {kind:'app' as const, label:'Editor', key:'first', level:'read' as const, processOnly:true};
    await f.access.authorize(target,f.ctx);
    await f.access.authorize(target,f.ctx);
    await f.access.authorize({...target,key:'second'},f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    expect(f.prompt.mock.calls[0][0].scope).toBe('turn');
    expect(f.access.list()).toEqual([]);
  } finally { await f.close(); }
});

it.each(['request','task','always'] as const)('keeps workspace writes after %s read approvals', async duration => {
  const f = await fixture();
  try {
    f.owner.workspace = path.dirname(f.child);
    const ctx = {...f.ctx, taskId:'sub_fixture'};
    f.choice.duration = duration;
    await f.access.file(f.folder, 'read', ctx);
    await f.access.file(f.child, 'read', ctx, {sensitive:true});
    expect(f.prompt).toHaveBeenCalledTimes(2);
    if (duration !== 'request') f.access.close();
    for(const mode of ['supervised','full-access','supervised'] as const) {
      f.owner.mode = mode;
      await f.access.file(path.join(f.owner.workspace,'first'), 'write', ctx);
      await f.access.file(path.join(f.owner.workspace,'second'), 'write', ctx);
      await f.access.file(f.owner.workspace,'write',ctx,{mount:true});
    }
    expect(f.prompt).toHaveBeenCalledTimes(2);
    expect(f.access.list().some(r=>r.readOnly)).toBe(false);
  } finally { await f.close(); }
});
it('keeps older permanent reads conservative and only suspends read-only in full access', async () => {
  const f = await fixture();
  try {
    f.owner.workspace = f.folder;
    await f.access.add(f.child,'read');
    f.access.close();
    const db = new DatabaseSync(path.join(f.profile,'resource-access.sqlite'));
    db.exec('ALTER TABLE grants DROP COLUMN readOnly');
    db.close();
    const command = () => f.access.file(f.folder,'write',f.ctx,{mount:true});
    expect(f.access.list()[0].readOnly).toBe(true);
    await expect(command()).rejects.toThrow();
    f.owner.mode='full-access';
    await f.access.file(f.child,'write',f.ctx);
    await expect(command()).resolves.toBe('full-access');
    f.owner.mode='supervised';
    await expect(command()).rejects.toThrow();
    expect(f.prompt).not.toHaveBeenCalled();
  } finally { await f.close(); }
});
it('keeps manual read-only at the same path across atomic replacements and mode changes', async () => {
  const f = await fixture();
  try {
    f.owner.workspace = f.folder;
    await f.access.add(f.child, 'read');
    const replace = async () => {
      const tmp = path.join(f.folder, 'replacement');
      await writeFile(tmp, 'updated');
      await rename(tmp, f.child);
    };
    const edit = () => f.access.file(f.child, 'write', f.ctx);
    const command = () => f.access.file(f.folder, 'write', f.ctx, { mount: true });
    f.owner.mode = 'full-access';
    await edit();
    await replace();
    await command();
    await edit();
    expect(f.prompt).not.toHaveBeenCalled();
    f.owner.mode = 'supervised';
    await expect(command()).rejects.toThrow();
    await edit();
    expect(f.prompt).toHaveBeenCalledTimes(1);
    await replace();
    await f.access.file(f.child, 'write', { ...f.ctx, turn: new AbortController().signal });
    expect(f.prompt).toHaveBeenCalledTimes(2);
    await f.access.add(f.child, 'write');
    expect(f.access.list()).toEqual([expect.objectContaining({ level: 'write' })]);
    await command();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally {
    await f.close();
  }
});
it('restores a manual read-only folder after rebuilding its contents at the same path', async () => {
  const f = await fixture();
  try {
    f.owner.workspace = f.folder;
    const nested = path.dirname(f.child);
    const command = () => f.access.file(f.folder, 'write', f.ctx, { mount: true });
    await f.access.add(nested, 'read');
    f.owner.mode = 'full-access';
    await rename(nested, nested + '-old');
    await mkdir(nested);
    await writeFile(f.child, 'rebuilt');
    await f.access.file(f.child, 'write', f.ctx);
    await command();
    f.owner.mode = 'supervised';
    await f.access.file(f.child, 'read', f.ctx);
    await f.access.file(path.join(f.folder, 'sibling'), 'write', f.ctx);
    expect(f.prompt).not.toHaveBeenCalled();
    await expect(command()).rejects.toThrow();
    await f.access.file(nested, 'write', f.ctx);
    await f.access.file(f.child, 'write', f.ctx);
    expect(f.prompt).toHaveBeenCalledOnce();
    await f.access.file(f.child, 'write', { ...f.ctx, turn: new AbortController().signal });
    expect(f.prompt).toHaveBeenCalledTimes(2);
    await f.access.add(nested, 'write');
    expect(f.access.list()).toEqual([expect.objectContaining({ kind: 'folder', level: 'write' })]);
    await command();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally {
    await f.close();
  }
});
it('protects an explicit read-only child from wider workspace access and rechecks cancellation', async () => {
  const f = await fixture();
  try {
    f.owner.workspace = f.folder;
    await f.access.add(f.child, 'read');
    await f.access.file(f.child, 'read', f.ctx);
    expect(f.prompt).not.toHaveBeenCalled();
    await expect(f.access.file(f.folder, 'write', f.ctx, { mount: true })).rejects.toThrow();
    await f.access.file(f.child, 'write', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(1);
    const cancelled = new AbortController();
    cancelled.abort();
    await expect(f.access.file(f.child, 'write', { signal: cancelled.signal })).rejects.toThrow();
    expect(f.prompt).toHaveBeenCalledTimes(1);
  } finally {
    await f.close();
  }
});
it('rechecks queued requests when the current approval switches to full access', async () => {
  const f = await fixture();
  try {
    f.prompt.mockImplementationOnce(async () => {
      f.owner.mode = 'full-access';
      return true;
    });
    const modes = await Promise.all(
      [f.child, f.folder].map((file) => f.access.file(file, 'write', f.ctx)),
    );
    expect(modes).toEqual(['full-access', 'full-access']);
    expect(f.prompt).toHaveBeenCalledTimes(1);
    expect(f.access.list()).toEqual([]);
    f.owner.mode = 'supervised';
    await f.access.file(f.child, 'read', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally {
    await f.close();
  }
});

it.each(['always', 'request', 'task'] as const)(
  'shares %s directory access for new files only within the approved scope',
  async (duration) => {
    const f = await fixture();
    try {
      f.choice.duration = duration;
      const ctx = { ...f.ctx, task: 'item', taskId: 'sub_first' };
      const create = (name: string, context = ctx) =>
        f.access.handle({
          endpoint: 'local', verb: 'resource-access',
          args: JSON.stringify({ tool: 'portal_file_write',
            targets: [{ path: path.join(f.folder, name), level: 'write', create: true }] }),
        }, context.signal, async () => context);
      await Promise.all([create('first.txt'), create('second.txt')]);
      await f.access.file(f.child, 'write', ctx);
      expect(f.prompt).toHaveBeenCalledOnce();
      expect(f.prompt.mock.calls[0][0].resource).toMatchObject({
        kind: 'folder', label: f.folder, level: 'write',
      });
      expect(f.prompt.mock.calls[0][0].message).toContain('first.txt');
      const resumed = { ...ctx, turn: new AbortController().signal, taskId: 'sub_next' };
      await create('third.txt', resumed);
      expect(f.prompt).toHaveBeenCalledTimes(duration === 'request' ? 2 : 1);
      f.access.endTask(ctx.task);
      f.access.close();
      await create('fourth.txt', { ...resumed, task: 'other', taskId: 'sub_other' });
      expect(f.prompt).toHaveBeenCalledTimes(duration === 'always' ? 1 : duration === 'task' ? 2 : 3);
      expect(f.access.list()).toHaveLength(duration === 'always' ? 1 : 0);
    } finally { await f.close(); }
  },
);

it('offers only the immediate missing folder for parallel creates', async () => {
  const f = await fixture();
  try {
    const directory = path.join(f.folder, 'new project', 'assets');
    const create = (name: string) => f.access.handle({
      endpoint: 'local', verb: 'resource-access',
      args: JSON.stringify({ tool: 'portal_file_write',
        targets: [{ path: path.join(directory, name), level: 'write', create: true }] }),
    }, f.ctx.signal, async () => f.ctx);
    await Promise.all([create('cover.png'), create('notes.md')]);
    expect(f.prompt).toHaveBeenCalledOnce();
    expect(f.prompt.mock.calls[0][0].resource).toEqual({ kind: 'folder', label: directory, level: 'write' });
    await f.access.file(path.dirname(directory), 'read', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it.each(['always', 'request', 'task'] as const)(
  'reuses %s access after the first file creates its parent folder',
  async (duration) => {
    const f = await fixture();
    try {
      f.choice.duration = duration;
      const directory = path.join(f.folder, 'new project');
      const first = path.join(directory, 'index.html');
      const ctx = { ...f.ctx, task: 'item', taskId: 'sub_create' };
      const handle = (input: unknown) => f.access.handle({
        endpoint: 'local', verb: 'resource-access', args: JSON.stringify(input),
      }, ctx.signal, async () => ctx);
      const create = (file: string) => handle({
        tool: 'portal_file_write', targets: [{ path: file, level: 'write', create: true }],
      });
      await f.access.file(f.folder, 'read', ctx);
      const { previous } = JSON.parse(await create(first));
      await mkdir(directory);
      await writeFile(first, 'first');
      await handle({ committed: { previous, path: first } });
      await create(path.join(directory, 'style.css'));
      await create(path.join(directory, 'images', 'logo.png'));
      expect(f.prompt).toHaveBeenCalledTimes(2);
      expect(f.prompt.mock.calls[1][0].resource).toEqual({ kind: 'folder', label: directory, level: 'write' });
      expect(f.prompt.mock.calls[1][0].message).toContain(path.basename(first));
      if (duration === 'always') f.access.close();
      await f.access.file(first, 'write', { ...ctx, turn: new AbortController().signal, taskId: 'sub_resume' });
      expect(f.prompt).toHaveBeenCalledTimes(duration === 'request' ? 3 : 2);
      const beforeReplacement = f.prompt.mock.calls.length;
      await rename(directory, directory + '-old');
      await mkdir(directory);
      await create(path.join(directory, 'fresh.txt'));
      expect(f.prompt).toHaveBeenCalledTimes(beforeReplacement + 1);
    } finally { await f.close(); }
  },
);

it('does not bind a new folder to an unconfirmed write', async () => {
  const f = await fixture();
  try {
    const directory = path.join(f.folder, 'unconfirmed');
    await f.access.handle({
      endpoint: 'local', verb: 'resource-access',
      args: JSON.stringify({ tool: 'portal_file_write',
        targets: [{ path: path.join(directory, 'first'), level: 'write', create: true }] }),
    }, f.ctx.signal, async () => f.ctx);
    await mkdir(directory);
    await f.access.file(path.join(directory, 'second'), 'write', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it('keeps single-file requests narrow and skips all new-file prompts in full access', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'always';
    const write = (file: string, create?: boolean, sensitive = false) =>
      f.access.handle({
        endpoint: 'local', verb: 'resource-access',
        args: JSON.stringify({ tool: 'portal_file_write', targets: [{ path: file, level: 'write', create, sensitive }] }),
      }, f.ctx.signal, async () => f.ctx);
    await write(path.join(f.folder, 'legacy'));
    await write(f.child, true);
    await write(path.join(f.folder, 'not-yet-created', 'output'));
    await write(path.join(f.folder, 'private', 'secret'), true, true);
    expect(f.prompt).toHaveBeenCalledTimes(4);
    expect(f.access.list().every(rule => rule.kind === 'file')).toBe(true);
    await write(path.join(f.workspace, 'draft'), true);
    await write(path.join(f.workspace, 'new folder', 'draft'), true);
    f.owner.mode = 'full-access';
    await write(path.join(f.folder, 'new folder', 'draft'), true);
    await write(path.join(f.folder, 'report'), true);
    await write(path.join(f.folder, 'secret'), true, true);
    expect(f.prompt).toHaveBeenCalledTimes(4);
    expect(f.access.list()).toHaveLength(4);
  } finally { await f.close(); }
});

it('keeps the file identity through creation and reuses the folder for Pi until revoked', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'always';
    const first = path.join(f.folder, 'report.txt');
    const handle = (input: unknown) => f.access.handle({
      endpoint: 'local', verb: 'resource-access', args: JSON.stringify(input),
    }, f.ctx.signal, async () => f.ctx);
    const { previous } = JSON.parse(await handle({
      tool: 'export_document', targets: [{ path: first, level: 'write', create: true }],
    }));
    await writeFile(first, 'report');
    await handle({ committed: { previous, path: first } });
    f.access.close();
    const pi = { signal: f.ctx.signal, taskId: 'sub_pi', askPerRequest: true };
    await f.access.file(first, 'write', pi);
    await f.access.file(f.child, 'write', pi);
    await f.access.file(f.folder, 'write', f.ctx, { mount: true });
    expect(f.prompt).toHaveBeenCalledOnce();
    const [folder] = f.access.list();
    expect(folder).toMatchObject({ kind: 'folder', label: f.folder });
    f.choice.duration = 'request';
    await f.access.file(f.folder, 'write', pi, { mount: true });
    await f.access.file(f.child, 'write', f.ctx, { sensitive: true });
    await f.access.file(first, 'manage', f.ctx);
    expect(f.prompt).toHaveBeenCalledTimes(4);
    f.access.revoke(folder.id);
    await f.access.file(first, 'write', pi);
    expect(f.prompt).toHaveBeenCalledTimes(5);
  } finally { await f.close(); }
});

it('refuses a proposed create without blocking allowed writes under the offered folder', async () => {
  const f = await fixture();
  try {
    f.owner.workspace = path.dirname(f.child);
    const sibling = path.join(f.folder, 'existing');
    await writeFile(sibling, 'original');
    await f.access.add(sibling, 'write');
    f.choice.allow = false;
    const create = () => f.access.handle({
      endpoint: 'local', verb: 'resource-access',
      args: JSON.stringify({ tool: 'portal_file_write',
        targets: [{ path: path.join(f.folder, 'draft'), level: 'write', create: true }] }),
    }, f.ctx.signal, async () => f.ctx);
    await expect(create()).rejects.toThrow();
    expect(f.prompt.mock.calls[0][0].resource?.kind).toBe('folder');
    await expect(create()).rejects.toThrow();
    await f.access.file(f.child, 'write', f.ctx);
    await f.access.file(sibling, 'write', f.ctx);
    f.owner.mode = 'full-access';
    await expect(create()).resolves.toBe('full-access');
    expect(f.prompt).toHaveBeenCalledOnce();
  } finally { await f.close(); }
});

it('does not replace an explicit read-only folder or broaden across a blocked child', async () => {
  const f = await fixture();
  try {
    f.choice.duration = 'always';
    const create = (name: string) => f.access.handle({
      endpoint: 'local', verb: 'resource-access',
      args: JSON.stringify({ tool: 'portal_file_write',
        targets: [{ path: path.join(f.folder, name), level: 'write', create: true }] }),
    }, f.ctx.signal, async () => f.ctx);
    await f.access.add(f.folder, 'read');
    await create('report');
    expect(f.access.list()).toContainEqual(expect.objectContaining({ label: f.folder, readOnly: true }));
    f.access.revoke(f.access.list().find(r => r.kind === 'folder')!.id);
    await f.access.add(f.child, 'deny');
    await create('draft');
    expect(f.prompt.mock.calls.map(([input]) => input.resource?.kind)).toEqual(['file', 'file']);
    await expect(f.access.file(f.child, 'read', f.ctx)).rejects.toThrow();
  } finally { await f.close(); }
});

it('rechecks the new file after consent and releases queued creates in full access without saving', async () => {
  const f = await fixture();
  try {
    const create = (file: string) => f.access.handle({
      endpoint: 'local', verb: 'resource-access',
      args: JSON.stringify({ tool: 'portal_file_write', targets: [{ path: file, level: 'write', create: true }] }),
    }, f.ctx.signal, async () => f.ctx);
    const file = path.join(f.folder, 'draft');
    f.prompt.mockImplementationOnce(async input => {
      input.chooseAccess!('always');
      await writeFile(file, 'existing');
      return true;
    });
    await expect(create(file)).rejects.toThrow();
    expect(f.access.list()).toEqual([]);
    f.prompt.mockImplementationOnce(async () => {
      f.owner.mode = 'full-access';
      return true;
    });
    const results = await Promise.all([create(path.join(f.folder, 'new', 'a')), create(path.join(f.folder, 'new', 'b'))]);
    expect(results).toEqual(['full-access', 'full-access']);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    expect(f.access.list()).toEqual([]);
  } finally { await f.close(); }
});

it.each(['always', 'request', 'task'] as const)(
  'reuses %s access after creating a directory',
  async (duration) => {
    const f = await fixture();
    try {
      f.choice.duration = duration;
      const directory = path.join(f.folder, 'draft');
      const ctx = { ...f.ctx, task: 'project' };
      const handle = (input: unknown) =>
        f.access.handle(
          { endpoint: 'local', verb: 'resource-access', args: JSON.stringify(input) },
          ctx.signal,
          async () => ctx,
        );
      const { previous } = JSON.parse(
        await handle({
          tool: 'portal_file_manage',
          targets: [{ path: directory, level: 'write', directory: true }],
        }),
      );
      expect(f.prompt.mock.calls[0][0].resource?.kind).toBe('folder');
      await mkdir(directory);
      await handle({ committed: { previous, path: directory } });
      await f.access.file(path.join(directory, 'draft.txt'), 'write', ctx);
      expect(f.prompt).toHaveBeenCalledTimes(1);
      await rename(directory, directory + '-old');
      await mkdir(directory);
      await f.access.file(directory, 'read', ctx);
      expect(f.prompt).toHaveBeenCalledTimes(2);
    } finally {
      await f.close();
    }
  },
);
it('retains only permanent grants when an installation revision changes',async()=>{
  const f=await fixture();
  try {
    const call=(permit:string)=>f.access.handle({
      endpoint:'local',verb:'resource-access',args:JSON.stringify({tool:'draw',targets:[],applications:[['Sketch',permit]]}),
    },f.ctx.signal,async()=>f.ctx);
    await call('one:0');
    f.choice.duration='always';
    await call('one:1');
    expect(f.prompt).toHaveBeenCalledTimes(2);
    f.access.close();
    await call('one:3');
    expect(f.prompt).toHaveBeenCalledTimes(2);
    await call('two:3');
    expect(f.prompt).toHaveBeenCalledTimes(3);
    f.owner.mode='full-access';
    await call('third:4');
    expect(f.prompt).toHaveBeenCalledTimes(3);
  }finally{await f.close();}
});
it('shares approval across tools of one verified installation only', async () => {
  const f = await fixture();
  try {
    const call = (tool: string, permit: string) =>
      f.access.handle(
        {
          endpoint: 'local',
          verb: 'resource-access',
          args: JSON.stringify({ tool, targets: [], applications: [['Sketch', permit]] }),
        },
        f.ctx.signal,
        async () => f.ctx,
      );
    await call('portal_tools_reload', 'a:1');
    await call('draw', 'a:1');
    await call('erase', 'a:1');
    expect(f.prompt).toHaveBeenCalledTimes(1);
    expect(f.prompt.mock.calls[0][0].resource).toMatchObject({ kind: 'app', label: 'Sketch' });
    const { message, detail } = f.prompt.mock.calls[0][0];
    expect(message).toContain('Sketch');
    expect(message + detail).not.toMatch(/portal_|a:1|draw|erase/);
    await call('draw', 'b:1');
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally {
    await f.close();
  }
});

it('applies the same blocks to a released command, a new command and host input', async () => {
  const f = await fixture();
  try {
    const blocked = path.join(f.workspace, 'private');
    await writeFile(blocked, 'private');
    await f.access.add(blocked, 'deny');
    const host = () => f.access.file(f.folder, 'write', f.ctx, { mount: true });
    const input = () =>
      f.access.handle(
        {
          endpoint: 'local',
          verb: 'resource-access',
          args: JSON.stringify({ tool: 'portal_process', targets: [] }),
        },
        f.ctx.signal,
        async () => f.ctx,
      );
    f.prompt.mockImplementationOnce(async () => {
      f.owner.mode = 'full-access';
      return true;
    });
    await expect(host()).rejects.toThrow();
    await expect(host()).rejects.toThrow();
    await expect(input()).rejects.toThrow();
    f.access.revoke(f.access.list()[0].id);
    await expect(input()).resolves.toBe('full-access');
    await expect(host()).resolves.toBe('full-access');
    expect(f.prompt).toHaveBeenCalledOnce();
  } finally {
    await f.close();
  }
});

it('explains installation and model changes separately without exposing tool arguments', async () => {
  const f = await fixture();
  try {
    const setup = (action: string) =>
      f.access.handle(
        {
          endpoint: 'local',
          verb: 'resource-access',
          args: JSON.stringify({
            tool: 'portal_subagent_setup',
            targets: [],
            setup: action,
          }),
        },
        f.ctx.signal,
        async () => f.ctx,
      );
    await setup('install');
    await setup('install');
    await setup('configure');
    await setup('install-and-configure');
    const messages = f.prompt.mock.calls.map(([input]) => input.message);
    expect(new Set(messages).size).toBe(3);
    expect(messages.join(' ')).not.toContain('portal_');
    f.owner.mode = 'full-access';
    await setup('configure');
    expect(f.prompt).toHaveBeenCalledTimes(3);
  } finally {
    await f.close();
  }
});

it('checks both management targets before prompting and only asks for missing access', async () => {
  const f = await fixture();
  try {
    const destination = path.join(f.folder, 'target');
    const move = () => f.access.handle({
      endpoint: 'local', verb: 'resource-access',
      args: JSON.stringify({ tool: 'portal_file_manage', targets: [
        { path: f.child, level: 'manage' }, { path: destination, level: 'manage' },
      ] }),
    }, f.ctx.signal, async () => f.ctx);
    await f.access.add(destination, 'deny');
    for (const mode of ['supervised', 'full-access'] as const) {
      f.owner.mode = mode;
      await expect(move()).rejects.toThrow();
    }
    expect(f.prompt).not.toHaveBeenCalled();
    f.access.revoke(f.access.list()[0].id);
    f.owner.mode = 'supervised';
    await f.access.file(f.child, 'manage', f.ctx);
    await move();
    expect(f.prompt.mock.calls[1][0].resource).toEqual({ kind: 'file', label: destination, level: 'manage' });
    await move();
    expect(f.prompt).toHaveBeenCalledTimes(2);
  } finally { await f.close(); }
});

it.each(['request','task','always'] as const)('refreshes only the completed move destination for %s',async(duration)=>{
  const f=await fixture();
  try {
    f.choice.duration=duration;
    const destination=path.join(f.folder,'moved');
    const ctx={...f.ctx,taskId:'sub_move'};
    const handle=(value:unknown)=>f.access.handle({endpoint:'local',verb:'resource-access',args:JSON.stringify(value)},ctx.signal,async()=>ctx);
    const { previous }=JSON.parse(await handle({tool:'portal_file_manage',targets:[
      {path:f.child,level:'manage'},{path:destination,level:'write'},
    ]}));
    expect(previous).toBeTruthy();
    await rename(f.child,destination);
    await handle({committed:{path:destination,previous}});
    await f.access.file(destination,'read',ctx);
    expect(f.prompt).toHaveBeenCalledTimes(2);
    await rename(destination,f.child);
    await writeFile(destination,'replacement');
    await f.access.file(destination,'read',ctx);
    expect(f.prompt).toHaveBeenCalledTimes(3);
  }finally {await f.close();}
});
it('checks the current mode for host process input without showing a card', async () => {
  const f = await fixture();
  try {
    for (const mode of ['full-access', 'supervised'] as const) {
      f.owner.mode = mode;
      expect(
        await f.access.handle(
          {
            endpoint: 'local',
            verb: 'resource-access',
            args: JSON.stringify({ tool: 'portal_process', targets: [] }),
          },
          f.ctx.signal,
          async () => f.ctx,
        ),
      ).toBe(mode);
    }
    expect(f.prompt).not.toHaveBeenCalled();
  } finally {
    await f.close();
  }
});

it('does not block an independent workspace read behind a pending Pi write', async () => {
  const f = await fixture();
  let answer!: (value: boolean) => void;
  const held = new Promise<boolean>((resolve) => {
    answer = resolve;
  });
  f.prompt.mockImplementationOnce(async () => held);
  let reader: Promise<unknown> | undefined;
  const write = f.access.file(path.join(f.workspace, 'draft'), 'write', {
    ...f.ctx,
    taskId: 'sub_writer',
    askPerRequest: true,
  });
  try {
    await vi.waitFor(() => expect(f.prompt).toHaveBeenCalledOnce());
    reader = f.access.file(path.join(f.workspace, 'existing'), 'read', {
      ...f.ctx,
      taskId: 'sub_reader',
      askPerRequest: true,
    });
    const completed = vi.fn();
    reader = reader.then(completed);
    await vi.waitFor(() => expect(completed).toHaveBeenCalledWith('supervised'));
    expect(f.prompt).toHaveBeenCalledOnce();
  } finally {
    answer(true);
    await write;
    await reader;
    await f.close();
  }
});

it('reuses the earlier broader request when the narrower target resolves first', async () => {
  const f = await fixture();
  try {
    const parent = f.access.authorize(async () => {
      await new Promise((resolve) => setTimeout(resolve, 30));
      return { kind: 'app', key: 'same', label: 'Editor', level: 'write' };
    }, f.ctx);
    const child = f.access.authorize(
      { kind: 'app', key: 'same', label: 'Editor', level: 'read' },
      f.ctx,
    );
    await Promise.all([parent, child]);
    expect(f.prompt).toHaveBeenCalledTimes(1);
    expect(f.prompt.mock.calls[0][0].resource?.level).toBe('write');
  } finally {
    await f.close();
  }
});
