import { mkdtemp, mkdir, writeFile, rm, rename } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { expect, it, vi } from 'vitest';
import { ResourceAccess } from '../../desktop/main/portal/access';
import type { ApprovalPrompt } from '../../desktop/main/chat/tool-approval';
import type { AccessDuration, PermissionMode } from '../../desktop/shared/security';

async function fixture() {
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
  const access = new ResourceAccess(profile, () => owner, prompt);
  const ctx = { turn: new AbortController().signal, signal: new AbortController().signal };
  return {
    access,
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
