import { expect, it, vi } from 'vitest';
import { ApprovalDialogs } from '../../desktop/main/chat/approval-dialogs';
it('binds a single response to its request and rejects stale replies', async () => {
  const publish = vi.fn(); const dialogs = new ApprovalDialogs(publish);
  const waiting = dialogs.request({ title:'test', message:'run', detail:'command', scope:'turn', signal:new AbortController().signal });
  expect(dialogs.current()).toMatchObject({ scope: 'turn' });
  const id = dialogs.current()!.id;
  expect(() => dialogs.answer('forged', true)).toThrow();
  dialogs.answer(id, true);
  expect(await waiting).toBe(true);
  expect(dialogs.current()).toBeNull();
  expect(() => dialogs.answer(id, true)).toThrow();
  expect(publish).toHaveBeenLastCalledWith(null);
});
const prompt = (signal=new AbortController().signal) => ({title:'test',message:'run',detail:'command',signal,livePermissionMode:true});
it('waits past a minute and only accepts the visible request once', async () => {
  vi.useFakeTimers();
  try {
    const publish=vi.fn();
    const dialogs=new ApprovalDialogs(publish);
    const first=dialogs.request(prompt());
    const id=dialogs.current()!.id;
    const second=dialogs.request({...prompt(),detail:'different'});
    await vi.advanceTimersByTimeAsync(125000);
    expect(dialogs.current()!.id).toBe(id);
    expect(publish).toHaveBeenCalledTimes(1);
    dialogs.answer(id,true);
    expect(await first).toBe(true);
    expect(()=>dialogs.answer(id,true)).toThrow();
    const next=dialogs.current()!;
    expect(next.detail).toBe('different');
    dialogs.answer(next.id,false);
    expect(await second).toBe(false);
  } finally { vi.useRealTimers(); }
});
it('requires a fresh decision on scope change and releases cancelled callers', async () => {
  let endpoint='a';
  const controller=new AbortController();
  const dialogs=new ApprovalDialogs(()=>{},undefined,()=>endpoint);
  const first=dialogs.request(prompt(controller.signal));
  const id=dialogs.current()!.id;
  dialogs.renewScope();
  expect(()=>dialogs.answer(id,true)).toThrow();
  expect(dialogs.current()?.scopeChanged).toBe(true);
  controller.abort();
  await expect(first).rejects.toThrow();
  const second=dialogs.request(prompt());
  const previous=dialogs.current()!.id;
  endpoint='b';
  expect(()=>dialogs.answer(previous,true)).toThrow();
  await expect(second).rejects.toThrow();
  expect(dialogs.current()).toBeNull();
});

it('accepts a temporary grant only on the exact trusted computer request', async () => {
  const dialogs = new ApprovalDialogs(() => {});
  const spoofed = dialogs.request({ ...prompt(), tool: 'portal_computer' });
  const id = dialogs.current()!.id;
  expect(() => dialogs.answer(id, 'allow-turn')).toThrow();
  dialogs.answer(id, false);
  expect(await spoofed).toBe(false);
  const allowTurn = vi.fn();
  const approved = dialogs.request({ ...prompt(), computer: { allowTurn, followsPortal: () => true } });
  expect(dialogs.current()?.canAllowTurn).toBe(true);
  expect(dialogs.current()).not.toHaveProperty('computer');
  expect(() => dialogs.answer(id, 'allow-turn')).toThrow();
  dialogs.answer(dialogs.current()!.id, 'allow-turn');
  expect(await approved).toBe(true);
  expect(allowTurn).toHaveBeenCalledOnce();
});

it('releases current and queued Portal prompts without publishing the next card', async () => {
  const publish = vi.fn();
  const dialogs = new ApprovalDialogs(publish);
  const first = dialogs.request({ ...prompt(), portal: true });
  const queued = dialogs.request({ ...prompt(), computer: { followsPortal: () => true } });
  const old = dialogs.request({ ...prompt(), portal: true, livePermissionMode: false });
  const id = dialogs.current()!.id;
  dialogs.releasePortalRequests();
  expect(dialogs.current()).toBeNull();
  expect(publish.mock.calls.map(([card]) => card?.id)).toEqual([id, undefined]);
  expect(() => dialogs.answer(id,true)).toThrow();
  await expect(old).rejects.toThrow();
  expect(await Promise.all([first, queued])).toEqual([true,true]);
});

it('releases pending Portal resources on full access without accepting independent adapter prompts',async()=>{
 const dialogs=new ApprovalDialogs(vi.fn());
 const chooseAccess=vi.fn();
 const first=dialogs.request({...prompt(),chooseAccess});
 const id=dialogs.current()!.id;
 const external=dialogs.request(prompt());
 const last=dialogs.request({...prompt(),chooseAccess});
 expect(()=>dialogs.answer(id,true)).toThrow();
 dialogs.releasePortalRequests();
 await expect(Promise.all([first,last])).resolves.toEqual([true,true]);
 expect(chooseAccess).not.toHaveBeenCalled();
 expect(()=>dialogs.answer(id,'always')).toThrow();
 dialogs.answer(dialogs.current()!.id,false);
 expect(await external).toBe(false);
});
