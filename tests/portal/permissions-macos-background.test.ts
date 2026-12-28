import {expect,it,vi} from 'vitest';
import {mkdtemp,mkdir,readFile,rm} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {BackgroundPortal} from '../../desktop/main/portal/background';
import {SettingsStore} from '../../desktop/main/app/settings';
import {command,ps,windowsPowerShellScript} from '../../desktop/main/portal/command';
const {WebSocketServer}=createRequire(import.meta.url)('ws');
it.skipIf(!['darwin','win32'].includes(process.platform) || process.env.PORTAL_DESKTOP_NATIVE_PERMISSION_TESTS !== '1')('native background service retains the same process and enforces live permissions across reopen', async()=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'permission-review-launchd-'));
  const workspace=path.join(root,'workspace'); await mkdir(workspace);
  const server=new WebSocketServer({host:'127.0.0.1',port:0});
  let relay:any,generation=0,id=0;
  const pending=new Map<number,(value:any)=>void>();
  server.on('connection',(socket:any)=>{
    let ready=false;
    socket.on('message',(bytes:Buffer)=>{
      const msg=JSON.parse(bytes.toString());
      if(!ready){ready=true;relay=socket;generation++;socket.send(JSON.stringify({ok:true,relay_keepalive:'text-v1'}));return;}
      if(msg.type==='keepalive'){socket.send(JSON.stringify({type:'keepalive_ack'}));return;}
      pending.get(msg.id)?.(msg);pending.delete(msg.id);
    });
  });
  await new Promise<void>(r=>server.once('listening',r));
  async function call(name:string,args:object){
    return new Promise<any>((resolve,reject)=>{
      const requestId=++id;
      const timer=setTimeout(()=>reject(new Error('Tool timeout')),10000);
      pending.set(requestId,value=>{clearTimeout(timer);resolve(value);});
      relay.send(JSON.stringify({jsonrpc:'2.0',id:requestId,method:'tools/call',params:{name,arguments:args,_meta:{scene_id:'fixture'}}}));
    });
  }
  const profile=path.join(root,'profile');
  const windows=process.platform==='win32';
  const store=new SettingsStore(profile,{
    isEncryptionAvailable:()=>true,encryptString:value=>Buffer.from(value),decryptString:value=>value.toString(),
  }, path.resolve('resources',windows?'heart-portal.exe':'heart-portal'));
  const background=new BackgroundPortal(profile,undefined,process.platform,root);
  try{
    await store.save({...store.settings,workspace,portalName:'permission-review',kitsEnabled:false,
      connectionLink:`http://127.0.0.1:${server.address().port}/native-permission-review/?token=local-fixture`});
    await background.enable(store.settings,store.connection!);
    await vi.waitFor(()=>expect(generation).toBe(1),{timeout:20000});
    const oldRoot=background.installedService!.root;
    const pid=background.state.pid;
    expect(pid).toBeTruthy();
    const reopen=async(permissionMode:'supervised'|'full-access')=>{
      await store.save({...store.settings,permissionMode});
      const client=new BackgroundPortal(profile,undefined,process.platform,root);
      await client.discover(store.settings,store.connection!);
      await client.enable(store.settings,store.connection!);
      expect(client.installedService!.root).toBe(oldRoot);
      expect(client.state.pid).toBe(pid);
      expect(generation).toBe(1);
    };
    await reopen('full-access');
    expect((await call('portal_file_write',{path:'initial.txt',content:'full'})).result?.isError).not.toBe(true);
    expect(await readFile(path.join(workspace,'initial.txt'),'utf8')).toBe('full');
    await reopen('supervised');
    const runner=await readFile(path.join(oldRoot,windows?'run.ps1':'run.sh'),'utf8');
    const result=await call('portal_file_write',{path:'after-downgrade.txt',content:'still writable'});
    expect(runner).toContain('supervised');
    await expect(readFile(path.join(workspace,'after-downgrade.txt'))).rejects.toMatchObject({code:'ENOENT'});
    expect(JSON.stringify(result)).toContain('Background access is disabled');
  }finally{
    await background.disable();
    if(windows && background.installedService) {
      const script=windowsPowerShellScript(`Unregister-ScheduledTask -TaskName ${ps(background.label)} -Confirm:$false`);
      await command('powershell.exe',['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')]);
    } else if(background.installedService)await rm(background.installedService.file,{force:true});
    for(const socket of server.clients)socket.terminate();
    await new Promise<void>(r=>server.close(()=>r()));
    await rm(root,{recursive:true,force:true});
  }
},180000);
