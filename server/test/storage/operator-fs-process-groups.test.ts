import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, mkdir, writeFile, readFile, rm, open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { once } from "node:events";
import { afterEach, expect, it } from "vitest";

const DEADLINE_MS = 10_000; // Ten seconds bounds fixture startup and orphan reaping.
const STREAM_BYTES = 128 * 1024 * 1024; // A sparse 128 MiB file keeps the real tar pair active for the signal.
const roots: string[] = [];
const children: ChildProcess[] = [];
const descendants = new Set<number>();
const loader = createRequire(import.meta.url).resolve("tsx");
const storage = fileURLToPath(new URL("../../src/storage/", import.meta.url));
const owner = { uid: process.getuid!(), gid: process.getgid!() };
async function running(pid: number): Promise<boolean> {
  try {
    if (process.platform === "linux") return (await readFile(`/proc/${pid}/stat`, "utf8")).split(") ")[1]!.split(" ")[0] !== "Z";
    process.kill(pid, 0); return true;
  } catch { return false; }
}
afterEach(async () => {
  for (const child of children.splice(0)) {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit"); child.kill("SIGKILL"); await exited;
    }
  }
  for (const pid of descendants) if (await running(pid)) process.kill(pid, "SIGKILL");
  const until = Date.now() + DEADLINE_MS;
  while (Date.now() < until && (await Promise.all([...descendants].map(running))).some(Boolean)) await new Promise(resolve => setTimeout(resolve, 20));
  descendants.clear();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});
async function fixture(mode: "change" | "transfer" | "both") {
  const root = await mkdtemp(join(tmpdir(), "pg-")); roots.push(root);
  const source = join(root, "source");
  const handle = await open(source, "wx");
  try { await handle.truncate(STREAM_BYTES); } finally { await handle.close(); }
  await writeFile(join(root, "rename-source"), "original");
  await mkdir(join(root, "stage"));
  const preload = join(root, "observer.mjs");
  await writeFile(preload, `import fs from 'node:fs'; import {syncBuiltinESMExports} from 'node:module';
process.getgroups=()=>[process.getgid()]; const rename=fs.promises.rename;
fs.promises.rename=async(...args)=>{process.send?.({phase:'change'}); await new Promise(resolve=>setTimeout(resolve,1000));return rename(...args)};
syncBuiltinESMExports();`);
  const driver = join(root, "parent.mts");
  await writeFile(driver, `import cp from 'node:child_process'; import {syncBuiltinESMExports} from 'node:module';
const root=${JSON.stringify(root)}; const owner=${JSON.stringify(owner)}; const mode=${JSON.stringify(mode)};
const pids=[]; const started={change:false,transfer:false}; let beginTransfer; const transferStart=new Promise(resolve=>{beginTransfer=resolve});
function ready(phase){started[phase]=true; if(phase==='change')beginTransfer(); if((mode==='both'&&started.change&&started.transfer)||mode===phase)process.send({ready:true,pids});}
const fork=cp.fork;
cp.fork=(file,args,options)=>{const child=fork(file,args,{...options,execArgv:[...options.execArgv,'--import',${JSON.stringify(preload)}]});pids.push(child.pid);process.send({pids});child.on('message',m=>{if(m.phase==='change')ready('change')});return child;};
syncBuiltinESMExports();
process.on('SIGINT',()=>{}); process.geteuid=()=>0;
const {operatorChange,closeOperatorFilesystem}=await import(${JSON.stringify(join(storage, "operator-fs.ts"))});
const {pipeTreeArchive}=await import(${JSON.stringify(join(storage, "operator-fs-transfer.ts"))});
const actions=[];
if(mode!=='transfer')actions.push(operatorChange({op:'rename',path:root+'/rename-source',base:root,destination:root+'/renamed',destinationBase:root},owner));
if(mode!=='change')actions.push((mode==='both'?transferStart:Promise.resolve()).then(()=>pipeTreeArchive({path:root+'/source',owner},root+'/stage',owner,{start:(file,args,options)=>{const child=cp.spawn(file,args,options);pids.push(child.pid);process.send({pids});if(args[0]==='-xpf')child.once('spawn',()=>ready('transfer'));return child;}})));
try {await Promise.all(actions); await closeOperatorFilesystem(); process.send({done:true});}
catch(error){process.send({error:String(error)});process.exitCode=1;}
finally {process.disconnect();}
`);
  const child = spawn(process.execPath, ["--import", loader, driver], { cwd: root, detached: true, stdio: ["ignore", "ignore", "pipe", "ipc"], env: { PATH: process.env.PATH, LANG: "C" } });
  children.push(child);
  let diagnostic = ""; child.stderr!.on("data", bytes => { diagnostic += String(bytes); });
  const messages: any[] = [];
  child.on("message", (message: any) => { messages.push(message); for (const pid of message.pids ?? []) if (Number.isSafeInteger(pid)) descendants.add(pid); });
  async function waitFor(key: string) {
    const until = Date.now() + DEADLINE_MS;
    while (!messages.some(message => message[key])) {
      if (Date.now() >= until || child.exitCode !== null || messages.some(message => message.error)) throw new Error(`Fixture did not report ${key}: ${JSON.stringify(messages)} ${diagnostic}`);
      await new Promise(resolve => setTimeout(resolve, 20)); // Poll fixture IPC at fifty observations per second.
    }
    return messages.find(message => message[key]);
  }
  const ready = await waitFor("ready");
  for (const pid of ready.pids) descendants.add(pid);
  return { child, root, waitFor };
}

it.each(["change", "transfer"] as const)("a parent-group interrupt permits its %s to complete", async mode => {
  const { child, root, waitFor } = await fixture(mode);
  process.kill(-child.pid!, "SIGINT");
  await waitFor("done");
  if (mode === "change") expect(await readFile(join(root, "renamed"), "utf8")).toBe("original");
  else {
    const file = await open(join(root, "stage", "source"), "r");
    try { expect((await file.stat()).size).toBe(STREAM_BYTES); }
    finally { await file.close(); }
  }
}, DEADLINE_MS * 2);

it("parent loss closes the helper channel and both tar pipes within the reaping bound", async () => {
  const { child } = await fixture("both");
  expect(descendants.size).toBe(3); // One helper and the two real tar processes.
  expect(await Promise.all([...descendants].map(running))).toEqual([true, true, true]);
  const exited = once(child, "exit"); child.kill("SIGKILL"); await exited;
  const until = Date.now() + DEADLINE_MS;
  while (Date.now() < until && (await Promise.all([...descendants].map(running))).some(Boolean)) {
    await new Promise(resolve => setTimeout(resolve, 20)); // Poll only the fixture's own process ids.
  }
  expect(await Promise.all([...descendants].map(running))).toEqual([false, false, false]);
}, DEADLINE_MS * 2);
