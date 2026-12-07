/** Test-only PTY driver. Python's stdlib supplies openpty; no runtime dependency is added. */
import { spawn } from 'node:child_process';
import { CCDIST_MAIN } from './ccdist.js';

const DRIVER = String.raw`
import os,pty,sys,select,time,fcntl,termios,struct,signal,re
pid,fd=pty.fork()
if pid==0:
 os.chdir(sys.argv[3]);os.execv(sys.argv[1],[sys.argv[1],sys.argv[2],'run'])
fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',36,120,0,0))
start=time.monotonic();screen=b'';trust_at=None;sent=set();exiting=False
try:
 while time.monotonic()-start<70:
  ready,_,_=select.select([fd],[],[],.1)
  if ready:
   try: data=os.read(fd,65536)
   except OSError: break
   if not data: break
   os.write(1,data);screen+=data
   clean=re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]',b' ',screen)
   clean=re.sub(rb'\s+',b' ',clean)
   if sys.argv[4]=='preflight' and b'Choose the text style' in clean:
    os.kill(pid,signal.SIGTERM);exiting=True;break
   if b'trust this folder' in clean and trust_at is None: trust_at=time.monotonic()+1
  if trust_at is not None:
   elapsed=time.monotonic()-trust_at
   for sec,key in [(0,b'\x1b[B'),(1,b'\r'),(9,b'/status\r'),(12,b'\x1b'),(14,b'/usage\r'),(21,b'\x1b'),(23,b'/exit\r')]:
    if elapsed>=sec and sec not in sent: os.write(fd,key);sent.add(sec)
 else: raise Exception('native PTY session timed out')
finally:
 # Drain output while the launcher revokes its session and deletes run state.
 until=time.monotonic()+12
 fd_open=True
 while time.monotonic()<until:
  ready,_,_=select.select([fd] if fd_open else [],[],[],.1)
  if ready:
   try: data=os.read(fd,65536)
   except OSError: data=b''
   if not data: fd_open=False
   else: os.write(1,data)
  done,status=os.waitpid(pid,os.WNOHANG)
  if done: break
 else:
  os.killpg(pid,signal.SIGKILL);os.waitpid(pid,0)
  raise Exception('launcher did not finish cleanup')
`;

export function runTty(env: NodeJS.ProcessEnv, cwd: string, mode: 'preflight' | 'interactive'): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-u', '-c', DRIVER, process.execPath, CCDIST_MAIN, cwd, mode], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.on('data', (d: Buffer) => { output += d.toString(); });
    child.stderr.on('data', (d: Buffer) => { output += d.toString(); });
    child.on('error', reject);
    child.on('close', (code) => code === 0 ? resolve(output) : reject(new Error(`PTY driver exit ${code}: ${output}`)));
  });
}

export function terminalText(s: string): string {
  return s.replace(/\x1b\][^\x07]*\x07/g, '').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, ' ').replace(/\s+/g, ' ');
}
