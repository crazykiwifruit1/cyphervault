const {spawn} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const path = require('node:path');

async function connect(database, remote, onLock, onExit) {
  let base, child, cookie = '', username = null, expiration;
  let sessionController;
  const headers = {'Content-Type':'application/json'};
  if (remote) {
    const url = new URL(remote);
    if (url.protocol !== 'https:' || url.href !== url.origin + '/')
      throw Error('CV_SERVER must be an HTTPS origin.');
    base = url.origin;
  } else {
    const python = process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python';
    child = spawn(path.join(__dirname,'.venv',python), ['local_server.py'], {
      cwd:__dirname, windowsHide:true, env:{...process.env,CV_DB_PATH:database},
      stdio:['pipe','pipe','inherit']
    });
    child.stdin.on('error', () => {});
    headers['X-Vault-Client'] = randomBytes(32).toString('hex');
    child.stdin.write(headers['X-Vault-Client'] + '\n');
    const port = await new Promise((resolve,reject) => {
      child.once('error',reject);
      child.once('exit',()=>reject(Error('Local server failed to start.')));
      child.stdout.once('data', data => resolve(Number(data.toString().trim())));
    });
    if (!Number.isInteger(port) || port < 1) throw Error('Invalid local port.');
    child.once('exit', () => { if (!child.killed) onExit(); });
    base = 'http://127.0.0.1:' + port;
  }
  function lock() {
    sessionController?.abort();
    sessionController = undefined;
    clearTimeout(expiration);
    cookie = '';
    username = null;
    onLock();
  }
  async function request(route, body) {
    const session = cookie;
    const response = await fetch(base + '/api/' + route, {
      headers: {...headers, Cookie:session}, redirect:'error', signal:AbortSignal.timeout(12000),
      method:body ? 'POST' : 'GET', body:JSON.stringify(body)
    });
    const data = await response.json();
    if (route !== 'logout' && cookie !== session) throw Error('Session changed.');
    if (!response.ok) {
      if (response.status === 401 && session && data.error === 'Login required') lock();
      throw Error(data.error || 'Request failed.');
    }
    if (route === 'login') {
      const value = response.headers.getSetCookie().find(v=>v.startsWith('cv_session='));
      if (!value) throw Error('Server did not create a session.');
      clearTimeout(expiration);
      sessionController?.abort();
      sessionController = new AbortController();
      cookie = value.split(';')[0];
      username = body.username.trim();
      expiration = setTimeout(lock, 30*60*1000);
    }
    return data;
  }
  return {
    sessionSignal:()=>sessionController?.signal,
    session:()=>username,
    register:(username,password)=>request('register',{username,password}),
    login:(username,password)=>request('login',{username,password}),
    logout:async()=>{const pending = request('logout',{}); lock(); await pending;},
    profiles:async()=> (await request('profiles')).profiles,
    store:record=>request('profile/store',record),
    remove:profile=>request('profile/delete',{profile}),
    deleteAccount:async password=>{await request('account/delete',{password}); lock();},
    stop:()=>{sessionController?.abort(); clearTimeout(expiration); child?.kill();}
  };
}
module.exports = {connect};
