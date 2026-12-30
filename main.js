const {app, BrowserWindow, ipcMain, globalShortcut, clipboard, dialog, powerMonitor} = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {connect} = require('./client');
const passwords = require('./passwords');
const native = require('./quick');

const testing = process.argv.includes('--smoke-test');
if (testing) app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(),'cv-test-')));
const file = name => path.join(app.getPath('userData'),name);
let win, client, shortcut = '', popup, busy = false, generation = 0, clearCopy;

function createWindow(preload, options) {
  const window = new BrowserWindow({...options,autoHideMenuBar:true,
    webPreferences:{preload:path.join(__dirname,preload),sandbox:true,contextIsolation:true,
      nodeIntegration:false,devTools:false}});
  window.setMenu(null);
  window.webContents.setWindowOpenHandler(()=>({action:'deny'}));
  window.webContents.on('will-navigate', e=>e.preventDefault());
  return window;
}

function lock() {
  generation++;
  popup?.close();
  clearCopy?.();
  if (win && !win.isDestroyed()) win.webContents.send('lock');
}

function copy(text) {
  clearCopy?.();
  clipboard.writeText(text);
  const timer = setTimeout(()=>clearCopy?.(),30000);
  clearCopy = () => {
    clearTimeout(timer);
    if (clipboard.readText() === text) clipboard.clear();
    clearCopy = null;
  };
}

async function quickAccess() {
  if (busy || popup) return;
  if (!client.session()) { win.show(); win.focus(); return; }
  if (win.isFocused()) return;
  busy = true;
  const current = generation;
  try {
    const target = await native.capture();
    await native.verify();
    if (generation !== current) return;
    const profiles = await client.profiles();
    if (generation !== current) return;
    const picker = createWindow('picker.js',{width:420,height:480,alwaysOnTop:true,show:false});
    popup = picker;
    const timeout = setTimeout(()=>picker.close(),30000);
    picker.once('closed',()=>{
      clearTimeout(timeout);
      ipcMain.removeHandler('pick');
      popup = null;
    });
    ipcMain.handle('pick',async (event,index)=>{
      if (event.senderFrame !== picker.webContents.mainFrame || generation !== current) return;
      if (index === undefined) return profiles.map(r=>r.profile);
      if (!Number.isInteger(index) || !profiles[index]) return;
      busy = true;
      picker.close();
      try { await native.insert(target,profiles[index].password); }
      catch { dialog.showErrorBox('CypherVault','Insertion stopped. Check the original field and try again.'); }
      finally { busy = false; }
    });
    await picker.loadFile('ui/picker.html');
    if (!testing && !picker.isDestroyed()) picker.show();
  } catch (e) {
    popup?.close();
    if (testing) throw e;
    if (current === generation) dialog.showErrorBox('Quick Access',e.message);
  } finally { busy = false; }
}

function setShortcut(value) {
  if (value === shortcut) return shortcut;
  if (!/^(?:(?:Control|Ctrl|Shift|Alt|Super|CommandOrControl)\+){1,4}(?:[A-Z0-9]|F(?:[1-9]|1[0-9]|2[0-4]))$/i.test(value)
      || !globalShortcut.register(value,quickAccess))
    throw Error('Choose an available shortcut such as Control+Shift+P.');
  try { fs.writeFileSync(file('shortcut.txt'),value); }
  catch (e) { globalShortcut.unregister(value); throw e; }
  if (shortcut) globalShortcut.unregister(shortcut);
  shortcut = value;
  return value;
}

async function start() {
  client = await connect((!testing && process.env.CV_DB_PATH) || file('vault.sqlite3'), testing ? null : process.env.CV_SERVER,lock,()=>{
    lock();
    dialog.showErrorBox('CypherVault','The local server stopped. Please reopen CypherVault.');
    app.quit();
  });
  const {stop,...api} = client;
  const methods = {...api,...passwords,copy,shortcut:()=>shortcut,setShortcut};
  win = createWindow('preload.js',{width:1100,height:820,minWidth:380,minHeight:500,show:!testing});
  ipcMain.handle('vault',async (event,name,...args)=>{
    if (event.senderFrame !== win.webContents.mainFrame || !Object.hasOwn(methods,name))
      return {error:'Access denied.'};
    try { return {value:await methods[name](...args)}; }
    catch(e) { return {error:e.message}; }
  });
  if (!testing && process.platform === 'win32') {
    let key = 'Control+Shift+P';
    if (fs.existsSync(file('shortcut.txt'))) key = fs.readFileSync(file('shortcut.txt'),'utf8').trim();
    try { setShortcut(key); }
    catch { dialog.showErrorBox('Quick Access','Shortcut unavailable. Select another in Settings.'); }
  }
  powerMonitor.on('lock-screen',()=>{if(client.session()) client.logout().catch(()=>{});});
  win.once('closed',()=>app.quit());
  await win.loadFile('ui/index.html');
  if (testing) {
    await require('./tests/renderer')(win, async () => {
      const assert = require('node:assert/strict');
      const [record] = await client.profiles();
      let inserted;
      native.capture = async () => 'synthetic-target';
      native.verify = async () => {};
      native.insert = async (target, password) => { inserted = {target,password}; };
      await quickAccess();
      assert.ok(popup);
      const wc = popup.webContents;
      for (let i=0; i<50; i++) {
        if (await wc.executeJavaScript('!!document.querySelector("button")')) break;
        await new Promise(resolve=>setTimeout(resolve,50));
      }
      assert.equal(await wc.executeJavaScript('document.querySelector("button").textContent'),record.profile);
      wc.executeJavaScript('document.querySelector("button").click()').catch(()=>{});
      for(let i=0; !inserted && i<50; i++) await new Promise(resolve=>setTimeout(resolve,50));
      assert.deepEqual(inserted,{target:'synthetic-target',password:record.password});
      console.log('Quick Access picker passed (simulated Windows operations)');
    });
    console.log('Renderer smoke test passed');
    app.quit();
  }
}

app.on('will-quit',()=>{globalShortcut.unregisterAll();clearCopy?.();client?.stop();});
if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance',()=>win?.show());
  app.whenReady().then(start).catch(error=>{
    if (testing) console.error(error);
    else dialog.showErrorBox('CypherVault could not start',error.message);
    client?.stop();
    app.exit(1);
  });
}
