const {app, BrowserWindow, ipcMain, globalShortcut, Tray, Menu, nativeImage, dialog, powerMonitor} = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {connect} = require('./client');
const passwords = require('./passwords');
const native = require('./quick');

const testing = process.argv.includes('--smoke-test');
if (testing) app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(),'cv-test-')));
const file = name => path.join(app.getPath('userData'),name);
let win, client, shortcut = '', popup, busy = false;

let tray, quitting = false;

function showVault() {
  if (!win || win.isDestroyed()) return;
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
}

function lockVault() {
  if (client.session()) client.logout().catch(() => {});
}

function setupTray() {
  // Draw a small padlock in BGRA for the Windows notification area.
  const pixels = Buffer.alloc(16 * 16 * 4);
  for (let y = 0; y < 16; y++) for (let x = 0; x < 16; x++) {
    const ring = Math.hypot(x - 7.5, y - 5);
    if (y <= 6 && ring >= 2.5 && ring <= 5)
      pixels.writeUInt32LE(0xff50bad4, 4 * (16 * y + x));
    if (x >= 1 && x <= 14 && y >= 6 && y <= 14)
      pixels.writeUInt32LE((x === 7 || x === 8) && y >= 9 && y <= 12
        ? 0xff382d84 : 0xff50bad4, 4 * (16 * y + x));
  }
  tray = new Tray(nativeImage.createFromBitmap(pixels, {width:16, height:16}));
  tray.setToolTip('CypherVault');
  tray.on('click', showVault);
  tray.setContextMenu(Menu.buildFromTemplate([
    {label:'Open CypherVault', click:showVault},
    {label:'Lock', click:lockVault},
    {type:'separator'},
    {label:'Quit', click:() => app.quit()}
  ]));
  let firstClose = true;
  win.on('close', event => {
    if (quitting) return;
    event.preventDefault();
    win.hide();
    if (firstClose) {
      firstClose = false;
      tray.displayBalloon({title:'CypherVault is still running',
        content:'Closing keeps your session active. Right-click the tray lock to lock or quit.'});
    }
  });
}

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
  popup?.close();
  if (win && !win.isDestroyed()) win.webContents.send('lock');
}

async function quickAccess() {
  if (busy || popup) return;
  const signal = client.sessionSignal();
  if (!signal) { showVault(); return; }
  if (win.isFocused()) return;
  busy = true;
  try {
    const target = await native.capture();
    if (signal.aborted) return;
    await native.verify();
    if (signal.aborted) return;
    const names = (await client.profiles()).map(record => record.profile);
    if (signal.aborted) return;
    const picker = createWindow('picker.js',{width:410,height:365,alwaysOnTop:true,show:false});
    picker.setMenu(Menu.buildFromTemplate([
      {label:'File', submenu:[{role:'close'}]},
      {label:'Edit', submenu:[{role:'selectAll'}]},
      {label:'View', submenu:[{role:'resetZoom'},{role:'zoomIn'},{role:'zoomOut'}]},
      {label:'Window', submenu:[{role:'minimize'},{role:'zoom'}]},
      {label:'Help', submenu:[{label:'Press Esc to cancel', enabled:false}]}
    ]));
    picker.setAutoHideMenuBar(false);
    picker.setMenuBarVisibility(true);
    popup = picker;
    const close = () => picker.close();
    const timeout = setTimeout(close,30000);
    signal.addEventListener('abort', close, {once:true});
    let selected = false;
    picker.once('closed',()=>{
      clearTimeout(timeout);
      signal.removeEventListener('abort', close);
      ipcMain.removeHandler('pick');
      popup = null;
    });
    ipcMain.handle('pick',async (event,index)=>{
      if (signal.aborted || selected || event.senderFrame !== picker.webContents.mainFrame) return;
      if (index === undefined) return names;
      if (!Number.isInteger(index) || !names[index]) return;
      selected = true;
      busy = true;
      picker.close();
      try {
        // Revalidate the session and look up the selected name, never a stale row number.
        const records = await client.profiles();
        if (signal.aborted) return;
        const record = records.find(item => item.profile === names[index]);
        if (!record) throw Error('Profile no longer available.');
        await native.insert(target,record.password,signal);
      } catch {
        if (!signal.aborted) dialog.showErrorBox('CypherVault','Insertion stopped. Check the profile and original field.');
      } finally { busy = false; }
    });
    await picker.loadFile('ui/picker.html');
    if (!testing && !picker.isDestroyed()) picker.show();
  } catch (e) {
    popup?.close();
    if (testing) throw e;
    if (!signal.aborted) dialog.showErrorBox('Quick Access',e.message);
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
  const {stop,sessionSignal,...api} = client;
  const methods = {...api,...passwords,shortcut:()=>shortcut,setShortcut};
  win = createWindow('preload.js',{width:840,height:660,minWidth:380,minHeight:500,show:!testing});
  ipcMain.handle('vault',async (event,name,...args)=>{
    if (event.senderFrame !== win.webContents.mainFrame || !Object.hasOwn(methods,name))
      return {error:'Access denied.'};
    try { return {value:await methods[name](...args)}; }
    catch(e) { return {error:e.message}; }
  });
  if (!testing && process.platform === 'win32') {
    setupTray();
    let key = 'Control+Shift+P';
    if (fs.existsSync(file('shortcut.txt'))) key = fs.readFileSync(file('shortcut.txt'),'utf8').trim();
    try { setShortcut(key); }
    catch { dialog.showErrorBox('Quick Access','Shortcut unavailable. Select another in Settings.'); }
  }
  powerMonitor.on('lock-screen',lockVault);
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
      assert.equal(await wc.executeJavaScript('document.querySelector("select").value'),record.profile);
      wc.executeJavaScript('document.querySelector("button").click()').catch(()=>{});
      for(let i=0; !inserted && i<50; i++) await new Promise(resolve=>setTimeout(resolve,50));
      assert.deepEqual(inserted,{target:'synthetic-target',password:record.password});
      console.log('Quick Access picker passed (simulated Windows operations)');
    });
    console.log('Renderer smoke test passed');
    client.stop();
    client = await connect(file('accounts.sqlite3'), null, lock, () => app.exit(1));
    await require('./tests/quick-access')({client, native, quickAccess, picker:()=>popup});
    app.quit();
  }
}

app.on('before-quit',()=>{ quitting = true; });
app.on('will-quit',()=>{tray?.destroy();globalShortcut.unregisterAll();client?.stop();});
if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance',showVault);
  app.whenReady().then(start).catch(error=>{
    if (testing) console.error(error);
    else dialog.showErrorBox('CypherVault could not start',error.message);
    client?.stop();
    app.exit(1);
  });
}
