const {contextBridge,ipcRenderer} = require('electron');
const api = {};
for (const method of ['session','register','login','logout','profiles','store','remove',
  'deleteAccount','generate','check','copy','shortcut','setShortcut']) {
  api[method] = (...args) => ipcRenderer.invoke('vault',method,...args).then(result=>{
    if (result.error) throw Error(result.error);
    return result.value;
  });
}
api.onLock = callback => ipcRenderer.on('lock',()=>callback());
contextBridge.exposeInMainWorld('vault',api);
