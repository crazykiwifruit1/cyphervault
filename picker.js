const {ipcRenderer} = require('electron');
window.addEventListener('DOMContentLoaded',async()=>{
  const names = await ipcRenderer.invoke('pick');
  const list = document.querySelector('main');
  if (!names.length) list.append('No saved profiles.');
  names.forEach((name,index)=>{
    const button = document.createElement('button');
    button.textContent = name;
    button.onclick = ()=>ipcRenderer.invoke('pick',index);
    const row = document.createElement('p');
    row.append(button);
    list.append(row);
  });
  window.onkeydown = event=>{if(event.key==='Escape') window.close();};
});
