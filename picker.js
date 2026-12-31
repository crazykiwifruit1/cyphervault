const {ipcRenderer} = require('electron');
window.addEventListener('DOMContentLoaded', async () => {
  window.onkeydown = event => { if (event.key === 'Escape') window.close(); };
  const names = await ipcRenderer.invoke('pick');
  const select = document.querySelector('select');
  const hint = document.getElementById('hint');
  if (!names?.length) {
    select.disabled = true;
    hint.textContent = 'No saved profiles.';
    return;
  }
  for (const name of names) select.add(new Option(name, name));
  const type = document.createElement('button');
  type.textContent = 'Type Password';
  type.onclick = () => {
    type.disabled = true;
    ipcRenderer.invoke('pick', select.selectedIndex);
  };
  select.after(type);
  hint.textContent = 'Profiles loaded.';
  select.focus();
});
