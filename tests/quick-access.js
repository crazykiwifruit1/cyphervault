const assert = require('node:assert/strict');
const delay = () => new Promise(resolve => setTimeout(resolve, 50));

module.exports = async function testAccounts({client, native, quickAccess, picker}) {
  const master = 'Synthetic test login 45!';
  const inserted = [];
  native.insert = async (_, password, signal) => {
    assert.equal(signal, client.sessionSignal());
    assert.equal(signal.aborted, false);
    inserted.push(password);
  };
  await client.register('first', master);
  await client.register('second', master);
  await client.login('first', master);
  await client.store({profile:'Shared', username:'one', password:'first secret'});
  await client.store({profile:'Only first', username:'one', password:'private'});

  // A change of login while Hello is pending must cancel that request.
  native.verify = async () => client.login('second', master);
  await quickAccess();
  assert.equal(picker(), null);
  assert.deepEqual(inserted, []);
  await client.store({profile:'Shared', username:'two', password:'second secret'});
  native.verify = async () => {};
  await quickAccess();
  const wc = picker().webContents;
  for (let i=0; i<60; i++) {
    if (await wc.executeJavaScript('!!document.querySelector("button")')) break;
    await delay();
  }
  assert.equal(await wc.executeJavaScript('document.title'), 'Choose Profile');
  assert.deepEqual(await wc.executeJavaScript('Array.from(document.querySelectorAll("option"), o => o.text)'), ['Shared']);
  assert.equal(await wc.executeJavaScript('document.querySelector("#hint").textContent'), 'Profiles loaded.');
  wc.executeJavaScript('document.querySelector("button").click()').catch(()=>{});
  for (let i=0; i<60 && !inserted.length; i++) await delay();
  assert.deepEqual(inserted, ['second secret']);

  await quickAccess();
  const oldPicker = picker();
  assert.ok(oldPicker);
  await client.logout();
  for (let i=0; i<60 && !oldPicker.isDestroyed(); i++) await delay();
  assert.ok(oldPicker.isDestroyed());
  assert.deepEqual(inserted, ['second secret']);
  console.log('Account switch, same-name profiles and logout passed');
};
