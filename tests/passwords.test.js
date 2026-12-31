const test = require('node:test');
const assert = require('node:assert/strict');
const {generate,check} = require('../passwords');
const {connect} = require('../client');

test('memorable generation respects both sliders and original thresholds',()=>{
  for(let strength=1; strength<=10; strength++) for(const length of [4,16,64]) {
    const password = generate({length,strength});
    assert.equal(password.length,length);
    assert.equal(/[0-9]/.test(password),strength>=3);
    assert.equal(/[^a-z0-9]/i.test(password),strength>=5);
    assert.equal(/[A-Z]/.test(password),strength>=4);
    assert.match(password,/^[b-df-hj-npr-tv-z][aeiou]/i);
  }
});
test('invalid generator requests',()=>{
  for(const strength of [0,11,1.5]) assert.throws(()=>generate({length:16,strength}));
  for(const length of [null,undefined,3,65,4.5,'16']) assert.throws(()=>generate({length}));
});
test('report strength examples',()=>{
  assert.equal(check('123').score,0);
  const strong = check('ga73h94E)&*TH8j');
  assert.equal(strong.score,4);
  assert.ok(strong.time);
});
test('remote vault requires an HTTPS origin',async()=>{
  for(const url of ['http://example.org','https://example.org/path','https://user@example.org'])
    await assert.rejects(connect(null,url),/HTTPS/);
});

test('syllable count produces whole syllables plus a digit and symbol', () => {
  for (const syllables of [4, 6, 8, 32]) {
    const password = generate({syllables});
    assert.equal(password.length, syllables * 3 + 2);
    assert.match(password, /^([bcdfghjklmnprstvwz][aeiou][bcdfghjklmnprstvwz])+[0-9][^a-z0-9]$/i);
    assert.match(password, /[A-Z]/);
  }
  for (const syllables of [3, 33, 4.5, '6', null])
    assert.throws(() => generate({syllables}));
});
