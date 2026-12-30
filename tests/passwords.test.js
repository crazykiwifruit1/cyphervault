const test = require('node:test');
const assert = require('node:assert/strict');
const {generate,check} = require('../passwords');
const {connect} = require('../client');

test('every generator option, including both length boundaries',()=>{
  for(let flags=0; flags<16; flags++) for(const length of [4,16,64]) {
    const opts = {length,numbers:flags&1,symbols:flags&2,capitals:flags&4,memorable:flags&8};
    const password = generate(opts);
    assert.equal(password.length,length);
    assert.match(password,/[a-z]/);
    assert.equal(/[0-9]/.test(password),!!opts.numbers);
    assert.equal(/[^a-z0-9]/i.test(password),!!opts.symbols);
    assert.equal(/[A-Z]/.test(password),!!opts.capitals);
    if(opts.memorable) assert.match(password,/^[b-df-hj-npr-tv-z][aeiou]/i);
  }
});
test('invalid generator requests',()=>{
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
