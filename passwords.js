const { randomInt } = require('node:crypto');
const zxcvbn = require('zxcvbn');
const pick = alphabet => alphabet[randomInt(alphabet.length)];
const digits = '0123456789';
const special = '!@#$%^&*()-_=+?';

function generate({length, strength = 5, syllables}) {
  if (syllables !== undefined) {
    if (!Number.isInteger(syllables) || syllables < 4 || syllables > 32)
      throw Error('Choose 4 to 32 syllables.');
    length = syllables * 3 + 2;
    strength = 5;
  }
  if (!Number.isInteger(length) || length < 4 || length > (syllables === undefined ? 64 : 98))
    throw Error('Choose a length from 4 to 64.');
  if (!Number.isInteger(strength) || strength < 1 || strength > 10)
    throw Error('Choose a strength from 1 to 10.');
  // Original thresholds, using syllables as described in the final report.
  const extras = [];
  if (strength >= 3) extras.push(pick(digits));
  if (strength >= 5) extras.push(pick(special));
  const parts = ['bcdfghjklmnprstvwz', 'aeiou', 'bcdfghjklmnprstvwz'];
  const letters = Array.from({length: length - extras.length}, (_, i) => pick(parts[i % 3]));
  if (strength >= 4) {
    const capital = randomInt(letters.length);
    for (let i = 0; i < letters.length; i++) {
      if (i === capital || randomInt(10) < strength - 4) letters[i] = letters[i].toUpperCase();
    }
  }
  if (syllables !== undefined) return letters.join("") + extras.join("");
  for (const extra of extras) {
    const boundary = 3 * (1 + randomInt(Math.ceil(letters.length / 3)));
    letters.splice(boundary, 0, extra);
  }
  return letters.join('');
}

function check(password) {
  if (typeof password !== 'string' || password.length > 100)
    throw Error('Check up to 100 characters at a time.');
  const result = zxcvbn(password);
  return {score: result.score, time: result.crack_times_display.offline_fast_hashing_1e10_per_second,
    warning: result.feedback.warning, suggestions: result.feedback.suggestions};
}
module.exports = {generate, check};
