const { randomInt } = require('node:crypto');
const zxcvbn = require('zxcvbn');
const pick = alphabet => alphabet[randomInt(alphabet.length)];
const lower = 'abcdefghijklmnopqrstuvwxyz';
const upper = lower.toUpperCase();
const digits = '0123456789';
const special = '!@#$%^&*()-_=+?';

function generate({length, numbers, symbols, capitals, memorable}) {
  if (!Number.isInteger(length) || length < 4 || length > 64)
    throw Error('Choose a length from 4 to 64.');
  const extras = [numbers && digits, symbols && special].filter(Boolean);
  if (memorable) {
    const parts = ['bcdfghjklmnprstvwz', 'aeiou', 'bcdfghjklmnprstvwz'];
    const letters = Array.from({length: length - extras.length}, (_, i) => pick(parts[i % 3]));
    if (capitals) {
      const i = randomInt(letters.length);
      letters[i] = letters[i].toUpperCase();
    }
    for (const group of extras) letters.push(pick(group));
    return letters.join('');
  }
  const groups = [lower, ...extras];
  if (capitals) groups.push(upper);
  const alphabet = groups.join('');
  const chars = groups.map(pick);
  while (chars.length < length) chars.push(pick(alphabet));
  for (let i = chars.length - 1; i; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function check(password) {
  if (typeof password !== 'string' || password.length > 100)
    throw Error('Check up to 100 characters at a time.');
  const result = zxcvbn(password);
  return {score: result.score, time: result.crack_times_display.offline_fast_hashing_1e10_per_second,
    warning: result.feedback.warning, suggestions: result.feedback.suggestions};
}
module.exports = {generate, check};
