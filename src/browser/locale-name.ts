import { fail, string } from '../http.js';

export function localeName(value: unknown) {
  const name = string(value, 'locale', 64);
  if (!/^[a-zA-Z]{2,8}(?:[-_][a-zA-Z0-9]{1,8})*$/.test(name)) fail(400, 'Invalid locale');
  return name;
}
