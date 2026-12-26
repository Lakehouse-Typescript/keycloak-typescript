import assert from 'node:assert/strict';
import { post } from './fixture.mjs';
export const cookie = (page) =>
  page.headers
    .getSetCookie()
    .map((header) => header.split(';')[0])
    .filter((value) => !value.endsWith('='))
    .join('; ');
export async function submit(page, fields, prior = '') {
  const html = await page.clone().text();
  const action = html.match(/action="([^"]+)"/)[1];
  const hidden = Object.fromEntries(
    [...html.matchAll(/type="hidden" name="([^"]+)" value="([^"]+)"/g)].map((m) => [m[1], m[2]]),
  );
  return post(
    action.replaceAll('&amp;', '&'),
    { ...hidden, ...fields },
    { cookie: [cookie(page), prior].filter(Boolean).join('; ') },
  );
}

export async function visitPushed(url, issuer) {
  const first = await fetch(url, { redirect: 'manual' });
  if (first.status !== 302) return { page: first };
  const next = new URL(first.headers.get('location'));
  assert.equal(next.origin + next.pathname, issuer + '/login-actions/authenticate');
  const prior = cookie(first);
  return { page: await fetch(next, { headers: { cookie: prior }, redirect: 'manual' }), prior };
}
