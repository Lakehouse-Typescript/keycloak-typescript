import { directoryFields } from '../ldap/ldap-validation.js';
import type { FastifyRequest } from 'fastify';
import { escape } from '../browser/browser-page.js';
import { fail, object, params, strings } from '../http.js';
import type { Realm } from '../model.js';
import {
  type ProfileValues,
  profileFields,
  profileInput,
  properties,
  valuesOf,
  ProfileError,
} from './user-profile.js';

const builtins = new Map([
  ['username', ['Username', 'username']],
  ['email', ['Email', 'email']],
  ['firstName', ['First name', 'given-name']],
  ['lastName', ['Last name', 'family-name']],
]);
function fieldName(key: string) {
  return ['password', 'password-confirm', 'termsAccepted', 'decision', 'cancel-aia', 'session_code'].includes(
    key,
  )
    ? 'user.attributes.' + key
    : key;
}
type Label = (key: string, fallback: string) => string;
export function profileForm(
  realm: Realm,
  scope: string,
  label: Label,
  existing?: ProfileValues,
  invite?: string,
  protectEmail = false,
  reviewing = false,
) {
  const lines: string[] = [];
  const groups = new Set<string>();
  const directory = directoryFields(existing);
  for (const field of profileFields(realm, 'user', scope, !!existing && !reviewing)) {
    if (field.name === 'username' && realm.registrationEmailAsUsername) continue;
    if (!existing && field.readOnly) continue;
    const key = field.name;
    const id = escape(fieldName(key));
    const locked =
      field.readOnly ||
      !!(directory?.readOnly && directory.mapped.has(key)) ||
      (key === 'email' && !!(invite || protectEmail));
    const required =
      field.required ||
      (key === 'email' && (realm.registrationEmailAsUsername || realm.verifyEmail || !!invite));
    const values = existing ? valuesOf(existing, key) : invite && key === 'email' ? [invite] : [];
    const [title, autocomplete] = builtins.get(key) ?? [key, 'off'];
    const translate = (value: string) =>
      value.startsWith('$' + '{') && value.endsWith('}')
        ? label(value.slice(2, -1), title ?? key)
        : escape(value);
    const caption = field.displayName ? translate(field.displayName) : escape(title ?? key);
    const annotations = field.annotations ?? {};
    const options = field.validations?.options?.options as string[] | undefined;
    if (field.group && !groups.has(field.group)) {
      const group = realm.profile.groups.find((g) => g.name === field.group);
      if (typeof group?.displayHeader === 'string')
        lines.push('<h2>' + translate(group.displayHeader) + '</h2>');
      if (typeof group?.displayDescription === 'string')
        lines.push('<p>' + translate(group.displayDescription) + '</p>');
      groups.add(field.group);
    }
    const attr =
      ' id="' +
      id +
      '" name="' +
      id +
      '"' +
      (locked ? ' readonly' : '') +
      (required && !locked ? ' required' : '');
    lines.push('<label for="' + id + '">' + caption + '</label>');
    if (typeof annotations.inputHelperTextBefore === 'string')
      lines.push('<p>' + translate(annotations.inputHelperTextBefore) + '</p>');
    if (options && !locked) {
      lines.push('<select' + attr + (field.multivalued ? ' multiple' : '') + '>');
      if (!field.multivalued) lines.push('<option value=""></option>');
      for (const option of options)
        lines.push(
          '<option value="' +
            escape(option) +
            '"' +
            (values.includes(option) ? ' selected' : '') +
            '>' +
            escape(option) +
            '</option>',
        );
      lines.push('</select>');
    } else if (annotations.inputType === 'textarea' || field.multivalued) {
      lines.push('<textarea' + attr + '>' + escape(values.join('\n')) + '</textarea>');
    } else {
      const type =
        key === 'email' || annotations.inputType === 'email'
          ? 'email'
          : annotations.inputType === 'html5-date' || annotations.inputType === 'date'
            ? 'date'
            : annotations.inputType === 'number'
              ? 'number'
              : 'text';
      const max = Number(field.validations?.length?.max ?? (builtins.has(key) ? 255 : 65535));
      lines.push(
        '<input' +
          attr +
          ' type="' +
          type +
          '" autocomplete="' +
          autocomplete +
          '" maxlength="' +
          max +
          '"' +
          (values.length ? ' value="' + escape(values[0]!) + '"' : '') +
          '>',
      );
    }
    if (typeof annotations.inputHelperTextAfter === 'string')
      lines.push('<p>' + translate(annotations.inputHelperTextAfter) + '</p>');
  }
  return lines.join('');
}
export function profileSubmission(req: FastifyRequest, realm: Realm, scope: string, existing: boolean) {
  if (!req.headers['content-type']?.startsWith('application/x-www-form-urlencoded'))
    fail(415, 'Expected a form');
  const raw = { ...object(req.body) };
  const attributes: Record<string, string[]> = Object.create(null);
  for (const field of profileFields(realm, 'user', scope, existing)) {
    if (builtins.has(field.name) || field.readOnly) continue;
    const key = fieldName(field.name);
    if (!Object.hasOwn(raw, key)) continue;
    const value = raw[key];
    attributes[field.name] =
      typeof value === 'string' ? (field.multivalued ? value.split(/\r?\n/) : [value]) : strings(value);
    delete raw[key];
  }
  return { data: params(raw), attributes };
}
export function submittedProfile(
  realm: Realm,
  scope: string,
  data: Record<string, string>,
  attributes: Record<string, string[]>,
  existing?: ProfileValues,
  reviewing = false,
) {
  const values = Object.fromEntries(
    properties.filter((k) => Object.hasOwn(data, k)).map((k) => [k, data[k]]),
  );
  return profileInput(
    realm,
    'user',
    { ...values, attributes },
    existing,
    scope,
    reviewing ? 'review' : 'form',
  );
}
export function profileMessage(error: ProfileError) {
  const first = error.errors[0]!;
  const label = String(first.params[0]);
  return 'Check the value for ' + (label.startsWith('$' + '{') ? first.field : label) + '.';
}

// Echo only editable fields. A failed form cannot overwrite the provider's protected values.
export function reviewRetry(
  realm: Realm,
  scope: string,
  draft: ProfileValues,
  data: Record<string, string>,
  attributes: Record<string, string[]>,
): ProfileValues {
  const result = { ...draft, attributes: { ...draft.attributes } };
  for (const field of profileFields(realm, 'user', scope, false)) {
    if (field.readOnly) continue;
    const key = field.name;
    if (key === 'email' || key === 'username' || key === 'firstName' || key === 'lastName') {
      if (data[key] !== undefined) result[key] = data[key];
    } else if (attributes[key] !== undefined) result.attributes[key] = attributes[key];
  }
  return result;
}
