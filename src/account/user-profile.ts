import { selectLocale } from '../browser/localization.js';
import { isoDate, localDate } from './profile-date.js';
import { directoryFields } from '../ldap/ldap-validation.js';
import { validMailbox } from '../mail/mail.js';
import { RE2JS } from 're2js';
import { domainToASCII } from 'node:url';
import { fail, object, string, strings } from '../http.js';
import type { Data, Realm, User } from '../model.js';

export const properties = ['username', 'email', 'firstName', 'lastName'] as const;
type Role = 'admin' | 'user';
type Access = { view: string[]; edit: string[] };
interface Condition {
  roles?: string[];
  scopes?: string[];
}
export interface ProfileField {
  name: string;
  displayName?: string;
  permissions?: Access;
  required?: Condition;
  selector?: Condition;
  group?: string;
  multivalued: boolean;
  annotations?: Data;
  validations?: Record<string, Data>;
}
export interface ProfileConfig {
  attributes: ProfileField[];
  groups: (Data & { name: string })[];
  unmanagedAttributePolicy?: 'ADMIN_VIEW' | 'ADMIN_EDIT' | 'ENABLED';
}
export function defaultProfile(master: boolean, upgrade = false): ProfileConfig {
  const both = ['admin', 'user'];
  return {
    attributes: properties.map((name) => {
      const validations: Record<string, Data> = { length: { max: 255 } };
      if (name === 'username') {
        validations.length = { min: 3, max: 255 };
        validations['username-prohibited-characters'] = {};
        validations['up-username-not-idn-homograph'] = {};
      } else if (name === 'email') validations.email = {};
      else validations['person-name-prohibited-characters'] = {};
      return {
        name,
        displayName: '$' + '{' + name + '}',
        permissions: { view: both, edit: both },
        validations,
        multivalued: false,
        ...(!master && name !== 'username' ? { required: { roles: ['user'] } } : {}),
      };
    }),
    groups: [
      {
        name: 'user-metadata',
        displayHeader: 'User metadata',
        displayDescription: 'Attributes, which refer to user metadata',
      },
    ],
    ...(upgrade ? { unmanagedAttributePolicy: 'ADMIN_EDIT' } : {}),
  };
}

function roles(value: unknown) {
  const names = strings(value ?? []);
  if (names.some((n) => n !== 'user' && n !== 'admin')) fail(400, 'Invalid profile role');
  return [...new Set(names)];
}
function condition(value: unknown, selector = false) {
  const raw = object(value);
  return {
    ...(!selector && raw.roles != null ? { roles: roles(raw.roles) } : {}),
    ...(raw.scopes != null ? { scopes: strings(raw.scopes) } : {}),
  };
}
function consentRecord(name: string) {
  return name === 'terms_and_conditions' || name === 'TERMS_AND_CONDITIONS';
}
function internal(name: string) {
  return (
    ['prototype', 'constructor', '__proto__'].includes(name) ||
    name.startsWith('kc.') ||
    name.startsWith('LDAP_')
  );
}
function unique(raw: unknown, seen: Set<string>) {
  const name = string(raw, 'name');
  if (!/^[\p{L}\p{N}_.-]+$/u.test(name) || internal(name)) fail(400, 'Invalid profile name: ' + name);
  if (seen.has(name)) fail(400, 'Duplicate profile definition: ' + name);
  seen.add(name);
  return name;
}
const validators = new Set([
  'length',
  'email',
  'integer',
  'double',
  'pattern',
  'options',
  'multivalued',
  'uri',
  'iso-date',
  'local-date',
  'not-blank',
  'not-empty',
  'username-prohibited-characters',
  'up-username-not-idn-homograph',
  'person-name-prohibited-characters',
]);
function rules(value: unknown) {
  const result: Record<string, Data> = Object.create(null);
  for (const [id, settings] of Object.entries(object(value))) {
    if (!validators.has(id)) fail(400, 'Unknown profile validator: ' + id);
    const v = object(settings);
    if (['length', 'integer', 'double', 'multivalued'].includes(id)) {
      for (const key of ['min', 'max']) {
        const x = v[key];
        if (x == null) continue;
        if (
          !['string', 'number'].includes(typeof x) ||
          !String(x).trim() ||
          !Number.isFinite(Number(x)) ||
          (id !== 'double' && !Number.isSafeInteger(Number(x))) ||
          (['length', 'multivalued'].includes(id) && Number(x) < 0)
        )
          fail(400, 'Invalid ' + id + ' range');
      }
      if (Number(v.min) > Number(v.max)) fail(400, 'Invalid ' + id + ' range');
    }
    if (id === 'pattern') {
      const pattern = string(v.pattern, 'pattern', 2048);
      try {
        RE2JS.compile(pattern);
      } catch {
        fail(400, 'Invalid profile pattern');
      }
    }
    if (id === 'options' && !strings(v.options).length) fail(400, 'Empty option list');
    result[id] = v;
  }
  return result;
}
export function parseProfile(raw: unknown): ProfileConfig {
  const body = object(raw);
  const fields = new Set<string>(),
    names = new Set<string>();
  const groups = body.groups ?? [];
  if (!Array.isArray(body.attributes) || !Array.isArray(groups)) fail(400, 'Invalid profile configuration');
  const config: ProfileConfig = {
    groups: groups.map((item) => {
      const group = object(item);
      return {
        name: unique(group.name, names),
        ...(typeof group.displayHeader === 'string' ? { displayHeader: group.displayHeader } : {}),
        ...(typeof group.displayDescription === 'string'
          ? { displayDescription: group.displayDescription }
          : {}),
        ...(group.annotations ? { annotations: object(group.annotations) } : {}),
      };
    }),
    attributes: [],
  };
  for (const rawField of body.attributes) {
    const input = object(rawField),
      name = unique(input.name, fields);
    const field: ProfileField = { name, multivalued: input.multivalued === true };
    if (input.multivalued != null && typeof input.multivalued !== 'boolean')
      fail(400, 'Invalid multivalued setting');
    if (field.multivalued && isProperty(name)) fail(400, 'Only custom attributes can have multiple values');
    if (input.group != null && input.group !== '') {
      field.group = string(input.group, 'group');
      if (!names.has(field.group)) fail(400, 'Unknown profile group: ' + field.group);
    }
    if (input.permissions != null) {
      const access = object(input.permissions);
      field.permissions = { view: roles(access.view), edit: roles(access.edit) };
    }
    if (input.displayName != null && typeof input.displayName === 'string')
      field.displayName = input.displayName;
    if (input.annotations != null) field.annotations = object(input.annotations);
    if (input.selector != null) field.selector = condition(input.selector, true);
    if (input.required != null) field.required = condition(input.required);
    if (input.validations != null) field.validations = rules(input.validations);
    config.attributes.push(field);
  }
  for (const name of ['username', 'email'])
    if (!fields.has(name)) fail(400, 'Missing profile field: ' + name);
  const policy = body.unmanagedAttributePolicy;
  if (policy != null) {
    if (policy !== 'ENABLED' && policy !== 'ADMIN_EDIT' && policy !== 'ADMIN_VIEW')
      fail(400, 'Invalid unmanaged attribute policy');
    config.unmanagedAttributePolicy = policy;
  }
  return config;
}

function isProperty(name: string): name is (typeof properties)[number] {
  return properties.some((p) => p === name);
}
function enabled(field: ProfileField, role: Role, scope: string) {
  const selected = field.selector?.scopes;
  return role === 'admin' || !selected?.length || selected.some((s) => scope.split(' ').includes(s));
}
export function profileFields(realm: Realm, role: Role, scope = '', existing = true) {
  const names = scope.split(' ');
  return realm.profile.attributes
    .filter((f) => enabled(f, role, scope) && f.permissions?.view.includes(role))
    .map((f) => {
      const { required } = f;
      const readOnly =
        (role === 'user' && consentRecord(f.name)) ||
        !f.permissions?.edit.includes(role) ||
        (f.name === 'username' &&
          (realm.registrationEmailAsUsername || (existing && !realm.editUsernameAllowed)));
      const needed =
        required &&
        (!required.roles?.length || required.roles.includes(role)) &&
        (!required.scopes?.length || required.scopes.some((s) => names.includes(s)));
      const requiredField =
        realm.registrationEmailAsUsername && (f.name === 'username' || f.name === 'email')
          ? f.name === 'email'
          : f.name === 'username' || !!needed;
      return { ...f, readOnly, required: requiredField };
    });
}
function builtInLocale(realm: Realm) {
  return (
    realm.internationalizationEnabled && !realm.profile.attributes.some((field) => field.name === 'locale')
  );
}

// The account and admin APIs expose this field independently of the login form.
function apiFields(realm: Realm, role: Role, scope: string, existing: boolean) {
  const fields = profileFields(realm, role, scope, existing);
  if (builtInLocale(realm))
    fields.push({
      name: 'locale',
      displayName: 'locale',
      multivalued: false,
      required: false,
      readOnly: false,
    });
  return fields;
}
export function profileMetadata(
  realm: Realm,
  role: Role,
  scope = '',
  existing = true,
  updateEmail = false,
  user?: User,
) {
  const directory = directoryFields(user);
  const attributes = apiFields(realm, role, scope, existing).map(
    ({ name, displayName, required, group, multivalued, readOnly, annotations, validations }) => {
      const email = role === 'user' && name === 'email';
      const validators: Record<string, Data> = Object.fromEntries(
        Object.entries(validations ?? {}).map(([id, v]) => [id, { 'ignore.empty.value': true, ...v }]),
      );
      if (!multivalued && !(name === 'locale' && builtInLocale(realm)))
        validators.multivalued = { max: '1' } as Data;
      return {
        name,
        displayName,
        required,
        group,
        multivalued,
        validators,
        readOnly:
          readOnly ||
          !!(directory?.readOnly && directory.mapped.has(name)) ||
          (email && (updateEmail || realm.registrationEmailAsUsername)),
        annotations: email
          ? { ...annotations, ...(updateEmail ? { 'kc.required.action.supported': true } : {}) }
          : annotations,
      };
    },
  );
  return { attributes, groups: realm.profile.groups };
}

export function unmanaged(realm: Realm, user: User, role: Role = 'admin') {
  const mapped = role === 'user' ? directoryFields(user)?.mapped : undefined;
  if (!realm.profile.unmanagedAttributePolicy) return {};
  const known = new Set(realm.profile.attributes.map((f) => f.name));
  if (builtInLocale(realm)) known.add('locale');
  return Object.fromEntries(
    Object.entries(user.attributes).filter(
      ([key, values]) =>
        !internal(key) && !mapped?.has(key) && !known.has(key) && values.some((x) => x.trim()),
    ),
  );
}
export function visibleUser(realm: Realm, user: User, role: Role = 'admin', scope = '') {
  const allowed = new Set(apiFields(realm, role, scope, true).map((f) => f.name));
  const extra =
    role === 'admin' || realm.profile.unmanagedAttributePolicy === 'ENABLED'
      ? unmanaged(realm, user, role)
      : {};
  const result = {
    ...user,
    ...(user.federationLink && role === 'admin' ? { origin: user.federationLink } : {}),
    attributes: {
      ...extra,
      ...(user.federationLink && role === 'admin'
        ? Object.fromEntries(
            Object.entries(user.attributes).filter(([key]) =>
              ['LDAP_ID', 'LDAP_ENTRY_DN', 'createTimestamp', 'modifyTimestamp'].includes(key),
            ),
          )
        : {}),
      ...Object.fromEntries(Object.entries(user.attributes).filter(([key]) => allowed.has(key))),
    },
  };
  for (const name of ['firstName', 'lastName', 'email'] as const) if (!allowed.has(name)) delete result[name];
  return result;
}

export type ProfileValues = Pick<
  User,
  'username' | 'email' | 'firstName' | 'lastName' | 'attributes' | 'federationLink'
>;
export function valuesOf(user: ProfileValues, name: string): string[] {
  if (isProperty(name)) return user[name] ? [user[name]!] : [];
  return Object.hasOwn(user.attributes, name) ? user.attributes[name]! : [];
}

interface Problem {
  field: string;
  errorMessage: string;
  params: unknown[];
}
export class ProfileError extends Error {
  constructor(
    readonly errors: Problem[],
    readonly account: boolean,
    readonly status = 400,
  ) {
    super(errors[0]!.errorMessage);
    if (account)
      this.errors = errors.map((e) => ({
        ...e,
        params: e.params.map((p) => (p == null ? null : String(p))),
      }));
  }
  response() {
    if (!this.account && this.errors.length === 1) return this.errors[0];
    return { ...(this.errors.length === 1 ? this.errors[0] : {}), errors: this.errors };
  }
}
function validate(
  field: Omit<ProfileField, 'required'>,
  values: string[],
  required: boolean,
  role: Role,
  realm: Realm,
  profile?: ProfileValues,
  submitted = values,
): Problem[] {
  const name = field.name;
  const issues = new Map<string, Problem>();
  const error = (errorMessage: string, ...params: unknown[]) => {
    if (!issues.has(errorMessage))
      issues.set(errorMessage, {
        field: name,
        errorMessage,
        params: [role === 'admin' ? name : field.displayName || name, ...params],
      });
  };
  if (!values.some((v) => v.trim()) && required) error('error-user-attribute-required');
  const rules = field.validations ?? {};
  if (rules['not-empty'] && !submitted.length) error('error-empty', '[]');
  if (rules['not-blank']) {
    const blank = submitted.find((v) => /^[\x00-\x20]*$/.test(v));
    if (blank !== undefined || !submitted.length) error('error-invalid-blank', blank ?? '[]');
  }
  const min = Number(rules.multivalued?.min ?? 0),
    max = field.multivalued ? Number(rules.multivalued?.max ?? Infinity) : 1;
  if (values.length > max || values.length < min)
    error('error-invalid-multivalued-size', min, Number.isFinite(max) ? max : null);
  for (const value of values) {
    if (value.includes('\0') || value.length > 65535) {
      error('error-invalid-value');
      break;
    }
    for (const [type, v] of Object.entries(rules)) {
      const low = Number(v.min ?? -Infinity),
        high = Number(v.max ?? Infinity);
      switch (type) {
        case 'length': {
          const size =
            v['trim-disabled'] === true || v['trim-disabled'] === 'true' ? value.length : value.trim().length;
          if (size < low || size > high)
            error(
              v.max == null
                ? 'error-invalid-length-too-short'
                : v.min == null
                  ? 'error-invalid-length-too-long'
                  : 'error-invalid-length',
              v.min ?? null,
              v.max ?? null,
            );
          break;
        }
        case 'email':
          if (!validMailbox(value) || !domainToASCII(value.split('@')[1]!))
            error('error-invalid-email', value);
          break;
        case 'options':
          if (!(v.options as string[]).includes(value)) error('error-invalid-value');
          break;
        case 'integer':
        case 'double': {
          const num = Number(value);
          if (
            !Number.isFinite(num) ||
            (type === 'integer'
              ? !/^[+-]?\d+$/.test(value) || !Number.isSafeInteger(num)
              : !/^[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(value))
          )
            error('error-invalid-number');
          else if (num < low || num > high) {
            const bound = (n: number) =>
              !Number.isFinite(n) ? null : type === 'double' && Number.isInteger(n) ? n.toFixed(1) : n;
            error(
              v.max == null
                ? 'error-number-out-of-range-too-small'
                : v.min == null
                  ? 'error-number-out-of-range-too-big'
                  : 'error-number-out-of-range',
              bound(low),
              bound(high),
            );
          }
          break;
        }
        case 'pattern':
          if (!RE2JS.compile(v.pattern as string).matches(value))
            error(
              typeof v['error-message'] === 'string' ? v['error-message'] : 'error-pattern-no-match',
              v.pattern,
            );
          break;
        case 'uri':
          if (!URL.canParse(value)) error('error-invalid-uri');
          break;
        case 'iso-date':
          if (!isoDate(value)) error('error-invalid-date', value);
          break;
        case 'local-date':
          if (!localDate(value, selectLocale(realm, profile?.attributes.locale?.[0])))
            error('error-invalid-date');
          break;
        case 'username-prohibited-characters':
          if (/[<>&"'\s$%!#?§,;:*~\/\\|^=\[\]{}()`\p{Cc}]/u.test(value))
            error('error-username-invalid-character');
          break;
        case 'person-name-prohibited-characters':
          if (/[<>&"$%!#?§;*~\/\\|^=\[\]{}()\p{Cc}]/u.test(value))
            error('error-person-name-invalid-character');
          break;
        case 'up-username-not-idn-homograph':
          if (!/^[\p{Script=Latin}\p{Script=Common}]+$/u.test(value))
            error('error-username-invalid-character');
          break;
      }
    }
  }
  return [...issues.values()];
}

export function needsProfile(realm: Realm, user: User, scope: string) {
  return (
    !user.serviceAccountClientId &&
    profileFields(realm, 'user', scope).some(
      (f) => !f.readOnly && validate(f, valuesOf(user, f.name), f.required, 'user', realm, user).length > 0,
    )
  );
}

function submittedValues(input: unknown) {
  if (input == null) return [];
  return typeof input === 'string' ? [input] : strings(input);
}
function normalize(input: unknown, preserve = false) {
  const values = submittedValues(input);
  return preserve ? values.filter(Boolean) : values.map((s) => s.trim()).filter(Boolean);
}

export function sameProfileValues(a: string[], b: string[]) {
  if (a.length !== b.length) return false;
  if (a.length < 2) return a[0] === b[0];
  const other = [...b].sort();
  return [...a].sort().every((v, i) => v === other[i]);
}

export function profileInput(
  realm: Realm,
  role: Role,
  body: Data,
  existing?: ProfileValues,
  scope = '',
  mode: 'patch' | 'replace' | 'replace-attributes' | 'form' | 'review' = 'patch',
  emailAction = false,
) {
  const fields =
    mode === 'form' || mode === 'review'
      ? profileFields(realm, role, scope, !!existing && mode !== 'review')
      : apiFields(realm, role, scope, !!existing);
  const account = role === 'user' && mode === 'replace';
  const hasLocale = builtInLocale(realm);
  const known = new Map(realm.profile.attributes.map((f) => [f.name, f]));
  // Mapped fields are available to account forms through explicit profile permissions.
  const mapped = role === 'user' ? directoryFields(existing)?.mapped : undefined;
  const attrs = object(body.attributes ?? {});
  const stored: Record<string, string[]> = Object.assign(Object.create(null), existing?.attributes);
  const problems: Problem[] = [];
  const result: Data = {};
  const policy = realm.profile.unmanagedAttributePolicy;
  const mayEdit = policy === 'ENABLED' || (policy === 'ADMIN_EDIT' && role === 'admin');
  if ((mode === 'replace' || mode === 'replace-attributes') && mayEdit)
    for (const key of Object.keys(stored)) {
      // Account forms omit directory metadata even when unmanaged attributes are editable.
      if (existing?.federationLink && (key === 'createTimestamp' || key === 'modifyTimestamp')) continue;
      if ((role === 'user' && consentRecord(key)) || (key === 'locale' && hasLocale)) continue;
      if (!known.has(key) && !mapped?.has(key) && !internal(key) && !Object.hasOwn(attrs, key))
        delete stored[key];
    }
  for (const [key, raw] of Object.entries(attrs)) {
    if (internal(key) || isProperty(key) || (key === 'locale' && hasLocale)) continue;
    const field = known.get(key);
    if (field) {
      if ((!enabled(field, role, scope) || !field.permissions?.view.includes(role)) && normalize(raw).length)
        problems.push({ field: key, errorMessage: 'error-user-attribute-read-only', params: [key] });
      continue;
    }
    if (!mayEdit || mapped?.has(key) || (role === 'user' && consentRecord(key))) continue;
    const values = normalize(raw, account).filter((v) => v.trim());
    if (values.length) stored[key] = values;
    else delete stored[key];
  }
  for (const f of fields) {
    const key = f.name;
    if (key === 'username' && realm.registrationEmailAsUsername) continue;
    const source = isProperty(key) ? body : attrs;
    const provided = Object.hasOwn(source, key);
    const before = existing ? valuesOf(existing, key) : [];
    const keepProperty =
      (mode === 'replace-attributes' && isProperty(key)) || (key === 'locale' && hasLocale);
    const reset = mode !== 'patch' && key !== 'username' && !f.readOnly && !keepProperty;
    const values = provided ? normalize(source[key], account) : reset ? [] : before;
    if (account && source[key] === '' && (key === 'username' || (key === 'email' && f.required)))
      problems.push({
        field: key,
        errorMessage: key === 'email' ? 'missingEmailMessage' : 'missingUsernameMessage',
        params: [f.displayName || key],
      });
    if (f.readOnly || (account && key === 'email' && (emailAction || realm.registrationEmailAsUsername))) {
      if (provided && !sameProfileValues(values, before)) {
        if (account && key === 'username' && values.length && !realm.editUsernameAllowed)
          problems.push({
            field: key,
            errorMessage: 'readOnlyUsernameMessage',
            params: [f.displayName || key],
          });
        problems.push({
          field: key,
          errorMessage: 'error-user-attribute-read-only',
          params: [role === 'admin' ? key : f.displayName || key],
        });
      }
      continue;
    }
    // Collection validators distinguish an absent attribute from a submitted empty string.
    const raw =
      provided && (f.validations?.['not-blank'] || f.validations?.['not-empty'])
        ? submittedValues(source[key])
        : values;
    const issues = validate(f, values, f.required, role, realm, existing, raw);
    if (account) problems.push(...issues);
    else if (issues[0]) problems.push(issues[0]);
    if (!provided && !reset) continue;
    const nonempty = values.filter((v) => v.trim());
    const next = account && sameProfileValues(before, nonempty) ? before : nonempty;
    if (isProperty(key)) result[key] = next[0] ?? '';
    else if (next.length) stored[key] = next;
    else delete stored[key];
  }
  if (problems.length) throw new ProfileError(problems, role === 'user');
  if (realm.registrationEmailAsUsername && typeof result.email === 'string') result.username = result.email;
  return { ...result, attributes: stored } as Data & { attributes: Record<string, string[]> };
}

export function needsBrokerReview(realm: Realm, profile: ProfileValues, scope: string) {
  return (
    ((realm.verifyEmail || realm.registrationEmailAsUsername) && !profile.email) ||
    profileFields(realm, 'user', scope, false).some(
      (f) =>
        !f.readOnly && validate(f, valuesOf(profile, f.name), f.required, 'user', realm, profile).length > 0,
    )
  );
}
