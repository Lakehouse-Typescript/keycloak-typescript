import { directoryFields } from './ldap-validation.js';
import { validMailbox } from './mail.js';
import { RE2JS } from 're2js';
import { domainToASCII } from 'node:url';
import { fail, object, string, strings } from './http.js';
import type { Data, Realm, User } from './model.js';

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
  'local-date',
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
          (email && (updateEmail || realm.registrationEmailAsUsername || realm.verifyEmail)),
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
  ) {
    super(errors[0]!.errorMessage);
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
): Problem | undefined {
  const name = field.name;
  const error = (errorMessage: string, ...params: unknown[]) => ({
    field: name,
    errorMessage,
    params: [role === 'admin' ? name : field.displayName || name, ...params],
  });
  if (!values.length && required) return error('error-user-attribute-required');
  const rules = field.validations ?? {};
  const min = Number(rules.multivalued?.min ?? 0),
    max = field.multivalued ? Number(rules.multivalued?.max ?? Infinity) : 1;
  if (values.length > max || values.length < min) return error('error-invalid-multivalued-size', min, max);
  for (const value of values) {
    if (value.includes('\0') || value.length > 65535) return error('error-invalid-value');
    for (const [type, v] of Object.entries(rules)) {
      const low = Number(v.min ?? -Infinity),
        high = Number(v.max ?? Infinity);
      switch (type) {
        case 'length':
          if (value.length < low || value.length > high)
            return error('error-invalid-length', v.min ?? 0, v.max ?? null);
          break;
        case 'email':
          if (
            !validMailbox(value) ||
            !/^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$/.test(value) ||
            !domainToASCII(value.split('@')[1]!)
          )
            return error('error-invalid-email', value);
          break;
        case 'options':
          if (!(v.options as string[]).includes(value)) return error('error-invalid-value');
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
            return error('error-invalid-number');
          if (num < low || num > high) return error('error-number-out-of-range', low, high);
          break;
        }
        case 'pattern':
          if (!RE2JS.compile(v.pattern as string).matches(value))
            return error(
              typeof v['error-message'] === 'string' ? v['error-message'] : 'error-pattern-no-match',
              v.pattern,
            );
          break;
        case 'uri':
          if (!URL.canParse(value)) return error('error-invalid-uri');
          break;
        case 'local-date':
          if (
            !/^\d{4}-\d\d-\d\d$/.test(value) ||
            !Number.isFinite(Date.parse(value)) ||
            new Date(value).toISOString().slice(0, 10) !== value
          )
            return error('error-invalid-date');
          break;
        case 'username-prohibited-characters':
          if (/[<>&"'\s$%!#?§,;:*~\/\\|^=\[\]{}()`\p{Cc}]/u.test(value))
            return error('error-username-invalid-character');
          break;
        case 'person-name-prohibited-characters':
          if (/[<>&"$%!#?§;*~\/\\|^=\[\]{}()\p{Cc}]/u.test(value))
            return error('error-person-name-invalid-character');
          break;
        case 'up-username-not-idn-homograph':
          if (!/^[\p{Script=Latin}\p{Script=Common}]+$/u.test(value))
            return error('error-username-invalid-character');
          break;
      }
    }
  }
}

export function needsProfile(realm: Realm, user: User, scope: string) {
  return (
    !user.serviceAccountClientId &&
    profileFields(realm, 'user', scope).some(
      (f) => !f.readOnly && validate(f, valuesOf(user, f.name), f.required, 'user'),
    )
  );
}

function normalize(input: unknown) {
  if (input == null) return [];
  return (typeof input === 'string' ? [input] : strings(input)).map((s) => s.trim()).filter(Boolean);
}

export function profileInput(
  realm: Realm,
  role: Role,
  body: Data,
  existing?: ProfileValues,
  scope = '',
  mode: 'patch' | 'replace' | 'replace-attributes' | 'form' | 'review' = 'patch',
) {
  const fields =
    mode === 'form' || mode === 'review'
      ? profileFields(realm, role, scope, !!existing && mode !== 'review')
      : apiFields(realm, role, scope, !!existing);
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
    const values = normalize(raw);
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
    const values = provided ? normalize(source[key]) : reset ? [] : before;
    if (f.readOnly) {
      if (provided && JSON.stringify(values) !== JSON.stringify(before))
        problems.push({
          field: key,
          errorMessage: 'error-user-attribute-read-only',
          params: [role === 'admin' ? key : f.displayName || key],
        });
      continue;
    }
    const problem = validate(f, values, f.required, role);
    if (problem) problems.push(problem);
    if (!provided && !reset) continue;
    if (isProperty(key)) result[key] = values[0] ?? '';
    else if (values.length) stored[key] = values;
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
      (f) => !f.readOnly && validate(f, valuesOf(profile, f.name), f.required, 'user'),
    )
  );
}
