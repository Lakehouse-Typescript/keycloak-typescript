import type { FastifyRequest } from 'fastify';
import { escape } from '../browser/browser-page.js';
import { userPassword } from '../authentication/credentials.js';
import { isPasswordForm, steps, type Authentication, type Flow } from '../browser/flows.js';
import { digest, fail, HttpError, random } from '../http.js';
import type { Directory } from '../model.js';
import { certificateFor } from './mtls.js';
import { browserCertificate, prefix } from './x509-config.js';
import { certificateSubject, certificateUser } from './x509-identity.js';

export interface CertificateLogin {
  userId: string;
  username: string;
  fingerprint: string;
  policy: string;
  credential: string;
  stage: 'confirm' | 'select' | 'available' | 'password' | 'accepted';
  certificateId: string;
  passwordId?: string;
  certificateFirst: boolean;
}
export function certificatePlan(state: Authentication, flow: Flow) {
  const active = steps(flow, true);
  const cert = active.find(({ step }) => step.providerId === browserCertificate)?.step;
  if (!cert) return;
  if (!flow.steps.includes(cert) || cert.flow) fail(400, 'Invalid X.509 execution');
  const index = (id: string) => active.findIndex(({ step }) => step.id === id);
  const at = (provider: string) => active.findIndex(({ step }) => step.providerId === provider);
  const before = (provider: string) => at(provider) >= 0 && at(provider) < index(cert.id);
  const password = active.find(({ step }) => isPasswordForm(step.providerId))?.step;
  const required = cert.requirement === 'REQUIRED';
  const config = state.configs.find((c) => c.id === cert.configId)?.config;
  return {
    config,
    required,
    step: cert,
    policy: digest(JSON.stringify([flow, config])),
    password: required ? undefined : password,
    passwordProvider: password?.providerId,
    requirePassword:
      required && flow.steps.some((s) => isPasswordForm(s.providerId) && s.requirement === 'REQUIRED'),
    certificateFirst: required || !password || index(cert.id) < index(password.id),
    cookie: !required && at('auth-cookie') >= 0,
    cookieFirst: before('auth-cookie'),
    redirectFirst: before('identity-provider-redirector'),
    auto: config?.[prefix + 'confirmation-page-disallowed']?.toLowerCase() === 'true',
  };
}
export type CertificatePlan = NonNullable<ReturnType<typeof certificatePlan>>;
export async function identifyCertificate(dir: Directory, req: FastifyRequest, plan: CertificatePlan) {
  const fingerprint = certificateFor(req);
  if (!fingerprint) return {};
  try {
    const user = await certificateUser(dir, req, plan.config);
    const login: CertificateLogin = {
      credential: 'x509:' + random(),
      userId: user.id,
      username: user.username,
      fingerprint,
      policy: plan.policy,
      stage: plan.certificateFirst ? 'confirm' : 'available',
      certificateFirst: plan.certificateFirst,
      certificateId: plan.step.id,
      ...(plan.password ? { passwordId: plan.password.id } : {}),
    };
    return { user, login };
  } catch (error) {
    if (!(error instanceof HttpError) || ![400, 401].includes(error.status)) throw error;
    const message =
      error.message === 'Account disabled'
        ? 'User is disabled'
        : error.message === 'Unable to extract user identity from specified certificate'
          ? error.message
          : error.message === 'Invalid user credentials'
            ? "X509 certificate authentication's failed. Invalid user"
            : 'Certificate validation failed.';
    return { message };
  }
}
export async function recheckCertificate(
  dir: Directory,
  req: FastifyRequest,
  plan: CertificatePlan | undefined,
  login: CertificateLogin,
  passwordId?: string,
) {
  if (!plan || login.policy !== plan.policy || login.fingerprint !== certificateFor(req))
    fail(400, 'Certificate or authentication settings changed. Start sign-in again.');
  if (
    login.stage === 'accepted' &&
    plan.requirePassword &&
    (!passwordId || (await userPassword(dir.db, login.userId))?.id !== passwordId)
  )
    fail(400, 'Password changed. Start sign-in again.');
  const { user } = await identifyCertificate(dir, req, plan);
  if (!user || user.id !== login.userId || user.username !== login.username)
    fail(400, 'Certificate identity changed. Start sign-in again.');
  return user;
}

type Label = (key: string, fallback: string) => string;
export function chooseCertificate(login: CertificateLogin, action: string, label: Label) {
  if (!login.passwordId) fail(400, 'Sign-in method unavailable');
  const choice = (id: string, title: string, help: string) =>
    '<button type="submit" name="authenticationExecution" value="' +
    escape(id) +
    '">' +
    title +
    '<span>' +
    help +
    '</span></button>';
  const certificate = choice(
    login.certificateId,
    label('auth-x509-client-username-form-display-name', 'X509 Certificate'),
    label('auth-x509-client-username-form-help-text', 'Sign in with an X509 client certificate.'),
  );
  const password = choice(
    login.passwordId,
    label('auth-username-password-form-display-name', 'Username and password'),
    label('auth-username-password-form-help-text', 'Sign in by entering your username and password.'),
  );
  return (
    '<form id="kc-select-credential-form" method="post" action="' +
    action +
    '">' +
    (login.certificateFirst ? certificate + password : password + certificate) +
    '</form>'
  );
}
export function confirmCertificate(
  req: FastifyRequest,
  login: CertificateLogin,
  action: string,
  label: Label,
) {
  return (
    '<form id="kc-x509-login-info" method="post" action="' +
    action +
    '">' +
    '<label for="certificate_subjectDN">' +
    label('clientCertificate', 'X509 client certificate') +
    '</label><p id="certificate_subjectDN">' +
    escape(certificateSubject(req)) +
    '</p>' +
    '<label for="username">' +
    label('doX509Login', 'You will be logged in as') +
    '</label><p id="username">' +
    escape(login.username) +
    '</p>' +
    '<button type="submit" id="kc-login" name="login" value="true">' +
    label('doContinue', 'Continue') +
    '</button>' +
    '<button type="submit" id="kc-cancel" name="cancel" value="true">' +
    label('doIgnore', 'Ignore') +
    '</button></form>'
  );
}
