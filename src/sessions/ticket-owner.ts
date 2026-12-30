import type { Login } from '../browser/browser.js';
import type { DB } from '../database.js';

// This association controls cleanup only. Authentication still checks the
// credential, session or provider proof for the specific step.
export function loginOwner(flow: Login) {
  return (
    flow.deletion?.userId ??
    flow.terms?.userId ??
    flow.editProfile?.userId ??
    flow.update?.id ??
    flow.otp?.id ??
    flow.codeSetup?.userId ??
    flow.codeInput?.userId ??
    flow.registration?.userId ??
    flow.factor?.userId ??
    flow.address?.userId ??
    flow.removal?.userId ??
    flow.approval?.userId ??
    flow.device?.approval?.userId ??
    flow.selection?.userId ??
    flow.linkRequest?.userId ??
    flow.pendingLink?.id ??
    flow.certificate?.userId ??
    flow.selectedAccount?.id ??
    flow.reauthUser?.id
  );
}

// Preserve in-flight requests during an upgrade, including mail links that
// can outlive a server restart. Unauthenticated forms have no account yet.
export async function associateTickets(db: DB) {
  const kinds = ['login', 'broker', 'email', 'email-resend', 'code', 'jwt-subject', 'saml-artifact'];
  let after = '';
  for (;;) {
    const rows = await db('tickets')
      .whereNull('user_id')
      .whereIn('kind', kinds)
      .where('hash', '>', after)
      .orderBy('hash')
      .limit(100)
      .select('hash', 'realm', 'kind', 'payload');
    if (!rows.length) return;
    for (const { hash, realm, kind, payload } of rows) {
      after = hash;
      const data = JSON.parse(payload);
      let id: string | undefined;
      switch (kind) {
        case 'login':
          id = loginOwner(data);
          break;
        case 'broker':
          id = loginOwner(data.flow);
          break;
        case 'email':
          id = data.userId;
          break;
        case 'email-resend':
          id = data.action?.userId;
          break;
        case 'jwt-subject':
          id = data.user;
          break;
        default: {
          const sessionId = kind === 'code' ? data.session : data.sessionId;
          if (sessionId)
            id = (await db('sessions').where({ realm, id: sessionId }).first('user_id'))?.user_id;
        }
      }
      if (id && (await db('entities').where({ realm, kind: 'user', id }).first('id')))
        await db('tickets').where({ hash }).update({ user_id: id });
    }
  }
}
