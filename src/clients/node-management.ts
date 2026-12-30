import type { FastifyReply, FastifyRequest } from 'fastify';
import { registerNode } from './client-nodes.js';
import { userEvent } from '../observability/events.js';
import { fail, form, HttpError } from '../http.js';
import { Directory } from '../model.js';
import { clientAuth, type Tokens } from '../oidc/tokens.js';

export async function manageNode(req: FastifyRequest, reply: FastifyReply, tokens: Tokens, remove: boolean) {
  const event = remove ? 'UNREGISTER_NODE' : 'REGISTER_NODE';
  if (!tokens.realm.enabled) {
    await userEvent(tokens.dir, req.ip, event + '_ERROR', { error: 'realm_disabled' });
    fail(401, 'Realm not enabled', 'access_denied');
  }
  const { client_cluster_host: node, ...credentials } = form(req);
  delete credentials.grant_type;
  delete credentials.scope;
  const client = await clientAuth(req, tokens, credentials, event);
  const details: Record<string, string> = {
    client_auth_method: client.clientAuthenticatorType ?? 'client-secret',
  };
  const actor = { clientId: client.clientId, details };
  try {
    if (client.publicClient) fail(400, 'Public clients not allowed', 'invalid_client');
    if (!node?.trim()) fail(400, 'Client cluster host not specified', 'invalid_request');
    // Keep free-form request bodies and URL credentials out of the event log.
    if (node.length <= 253 && /^[a-zA-Z0-9.:[\]\-]+$/.test(node)) details.node_host = node;
    await tokens.db.transaction(async (tx) => {
      const dir = new Directory(tx, tokens.realm);
      await registerNode(dir, client.id, node, remove, true);
      await userEvent(dir, req.ip, event, actor);
    });
  } catch (error) {
    if (error instanceof HttpError) {
      const code =
        error.oauth === 'invalid_client' ? 'invalid_client' : node?.trim() ? 'invalid_input' : 'invalid_code';
      if (code === 'invalid_input') details.reason = error.message;
      await userEvent(tokens.dir, req.ip, event + '_ERROR', { ...actor, error: code });
    }
    throw error;
  }
  return reply.code(204).send();
}
