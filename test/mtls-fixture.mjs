import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:https';
import { createHash, X509Certificate } from 'node:crypto';

const execute = promisify(execFile);
export async function certificates(directory) {
  const folder = directory ?? (await mkdtemp(join(tmpdir(), 'kc-tls-')));
  const cleanup = () => rm(folder, { recursive: true, force: true });
  const run = (...args) => execute('openssl', args, { cwd: folder });
  const issue = async (name, subject, authority, usage = 'clientAuth') => {
    const files = [
      '-keyout',
      name + '.key',
      '-subj',
      subject,
      '-nodes',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
    ];
    if (!authority) {
      await run(
        'req',
        '-x509',
        '-new',
        ...files,
        '-days',
        '3',
        '-out',
        name + '.pem',
        '-addext',
        'basicConstraints=critical,CA:TRUE',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
      );
    } else {
      await run('req', '-new', ...files, '-out', name + '.csr');
      await writeFile(
        join(folder, name + '.ext'),
        usage === 'ca'
          ? 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'
          : 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=' +
              usage +
              '\n' +
              (usage === 'serverAuth' ? 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' : '') +
              (name === 'alice'
                ? 'subjectAltName=email:alice@example.org,otherName:1.3.6.1.4.1.311.20.2.3;UTF8:alice@example.org\ncertificatePolicies=1.2.3.4,1.2.3.5\n'
                : '') +
              (name === 'multiple'
                ? 'subjectAltName=email:alice@example.org,email:worker@example.org\n'
                : ''),
      );
      await run(
        'x509',
        '-req',
        '-in',
        name + '.csr',
        '-CA',
        authority + '.pem',
        '-CAkey',
        authority + '.key',
        '-days',
        '2',
        '-extfile',
        name + '.ext',
        '-out',
        name + '.pem',
      );
    }
  };
  try {
    await issue('ca', '/O=Example/CN=Test CA');
    await issue('second', '/O=Example/CN=Second CA');
    await issue('intermediate', '/O=Example/CN=Issuing CA', 'ca', 'ca');
    for (const [name, subject, authority, usage] of [
      ['server', '/CN=localhost', 'ca', 'serverAuth'],
      ['client', '/O=Example/OU=Services/CN=Worker', 'ca'],
      ['renewed', '/O=Example/OU=Services/CN=Worker', 'ca'],
      ['alice', '/O=Example/OU=Services/CN=Worker/emailAddress=alice@example.org', 'ca'],
      ['multiple', '/O=Example/CN=Ambiguous', 'ca'],
      ['other', '/O=Example/OU=Services/CN=Other', 'ca'],
      ['foreign', '/O=Example/OU=Services/CN=Worker', 'second'],
      ['chain', '/O=Example/OU=Services/CN=Worker', 'intermediate'],
      ['escaped', '/O=Example/CN=Lee, Kim', 'ca'],
    ])
      await issue(name, subject, authority, usage);
    return await readCertificates(folder);
  } catch (error) {
    if (!directory) await cleanup();
    throw error;
  }
}
export async function readCertificates(folder) {
  const read = (name) => readFile(join(folder, name));
  const pair = async (name) => ({ key: await read(name + '.key'), cert: await read(name + '.pem') });
  const ca = await read('ca.pem'),
    second = await read('second.pem'),
    server = await pair('server'),
    chain = await pair('chain');
  chain.cert = Buffer.concat([chain.cert, await read('intermediate.pem')]);
  return {
    folder,
    ca,
    second,
    server,
    chain,
    client: await pair('client'),
    renewed: await pair('renewed'),
    alice: await pair('alice'),
    multiple: await pair('multiple'),
    other: await pair('other'),
    foreign: await pair('foreign'),
    escaped: await pair('escaped'),
    cleanup: () => rm(folder, { recursive: true, force: true }),
  };
}
export const fingerprint = (pair) =>
  createHash('sha256').update(new X509Certificate(pair.cert).raw).digest('base64url');
export function tlsRequest(ca, url, identity, form, headers = {}, method = form ? 'POST' : 'GET') {
  const body = typeof form === 'string' ? form : form ? new URLSearchParams(form).toString() : undefined;
  return new Promise((resolve, reject) => {
    const req = request(
      url,
      {
        ca,
        agent: false,
        ...identity,
        method,
        headers: { ...(body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}), ...headers },
        timeout: 10000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('error', reject);
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString();
          resolve({
            status: res.statusCode,
            headers: res.headers,
            json: () => JSON.parse(text),
            text: () => text,
          });
        });
      },
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(Error('TLS request timed out')));
    req.end(body);
  });
}
