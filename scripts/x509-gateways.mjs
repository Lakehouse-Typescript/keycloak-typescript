import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { tlsRequest } from '../test/mtls-fixture.mjs';

// Loopback-only configurations for the certificates and chain depths of the shared fixture.
function configuration(provider, f, port, upstream) {
  const addr = '127.0.0.1:' + port;
  if (provider === 'nginx')
    return `daemon off;
master_process off;
pid ${f}/ng.pid;
error_log stderr warn;
events {worker_connections 64;}
http {
 access_log off;
 client_body_temp_path ${f}/body;
 proxy_temp_path ${f}/proxy;
 fastcgi_temp_path ${f}/fastcgi;
 scgi_temp_path ${f}/scgi;
 uwsgi_temp_path ${f}/uwsgi;
 server {
 listen ${addr} ssl;
 ssl_certificate ${f}/server.pem;
 ssl_certificate_key ${f}/server.key;
 ssl_client_certificate ${f}/ca.pem;
 ssl_verify_client optional;
 ssl_verify_depth 4;
 location / {
 proxy_set_header X-Edge-Client $ssl_client_escaped_cert;
 proxy_set_header SSL-Client-Verify $ssl_client_verify;
 proxy_ssl_certificate ${f}/client.pem;
 proxy_ssl_certificate_key ${f}/client.key;
 proxy_ssl_trusted_certificate ${f}/ca.pem;
 proxy_ssl_verify on;
 proxy_ssl_name localhost;
 proxy_pass https://127.0.0.1:${upstream.port};
 }
 }
}`;
  if (provider === 'haproxy' || provider === 'rfc9440') {
    const rfc = provider === 'rfc9440',
      leaf = rfc ? 'Client-Cert' : 'X-Edge-Client',
      chain = rfc ? 'Client-Cert-Chain' : 'X-Edge-Chain',
      delimiter = rfc ? ':' : '';
    // The test client supplies at most one intermediate, so HAProxy can emit a single RFC 9440 list item.
    return `global
  nbthread 1
defaults
  mode http
  timeout connect 2s
  timeout client 10s
  timeout server 10s
listen edge
  bind ${addr} ssl crt ${f}/server.bundle ca-file ${f}/ca.pem verify optional
  http-request del-header ${leaf}
  http-request del-header ${chain}
  http-request set-header ${leaf} ${delimiter}%[ssl_c_der,base64]${delimiter} if { ssl_c_used }
  http-request set-header ${chain} ${delimiter}%[ssl_c_chain_der,base64]${delimiter} if { ssl_c_chain_der -m found }
  server s1 127.0.0.1:${upstream.port} ssl verify required ca-file ${f}/ca.pem verifyhost localhost crt ${f}/client.bundle
`;
  }
  if (provider === 'apache') {
    const modules = process.env.TEST_APACHE_MODULES || '/usr/lib/apache2/modules';
    return `ServerRoot "${f}"
DefaultRuntimeDir "${f}"
PidFile "${f}/httpd.pid"
ServerName localhost
Listen ${addr}
ErrorLog "${f}/apache.log"
LogLevel error
${['mpm_event', 'authz_core', 'ssl', 'headers', 'proxy', 'proxy_http', 'socache_shmcb'].map((m) => 'LoadModule ' + m + '_module ' + modules + '/mod_' + m + '.so').join('\n')}
SSLSessionCache none
<VirtualHost ${addr}>
SSLEngine on
SSLCertificateFile "${f}/server.pem"
SSLCertificateKeyFile "${f}/server.key"
SSLCACertificateFile "${f}/ca.pem"
SSLVerifyClient optional
SSLVerifyDepth 4
SSLOptions +ExportCertData +StdEnvVars
RequestHeader unset X-Edge-Client
RequestHeader unset X-Edge-Chain_0
RequestHeader unset X-Edge-Chain_1
RequestHeader set X-Edge-Client "%{SSL_CLIENT_CERT}s" "expr=%{SSL_CLIENT_VERIFY} == 'SUCCESS'"
RequestHeader set X-Edge-Chain_0 "%{SSL_CLIENT_CERT_CHAIN_0}s" env=SSL_CLIENT_CERT_CHAIN_0
RequestHeader set X-Edge-Chain_1 "%{SSL_CLIENT_CERT_CHAIN_1}s" env=SSL_CLIENT_CERT_CHAIN_1
SSLProxyEngine on
SSLProxyVerify require
SSLProxyCheckPeerName on
SSLProxyCACertificateFile "${f}/ca.pem"
SSLProxyMachineCertificateFile "${f}/client.bundle"
ProxyPass / https://localhost:${upstream.port}/
</VirtualHost>
`;
  }
  if (provider === 'traefik')
    return `tls:
  stores:
    default:
      defaultCertificate:
        certFile: ${f}/server.pem
        keyFile: ${f}/server.key
  options:
    default:
      clientAuth:
        caFiles: ["${f}/ca.pem"]
        clientAuthType: VerifyClientCertIfGiven
http:
  serversTransports:
    verified:
      serverName: localhost
      rootCAs: ["${f}/ca.pem"]
      certificates:
        - certFile: ${f}/client.pem
          keyFile: ${f}/client.key
  routers:
    front:
      entryPoints: ["edge"]
      rule: "PathPrefix(\`/\`)"
      middlewares: ["clean","send"]
      service: internal
      tls: {}
  middlewares:
    clean:
      headers:
        customRequestHeaders:
          X-Forwarded-Tls-Client-Cert: ""
    send:
      passTLSClientCert:
        pem: true
  services:
    internal:
      loadBalancer:
        serversTransport: verified
        servers:
          - url: "https://127.0.0.1:${upstream.port}"
`;
  const ip = (p) => ({ socket_address: { address: '127.0.0.1', port_value: Number(p) } });
  const tls = (name) => ({
    name: 'envoy.transport_sockets.tls',
    typed_config: {
      '@type':
        'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.' +
        (name === 'server' ? 'Downstream' : 'Upstream') +
        'TlsContext',
      ...(name === 'client' ? { sni: 'localhost' } : {}),
      common_tls_context: {
        tls_certificates: [
          {
            certificate_chain: { filename: f + '/' + name + '.pem' },
            private_key: { filename: f + '/' + name + '.key' },
          },
        ],
        validation_context: {
          trusted_ca: { filename: f + '/ca.pem' },
          ...(name === 'client'
            ? { match_typed_subject_alt_names: [{ san_type: 'DNS', matcher: { exact: 'localhost' } }] }
            : {}),
        },
      },
    },
  });
  const hcm = {
    '@type':
      'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
    stat_prefix: 'edge',
    forward_client_cert_details: 'SANITIZE_SET',
    set_current_client_cert_details: { cert: true, chain: true },
    route_config: {
      name: 'route',
      virtual_hosts: [
        {
          name: 'local',
          domains: ['*'],
          routes: [{ match: { prefix: '/' }, route: { cluster: 'backend' } }],
        },
      ],
    },
    http_filters: [
      {
        name: 'envoy.filters.http.router',
        typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router' },
      },
    ],
  };
  assert.equal(provider, 'envoy');
  return JSON.stringify({
    static_resources: {
      listeners: [
        {
          name: 'in',
          address: ip(port),
          filter_chains: [
            {
              transport_socket: tls('server'),
              filters: [{ name: 'envoy.filters.network.http_connection_manager', typed_config: hcm }],
            },
          ],
        },
      ],
      clusters: [
        {
          name: 'backend',
          type: 'STATIC',
          connect_timeout: '2s',
          transport_socket: tls('client'),
          load_assignment: {
            cluster_name: 'backend',
            endpoints: [{ lb_endpoints: [{ endpoint: { address: ip(upstream.port) } }] }],
          },
        },
      ],
    },
  });
}

function command(provider, folder, port, conf) {
  switch (provider) {
    case 'apache':
      return ['apache2', '-X', '-f', conf];
    case 'nginx':
      return ['nginx', '-e', 'stderr', '-p', folder, '-c', conf];
    case 'traefik':
      return [
        'traefik',
        '--entryPoints.edge.address=127.0.0.1:' + port,
        '--providers.file.filename=' + conf,
        '--providers.file.watch=false',
        '--global.checknewversion=false',
        '--global.sendanonymoususage=false',
        '--log.level=ERROR',
      ];
    case 'envoy':
      return ['envoy', '-c', conf, '--concurrency', '1', '--disable-hot-restart', '-l', 'error'];
    case 'rfc9440':
    case 'haproxy':
      return ['haproxy', '-db', '-f', conf];
    default:
      throw Error('Unknown gateway format');
  }
}

async function reservePort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  server.close();
  await once(server, 'close');
  return port;
}

export async function gateway(base, certs, provider) {
  const upstream = new URL(base);
  assert.equal(upstream.protocol, 'https:');
  assert.ok(['localhost', '127.0.0.1'].includes(upstream.hostname));
  const port = await reservePort();
  const origin = 'https://127.0.0.1:' + port;
  const folder = await mkdtemp(join(tmpdir(), 'kc-gateway-'));
  let child, finished;
  async function close() {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      child.kill();
      const timeout = setTimeout(() => child.kill('SIGKILL'), 3000);
      try {
        await finished;
      } finally {
        clearTimeout(timeout);
      }
    }
    await rm(folder, { recursive: true, force: true });
  }
  try {
    const conf = join(folder, 'gateway.yaml');
    const write = (name, data) => writeFile(join(folder, name), data, { mode: 0o600 });
    await write('ca.pem', certs.ca);
    for (const name of ['client', 'server']) {
      const { cert, key } = certs[name];
      await write(name + '.pem', cert);
      await write(name + '.key', key);
      await write(name + '.bundle', Buffer.concat([cert, key]));
    }
    await write('gateway.yaml', configuration(provider, folder, port, upstream));
    const [bin, ...args] = command(provider, folder, port, conf);
    child = spawn(bin, args, { stdio: 'inherit', cwd: folder });
    finished = new Promise((resolve) => child.once('close', resolve));
    await once(child, 'spawn');
    // A listening socket can precede the first routing configuration in Traefik.
    const deadline = Date.now() + 15000;
    let last;
    while (Date.now() < deadline) {
      if (child.exitCode !== null || child.signalCode) throw Error(bin + ' exited during startup');
      try {
        const reply = await tlsRequest(certs.ca, origin + '/realms/master/.well-known/openid-configuration');
        if (reply.status === 200 && reply.json().issuer === upstream.origin + '/realms/master') {
          return {
            send(ca, url, ...args) {
              const target = new URL(url);
              assert.equal(target.origin, upstream.origin);
              return tlsRequest(ca, origin + target.pathname + target.search, ...args);
            },
            close,
          };
        }
        last = Error('Discovery returned ' + reply.status);
      } catch (error) {
        last = error;
      }
      await delay(75);
    }
    throw Error(bin + ' did not serve discovery', { cause: last });
  } catch (error) {
    if (provider === 'apache') {
      const log = await readFile(join(folder, 'apache.log'), 'utf8').catch(() => '');
      if (log) console.error(log.trim());
    }
    await close();
    throw error;
  }
}
