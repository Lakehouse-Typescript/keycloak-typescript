import type { FastifyReply } from 'fastify';
import type { Tokens } from '../oidc/tokens.js';
export function allowed(uri: string, uris: string[], issuer: string) {
  try {
    const parsed = new URL(uri);
    if (
      parsed.hash ||
      parsed.username ||
      parsed.password ||
      !['http:', 'https:'].includes(parsed.protocol) ||
      parsed.href.includes('#')
    )
      return false;
    return uris
      .map((p) => (p.startsWith('/') && !p.startsWith('//') ? new URL(issuer).origin + p : p))
      .some(
        (pattern) =>
          pattern === uri ||
          (pattern.endsWith('/*') &&
            parsed.href.startsWith(pattern.slice(0, -1)) &&
            uri.startsWith(pattern.slice(0, -1))),
      );
  } catch {
    return false;
  }
}
export function cookieOptions(tokens: Tokens, maxAge?: number) {
  return {
    path: new URL(tokens.issuer).pathname + '/',
    secure: tokens.issuer.startsWith('https:'),
    httpOnly: true,
    sameSite: 'lax' as const,
    ...(maxAge === undefined ? {} : { maxAge }),
  };
}
export function escape(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
export function browserPage(
  reply: FastifyReply,
  locale: string,
  name: string,
  title: string,
  content: string,
) {
  return reply.type('text/html; charset=utf-8').send(`<!doctype html><html lang="${escape(locale)}"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} · ${name}</title><style>
*{box-sizing:border-box}body{margin:0;background:#f4f6fa;color:#172438;font:16px/1.5 system-ui;display:grid;place-items:center;min-height:100dvh;padding:1rem}
main{max-width:26rem;width:100%;padding:2.4rem;background:white;box-shadow:0 6px 30px #192f5012;border:1px solid #d8dee7;border-radius:14px}
form+p{margin-top:1rem}a{color:#1458a6}p{color:#496078;margin:0;overflow-wrap:anywhere}h1{font-size:1.8rem;margin:.35rem 0 1.5rem}label{font-weight:550;font-size:.9rem}
input,button,select,textarea{width:100%;padding:.8rem;font:inherit;border-radius:6px;border:1px solid #90a0b0;margin:.3rem 0 1.15rem}
textarea{min-height:5rem;resize:vertical}h2{font-size:1.1rem}button{background:#1458a6;color:white;border:0;margin-bottom:0;cursor:pointer;font-weight:600}button:hover{background:#104685}
#kc-cancel,#kc-decline{background:white;color:#314661;border:1px solid #b8c4d2}#kc-cancel:hover,#kc-decline:hover{background:#f4f6fa}
#kc-locale{margin:.35rem 0 1rem;text-align:right}#login-select-toggle{font-size:.9rem;color:#314661;background:white;padding:.45rem;width:auto;max-width:100%;margin:0}
#termsAccepted{width:auto;margin-right:.5rem}#kc-terms-text,#kc-registration-terms-text{margin:1rem 0;overflow-wrap:anywhere}
.consent-scopes{padding:0;list-style:none}.consent-scopes li{padding:.65rem 0;border-bottom:1px solid #e4e9f0;overflow-wrap:anywhere}
#kc-otp-credentials{border:0;padding:0;margin:0 0 1.35rem;min-width:0}#kc-otp-credentials legend{font-weight:550;padding:0}
#kc-otp-credentials label{display:flex;gap:.65rem;align-items:center;font-weight:400;border:1px solid #c5ccda;border-radius:6px;padding:.65rem;margin-top:.45rem;cursor:pointer;overflow-wrap:anywhere}
#kc-otp-credentials label:has(:checked){border-color:#1458a6;background:#f4f8ff}#kc-otp-credentials input{width:auto;margin:0;accent-color:#1458a6}
#try-another-way{background:transparent;color:#1458a6;margin-top:.75rem}#try-another-way:hover{background:#eef3fb}
#kc-select-credential-form button{text-align:left;color:#172438;background:white;border:1px solid #c5ccda;padding:1rem;margin:.35rem 0}
#kc-select-credential-form button:hover,#kc-select-credential-form button:focus-visible{border-color:#1458a6;background:#f4f8ff}
#kc-select-credential-form span{display:block;font-weight:400;font-size:.9rem;color:#496078;margin-top:.2rem}
#kc-social-providers{margin-top:1.4rem;border-top:1px solid #d8dee7;padding-top:1rem;display:grid;gap:.6rem}
#kc-social-providers a{border:1px solid #90a0b0;border-radius:6px;text-align:center;padding:.65rem;text-decoration:none;font-weight:550}
#kc-social-providers a:hover{background:#f4f6fa}
#kc-deleteaccount-form #kc-submit{background:#b42331}#kc-deleteaccount-form #kc-submit:hover{background:#8d1624}
[role=alert]{color:#ab3029;margin-bottom:1rem}</style></head><body><main><p>${name}</p><h1>${title}</h1>
${content}</main></body></html>`);
}
