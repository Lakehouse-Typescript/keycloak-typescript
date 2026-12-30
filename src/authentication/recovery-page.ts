import type { FastifyReply } from 'fastify';
import { browserPage, escape } from '../browser/browser-page.js';
import { random } from '../http.js';
import type { CodeSetup } from './recovery-codes.js';

export function recoveryPage(
  reply: FastifyReply,
  locale: string,
  name: string,
  action: string,
  setup: CodeSetup,
  codes: string[],
  label: (key: string, fallback: string) => string,
) {
  const nonce = random();
  reply.header(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'nonce-" +
      nonce +
      "'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  );
  const items = codes
    .map((code) => '<li>' + escape(code.slice(0, 4) + '-' + code.slice(4, 8) + '-' + code.slice(8)) + '</li>')
    .join('');
  return browserPage(
    reply,
    locale,
    name,
    label('recovery-code-config-header', 'Recovery codes'),
    `
    <style>
    main{max-width:35rem;padding:clamp(1.2rem,5vw,2.4rem)}
    #kc-recovery-codes-list{padding:1rem;list-style-position:inside;background:#f4f6fa;display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.6rem 1rem;font:600 1rem/1.5 monospace;border-radius:.6rem}
    li::marker{color:#64748b;font-weight:400}nav{display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:1.25rem}
    nav button{background:white;color:#1458a6;border:1px solid #b8c4d2;width:auto;flex:1;margin:0}
    label{display:flex;gap:.65rem;margin-bottom:.8rem;align-items:baseline}input[type=checkbox]{width:auto;margin:0}
    @media print{body,main{display:block;box-shadow:none;background:white;border:0}nav,form,#copyStatus{display:none}}
    </style>
    <p>Save this numbered list somewhere private. Each code works once, in order. This is the only time you can view the list.</p>
    <ol id="kc-recovery-codes-list">${items}</ol>
    <nav aria-label="Save recovery codes"><button type="button" id="printRecoveryCodes">${label('recovery-codes-print', 'Print')}</button>
    <button type="button" id="downloadRecoveryCodes">${label('recovery-codes-download', 'Download')}</button>
    <button type="button" id="copyRecoveryCodes">${label('recovery-codes-copy', 'Copy')}</button></nav>
    <p role="status" id="copyStatus"></p>
    <form action="${action}" id="kc-recovery-codes-settings-form" method="post">
    <input type="hidden" name="generatedRecoveryAuthnCodes" value="${escape(codes.join(','))}">
    <input type="hidden" name="generatedAt" value="${setup.created}">
    <input type="hidden" name="userLabel" value="${label('recovery-codes-label-default', 'Recovery codes')}">
    <label><input type="checkbox" id="kcRecoveryCodesConfirmationCheck" name="kcRecoveryCodesConfirmationCheck" required>${label('recovery-codes-confirmation-message', 'I have saved these codes somewhere safe')}</label>
    <label><input type="checkbox" name="logout-sessions" checked>Sign out of other sessions</label>
    <button type="submit" id="saveRecoveryAuthnCodesBtn">${label('recovery-codes-action-complete', 'Complete setup')}</button>
    ${setup.optional ? '<button id="cancelRecoveryAuthnCodesBtn" type="submit" formnovalidate name="cancel-aia" value="true">Cancel setup</button>' : ''}
    </form>
    <script nonce="${nonce}">
    (()=>{
      const byId=id=>document.getElementById(id);
      const list=Array.from(byId('kc-recovery-codes-list').children,(li,i)=>(i+1)+'. '+li.textContent).join('\\n');
      byId('printRecoveryCodes').onclick=()=>window.print();
      byId('downloadRecoveryCodes').onclick=()=>{
        const link=document.createElement('a');
        link.href=URL.createObjectURL(new Blob([list+'\\n'],{type:'text/plain'}));
        link.download='recovery-codes.txt';
        link.click();
        setTimeout(()=>URL.revokeObjectURL(link.href),1000);
      };
      byId('copyRecoveryCodes').onclick=async()=>{
        try{await navigator.clipboard.writeText(list);byId('copyStatus').textContent='Copied';}
        catch{byId('copyStatus').textContent='Select the codes and copy them manually.'}
      };
    })();
    </script>`,
  );
}
