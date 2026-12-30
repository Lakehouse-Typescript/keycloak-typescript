import type { FastifyReply } from 'fastify';
import { random } from '../http.js';
import type { Tokens } from '../oidc/tokens.js';
import { prepareWebAuthn, type Registration, type Factor } from './webauthn.js';

export async function keyControls(
  tokens: Tokens,
  reply: FastifyReply,
  registration?: Registration,
  factor?: Factor,
  dedicated = false,
  selectedId?: string,
) {
  const { options, ceremony } = await prepareWebAuthn(
    tokens,
    registration,
    factor,
    dedicated ? selectedId : undefined,
  );
  const nonce = random();
  reply.header(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'nonce-" +
      nonce +
      "'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  );
  const button = registration ? 'registerWebAuthn' : 'authenticateWebAuthnButton';
  const phrase = registration
    ? ceremony.kind === 'webauthn-passwordless'
      ? 'Create passkey'
      : 'Register security key'
    : ceremony.kind === 'webauthn'
      ? 'Use security key'
      : 'Sign in with a passkey';
  const params = JSON.stringify({
    options,
    button,
    register: !!registration,
    standalone: !!factor || dedicated,
    mediation:
      registration || factor || dedicated ? 'none' : tokens.realm.webAuthnPolicyPasswordlessMediation,
  }).replaceAll('<', '\\u003c');
  const html = `${registration ? '<label for="userLabel">Device name</label><input name="userLabel" id="userLabel" maxlength="255" autocomplete="off">' : ''}
    <button id="${button}" type="button">${phrase}</button>
    <input type="hidden" id="keyResponse" name="keyResponse">
    <p id="keyMessage" role="status" aria-live="polite"></p>
    <script nonce="${nonce}">
    (()=>{
      const {options,button,register,standalone,mediation}=${params};
      const control=document.getElementById(button),form=control.form,message=document.getElementById('keyMessage');
      let pending;
      async function run(mode){
        pending?.abort();
        const request=pending=new AbortController();
        const signal=request.signal;
        message.textContent='';
        if(mode!=='conditional')control.disabled=true;
        try{
          const publicKey=register?PublicKeyCredential.parseCreationOptionsFromJSON(options):PublicKeyCredential.parseRequestOptionsFromJSON(options);
          const key=register?await navigator.credentials.create({publicKey,signal}):await navigator.credentials.get({publicKey,signal,mediation:mode});
          if(!key||signal.aborted)return;
          document.getElementById('keyResponse').value=JSON.stringify(key.toJSON());
          form.submit();
        }catch(error){
          if(!signal.aborted&&mode!=='conditional'&&mode!=='silent'){
            message.textContent=error.name==='InvalidStateError'?'This authenticator is already registered.':'The request could not be completed. Try again or use another device.';
          }
        }finally{if(!signal.aborted)control.disabled=false;}
      }
      control.addEventListener('click',()=>run('required'));
      form.addEventListener('submit',event=>{
        if(event.submitter?.name==='cancel-aia'){pending?.abort();return;}
        if(register||standalone){event.preventDefault();run('required');}
        else pending?.abort();
      });
      if(mediation!=='none')run(mediation);
    })();
    </script>`;
  return { html, ceremony, nonce };
}
