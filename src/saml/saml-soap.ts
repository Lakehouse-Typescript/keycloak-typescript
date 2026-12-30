import { child, parse, protocol } from './saml-xml.js';
import { fail } from '../http.js';

const soap = 'http://schemas.xmlsoap.org/soap/envelope/';
export function envelope(body: string) {
  return `<soap:Envelope xmlns:soap="${soap}"><soap:Body>${body}</soap:Body></soap:Envelope>`;
}
export function soapMessage(xml: string, name: string) {
  const root = parse(xml);
  const body = child(root, soap, 'Body');
  if (
    root.localName !== 'Envelope' ||
    root.namespaceURI !== soap ||
    !body ||
    Array.from(body.childNodes).filter((n) => n.nodeType === 1).length !== 1
  )
    fail(400, 'Invalid SAML SOAP envelope');
  return child(body, protocol, name) ?? fail(400, 'Unexpected SAML SOAP message');
}
