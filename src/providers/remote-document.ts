export const maxSize = 256 * 1024;
export async function remoteDocument(
  url: URL,
  origins: ReadonlySet<string>,
  accept: string,
  soapBody?: string,
  deadline?: AbortSignal,
) {
  if (
    !origins.has(url.origin) ||
    url.username ||
    url.password ||
    url.hash ||
    !['https:', 'http:'].includes(url.protocol)
  )
    throw Error();
  const timeout = AbortSignal.timeout(5000);
  const res = await fetch(url, {
    signal: deadline ? AbortSignal.any([deadline, timeout]) : timeout,
    redirect: 'error',
    ...(soapBody === undefined
      ? { headers: { accept } }
      : {
          method: 'POST',
          headers: { accept, 'content-type': 'text/xml; charset=utf-8', soapaction: '""' },
          body: soapBody,
        }),
  });
  return boundedDocument(res);
}

export async function boundedDocument(res: Response) {
  if (!res.ok || !res.body || Number(res.headers.get('content-length')) > maxSize) {
    void res.body?.cancel().catch(() => undefined);
    throw Error();
  }
  try {
    return await boundedBody(res.body.values({ preventCancel: true }));
  } catch (error) {
    void res.body.cancel().catch(() => undefined);
    throw error;
  }
}

export async function boundedBody(body: AsyncIterable<Uint8Array>) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let text = '';
  let size = 0;
  for await (const chunk of body) {
    size += chunk.length;
    if (size > maxSize) throw Error();
    text += decoder.decode(chunk, { stream: true });
  }
  return text + decoder.decode();
}
