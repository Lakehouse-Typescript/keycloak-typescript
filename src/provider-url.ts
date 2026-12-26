export function validProviderUrl(url: URL) {
  return (
    !url.username &&
    !url.password &&
    !url.hash &&
    !url.search &&
    (url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)))
  );
}
export function approvedOrigins(origins: readonly string[]) {
  return new Set(
    origins.map((value) => {
      const url = new URL(value);
      if (!validProviderUrl(url) || url.pathname !== '/')
        throw Error('Use HTTPS origins or loopback HTTP origins for external identity providers');
      return url.origin;
    }),
  );
}
