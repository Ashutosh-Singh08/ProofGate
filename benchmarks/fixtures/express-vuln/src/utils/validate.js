/** Cross-file sanitizer: only integers survive. */
function toInt(value) {
  return parseInt(value, 10);
}

const ALLOWED_HOSTS = new Set(['api.example.com', 'files.example.com']);

/** Allow-list check used as an early-return guard. */
function isAllowedUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && ALLOWED_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

/** Only same-site, absolute-path redirects are accepted. */
function isSafeRedirect(value) {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//');
}

module.exports = { toInt, isAllowedUrl, isSafeRedirect };
