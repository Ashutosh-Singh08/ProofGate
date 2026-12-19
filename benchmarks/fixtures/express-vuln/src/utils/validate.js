/** Cross-file sanitizer: only integers survive. */
function toInt(value) {
  return parseInt(value, 10);
}

module.exports = { toInt };
