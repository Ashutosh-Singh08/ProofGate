// VULNERABLE (CWE-295): disables certificate validation for the whole process.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
