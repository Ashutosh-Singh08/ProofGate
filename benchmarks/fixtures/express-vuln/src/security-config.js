const cors = require('cors');
const session = require('express-session');

function applySecurity(app) {
  // VULNERABLE (CWE-942): any origin may read authenticated responses.
  app.use(cors({ origin: '*', credentials: true }));

  // VULNERABLE (CWE-614): session cookie without secure/httpOnly.
  app.use(
    session({
      secret: process.env.SESSION_SECRET,
      cookie: { secure: false, httpOnly: false },
    }),
  );
}

module.exports = { applySecurity };
