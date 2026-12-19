const express = require('express');
const { authMiddleware, adminOnly } = require('./middleware/auth');
const usersRouter = require('./routes/users');
const ordersRouter = require('./routes/orders');
const adminRouter = require('./routes/admin');
const searchRouter = require('./routes/search');

const app = express();
app.use(express.json());

// Public on purpose: the auth rule must not fire here.
app.use('/api/search', searchRouter);
app.use('/api/users', usersRouter);

// Protected: authMiddleware is passed directly to the mount.
app.use('/api/orders', authMiddleware, ordersRouter);

// Registered AFTER the orders mount, so it must NOT protect /api/orders.
app.use(adminOnly);

app.use('/api/admin', adminRouter);

module.exports = app;
