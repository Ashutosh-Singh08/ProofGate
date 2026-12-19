const mongoose = require('mongoose');

const Order = mongoose.model('Order', new mongoose.Schema({ item: String, userId: String }));

module.exports = { Order };
