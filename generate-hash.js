// Usage: node generate-hash.js "YourNewPassword123!"
// Prints a salt:hash string — paste it into .env as ADMIN_PASSWORD_HASH.
const crypto = require('crypto');

const password = process.argv[2];
if (!password) {
    console.error('Usage: node generate-hash.js "YourNewPassword"');
    process.exit(1);
}

const salt = crypto.randomBytes(16).toString('hex');
const hash = crypto.scryptSync(password, salt, 64).toString('hex');
console.log(`${salt}:${hash}`);
