const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3-multiple-ciphers');
const util = require('util');

const scrypt = util.promisify(crypto.scrypt);

// The configuration and the database key live in .env (never committed); see .env.example
const ENV_FILE = path.resolve(__dirname, '..', '.env');

if (fs.existsSync(ENV_FILE)) process.loadEnvFile(ENV_FILE);

// Each session belongs to the user that signed in
const SESSIONS = `
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES user (id) ON DELETE CASCADE,
        csrf_token TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    );
`;

const USER = `
    -- The people of the organisations; a user with a role and a password signs in with its email, and a client only
    -- sees the data of its organisation. The first user of an organisation is its contact on the invoices
    CREATE TABLE IF NOT EXISTS user (
        id INTEGER PRIMARY KEY,
        resource_id INTEGER REFERENCES resource (id) ON DELETE CASCADE,
        first_name VARCHAR,
        last_name VARCHAR,
        title VARCHAR,
        email VARCHAR,
        telephone VARCHAR,
        role VARCHAR,
        password_hash VARCHAR
    );
`;

// The hours of a client: a date ("YYYY-MM-DD") with start and end times ("HH:MM") on that day; the number of hours,
// amounts and taxes are calculated
const TIMESHEET = `
    CREATE TABLE IF NOT EXISTS timesheet (
        id INTEGER PRIMARY KEY,
        resource_id INTEGER REFERENCES resource (id),
        date DATE,
        start TIME,
        "end" TIME,
        rate REAL,
        description VARCHAR
    );
`;

// The expenses of a client: gst and qst are flags (1 = taxable); the amounts and taxes are calculated
const EXPENSE = `
    CREATE TABLE IF NOT EXISTS expense (
        id INTEGER PRIMARY KEY,
        resource_id INTEGER REFERENCES resource (id),
        date DATE,
        unit REAL,
        rate REAL,
        gst INTEGER,
        qst INTEGER,
        description VARCHAR
    );
`;

// Every sign-in attempt, kept for the Logs page: when (UTC), from where, under which name, and whether it worked
const LOGIN_ATTEMPTS = `
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY,
        attempted TEXT NOT NULL DEFAULT (DATETIME('now')),
        ip TEXT,
        username TEXT NOT NULL,
        success INTEGER NOT NULL
    );
`;

const SCHEMA = `
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;

    ${SESSIONS}

    -- The organisations: clients, payers and the provider itself. The invoices of a client go to its billed resource
    -- (e.g. SPL is billed to Vigiteck), else to the client itself
    CREATE TABLE IF NOT EXISTS resource (
        id INTEGER PRIMARY KEY,
        code VARCHAR,
        organisation VARCHAR,
        neq VARCHAR,
        gst_number VARCHAR,
        qst_number VARCHAR,
        bank_account VARCHAR,
        website VARCHAR,
        address VARCHAR,
        billed_resource_id INTEGER REFERENCES resource (id)
    );

    -- The roles of the users, in their display order
    CREATE TABLE IF NOT EXISTS role (
        code VARCHAR PRIMARY KEY,
        sort_order INTEGER NOT NULL
    );

    ${USER}

    ${TIMESHEET}

    ${EXPENSE}

    CREATE TABLE IF NOT EXISTS payment (
        id INTEGER PRIMARY KEY,
        resource_id INTEGER REFERENCES resource (id),
        date DATE,
        payer_id INTEGER REFERENCES resource (id),
        amount REAL
    );

    ${LOGIN_ATTEMPTS}

    -- The bank statements already imported as expenses (see importBanking), by name, e.g. "cheques-3519_2025-01", and
    -- the stored file of their PDF once it is attached to their lines (see linkBankStatements)
    CREATE TABLE IF NOT EXISTS bank_statement (
        name VARCHAR PRIMARY KEY,
        imported TEXT NOT NULL DEFAULT (DATETIME('now')),
        file VARCHAR
    );

    -- The receipts of data/expenses already attached to their expenses (see linkReceipts), by file name
    CREATE TABLE IF NOT EXISTS imported_attachment (
        file VARCHAR PRIMARY KEY,
        imported TEXT NOT NULL DEFAULT (DATETIME('now'))
    );
`;

// The transactions of the bank statements, read from their PDFs by scripts/banking.py. The file holds bank data: it
// stays out of Git, in private/, and scripts/deploy.ps1 sends it to the server with scp
const BANKING_FILE = path.resolve(__dirname, '..', 'private', 'banking.json');

// Characters of a name kept in the log, so that a long one cannot fill the database
const USERNAME_LOGGED = 200;

// The attempts written to the log files (logs/combined*.log, one JSON entry per line) before the table existed
const LOGGED_ATTEMPTS = [
    [/^User "(.*)" logged in from (.*)$/, true],
    [/^Failed login for "(.*)" from (.*)$/, false],
    [/^Locked out login attempt for "(.*)" from (.*)$/, false]
];

async function importLoginAttempts(db) {
    const folder = path.resolve(__dirname, '..', 'logs');
    const files = fs.existsSync(folder) ? fs.readdirSync(folder).filter(name => /^combined\d*\.log$/.test(name)) : [];
    const found = [];

    for (const file of files) {
        for (const line of fs.readFileSync(path.join(folder, file), 'utf8').split('\n')) {
            let entry;

            try { entry = JSON.parse(line); } catch { continue; }

            const time = new Date(entry.timestamp);

            for (const [pattern, success] of LOGGED_ATTEMPTS) {
                const match = pattern.exec(entry.message || '');

                if (match && !isNaN(time)) {
                    found.push([time.toISOString().slice(0, 19).replace('T', ' '), match[2].replace(/^::ffff:/, ''), match[1].slice(0, USERNAME_LOGGED), success ? 1 : 0]);
                }
            }
        }
    }

    found.sort((a, b) => a[0].localeCompare(b[0]));

    for (const attempt of found) await db.run('INSERT INTO login_attempts (attempted, ip, username, success) VALUES (?, ?, ?, ?)', attempt);
}

// The files attached to an expense (receipts): the file is kept in the attachments folder (see attachmentsPath) under a
// random name with the extension of its type, and its row goes with the expense. Created once the expense table has
// its current columns: renaming that table (see normalizeEntries) would point the reference to the old one
const EXPENSE_ATTACHMENT = `
    CREATE TABLE IF NOT EXISTS expense_attachment (
        id INTEGER PRIMARY KEY,
        expense_id INTEGER NOT NULL REFERENCES expense (id) ON DELETE CASCADE,
        name VARCHAR NOT NULL,
        file VARCHAR NOT NULL,
        type VARCHAR NOT NULL,
        size INTEGER NOT NULL,
        uploaded TEXT NOT NULL DEFAULT (DATETIME('now'))
    );
`;

// Created once the tables have their current columns
const INDEXES = `
    ${EXPENSE_ATTACHMENT}

    CREATE INDEX IF NOT EXISTS ix_timesheet_date ON timesheet (date);
    CREATE INDEX IF NOT EXISTS ix_timesheet_resource_id ON timesheet (resource_id);
    CREATE INDEX IF NOT EXISTS ix_expense_attachment_expense_id ON expense_attachment (expense_id);
`;

// Resolve the private database location (SLCTI_DATABASE); it must stay outside of Git (see .gitignore)
function databasePath() {
    return path.resolve(__dirname, '..', process.env.SLCTI_DATABASE || 'private/slcti.db');
}

// Resolve the folder of the expense attachments (SLCTI_ATTACHMENTS); like the database, it stays outside of Git and
// is never replaced by a deployment
function attachmentsPath() {
    return path.resolve(__dirname, '..', process.env.SLCTI_ATTACHMENTS || 'data/attachments');
}

// The database is encrypted with SQLCipher; its key comes from SLCTI_DATABASE_KEY
function databaseKey() {
    const key = process.env.SLCTI_DATABASE_KEY;

    if (!key) throw new Error(`SLCTI_DATABASE_KEY is missing: add it to ${ENV_FILE} (or to the environment)`);

    return key;
}

// Open the encrypted database, create the schema and expose promise-based helpers
async function openDatabase(file, key = databaseKey()) {
    fs.mkdirSync(path.dirname(file), { recursive: true });

    const db = new Database(file);

    db.pragma("cipher = 'sqlcipher'");
    db.pragma(`key = '${key.replace(/'/g, "''")}'`);

    // Fails here with a clear message when the key does not match the file
    try {
        db.prepare('SELECT COUNT(*) FROM sqlite_master').get();
    } catch (err) {
        db.close();
        throw new Error(`Cannot open ${file}: wrong SLCTI_DATABASE_KEY or unencrypted database (${err.message})`);
    }

    const wrapper = {
        run: async (sql, params = []) => db.prepare(sql).run(params),
        get: async (sql, params = []) => db.prepare(sql).get(params),
        all: async (sql, params = []) => db.prepare(sql).all(params),
        exec: async sql => { db.exec(sql); },
        close: async () => { db.close(); }
    };

    // The sign-in log starts with the attempts already in the log files, once, when its table is created
    const newLog = !(await wrapper.get("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'login_attempts'"));

    await wrapper.exec(SCHEMA);

    if (newLog) await importLoginAttempts(wrapper);

    const columns = async table => (await wrapper.all(`PRAGMA table_info(${table})`)).map(column => column.name);

    // Sessions belonged to resources before; dropping them signs everyone out once
    if (!(await columns('sessions')).includes('user_id')) {
        await wrapper.exec(`DROP TABLE sessions; ${SESSIONS}`);
    }

    // Logins were first in a users table, then on the resources; both now go to the user table
    if ((await columns('users')).length) {
        if (!(await columns('resource')).includes('role')) {
            await wrapper.exec('ALTER TABLE resource ADD COLUMN role VARCHAR; ALTER TABLE resource ADD COLUMN password_hash VARCHAR;');
        }

        await moveUsers(wrapper, await columns('users'));
    }

    // The first user table required a login: rebuild it to also hold contacts, before moving the logins into it
    if (!(await columns('user')).includes('telephone')) {
        await wrapper.exec(`DROP TABLE sessions; ALTER TABLE user RENAME TO user_old; ${USER}
            INSERT INTO user (id, resource_id, first_name, last_name, email, role, password_hash)
            SELECT id, resource_id, first_name, last_name, email, role, password_hash FROM user_old;
            DROP TABLE user_old; ${SESSIONS}`);
    }

    if ((await columns('resource')).includes('role')) await moveLogins(wrapper);
    if ((await columns('resource')).includes('telephone')) await moveContacts(wrapper);

    // One login per email; contacts without a site access may share one
    await wrapper.exec('CREATE UNIQUE INDEX IF NOT EXISTS ix_user_login ON user (lower(email)) WHERE role IS NOT NULL');

    // The entries first had their billed and assigned resources, and their date in both start and end
    if ((await columns('timesheet')).includes('shipped_resource_id')) await normalizeEntries(wrapper, await columns('resource'));

    await wrapper.exec(INDEXES);

    // The roles known to the code, numbered in the order of ROLES
    for (const [index, code] of ROLES.entries()) {
        await wrapper.run('INSERT INTO role (code, sort_order) VALUES (?, ?) ON CONFLICT (code) DO UPDATE SET sort_order = excluded.sort_order', [code, index + 1]);
    }

    // The statement whose PDF is attached to its lines (see linkBankStatements)
    if (!(await columns('bank_statement')).includes('file')) await wrapper.exec('ALTER TABLE bank_statement ADD COLUMN file VARCHAR');

    if (fs.existsSync(BANKING_FILE)) {
        const statements = JSON.parse(fs.readFileSync(BANKING_FILE, 'utf8'));

        await importBanking(wrapper, statements);
        await linkBankStatements(wrapper, statements);
    }

    if (fs.existsSync(RECEIPTS_FILE)) await linkReceipts(wrapper, JSON.parse(fs.readFileSync(RECEIPTS_FILE, 'utf8')));

    return wrapper;
}

// The scanned receipts of data/expenses/ and the expenses each one goes to, written by hand after reading them: an
// array of { file, name, expenses: [{ code, date, amount, description }] }. Like the bank data, the file and the
// receipts stay out of Git, and scripts/deploy.ps1 sends them to the server with scp
const RECEIPTS_FILE = path.resolve(__dirname, '..', 'private', 'expense_attachments.json');
const RECEIPTS_FOLDER = path.resolve(__dirname, '..', 'data', 'expenses');

// Each receipt is attached once to its expenses, found by their organisation, date, amount and description (the
// same on every machine, unlike their ids), under its name. The file is copied once into the attachments folder as
// receipt-<file> and shared by its expenses. A receipt is only linked once (imported_attachment), so one removed
// from an expense afterwards stays removed; a copy that is missing while attachments still use it is made again
async function linkReceipts(db, receipts) {
    const folder = attachmentsPath();

    for (const { file, name, expenses } of receipts) {
        const source = path.join(RECEIPTS_FOLDER, path.basename(file));
        const stored = `receipt-${path.basename(file)}`;
        const target = path.join(folder, stored);
        const done = await db.get('SELECT 1 FROM imported_attachment WHERE file = ?', [file]);
        const used = await db.get('SELECT 1 FROM expense_attachment WHERE file = ? LIMIT 1', [stored]);

        if ((done && !used) || !fs.existsSync(source)) continue;

        if (!fs.existsSync(target)) {
            const bytes = fs.readFileSync(source);

            if (bytes.subarray(0, 5).toString('latin1') !== '%PDF-') throw new Error(`${source} is not a PDF`);

            fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
            fs.writeFileSync(target, bytes, { mode: 0o600 });
        }

        if (done) continue;

        const size = fs.statSync(target).size;

        await db.exec('BEGIN');

        try {
            for (const { code, date, amount, description, create } of expenses) {
                const find = () => db.all(
                    `SELECT e.id FROM expense e JOIN resource r ON r.id = e.resource_id
                     WHERE r.code = ? AND e.date = ? AND e.rate = ? AND e.description = ?
                       AND NOT EXISTS (SELECT 1 FROM expense_attachment a WHERE a.expense_id = e.id AND a.file = ?)`,
                    [code, date, amount, description, stored]);
                let found = await find();

                // A receipt without a bank line gets its own expense, like one: one unit at its total, taxes included
                // (several receipts of one purchase share it)
                if (create && !found.length && !await db.get(
                    'SELECT 1 FROM expense e JOIN resource r ON r.id = e.resource_id WHERE r.code = ? AND e.date = ? AND e.rate = ? AND e.description = ?',
                    [code, date, amount, description])) {
                    const resource = await db.get('SELECT id FROM resource WHERE code = ?', [code]);

                    if (!resource) throw new Error(`Cannot add the expense of ${file}: no resource with the code ${code}`);

                    await db.run('INSERT INTO expense (resource_id, date, unit, rate, gst, qst, description) VALUES (?, ?, 1, ?, 0, 0, ?)',
                        [resource.id, date, amount, description]);
                    found = await find();
                }

                for (const { id } of found) {
                    await db.run('INSERT INTO expense_attachment (expense_id, name, file, type, size) VALUES (?, ?, ?, ?, ?)',
                        [id, name, stored, 'application/pdf', size]);
                }
            }

            await db.run('INSERT INTO imported_attachment (file) VALUES (?)', [file]);
            await db.exec('COMMIT');
        } catch (err) {
            await db.exec('ROLLBACK');
            throw err;
        }
    }
}

// The PDFs of the bank statements, read by scripts/banking.py; scripts/deploy.ps1 sends them to the server. They are
// directly in the folder or in its folders (e.g. one per year)
const BANKING_FOLDER = path.resolve(__dirname, '..', 'data', 'banking');

// The PDFs of a folder and of its folders, by file name
function pdfFiles(folder) {
    const files = new Map();

    if (!fs.existsSync(folder)) return files;

    for (const entry of fs.readdirSync(folder, { recursive: true, withFileTypes: true })) {
        if (entry.isFile() && entry.name.toLowerCase().endsWith('.pdf')) files.set(entry.name, path.join(entry.parentPath, entry.name));
    }

    return files;
}

// The stored name of a statement's PDF in the attachments folder: the same on every machine, so a database copied from
// production finds it on the development machine too
const statementFile = name => `bank-${name}.pdf`;

// Each line of a bank statement gets the statement's PDF (data/banking/<name>.pdf, or in a folder of it) as an attachment. The file is copied
// once into the attachments folder and shared by the attachments of every line. The lines are found as importBanking
// wrote them: an expense of the provider with the same date, amount and description (an expense changed since is not
// linked; identical lines of one statement are all linked). Done once per statement, when its PDF is there; the copy is
// made again whenever it is missing from the attachments folder
async function linkBankStatements(db, statements) {
    const provider = await db.get('SELECT id FROM resource WHERE code = ?', [PROVIDER_CODE]);
    const folder = attachmentsPath();
    const pdfs = pdfFiles(BANKING_FOLDER);

    if (!provider) return;

    for (const [name, transactions] of Object.entries(statements)) {
        const source = pdfs.get(`${name}.pdf`);
        const statement = await db.get('SELECT file FROM bank_statement WHERE name = ?', [name]);

        if (!/^[\w.-]+$/.test(name) || !statement || !source) continue;

        const file = statementFile(name);
        const target = path.join(folder, file);

        if (!fs.existsSync(target)) {
            const bytes = fs.readFileSync(source);

            if (bytes.subarray(0, 5).toString('latin1') !== '%PDF-') throw new Error(`${source} is not a PDF`);

            fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
            fs.writeFileSync(target, bytes, { mode: 0o600 });
        }

        if (statement.file) continue;

        const size = fs.statSync(target).size;

        await db.exec('BEGIN');

        try {
            const linked = new Set();

            for (const { date, account, description, amount } of transactions) {
                const expenses = await db.all(
                    `SELECT id FROM expense e
                     WHERE resource_id = ? AND date = ? AND unit = 1 AND rate = ? AND description = ?
                       AND NOT EXISTS (SELECT 1 FROM expense_attachment a WHERE a.expense_id = e.id AND a.file = ?)`,
                    [provider.id, date, amount, `${account} : ${description}`, file]);

                for (const { id } of expenses) linked.add(id);
            }

            for (const id of linked) {
                await db.run('INSERT INTO expense_attachment (expense_id, name, file, type, size) VALUES (?, ?, ?, ?, ?)',
                    [id, `${name}.pdf`, file, 'application/pdf', size]);
            }

            await db.run('UPDATE bank_statement SET file = ? WHERE name = ?', [file, name]);
            await db.exec('COMMIT');
        } catch (err) {
            await db.exec('ROLLBACK');
            throw err;
        }
    }
}

// Each bank transaction becomes an expense of SLCTI (the provider, never invoiced): one unit at its signed amount
// (- out of the account, + into it), without taxes, so that its total is the amount. Each statement is imported once,
// so new statements can be added to the file later
async function importBanking(db, statements) {
    const done = new Set((await db.all('SELECT name FROM bank_statement')).map(row => row.name));
    const waiting = Object.entries(statements).filter(([name]) => !done.has(name));

    if (!waiting.length) return;

    const provider = await db.get('SELECT id FROM resource WHERE code = ?', [PROVIDER_CODE]);

    if (!provider) throw new Error(`Cannot import ${BANKING_FILE}: no resource with the code ${PROVIDER_CODE}`);

    await db.exec('BEGIN');

    try {
        for (const [name, transactions] of waiting) {
            for (const { date, account, description, amount } of transactions) {
                await db.run('INSERT INTO expense (resource_id, date, unit, rate, gst, qst, description) VALUES (?, ?, 1, ?, 0, 0, ?)',
                    [provider.id, date, amount, `${account} : ${description}`]);
            }

            await db.run('INSERT INTO bank_statement (name) VALUES (?)', [name]);
        }

        await db.exec('COMMIT');
    } catch (err) {
        await db.exec('ROLLBACK');
        throw err;
    }
}

// The billed resource of the entries depends on their client only: it goes to the client (the latest one that is not
// the client itself). The assigned resource is dropped (the description tells whose hours an expense charges), and the
// date of a time entry is only kept once
async function normalizeEntries(db, resourceColumns) {
    await db.exec('BEGIN');

    try {
        const overnight = await db.get('SELECT COUNT(*) AS count FROM timesheet WHERE substr(start, 1, 10) IS NOT substr("end", 1, 10)');

        if (overnight.count) throw new Error(`${overnight.count} time entries end on another day than they start`);

        if (!resourceColumns.includes('billed_resource_id')) await db.exec('ALTER TABLE resource ADD COLUMN billed_resource_id INTEGER REFERENCES resource (id)');

        await db.run(
            `UPDATE resource SET billed_resource_id = (
                 SELECT x.billed_resource_id FROM (
                     SELECT shipped_resource_id, billed_resource_id, start FROM timesheet
                     UNION ALL SELECT shipped_resource_id, billed_resource_id, start FROM expense
                 ) x
                 WHERE x.shipped_resource_id = resource.id AND x.billed_resource_id != resource.id
                 ORDER BY x.start DESC LIMIT 1)
             WHERE billed_resource_id IS NULL`
        );
        await db.exec(`
            ALTER TABLE timesheet RENAME TO timesheet_old;
            ${TIMESHEET}
            INSERT INTO timesheet (id, resource_id, date, start, "end", rate, description)
            SELECT id, shipped_resource_id, substr(start, 1, 10), substr(start, 12, 5), substr("end", 12, 5), rate, description FROM timesheet_old;
            DROP TABLE timesheet_old;

            ALTER TABLE expense RENAME TO expense_old;
            ${EXPENSE}
            INSERT INTO expense (id, resource_id, date, unit, rate, gst, qst, description)
            SELECT id, shipped_resource_id, start, unit, rate, CAST(gst AS INTEGER), CAST(qst AS INTEGER), description FROM expense_old;
            DROP TABLE expense_old;

            COMMIT`);
    } catch (err) {
        await db.exec('ROLLBACK');
        throw err;
    }
}

// The contact of each organisation (name, title, email and telephone) becomes one of its users: the user that already
// signs in with that email, else a new user without a site access
async function moveContacts(db) {
    await db.exec('BEGIN');

    try {
        const contacts = await db.all(
            `SELECT id, first_name, last_name, title, email, telephone FROM resource
             WHERE COALESCE(first_name, last_name, title, email, telephone) IS NOT NULL ORDER BY id`
        );

        for (const contact of contacts) {
            const user = contact.email && await db.get('SELECT id FROM user WHERE resource_id = ? AND lower(email) = lower(?)', [contact.id, contact.email]);

            if (user) {
                await db.run(
                    `UPDATE user SET first_name = COALESCE(first_name, ?), last_name = COALESCE(last_name, ?), title = COALESCE(title, ?),
                     telephone = COALESCE(telephone, ?) WHERE id = ?`,
                    [contact.first_name, contact.last_name, contact.title, contact.telephone, user.id]
                );
            } else {
                await db.run(
                    'INSERT INTO user (resource_id, first_name, last_name, title, email, telephone) VALUES (?, ?, ?, ?, ?, ?)',
                    [contact.id, contact.first_name, contact.last_name, contact.title, contact.email, contact.telephone]
                );
            }
        }

        await db.exec(`${['first_name', 'last_name', 'title', 'email', 'telephone'].map(column => `ALTER TABLE resource DROP COLUMN ${column};`).join(' ')} COMMIT`);
    } catch (err) {
        await db.exec('ROLLBACK');
        throw err;
    }
}

// Each resource with a role and a password becomes a user of that organisation, with its name and email
async function moveLogins(db) {
    await db.exec('BEGIN');

    try {
        await db.run(
            `INSERT INTO user (resource_id, first_name, last_name, email, role, password_hash)
             SELECT id, first_name, last_name, email, role, password_hash FROM resource
             WHERE role IS NOT NULL AND password_hash IS NOT NULL AND email IS NOT NULL ORDER BY id`
        );
        await db.exec('DROP INDEX IF EXISTS ix_resource_login; ALTER TABLE resource DROP COLUMN role; ALTER TABLE resource DROP COLUMN password_hash; COMMIT');
    } catch (err) {
        await db.exec('ROLLBACK');
        throw err;
    }
}

// The first logins were in a users table. Each one goes to the resource it was linked to, else the
// resource with its email, else the provider for an administrator, else a new resource with its email. Logins that reach
// the same resource merge: the highest role, and the password of the login that is the resource email (else of the latest)
async function moveUsers(db, columns) {
    const role = columns.includes('role') ? 'role' : "'admin' AS role"; // Before roles, every user had full access
    const linked = columns.includes('resource_id') ? 'resource_id' : 'NULL AS resource_id';
    const access = new Map();

    await db.exec('BEGIN');

    try {
        for (const user of await db.all(`SELECT username, password_hash, ${role}, ${linked} FROM users ORDER BY id`)) {
            const resource = (user.resource_id && await db.get('SELECT id, email FROM resource WHERE id = ?', [user.resource_id]))
                || await db.get('SELECT id, email FROM resource WHERE lower(email) = lower(?) ORDER BY id', [user.username])
                || (user.role === 'admin' && await db.get('SELECT id, email FROM resource WHERE code = ?', [PROVIDER_CODE]))
                || { id: (await db.run('INSERT INTO resource (code, email) VALUES (?, ?)', [user.username.split('@')[0], user.username])).lastInsertRowid, email: user.username };
            const own = String(resource.email).toLowerCase() === user.username.toLowerCase();
            const merged = access.get(resource.id);

            access.set(resource.id, {
                role: user.role === 'admin' || (merged && merged.role === 'admin') ? 'admin' : 'accountant',
                password_hash: !merged || own || !merged.own ? user.password_hash : merged.password_hash,
                own: own || Boolean(merged && merged.own)
            });
        }

        for (const [id, login] of access) {
            await db.run('UPDATE resource SET role = ?, password_hash = ? WHERE id = ?', [login.role, login.password_hash, id]);
        }

        await db.exec('DROP TABLE users; COMMIT');
    } catch (err) {
        await db.exec('ROLLBACK');
        throw err;
    }
}

// Logins and passwords, shared by the Users page and set_password.js
// A client only sees the data of its organisation. In their display order (sort_order of the role table)
const ROLES = ['admin', 'associate', 'accountant', 'client'];
const PASSWORD_MIN_LENGTH = 12;

// The resource of the business itself: the provider of the invoices
const PROVIDER_CODE = 'SLCTI';

// Password hashes are stored as "scrypt$<salt>$<hash>"
async function hashPassword(password) {
    const salt = crypto.randomBytes(16);
    const hash = await scrypt(password, salt, 64);

    return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

async function verifyPassword(password, stored) {
    const [scheme, saltHex, hashHex] = String(stored).split('$');

    if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;

    const expected = Buffer.from(hashHex, 'hex');
    const actual = await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length);

    return crypto.timingSafeEqual(actual, expected);
}

module.exports = { databasePath, attachmentsPath, openDatabase, hashPassword, verifyPassword, ROLES, PASSWORD_MIN_LENGTH, PROVIDER_CODE, USERNAME_LOGGED };
