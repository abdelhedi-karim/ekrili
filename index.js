const express = require('express');
const cors = require('cors');
require('dotenv').config();
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const app = express();
const USER_TYPES = new Set(['client', 'proprietaire']);

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const pool = new Pool({
    connectionString: process.env.DATABASE_URL || process.env.POSTGRES_URL,
    host: process.env.PGHOST,
    port: Number(process.env.PGPORT || 5432),
    database: process.env.PGDATABASE,
    user: process.env.PGUSER,
    password: process.env.PGPASSWORD,
    ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false },
});

pool.on('error', (err) => {
    console.error('Unexpected PostgreSQL pool error:', err);
});

// Apply schema.sql to the configured PostgreSQL database before starting the API.

function jsonValue(value, fieldName) {
    if (value === undefined) return undefined;
    if (typeof value !== 'object' || value === null) {
        throw Object.assign(new Error(`${fieldName} must be a JSON array or object`), { status: 400 });
    }
    return JSON.stringify(value);
}

function sendError(res, error) {
    if (error.code === '23505') {
        return res.status(409).json({ error: 'This value already exists' });
    }
    if (error.code === '23503') {
        return res.status(400).json({ error: 'One or more referenced records do not exist' });
    }
    if (error.code === '23514') {
        return res.status(400).json({ error: 'Data violates a database constraint' });
    }
    const status = error.status || 500;
    console.error(error);
    return res.status(status).json({ error: status === 500 ? 'Internal server error' : error.message });
}

function parseDateOnly(value, fieldName) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        throw Object.assign(new Error(`${fieldName} must be a YYYY-MM-DD date`), { status: 400 });
    }
    const date = new Date(`${value}T00:00:00Z`);
    if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
        throw Object.assign(new Error(`${fieldName} must be a valid date`), { status: 400 });
    }
    return date;
}

function addDays(date, days) {
    const result = new Date(date);
    result.setUTCDate(result.getUTCDate() + days);
    return result.toISOString().slice(0, 10);
}

app.get('/', (req, res) => {
    res.json({ message: 'Aluco API', endpoints: ['/api/users', '/api/houses', '/api/reservations', '/api/prolongations'] });
});

// USERS
app.get('/api/users', async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT id, fullname, email, whatsapp, type FROM users ORDER BY id'
        );
        res.json(rows);
    } catch (error) { sendError(res, error); }
});

app.get('/api/users/:id', async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT id, fullname, email, whatsapp, type FROM users WHERE id = $1',
            [req.params.id]
        );
        if (!rows.length) return res.status(404).json({ error: 'User not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.post('/api/users/register', async (req, res) => {
    try {
        const { fullname, email, whatsapp, type, password } = req.body;

        if (!fullname || !email || !type || !password) {
            return res.status(400).json({ error: 'fullname, email, type and password are required' });
        }
        if (!USER_TYPES.has(type)) {
            return res.status(400).json({ error: "type must be either 'client' or 'proprietaire'" });
        }
        if (password.length < 8) {
            return res.status(400).json({ error: 'Password must contain at least 8 characters' });
        }

        const existing = await pool.query(
            'SELECT id FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
            [email]
        );
        if (existing.rows.length) {
            return res.status(409).json({ error: 'This email is already registered' });
        }

        const password_hash = await bcrypt.hash(password, 12);
        const { rows } = await pool.query(
            `INSERT INTO users (fullname, email, whatsapp, type, password_hash)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, fullname, email, whatsapp, type`,
            [fullname, email, whatsapp || null, type, password_hash]
        );

        res.status(201).json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.post('/api/users/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) {
            return res.status(400).json({ error: 'email and password are required' });
        }

        const { rows } = await pool.query(
            `SELECT id, fullname, email, whatsapp, type, password_hash
             FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1`,
            [email]
        );
        if (!rows.length || !rows[0].password_hash ||
            !(await bcrypt.compare(password, rows[0].password_hash))) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        const { password_hash, ...user } = rows[0];
        res.json({ message: 'Login successful', user });
    } catch (error) { sendError(res, error); }
});

app.post('/api/users/:id/change-password', async (req, res) => {
    try {
        const { old_password, new_password } = req.body;

        if (!old_password || !new_password) {
            return res.status(400).json({ error: 'old_password and new_password are required' });
        }
        if (new_password.length < 8) {
            return res.status(400).json({ error: 'New password must contain at least 8 characters' });
        }

        const { rows } = await pool.query(
            'SELECT password_hash FROM users WHERE id=$1',
            [req.params.id]
        );
        if (!rows.length) return res.status(404).json({ error: 'User not found' });

        if (!rows[0].password_hash) {
            return res.status(400).json({ error: 'This account does not have a password. Register again or reset it.' });
        }

        const passwordMatches = await bcrypt.compare(old_password, rows[0].password_hash);
        if (!passwordMatches) {
            return res.status(401).json({ error: 'Current password is incorrect' });
        }

        const password_hash = await bcrypt.hash(new_password, 12);
        await pool.query('UPDATE users SET password_hash=$1 WHERE id=$2', [password_hash, req.params.id]);

        res.json({ message: 'Password changed successfully' });
    } catch (error) { sendError(res, error); }
});

app.put('/api/users/:id', async (req, res) => {
    try {
        const { fullname, email, whatsapp, type } = req.body;
        if (!fullname || !email || !type) {
            return res.status(400).json({ error: 'fullname, email and type are required' });
        }
        if (!USER_TYPES.has(type)) {
            return res.status(400).json({ error: "type must be either 'client' or 'proprietaire'" });
        }
        const { rows } = await pool.query(
            `UPDATE users SET fullname=$1, email=$2, whatsapp=$3, type=$4
             WHERE id=$5 RETURNING id, fullname, email, whatsapp, type`,
            [fullname, email, whatsapp || null, type, req.params.id]
        );
        if (!rows.length) return res.status(404).json({ error: 'User not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.patch('/api/users/:id', async (req, res) => {
    try {
        const fields = ['fullname', 'email', 'whatsapp', 'type'];
        const entries = fields.filter((field) => Object.prototype.hasOwnProperty.call(req.body, field));
        if (!entries.length) return res.status(400).json({ error: 'No fields provided' });
        if (entries.includes('type') && !USER_TYPES.has(req.body.type)) {
            return res.status(400).json({ error: "type must be either 'client' or 'proprietaire'" });
        }

        const values = entries.map((field) => req.body[field]);
        const assignments = entries.map((field, index) => `${field}=$${index + 1}`);
        values.push(req.params.id);

        const { rows } = await pool.query(
            `UPDATE users SET ${assignments.join(', ')} WHERE id=$${values.length}
             RETURNING id, fullname, email, whatsapp, type`,
            values
        );
        if (!rows.length) return res.status(404).json({ error: 'User not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.delete('/api/users/:id', async (req, res) => {
    try {
        const { rows } = await pool.query(
            'DELETE FROM users WHERE id=$1 RETURNING id',
            [req.params.id]
        );
        if (!rows.length) return res.status(404).json({ error: 'User not found' });
        res.json({ message: 'User deleted', id: rows[0].id });
    } catch (error) { sendError(res, error); }
});

// HOUSES
app.get('/api/houses', async (req, res) => {
    try {
        const params = [];
        let sql = 'SELECT * FROM houses';
        if (req.query.owner_id) {
            params.push(req.query.owner_id);
            sql += ' WHERE owner_id=$1';
        }
        sql += ' ORDER BY id';
        const { rows } = await pool.query(sql, params);
        res.json(rows);
    } catch (error) { sendError(res, error); }
});

app.get('/api/houses/:id', async (req, res) => {
    try {
        const { rows } = await pool.query('SELECT * FROM houses WHERE id=$1', [req.params.id]);
        if (!rows.length) return res.status(404).json({ error: 'House not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.post('/api/houses', async (req, res, next) => {
  const {
    owner_id,
    description,
    localisation,
    imgs = [],
    options = [],
    price,
    currency = 'TND',
  } = req.body;

  const amount = Number(price);
  const supportedCurrencies = ['EUR', 'USD', 'TND'];

  if (!Number.isFinite(amount) || amount < 0) {
    return res.status(400).json({ error: 'Price must be a non-negative number.' });
  }

  if (!supportedCurrencies.includes(currency)) {
    return res.status(400).json({ error: 'Unsupported currency.' });
  }

  try {
    const { rows } = await pool.query(
      `INSERT INTO houses
        (owner_id, description, localisation, imgs, options, price, currency)
       VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7)
       RETURNING *`,
      [
        owner_id,
        description,
        localisation,
        JSON.stringify(imgs),
        JSON.stringify(options),
        amount,
        currency,
      ]
    );

    return res.status(201).json(rows[0]);
  } catch (error) {
    next(error);
  }
});
app.put('/api/houses/:id', async (req, res) => {
    try {
        const {
            owner_id,
            description,
            localisation,
            imgs = [],
            options = [],
            price,
            currency = 'TND',
        } = req.body;

        if (!owner_id) {
            return res.status(400).json({ error: 'owner_id is required' });
        }

        const amount = Number(price);
        if (
            price === undefined ||
            price === null ||
            price === '' ||
            !Number.isFinite(amount) ||
            amount < 0
        ) {
            return res.status(400).json({ error: 'Price must be a non-negative number.' });
        }

        if (!['EUR', 'USD', 'TND'].includes(currency)) {
            return res.status(400).json({ error: 'Unsupported currency.' });
        }

        const { rows } = await pool.query(
            `UPDATE houses
             SET owner_id=$1, description=$2, localisation=$3,
                 imgs=$4, options=$5, price=$6, currency=$7
             WHERE id=$8
             RETURNING *`,
            [
                owner_id,
                description || null,
                localisation || null,
                jsonValue(imgs, 'imgs'),
                jsonValue(options, 'options'),
                amount,
                currency,
                req.params.id,
            ]
        );

        if (!rows.length) {
            return res.status(404).json({ error: 'House not found' });
        }

        return res.json(rows[0]);
    } catch (error) {
        return sendError(res, error);
    }
});
app.patch('/api/houses/:id', async (req, res) => {
    try {
        const fields = ['owner_id', 'description', 'localisation', 'imgs', 'options'];
        const entries = fields.filter((field) => Object.prototype.hasOwnProperty.call(req.body, field));
        if (!entries.length) return res.status(400).json({ error: 'No fields provided' });

        const values = entries.map((field) => {
            if (field === 'imgs' || field === 'options') return jsonValue(req.body[field], field);
            return req.body[field];
        });
        const assignments = entries.map((field, index) => `${field}=$${index + 1}`);
        values.push(req.params.id);

        const { rows } = await pool.query(
            `UPDATE houses SET ${assignments.join(', ')} WHERE id=$${values.length} RETURNING *`,
            values
        );
        if (!rows.length) return res.status(404).json({ error: 'House not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.delete('/api/houses/:id', async (req, res) => {
    try {
        const { rows } = await pool.query('DELETE FROM houses WHERE id=$1 RETURNING id', [req.params.id]);
        if (!rows.length) return res.status(404).json({ error: 'House not found' });
        res.json({ message: 'House deleted', id: rows[0].id });
    } catch (error) { sendError(res, error); }
});

// RESERVATIONS
app.get('/api/reservations', async (req, res) => {
    try {
        const filters = [];
        const params = [];
        if (req.query.client_id) { params.push(req.query.client_id); filters.push(`user_client_id=$${params.length}`); }
        if (req.query.owner_id) { params.push(req.query.owner_id); filters.push(`user_owner_id=$${params.length}`); }
        if (req.query.house_id) { params.push(req.query.house_id); filters.push(`house_id=$${params.length}`); }

        let sql = 'SELECT * FROM reservations';
        if (filters.length) sql += ` WHERE ${filters.join(' AND ')}`;
        sql += ' ORDER BY id';
        const { rows } = await pool.query(sql, params);
        res.json(rows);
    } catch (error) { sendError(res, error); }
});

app.get('/api/reservations/:id', async (req, res) => {
    try {
        const { rows } = await pool.query('SELECT * FROM reservations WHERE id=$1', [req.params.id]);
        if (!rows.length) return res.status(404).json({ error: 'Reservation not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.post('/api/reservations', async (req, res) => {
    try {
        const {
            user_client_id,
            user_owner_id,
            house_id,
            date_in,
            date_out,
            montant,
            confirme = false,
            rejected = false,
            mode_paiement = null,
        } = req.body;
        if (!user_client_id || !user_owner_id || !house_id || !date_in || !date_out || montant === undefined) {
            return res.status(400).json({ error: 'user_client_id, user_owner_id, house_id, date_in, date_out and montant are required' });
        }
        if (typeof rejected !== 'boolean') {
            return res.status(400).json({ error: 'rejected must be a boolean' });
        }
        if (mode_paiement !== null && typeof mode_paiement !== 'string') {
            return res.status(400).json({ error: 'mode_paiement must be a string or null' });
        }
        const { rows } = await pool.query(
            `INSERT INTO reservations
                (user_client_id, user_owner_id, house_id, date_in, date_out, montant, confirme, rejected, mode_paiement)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
            [user_client_id, user_owner_id, house_id, date_in, date_out, montant, confirme, rejected, mode_paiement]
        );
        res.status(201).json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.put('/api/reservations/:id', async (req, res) => {
    try {
        const {
            user_client_id,
            user_owner_id,
            house_id,
            date_in,
            date_out,
            montant,
            confirme = false,
            rejected = false,
            mode_paiement = null,
        } = req.body;
        if (!user_client_id || !user_owner_id || !house_id || !date_in || !date_out || montant === undefined) {
            return res.status(400).json({ error: 'user_client_id, user_owner_id, house_id, date_in, date_out and montant are required' });
        }
        if (typeof rejected !== 'boolean') {
            return res.status(400).json({ error: 'rejected must be a boolean' });
        }
        if (mode_paiement !== null && typeof mode_paiement !== 'string') {
            return res.status(400).json({ error: 'mode_paiement must be a string or null' });
        }
        const { rows } = await pool.query(
            `UPDATE reservations
             SET user_client_id=$1,user_owner_id=$2,house_id=$3,date_in=$4,date_out=$5,
                 montant=$6,confirme=$7,rejected=$8,mode_paiement=$9
             WHERE id=$10 RETURNING *`,
            [user_client_id, user_owner_id, house_id, date_in, date_out, montant, confirme, rejected, mode_paiement, req.params.id]
        );
        if (!rows.length) return res.status(404).json({ error: 'Reservation not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.patch('/api/reservations/:id', async (req, res) => {
    try {
        const fields = ['user_client_id', 'user_owner_id', 'house_id', 'date_in', 'date_out', 'montant', 'confirme', 'rejected', 'mode_paiement'];
        const entries = fields.filter((field) => Object.prototype.hasOwnProperty.call(req.body, field));
        if (!entries.length) return res.status(400).json({ error: 'No fields provided' });

        if (entries.includes('rejected') && typeof req.body.rejected !== 'boolean') {
            return res.status(400).json({ error: 'rejected must be a boolean' });
        }
        if (entries.includes('mode_paiement') &&
            req.body.mode_paiement !== null &&
            typeof req.body.mode_paiement !== 'string') {
            return res.status(400).json({ error: 'mode_paiement must be a string or null' });
        }

        const values = entries.map((field) => req.body[field]);
        const assignments = entries.map((field, index) => `${field}=$${index + 1}`);
        values.push(req.params.id);

        const { rows } = await pool.query(
            `UPDATE reservations SET ${assignments.join(', ')} WHERE id=$${values.length} RETURNING *`,
            values
        );
        if (!rows.length) return res.status(404).json({ error: 'Reservation not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.delete('/api/reservations/:id', async (req, res) => {
    try {
        const { rows } = await pool.query('DELETE FROM reservations WHERE id=$1 RETURNING id', [req.params.id]);
        if (!rows.length) return res.status(404).json({ error: 'Reservation not found' });
        res.json({ message: 'Reservation deleted', id: rows[0].id });
    } catch (error) { sendError(res, error); }
});

// PROLONGATIONS
app.get('/api/prolongations', async (req, res) => {
    try {
        const params = [];
        const filters = [];
        if (req.query.reservation_id) {
            params.push(req.query.reservation_id);
            filters.push(`reservation_id=$${params.length}`);
        }
        if (req.query.client_id) {
            params.push(req.query.client_id);
            filters.push(`user_client_id=$${params.length}`);
        }
        if (req.query.owner_id) {
            params.push(req.query.owner_id);
            filters.push(`user_owner_id=$${params.length}`);
        }
        if (req.query.house_id) {
            params.push(req.query.house_id);
            filters.push(`house_id=$${params.length}`);
        }
        let sql = 'SELECT * FROM prolongation';
        if (filters.length) sql += ` WHERE ${filters.join(' AND ')}`;
        sql += ' ORDER BY id';
        const { rows } = await pool.query(sql, params);
        res.json(rows);
    } catch (error) { sendError(res, error); }
});

app.get('/api/prolongations/:id', async (req, res) => {
    try {
        const { rows } = await pool.query('SELECT * FROM prolongation WHERE id=$1', [req.params.id]);
        if (!rows.length) return res.status(404).json({ error: 'Prolongation not found' });
        res.json(rows[0]);
    } catch (error) { sendError(res, error); }
});

app.post('/api/prolongations', async (req, res) => {
    const client = await pool.connect();
    try {
        const reservationId = req.body.reservation_id;
        const rawPrice = req.body.price !== undefined ? req.body.price : req.body.montant;
        if (!reservationId || !req.body.new_date_out || rawPrice === undefined) {
            return res.status(400).json({ error: 'reservation_id, new_date_out and price are required' });
        }
        const type = req.body.type === undefined ? false : req.body.type;
        const payer = req.body.payer === undefined ? false : req.body.payer;
        if (typeof type !== 'boolean' || typeof payer !== 'boolean') {
            return res.status(400).json({ error: 'type and payer must be booleans' });
        }
        const newDateOut = req.body.new_date_out;
        parseDateOnly(newDateOut, 'new_date_out');
        const price = Number(rawPrice);
        if (!Number.isFinite(price) || price < 0) {
            return res.status(400).json({ error: 'price must be a non-negative number' });
        }

        await client.query('BEGIN');
        const reservationResult = await client.query(
            'SELECT id, user_client_id, user_owner_id, house_id, date_out FROM reservations WHERE id=$1',
            [reservationId]
        );
        if (!reservationResult.rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ error: 'Reservation not found' });
        }
        const reservation = reservationResult.rows[0];
        const oldDateOut = typeof reservation.date_out === 'string'
            ? reservation.date_out
            : reservation.date_out.toISOString().slice(0, 10);
        parseDateOnly(oldDateOut, 'reservation date_out');
        const oldDate = parseDateOnly(oldDateOut, 'reservation date_out');
        const newDate = parseDateOnly(newDateOut, 'new_date_out');
        if (newDate <= oldDate) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'new_date_out must be after the reservation date_out' });
        }
        const numberOfDays = (newDate - oldDate) / 86400000;
        const lastNight = addDays(oldDate, -1);

        await client.query('UPDATE reservations SET date_out=$1 WHERE id=$2', [newDateOut, reservationId]);
        const { rows } = await client.query(
            `INSERT INTO prolongation
                (reservation_id, user_client_id, user_owner_id, house_id, last_night, new_date_out, number_of_days, price, type, payer)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
            [reservationId, reservation.user_client_id, reservation.user_owner_id, reservation.house_id,
             lastNight, newDateOut, numberOfDays, price, type, payer]
        );
        await client.query('COMMIT');
        res.status(201).json(rows[0]);
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        sendError(res, error);
    } finally {
        client.release();
    }
});

app.put('/api/prolongations/:id', async (req, res) => {
    const client = await pool.connect();
    try {
        const rawPrice = req.body.price !== undefined ? req.body.price : req.body.montant;
        if (!req.body.reservation_id || !req.body.new_date_out || rawPrice === undefined) {
            return res.status(400).json({ error: 'reservation_id, new_date_out and price are required' });
        }
        const type = req.body.type === undefined ? false : req.body.type;
        const payer = req.body.payer === undefined ? false : req.body.payer;
        if (typeof type !== 'boolean' || typeof payer !== 'boolean') {
            return res.status(400).json({ error: 'type and payer must be booleans' });
        }
        const price = Number(rawPrice);
        if (!Number.isFinite(price) || price < 0) {
            return res.status(400).json({ error: 'price must be a non-negative number' });
        }
        parseDateOnly(req.body.new_date_out, 'new_date_out');

        await client.query('BEGIN');
        const prolongationResult = await client.query('SELECT * FROM prolongation WHERE id=$1', [req.params.id]);
        if (!prolongationResult.rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ error: 'Prolongation not found' });
        }
        const current = prolongationResult.rows[0];
        if (Number(current.reservation_id) !== Number(req.body.reservation_id)) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'reservation_id cannot be changed' });
        }
        const previousCheckout = addDays(
            typeof current.last_night === 'string' ? parseDateOnly(current.last_night, 'last_night') : current.last_night,
            1
        );
        const previousDate = parseDateOnly(previousCheckout, 'previous checkout');
        const newDate = parseDateOnly(req.body.new_date_out, 'new_date_out');
        if (newDate <= previousDate) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'new_date_out must be after the previous checkout date' });
        }
        const numberOfDays = (newDate - previousDate) / 86400000;
        const { rows } = await client.query(
            `UPDATE prolongation SET reservation_id=$1, new_date_out=$2, number_of_days=$3, price=$4,
                type=$5, payer=$6, updated_at=NOW() WHERE id=$7 RETURNING *`,
            [req.body.reservation_id, req.body.new_date_out, numberOfDays, price, type, payer, req.params.id]
        );
        await client.query('UPDATE reservations SET date_out=$1 WHERE id=$2', [req.body.new_date_out, req.body.reservation_id]);
        await client.query('COMMIT');
        res.json(rows[0]);
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        sendError(res, error);
    } finally {
        client.release();
    }
});

app.patch('/api/prolongations/:id', async (req, res) => {
    const client = await pool.connect();
    try {
        if (!Object.keys(req.body).some((key) => ['new_date_out', 'price', 'montant', 'type', 'payer'].includes(key))) {
            return res.status(400).json({ error: 'No supported fields provided' });
        }
        await client.query('BEGIN');
        const existing = await client.query('SELECT * FROM prolongation WHERE id=$1', [req.params.id]);
        if (!existing.rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ error: 'Prolongation not found' });
        }
        const current = existing.rows[0];
        const price = req.body.price !== undefined ? req.body.price : (req.body.montant !== undefined ? req.body.montant : current.price);
        const newDateOut = req.body.new_date_out !== undefined
            ? req.body.new_date_out
            : (typeof current.new_date_out === 'string' ? current.new_date_out : current.new_date_out.toISOString().slice(0, 10));
        const type = req.body.type !== undefined ? req.body.type : current.type;
        const payer = req.body.payer !== undefined ? req.body.payer : current.payer;
        const numericPrice = Number(price);
        if (!Number.isFinite(numericPrice) || numericPrice < 0) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'price must be a non-negative number' });
        }
        if (typeof type !== 'boolean' || typeof payer !== 'boolean') {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'type and payer must be booleans' });
        }
        const lastNight = typeof current.last_night === 'string'
            ? current.last_night
            : current.last_night.toISOString().slice(0, 10);
        const previousCheckout = addDays(parseDateOnly(lastNight, 'last_night'), 1);
        const previousDate = parseDateOnly(previousCheckout, 'previous checkout');
        const newDate = parseDateOnly(newDateOut, 'new_date_out');
        if (newDate <= previousDate) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'new_date_out must be after the previous checkout date' });
        }
        const numberOfDays = (newDate - previousDate) / 86400000;
        const { rows } = await client.query(
            `UPDATE prolongation SET new_date_out=$1, number_of_days=$2, price=$3, type=$4, payer=$5,
                updated_at=NOW() WHERE id=$6 RETURNING *`,
            [newDateOut, numberOfDays, numericPrice, type, payer, req.params.id]
        );
        await client.query('UPDATE reservations SET date_out=$1 WHERE id=$2', [newDateOut, current.reservation_id]);
        await client.query('COMMIT');
        res.json(rows[0]);
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        sendError(res, error);
    } finally {
        client.release();
    }
});

app.delete('/api/prolongations/:id', async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const prolongationResult = await client.query('SELECT * FROM prolongation WHERE id=$1', [req.params.id]);
        if (!prolongationResult.rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ error: 'Prolongation not found' });
        }
        const prolongation = prolongationResult.rows[0];
        await client.query('DELETE FROM prolongation WHERE id=$1', [req.params.id]);
        const reservationResult = await client.query('SELECT date_out FROM reservations WHERE id=$1', [prolongation.reservation_id]);
        if (reservationResult.rows.length) {
            const reservationDateOut = typeof reservationResult.rows[0].date_out === 'string'
                ? reservationResult.rows[0].date_out
                : reservationResult.rows[0].date_out.toISOString().slice(0, 10);
            const prolongationDateOut = typeof prolongation.new_date_out === 'string'
                ? prolongation.new_date_out
                : prolongation.new_date_out.toISOString().slice(0, 10);
            if (reservationDateOut === prolongationDateOut) {
                const previousCheckout = typeof prolongation.last_night === 'string'
                    ? prolongation.last_night
                    : prolongation.last_night.toISOString().slice(0, 10);
                await client.query('UPDATE reservations SET date_out=$1 WHERE id=$2',
                    [addDays(parseDateOnly(previousCheckout, 'last_night'), 1), prolongation.reservation_id]);
            }
        }
        await client.query('COMMIT');
        res.json({ message: 'Prolongation deleted', id: Number(req.params.id) });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        sendError(res, error);
    } finally {
        client.release();
    }
});

app.use((req, res) => res.status(404).json({ error: 'Route not found' }));

const PORT = process.env.PORT || 4000;

if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Server is running on port ${PORT}`);
    });
}

module.exports = app;
