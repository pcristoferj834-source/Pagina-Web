const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// La conexión viene de la variable de entorno DATABASE_URL
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

// Registrar usuario
app.post('/api/registro', async (req, res) => {
    const { usuario, apellido, password } = req.body;
    if (!usuario || !apellido || !password) {
        return res.status(400).json({ error: 'Completa todos los campos.' });
    }
    try {
        const hash = await bcrypt.hash(password, 10);
        await pool.query(
            'INSERT INTO usuarios (nombre, apellido, usuario_login, password_hash) VALUES ($1, $2, $3, $4)',
            [usuario, apellido, usuario, hash]
        );
        res.status(201).json({ message: 'Usuario registrado con éxito' });
    } catch (err) {
        console.error('--- ERROR EN REGISTRO ---', err);
        if (err.code === '23505') {
            return res.status(409).json({ error: 'Ese usuario ya existe.' });
        }
        res.status(500).json({ error: 'Error en la base de datos.' });
    }
});

// Iniciar sesión
app.post('/api/login', async (req, res) => {
    const { usuario, password } = req.body;
    try {
        const result = await pool.query(
            'SELECT usuario_login, password_hash FROM usuarios WHERE usuario_login = $1',
            [usuario]
        );
        const fila = result.rows[0];
        if (fila && await bcrypt.compare(password || '', fila.password_hash)) {
            res.json({ message: 'Login exitoso', usuario: fila.usuario_login });
        } else {
            res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
        }
    } catch (err) {
        console.error('--- ERROR EN LOGIN ---', err);
        res.status(500).json({ error: 'Error al conectar con la base de datos' });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Servidor corriendo en el puerto ' + PORT));
