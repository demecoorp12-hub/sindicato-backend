const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

// ========== MIDDLEWARE ==========
const verificarToken = (req, res, next) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(401).json({ error: 'Token requerido' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.usuario = decoded;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Token inválido' });
  }
};

// ========== LOGIN ==========
app.post('/api/login', async (req, res) => {
  const { usuario, contrasena } = req.body;
  try {
    const result = await db.query(
      'SELECT u.*, o.nombre as oficina_nombre FROM usuarios u LEFT JOIN oficinas o ON u.oficina_id = o.id WHERE u.usuario = $1',
      [usuario]
    );
    if (result.rows.length === 0) return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
    const user = result.rows[0];
    const valido = await bcrypt.compare(contrasena, user.contrasena);
    if (!valido) return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
    const token = jwt.sign(
      { id: user.id, usuario: user.usuario, rol: user.rol, oficina_id: user.oficina_id },
      process.env.JWT_SECRET,
      { expiresIn: '8h' }
    );
    delete user.contrasena;
    res.json({ token, usuario: user });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== USUARIOS ==========
app.get('/api/usuarios', verificarToken, async (req, res) => {
  try {
    const result = await db.query('SELECT u.*, o.nombre as oficina_nombre FROM usuarios u LEFT JOIN oficinas o ON u.oficina_id = o.id');
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/usuarios', verificarToken, async (req, res) => {
  const { usuario, contrasena, nombre_completo, rol, oficina_id, telefono, email } = req.body;
  if (!usuario || !contrasena || !nombre_completo || !rol) return res.status(400).json({ error: 'Faltan campos obligatorios' });
  try {
    const hash = await bcrypt.hash(contrasena, 10);
    const result = await db.query(
      'INSERT INTO usuarios (usuario, contrasena, nombre_completo, rol, oficina_id, telefono, email) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *',
      [usuario, hash, nombre_completo, rol, oficina_id || null, telefono || null, email || null]
    );
    delete result.rows[0].contrasena;
    res.status(201).json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/usuarios/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  const { usuario, contrasena, nombre_completo, rol, oficina_id, telefono, email, activo } = req.body;
  try {
    let fields = [], values = [], idx = 1;
    if (usuario) { fields.push(`usuario = $${idx++}`); values.push(usuario); }
    if (contrasena) { const hash = await bcrypt.hash(contrasena, 10); fields.push(`contrasena = $${idx++}`); values.push(hash); }
    if (nombre_completo) { fields.push(`nombre_completo = $${idx++}`); values.push(nombre_completo); }
    if (rol) { fields.push(`rol = $${idx++}`); values.push(rol); }
    if (oficina_id !== undefined) { fields.push(`oficina_id = $${idx++}`); values.push(oficina_id); }
    if (telefono !== undefined) { fields.push(`telefono = $${idx++}`); values.push(telefono); }
    if (email !== undefined) { fields.push(`email = $${idx++}`); values.push(email); }
    if (activo !== undefined) { fields.push(`activo = $${idx++}`); values.push(activo); }
    if (fields.length === 0) return res.status(400).json({ error: 'Sin campos para actualizar' });
    values.push(id);
    const query = `UPDATE usuarios SET ${fields.join(', ')} WHERE id = $${idx} RETURNING *`;
    const result = await db.query(query, values);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Usuario no encontrado' });
    delete result.rows[0].contrasena;
    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/usuarios/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  try {
    await db.query('DELETE FROM usuarios WHERE id = $1', [id]);
    res.json({ mensaje: 'Usuario eliminado' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== OFICINAS ==========
app.get('/api/oficinas', verificarToken, async (req, res) => {
  try {
    const result = await db.query('SELECT * FROM oficinas ORDER BY id');
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/oficinas', verificarToken, async (req, res) => {
  const { nombre, ciudad, direccion, telefono, email } = req.body;
  if (!nombre || !ciudad) return res.status(400).json({ error: 'Nombre y ciudad son obligatorios' });
  try {
    const result = await db.query(
      'INSERT INTO oficinas (nombre, ciudad, direccion, telefono, email) VALUES ($1, $2, $3, $4, $5) RETURNING *',
      [nombre, ciudad, direccion || null, telefono || null, email || null]
    );
    res.status(201).json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/oficinas/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  const { nombre, ciudad, direccion, telefono, email } = req.body;
  try {
    const result = await db.query(
      'UPDATE oficinas SET nombre = $1, ciudad = $2, direccion = $3, telefono = $4, email = $5 WHERE id = $6 RETURNING *',
      [nombre, ciudad, direccion, telefono, email, id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Oficina no encontrada' });
    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/oficinas/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  try {
    await db.query('DELETE FROM oficinas WHERE id = $1', [id]);
    res.json({ mensaje: 'Oficina eliminada' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== VEHÍCULOS (AUTOS) ==========
app.get('/api/autos', verificarToken, async (req, res) => {
  try {
    const result = await db.query('SELECT * FROM vehiculos ORDER BY id');
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/autos', verificarToken, async (req, res) => {
  const { tipo, placa, capacidad, conductor, ruta, terminal, color, estado, propietario } = req.body;
  if (!tipo || !placa || !capacidad) return res.status(400).json({ error: 'Faltan campos obligatorios' });
  try {
    const result = await db.query(
      'INSERT INTO vehiculos (tipo, placa, capacidad, conductor, ruta, terminal, color, estado, propietario) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *',
      [tipo, placa, capacidad, conductor || null, ruta || null, terminal || null, color || null, estado || 'Disponible', propietario || null]
    );
    res.status(201).json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/autos/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  const { tipo, placa, capacidad, conductor, ruta, terminal, color, estado, propietario } = req.body;
  try {
    const result = await db.query(
      'UPDATE vehiculos SET tipo = $1, placa = $2, capacidad = $3, conductor = $4, ruta = $5, terminal = $6, color = $7, estado = $8, propietario = $9 WHERE id = $10 RETURNING *',
      [tipo, placa, capacidad, conductor, ruta, terminal, color, estado, propietario, id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Vehículo no encontrado' });
    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/autos/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  try {
    await db.query('DELETE FROM vehiculos WHERE id = $1', [id]);
    res.json({ mensaje: 'Vehículo eliminado' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== RUTAS ==========
app.get('/api/rutas', verificarToken, async (req, res) => {
  try {
    const result = await db.query(
      'SELECT r.*, v.tipo as vehiculo_tipo, v.placa as vehiculo_placa FROM rutas r LEFT JOIN vehiculos v ON r.vehiculo_id = v.id ORDER BY r.id'
    );
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== PASAJES ==========
app.get('/api/pasajes', verificarToken, async (req, res) => {
  try {
    const result = await db.query(
      'SELECT p.*, u.nombre_completo as vendedor_nombre, o.nombre as oficina_nombre FROM pasajes p LEFT JOIN usuarios u ON p.vendedor_id = u.id LEFT JOIN oficinas o ON p.oficina_id = o.id ORDER BY p.id DESC'
    );
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/pasajes', verificarToken, async (req, res) => {
  const { boleto, nombres, apellidos, ci, telefono, edad, vehiculo_id, tipo, origen, destino, asiento, ubicacion, hora_salida, fecha_salida, precio, oficina_id, estado, pago } = req.body;
  if (!boleto || !nombres || !apellidos || !ci || !vehiculo_id || !asiento || !fecha_salida || !precio) {
    return res.status(400).json({ error: 'Faltan campos obligatorios' });
  }
  try {
    const result = await db.query(
      'INSERT INTO pasajes (boleto, nombres, apellidos, ci, telefono, edad, vehiculo_id, tipo, origen, destino, asiento, ubicacion, hora_salida, fecha_salida, precio, vendedor_id, oficina_id, estado, pago) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19) RETURNING *',
      [boleto, nombres, apellidos, ci, telefono || null, edad || null, vehiculo_id, tipo || null, origen || null, destino || null, asiento, ubicacion || null, hora_salida || null, fecha_salida, precio, req.usuario.id, oficina_id || null, estado || 'Confirmado', pago || 'Pagado']
    );
    res.status(201).json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/pasajes/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  const { nombres, apellidos, ci, telefono, edad, vehiculo_id, tipo, origen, destino, asiento, ubicacion, hora_salida, fecha_salida, precio, estado, pago } = req.body;
  try {
    const result = await db.query(
      'UPDATE pasajes SET nombres = $1, apellidos = $2, ci = $3, telefono = $4, edad = $5, vehiculo_id = $6, tipo = $7, origen = $8, destino = $9, asiento = $10, ubicacion = $11, hora_salida = $12, fecha_salida = $13, precio = $14, estado = $15, pago = $16 WHERE id = $17 RETURNING *',
      [nombres, apellidos, ci, telefono, edad, vehiculo_id, tipo, origen, destino, asiento, ubicacion, hora_salida, fecha_salida, precio, estado, pago, id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Pasaje no encontrado' });
    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/pasajes/:id', verificarToken, async (req, res) => {
  const { id } = req.params;
  try {
    await db.query('DELETE FROM pasajes WHERE id = $1', [id]);
    res.json({ mensaje: 'Pasaje eliminado' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== DASHBOARD ==========
app.get('/api/dashboard', verificarToken, async (req, res) => {
  try {
    const totalPasajes = await db.query('SELECT COUNT(*) FROM pasajes');
    const totalIngresos = await db.query('SELECT SUM(precio) FROM pasajes');
    const totalVehiculos = await db.query('SELECT COUNT(*) FROM vehiculos');
    const reservasPendientes = await db.query("SELECT COUNT(*) FROM pasajes WHERE estado = 'Reservado'");
    const hoy = new Date().toISOString().split('T')[0];
    const ventasHoy = await db.query('SELECT COUNT(*) FROM pasajes WHERE fecha_salida = $1', [hoy]);
    const ingresosHoy = await db.query('SELECT SUM(precio) FROM pasajes WHERE fecha_salida = $1', [hoy]);
    res.json({
      totalPasajes: parseInt(totalPasajes.rows[0].count),
      totalIngresos: parseFloat(totalIngresos.rows[0].sum) || 0,
      totalVehiculos: parseInt(totalVehiculos.rows[0].count),
      reservasPendientes: parseInt(reservasPendientes.rows[0].count),
      ventasHoy: parseInt(ventasHoy.rows[0].count),
      ingresosHoy: parseFloat(ingresosHoy.rows[0].sum) || 0
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ========== INICIO ==========
app.listen(PORT, () => console.log(`Servidor backend corriendo en http://localhost:${PORT}`));