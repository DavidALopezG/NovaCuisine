// src/routes/authRoutes.js
const express = require("express");
const router  = express.Router();
const {
    register,
    login,
    solicitarCodigoRecuperacion,
    verificarCodigoRecuperacion,
    restablecerContrasena
} = require("../controllers/authcontrollers");
const { limitarIntentos } = require("../middleware/limitarIntentos");
const { verifyToken, authorizeRoles } = require("../middleware/authMiddleware");

// Máx. 10 intentos / 15 min por IP + correo (frena fuerza bruta sobre el login)
const limiteLogin = limitarIntentos({
    maxIntentos: 10,
    clave: (req) => `${req.ip}|${String(req.body?.email || "").toLowerCase()}`
});
// Máx. 5 registros / 15 min por IP
const limiteRegistro = limitarIntentos({ maxIntentos: 5, clave: (req) => req.ip });

// Límites para recuperación de contraseña
const limiteSolicitudCodigo = limitarIntentos({
    maxIntentos: 6,
    clave: (req) => `rec-sol|${req.ip}|${String(req.body?.email || "").toLowerCase()}`
});
const limiteVerificacionCodigo = limitarIntentos({
    maxIntentos: 10,
    clave: (req) => `rec-ver|${req.ip}|${String(req.body?.email || "").toLowerCase()}`
});

// Login público con control de intentos
router.post("/login", limiteLogin, login);

// Recuperación de contraseña con código enviado al correo
router.post("/recuperar/solicitar", limiteSolicitudCodigo, solicitarCodigoRecuperacion);
router.post("/recuperar/verificar", limiteVerificacionCodigo, verificarCodigoRecuperacion);
router.post("/recuperar/restablecer", limiteVerificacionCodigo, restablecerContrasena);

// Registro institucional restringido a Administración (evita que personas externas se autorregistren)
router.post("/register", verifyToken, authorizeRoles(1), limiteRegistro, register);

module.exports = router;
