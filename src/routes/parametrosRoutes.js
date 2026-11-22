// src/routes/parametrosRoutes.js
const express = require("express");
const router = express.Router();
const { verifyToken, authorizeRoles } = require("../middleware/authMiddleware");
const { validarIdParam } = require("../utils/validaciones");
const {
    obtenerCatalogosActivos,
    listarParametrosAdmin,
    crearParametro,
    actualizarParametro,
    eliminarParametro,
    guardarConfiguracionSmtp,
    probarEnvioCorreo
} = require("../controllers/parametrosControllers");

router.param("id", validarIdParam);

// Catálogo activo para selectores (Admin, Docente, Estudiante)
router.get("/catalogo", verifyToken, obtenerCatalogosActivos);

// Administración completa de parámetros y SMTP (solo Admin)
router.get("/", verifyToken, authorizeRoles(1), listarParametrosAdmin);
router.post("/", verifyToken, authorizeRoles(1), crearParametro);
router.put("/smtp/configurar", verifyToken, authorizeRoles(1), guardarConfiguracionSmtp);
router.post("/smtp/probar", verifyToken, authorizeRoles(1), probarEnvioCorreo);
router.put("/:id", verifyToken, authorizeRoles(1), actualizarParametro);
router.delete("/:id", verifyToken, authorizeRoles(1), eliminarParametro);

module.exports = router;
