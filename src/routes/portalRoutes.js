// src/routes/portalRoutes.js
const express = require("express");
const router = express.Router();
const { verifyToken, authorizeRoles } = require("../middleware/authMiddleware");
const { uploadImagenPortal } = require("../middleware/uploadArchivos");
const { validarIdParam } = require("../utils/validaciones");
const {
    obtenerPortalPublico,
    obtenerPortalAdmin,
    actualizarConfiguracion,
    subirImagenPortal,
    crearNoticia,
    actualizarNoticia,
    cambiarEstadoNoticia,
    eliminarNoticia
} = require("../controllers/portalControllers");

const soloAdmin = authorizeRoles(1);
router.param("id", validarIdParam);

// Lectura pública para la Landing Page (sin token)
router.get("/publico", obtenerPortalPublico);

// Administración del Portal Web (solo Rol 1 Administrador)
router.get("/admin", verifyToken, soloAdmin, obtenerPortalAdmin);
router.put("/configuracion", verifyToken, soloAdmin, actualizarConfiguracion);
router.post("/imagen", verifyToken, soloAdmin, uploadImagenPortal.single("imagen"), subirImagenPortal);
router.post("/noticias", verifyToken, soloAdmin, crearNoticia);
router.put("/noticias/:id", verifyToken, soloAdmin, actualizarNoticia);
router.patch("/noticias/:id/estado", verifyToken, soloAdmin, cambiarEstadoNoticia);
router.delete("/noticias/:id", verifyToken, soloAdmin, eliminarNoticia);

module.exports = router;
