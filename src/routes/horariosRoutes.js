// src/routes/horariosRoutes.js
const express = require("express");
const router = express.Router();
const { validarIdParam } = require("../utils/validaciones");
router.param("id", validarIdParam);
const horariosController = require("../controllers/horariosControllers");
const { verifyToken, authorizeRoles } = require("../middleware/authMiddleware");

const adminODocente = authorizeRoles(1, 2);
const soloEstudiante = authorizeRoles(3);

router.use(verifyToken);

// 🎓 Estudiante: su propio horario real, según su titulación
router.get("/mi-horario", soloEstudiante, horariosController.obtenerMiHorario);

// 👩‍🏫 Admin/Docente: gestión de bloques de horario
router.post("/", adminODocente, horariosController.crearHorario);
router.get("/", adminODocente, horariosController.obtenerHorarios);
router.put("/:id", adminODocente, horariosController.actualizarHorario);
router.delete("/:id", adminODocente, horariosController.eliminarHorario);

// 👥 Admin/Docente: matrícula de estudiantes por grupo/horario
router.get("/:id/estudiantes", adminODocente, horariosController.obtenerEstudiantesDeHorario);
router.post("/:id/estudiantes", adminODocente, horariosController.matricularEstudiante);
router.put("/:id/estudiantes/:estudiante_id/estado", adminODocente, horariosController.actualizarEstadoAcademico);
router.delete("/:id/estudiantes/:estudiante_id", adminODocente, horariosController.retirarEstudiante);

module.exports = router;
