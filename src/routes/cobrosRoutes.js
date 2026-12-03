// src/routes/cobrosRoutes.js
const express  = require("express");
const router   = express.Router();
const { validarIdParam } = require("../utils/validaciones");
// ":id" de obligaciones/planes/cuotas es numérico; en /estudiantes/:id es la cédula (10 dígitos), por eso
// no se usa router.param y el validador se aplica solo a las rutas con id numérico.
const idNum = (req, res, next) => validarIdParam(req, res, next, req.params.id);
const multer   = require("multer");
const c        = require("../controllers/cobrosControllers");
const p        = require("../controllers/cobrosPlanesControllers");
const n        = require("../controllers/cobrosNotificacionesControllers");
const { verifyToken, authorizeRoles } = require("../middleware/authMiddleware");
const { uploadComprobante } = require("../middleware/uploadArchivos");

const soloAdmin      = authorizeRoles(1);
const soloEstudiante = authorizeRoles(3);
const upload         = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB — de sobra para un Excel de obligaciones
    fileFilter: (req, file, cb) => {
        const tiposPermitidos = [
            "application/vnd.ms-excel",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ];
        if (!tiposPermitidos.includes(file.mimetype)) {
            return cb(new Error("Solo se permiten archivos Excel (.xls, .xlsx)."));
        }
        cb(null, true);
    }
});

router.use(verifyToken);

// ── Estudiante y Admin (descarga autenticada del comprobante) ──
router.get("/mis-obligaciones",                     soloEstudiante, c.obtenerMisObligaciones);
router.post("/obligaciones/:id/comprobante",         soloEstudiante, idNum, uploadComprobante.single("comprobante"), c.subirComprobante);
router.get("/obligaciones/:id/comprobante",          authorizeRoles(1, 3), idNum, c.descargarComprobante);

// ── Admin ──────────────────────────────────────────────────
router.get("/resumen",                          soloAdmin, c.obtenerResumenFinanciero);
router.get("/obligaciones",                     soloAdmin, c.obtenerObligaciones);
router.post("/obligaciones",                    soloAdmin, c.crearObligacion);
router.post("/obligaciones/importar-excel",     soloAdmin, upload.single("archivo"), c.importarObligacionesExcel);
router.get("/obligaciones/:id/pagos",            soloAdmin, idNum, c.obtenerPagosObligacion);
router.put("/pagar",                            soloAdmin, c.registrarPago);
router.put("/obligaciones/:id/comprobante/aprobar",  soloAdmin, idNum, c.aprobarComprobante);
router.put("/obligaciones/:id/comprobante/rechazar", soloAdmin, idNum, c.rechazarComprobante);

// ── Admin: planes de pago, cuotas, estado de cuenta y recargos ──
router.post("/planes",                          soloAdmin, p.crearPlan);
router.delete("/planes/:id",                    soloAdmin, idNum, p.eliminarPlan);
router.get("/estudiantes/:id/estado-cuenta",    soloAdmin, p.obtenerEstadoCuenta);
router.put("/estudiantes/:id/pagar",            soloAdmin, p.registrarPagoAcumulado);
router.put("/cuotas/:id/condonar-recargo",      soloAdmin, idNum, p.condonarRecargo);
router.put("/cuotas/:id",                       soloAdmin, idNum, p.editarCuota);
router.get("/configuracion",                    soloAdmin, p.obtenerConfiguracion);
router.put("/configuracion",                    soloAdmin, p.actualizarConfiguracion);
router.post("/recargos/aplicar",                soloAdmin, p.ejecutarRecargos);

// ── Admin: notificaciones por correo ──
router.post("/notificaciones/recordatorio",         soloAdmin, n.enviarRecordatorio);
router.post("/notificaciones/recordatorio-masivo",  soloAdmin, n.enviarRecordatorioMasivo);
router.get("/notificaciones",                       soloAdmin, n.listarNotificaciones);

// ── Admin: sembrado, telemetría de recursos y limpieza aislada para pruebas de carga k6 (local y Railway) ──
const fs = require("fs");
const os = require("os");
const pool = require("../db");
const bcrypt = require("bcrypt");

function detectContainerLimits() {
    const hostRamBytes = os.totalmem();
    const hostCpuCores = Math.max(1, os.cpus().length);

    let effectiveRamBytes = hostRamBytes;
    try {
        if (fs.existsSync("/sys/fs/cgroup/memory.max")) {
            const raw = fs.readFileSync("/sys/fs/cgroup/memory.max", "utf8").trim();
            if (raw && raw !== "max") {
                const parsed = Number(raw);
                if (Number.isFinite(parsed) && parsed > 0 && parsed < hostRamBytes) {
                    effectiveRamBytes = parsed;
                }
            }
        } else if (fs.existsSync("/sys/fs/cgroup/memory/memory.limit_in_bytes")) {
            const parsed = Number(fs.readFileSync("/sys/fs/cgroup/memory/memory.limit_in_bytes", "utf8").trim());
            if (Number.isFinite(parsed) && parsed > 0 && parsed < hostRamBytes) {
                effectiveRamBytes = parsed;
            }
        }
    } catch (_) {}

    let effectiveCpuCores = hostCpuCores;
    try {
        if (fs.existsSync("/sys/fs/cgroup/cpu.max")) {
            const parts = fs.readFileSync("/sys/fs/cgroup/cpu.max", "utf8").trim().split(/\s+/);
            if (parts.length === 2 && parts[0] !== "max") {
                const quota = Number(parts[0]);
                const period = Number(parts[1]);
                if (quota > 0 && period > 0) {
                    effectiveCpuCores = Math.min(hostCpuCores, quota / period);
                }
            }
        } else if (
            fs.existsSync("/sys/fs/cgroup/cpu/cpu.cfs_quota_us") &&
            fs.existsSync("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        ) {
            const quota = Number(fs.readFileSync("/sys/fs/cgroup/cpu/cpu.cfs_quota_us", "utf8").trim());
            const period = Number(fs.readFileSync("/sys/fs/cgroup/cpu/cpu.cfs_period_us", "utf8").trim());
            if (quota > 0 && period > 0) {
                effectiveCpuCores = Math.min(hostCpuCores, quota / period);
            }
        }
    } catch (_) {}

    return {
        hostRamBytes,
        effectiveRamBytes,
        hostCpuCores,
        effectiveCpuCores: Number(Math.max(0.1, effectiveCpuCores).toFixed(2))
    };
}

const CONTAINER_LIMITS = detectContainerLimits();

router.get("/k6-metrics", soloAdmin, (req, res) => {
    const cpu = process.cpuUsage();
    const mem = process.memoryUsage();
    res.setHeader("Cache-Control", "no-store");
    res.json({
        timestamp_ms: Date.now(),
        uptime_s: Number(process.uptime().toFixed(2)),
        cpu_user_us: cpu.user,
        cpu_system_us: cpu.system,
        cpu_total_us: cpu.user + cpu.system,
        rss_bytes: mem.rss,
        heap_used_bytes: mem.heapUsed,
        heap_total_bytes: mem.heapTotal,
        effective_ram_bytes: CONTAINER_LIMITS.effectiveRamBytes,
        host_ram_bytes: CONTAINER_LIMITS.hostRamBytes,
        effective_cpu_cores: CONTAINER_LIMITS.effectiveCpuCores,
        host_cpu_cores: CONTAINER_LIMITS.hostCpuCores
    });
});

router.post("/k6-seed", soloAdmin, async (req, res) => {
    const studentId = String(req.body?.student_id || "9999999999").trim();
    const studentEmail = String(req.body?.student_email || "k6.loadtest@novacuisine.edu.ec").trim().toLowerCase();
    const studentPassword = String(req.body?.student_password || "K6LoadTest2026").trim();
    const count = Math.min(500, Math.max(70, parseInt(req.body?.count || "200", 10) || 200));
    const prefix = "[K6_LOAD_TEST]";

    const d = new Date();
    d.setDate(d.getDate() + 180);
    const fechaVenc = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const titRes = await client.query("SELECT titulacion_id FROM public.titulaciones ORDER BY titulacion_id ASC LIMIT 1");
        const titulacionId = titRes.rows.length > 0 ? titRes.rows[0].titulacion_id : null;
        const hash = await bcrypt.hash(studentPassword, 10);

        await client.query(
            `INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo)
             VALUES ($1, 'Estudiante Carga K6', $2, $3, 3, true)
             ON CONFLICT (usuario_id) DO UPDATE
               SET email = EXCLUDED.email, contrasena_hash = EXCLUDED.contrasena_hash, rol_id = 3, activo = true`,
            [studentId, studentEmail, hash]
        );

        await client.query(
            `INSERT INTO public.estudiantes
               (estudiante_id, usuario_id, codigo_estudiante, nombre, apellido, email, titulacion_id, cedula, fecha_ingreso)
             VALUES ($1, $2, 'K6-LOAD-TEST', 'Estudiante', 'Carga K6', $3, $4, $5, NOW())
             ON CONFLICT (estudiante_id) DO UPDATE
               SET email = EXCLUDED.email,
                   titulacion_id = COALESCE(public.estudiantes.titulacion_id, EXCLUDED.titulacion_id)`,
            [studentId, studentId, studentEmail, titulacionId, studentId]
        );

        await client.query(
            `DELETE FROM public.cobros_pagos
              WHERE obligacion_id IN (
                SELECT obligacion_id FROM public.cobros_obligaciones
                 WHERE concepto LIKE $1 OR estudiante_id = $2
              )`,
            [`${prefix}%`, studentId]
        );

        await client.query(
            `DELETE FROM public.cobros_obligaciones WHERE concepto LIKE $1 OR estudiante_id = $2`,
            [`${prefix}%`, studentId]
        );

        const ids = [];
        for (let i = 1; i <= count; i++) {
            const concepto = `${prefix} Obligacion #${String(i).padStart(4, "0")}`;
            const r = await client.query(
                `INSERT INTO public.cobros_obligaciones
                   (estudiante_id, fecha_vencimiento, monto_total, monto_base, monto_pagado, estado, concepto, tipo)
                 VALUES ($1, $2, 9999.00, 9999.00, 0.00, 'PENDIENTE', $3, 'OTRO')
                 RETURNING obligacion_id`,
                [studentId, fechaVenc, concepto]
            );
            ids.push(Number(r.rows[0].obligacion_id));
        }

        await client.query("COMMIT");
        res.json({
            generated_at: new Date().toISOString(),
            student_id: studentId,
            student_email: studentEmail,
            count: ids.length,
            obligacion_ids: ids
        });
    } catch (e) {
        try { await client.query("ROLLBACK"); } catch (_) {}
        res.status(500).json({ error: e.message });
    } finally {
        client.release();
    }
});

router.delete("/k6-cleanup", soloAdmin, async (req, res) => {
    const studentId = "9999999999";
    const prefix = "[K6_LOAD_TEST]";
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const delPagos = await client.query(
            `DELETE FROM public.cobros_pagos
              WHERE obligacion_id IN (
                SELECT obligacion_id FROM public.cobros_obligaciones
                 WHERE concepto LIKE $1 OR estudiante_id = $2
              )`,
            [`${prefix}%`, studentId]
        );
        const delObl = await client.query(
            `DELETE FROM public.cobros_obligaciones WHERE concepto LIKE $1 OR estudiante_id = $2`,
            [`${prefix}%`, studentId]
        );
        const delEst = await client.query(`DELETE FROM public.estudiantes WHERE estudiante_id = $1`, [studentId]);
        const delUsr = await client.query(`DELETE FROM public.usuarios WHERE usuario_id = $1`, [studentId]);
        await client.query("COMMIT");
        res.json({
            pagos_eliminados: delPagos.rowCount,
            obligaciones_eliminadas: delObl.rowCount,
            estudiantes_eliminados: delEst.rowCount,
            usuarios_eliminados: delUsr.rowCount
        });
    } catch (e) {
        try { await client.query("ROLLBACK"); } catch (_) {}
        res.status(500).json({ error: e.message });
    } finally {
        client.release();
    }
});

module.exports = router;
