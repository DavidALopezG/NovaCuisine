const express = require("express");
const cors = require("cors");
const path = require("path");
const authRoutes = require("./routes/authRoutes");
const cobrosRoutes = require("./routes/cobrosRoutes");
const { verifyToken, authorizeRoles } = require("./middleware/authMiddleware");

const app = express();

app.use(express.json());

// Cabeceras defensivas básicas en todas las respuestas
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});

// CORS restringido por lista blanca en CORS_ORIGINS (en desarrollo acepta localhost/127.0.0.1 y en nube acepta el frontend de Railway)
const defaultOrigins = [
  "http://localhost:4200",
  "http://127.0.0.1:4200",
  "http://localhost:3000",
  "https://novacuisine-frontend-production.up.railway.app"
];
const envOrigins = (process.env.CORS_ORIGINS || process.env.FRONTEND_URL || "")
  .split(",")
  .map((o) => o.trim().replace(/\/+$/, ""))
  .filter(Boolean);
const origenesPermitidos = Array.from(new Set([...defaultOrigins, ...envOrigins]));
const allowRailwaySubdomains = process.env.CORS_ALLOW_RAILWAY !== "false";

app.use(cors({
  origin: (origin, cb) => {
    const cleanOrigin = origin ? origin.trim().replace(/\/+$/, "") : "";
    if (
      !cleanOrigin ||
      origenesPermitidos.includes("*") ||
      origenesPermitidos.includes(cleanOrigin) ||
      (allowRailwaySubdomains && /^https:\/\/[a-z0-9-]+\.up\.railway\.app$/i.test(cleanOrigin))
    ) {
      return cb(null, true);
    }
    return cb(new Error(`Origen no permitido por política CORS: ${cleanOrigin}`));
  }
}));

// Sirve únicamente fotos carnet de estudiantes como estático público; los comprobantes
// bancarios (/uploads/comprobantes) ya NO son públicos y se descargan autenticados vía
// GET /api/cobros/obligaciones/:id/comprobante con validación de rol y pertenencia.
app.use("/uploads/estudiantes", express.static(path.join(__dirname, "..", "uploads", "estudiantes"), {
  setHeaders: (res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox"
    );
  }
}));

// Imágenes públicas del Portal Web (landing institucional y noticias administrables)
app.use("/uploads/portal", express.static(path.join(__dirname, "..", "uploads", "portal"), {
  setHeaders: (res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox"
    );
  }
}));

app.use("/uploads/comprobantes", (req, res) => {
  res.status(403).json({
    error: "Acceso directo denegado. Consulta el comprobante mediante /api/cobros/obligaciones/:id/comprobante con autenticación."
  });
});

// Rutas organizadas
app.use("/api/auth", authRoutes);
app.use("/api/cobros", cobrosRoutes);
app.use("/api/estudiantes", require("./routes/estudiantesRoutes"));
app.use("/api/usuarios", require("./routes/usuariosRoutes"));
app.use("/api/recetas", require("./routes/recetasRoutes"));
app.use("/api/asignaturas", require("./routes/asignaturasRoutes"));
app.use("/api/insumos", require("./routes/insumosRoutes"));
app.use("/api/horarios", require("./routes/horariosRoutes"));
app.use("/api/titulaciones", require("./routes/titulacionesRoutes"));
app.use("/api/reportes", require("./routes/reportesRoutes"));
app.use("/api/parametros", require("./routes/parametrosRoutes"));
app.use("/api/portal", require("./routes/portalRoutes"));

app.get("/api/health", async (req, res) => {
  try {
    const r = await pool.query("SELECT NOW() AS now, to_regclass('public.usuarios') AS usuarios_table");
    res.json({
      status: "ok",
      mode: pool.effectiveMode || process.env.APP_MODE || "auto",
      db_connected: true,
      schema_ready: Boolean(r.rows[0]?.usuarios_table),
      server_time: r.rows[0]?.now
    });
  } catch (e) {
    res.status(500).json({
      status: "error",
      mode: pool.effectiveMode || process.env.APP_MODE || "auto",
      db_connected: false,
      error: e.message
    });
  }
});

app.get("/api/admin", verifyToken, authorizeRoles(1), (req, res) => {
  res.json({ message: "Bienvenido, Admin!" });
});

// Rutas inexistentes: JSON (antes Express devolvía una página HTML "Cannot GET ...")
app.use((req, res) => res.status(404).json({ error: "Ruta no encontrada." }));

// Manejador de errores centralizado — sin esto, un error de multer (archivo muy
// grande o de tipo no permitido) o cualquier excepción no controlada devolvía
// una página HTML de error en vez de JSON, y el frontend no podía mostrar
// el mensaje real en el toast (esperaba siempre { error: "..." }).
app.use((err, req, res, next) => {
  console.error("[ERROR] Error no controlado:", err.message);
  if (err.message?.includes("CORS")) {
    return res.status(403).json({ error: err.message });
  }
  if (err.name === "MulterError" || err.message?.includes("Excel") || err.message?.includes("imagen") || err.message?.includes("comprobante") || err.message?.includes("PDF")) {
    return res.status(400).json({ error: err.message });
  }
  res.status(500).json({ error: "Ocurrió un error interno en el servidor." });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor corriendo en puerto ${PORT}`));

// Aplicar esquema inicial (si la BD está vacía en Railway) y migraciones idempotentes al iniciar
const fs = require("fs");
const pool = require("./db");
const correrMigracionInicial = async () => {
  try {
    if (process.env.AUTO_INIT_DB !== "false") {
      const check = await pool.query("SELECT to_regclass('public.usuarios') AS tabla");
      if (!check.rows[0]?.tabla) {
        const initSqlPath = path.join(__dirname, "..", "sql", "schema_inicial_novacuisine.sql");
        if (fs.existsSync(initSqlPath)) {
          console.log("[DB] Base de datos vacía detectada. Cargando esquema y datos iniciales (schema_inicial_novacuisine.sql)...");
          const initSql = fs.readFileSync(initSqlPath, "utf8");
          await pool.query(initSql);
          console.log("[DB] Esquema inicial cargado correctamente.");
        }
      }
    }
  } catch (e) {
    console.warn("[WARN] Inicialización de esquema base:", e.message);
  }

  const archivos = [
    "migracion_controles_2026-10-20.sql",
    "migracion_auditoria_2026-11-27.sql",
    "migracion_portal_web_2026-12.sql"
  ];
  for (const archivo of archivos) {
    try {
      const sqlPath = path.join(__dirname, "..", "sql", archivo);
      if (fs.existsSync(sqlPath)) {
        const sql = fs.readFileSync(sqlPath, "utf8");
        await pool.query(sql);
      }
    } catch (e) {
      console.warn(`[WARN] Migración inicial (${archivo}):`, e.message);
    }
  }
};
correrMigracionInicial();

// Recargos por mora y notificaciones automáticas: al arrancar y luego cada 6 horas.
const { aplicarRecargos } = require("./utils/cobrosCore");
const { notificarMorososAutomatico } = require("./controllers/cobrosNotificacionesControllers");
const correrRecargos = async () => {
  try {
    const r = await aplicarRecargos();
    if (r.cuotas > 0) console.log(`[INFO] Recargos aplicados: ${r.cuotas} cuota(s), $${r.total.toFixed(2)}`);
    await notificarMorososAutomatico();
  } catch (e) {
    if (e.code !== "42P01" && e.code !== "42703") console.error("[WARN] Job de recargos:", e.message);
  }
};
setTimeout(correrRecargos, 15 * 1000);
setInterval(correrRecargos, 6 * 60 * 60 * 1000);
