const express = require("express");
const cors = require("cors");
const path = require("path");
const authRoutes = require("./routes/authRoutes");
const cobrosRoutes = require("./routes/cobrosRoutes");
const { verifyToken, authorizeRoles } = require("./middleware/authMiddleware");

const app = express();

app.use(express.json());
app.use(cors());

// Sirve fotos de estudiante y comprobantes de pago subidos vía multer
// (diskStorage en src/middleware/uploadArchivos.js). Requiere sesión iniciada
// en el frontend para llegar a esta URL, pero el archivo en sí no exige token
// porque <img>/<a> del navegador no pueden enviar Authorization header.
app.use("/uploads", express.static(path.join(__dirname, "..", "uploads"), {
  setHeaders: (res, filePath) => {
    // Archivos subidos por usuarios: nunca deben interpretarse como página HTML ni ejecutar scripts
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (String(filePath).toLowerCase().endsWith(".pdf")) {
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; img-src 'self' data:; object-src 'self'; frame-src 'self'; media-src 'self'; style-src 'unsafe-inline'"
      );
    } else {
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox"
      );
    }
  }
}));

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
  console.error("🔴 Error no controlado:", err.message);
  if (err.name === "MulterError" || err.message?.includes("Excel") || err.message?.includes("imagen") || err.message?.includes("comprobante") || err.message?.includes("PDF")) {
    return res.status(400).json({ error: err.message });
  }
  res.status(500).json({ error: "Ocurrió un error interno en el servidor." });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor corriendo en puerto ${PORT}`));

// Aplicar migraciones idempotentes de esquema y controles al iniciar
const fs = require("fs");
const pool = require("./db");
const correrMigracionInicial = async () => {
  try {
    const sqlPath = path.join(__dirname, "..", "sql", "migracion_controles_2026-10-20.sql");
    if (fs.existsSync(sqlPath)) {
      const sql = fs.readFileSync(sqlPath, "utf8");
      await pool.query(sql);
    }
  } catch (e) {
    console.warn("⚠️ Migración inicial:", e.message);
  }
};
correrMigracionInicial();

// Recargos por mora y notificaciones automáticas: al arrancar y luego cada 6 horas.
const { aplicarRecargos } = require("./utils/cobrosCore");
const { notificarMorososAutomatico } = require("./controllers/cobrosNotificacionesControllers");
const correrRecargos = async () => {
  try {
    const r = await aplicarRecargos();
    if (r.cuotas > 0) console.log(`💲 Recargos aplicados: ${r.cuotas} cuota(s), $${r.total.toFixed(2)}`);
    await notificarMorososAutomatico();
  } catch (e) {
    if (e.code !== "42P01" && e.code !== "42703") console.error("⚠️ Job de recargos:", e.message);
  }
};
setTimeout(correrRecargos, 15 * 1000);
setInterval(correrRecargos, 6 * 60 * 60 * 1000);
