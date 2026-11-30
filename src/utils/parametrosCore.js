// src/utils/parametrosCore.js
// Gestión centralizada de parámetros dinámicos del sistema (modalidades, tipos de titulación,
// niveles del pensum con su orden de prelación, métodos de pago, periodos, cupos y SMTP).

const pool = require("../db");

let tablaInicializada = false;

const VALORES_INICIALES = [
    ["MODALIDAD", "PRESENCIAL", "Presencial", "Clases presenciales en taller/aula", 1, true],
    ["MODALIDAD", "INTENSIVO", "Intensivo", "Modalidad intensiva de jornada concentrada", 2, true],
    ["MODALIDAD", "VIRTUAL", "Virtual", "Clases teóricas o demostrativas en línea", 3, true],
    ["TIPO_TITULACION", "TITULACION", "Titulación", "Programa completo de carrera gastronómica", 1, true],
    ["TIPO_TITULACION", "CERTIFICACION", "Certificación", "Curso o certificación especializada", 2, true],
    ["NIVEL_ACADEMICO", "NIVEL_1", "Iniciación", "Nivel 1 - Fundamentos e Iniciación", 1, true],
    ["NIVEL_ACADEMICO", "NIVEL_2", "Profesionalización", "Nivel 2 - Profesionalización (Exige Nivel 1 aprobado)", 2, true],
    ["NIVEL_ACADEMICO", "NIVEL_3", "Especialización", "Nivel 3 - Especialización (Exige Nivel 2 aprobado)", 3, true],
    ["METODO_PAGO", "EFECTIVO", "EFECTIVO", "Pago en efectivo en caja", 1, true],
    ["METODO_PAGO", "TRANSFERENCIA", "TRANSFERENCIA", "Transferencia bancaria", 2, true],
    ["METODO_PAGO", "DEUNA", "DEUNA", "Pago electrónico mediante Deuna", 3, true],
    ["METODO_PAGO", "OTRO", "OTRO", "Otro medio de pago autorizado", 4, true],
    ["PERIODO_ACADEMICO", "2026-I", "2026-I", "Primer periodo académico 2026", 1, true],
    ["PERIODO_ACADEMICO", "2026-II", "2026-II", "Segundo periodo académico 2026", 2, true],
    ["PERIODO_ACADEMICO", "2027-I", "2027-I", "Primer periodo académico 2027", 3, true],
    ["UNIDAD_MEDIDA", "GRAMOS", "gramos", "Gramos (g)", 1, true],
    ["UNIDAD_MEDIDA", "KILOGRAMOS", "kilogramos", "Kilogramos (kg)", 2, true],
    ["UNIDAD_MEDIDA", "ML", "ml", "Mililitros (ml)", 3, true],
    ["UNIDAD_MEDIDA", "LITROS", "litros", "Litros (l)", 4, true],
    ["UNIDAD_MEDIDA", "UNIDAD", "unidad", "Unidades (u)", 5, true],
    ["CONFIG_GENERAL", "CUPO_MAXIMO_HORARIO", "6", "Cupo máximo de estudiantes por grupo/horario", 1, true],
    ["CONFIG_GENERAL", "PERIODO_ACTIVO", "2026-II", "Periodo académico activo por defecto", 2, true],
    ["CONFIG_GENERAL", "NOTIFICAR_MORA_AUTO", "true", "Enviar notificación automática al correo cuando exista mora", 3, true],
    ["SMTP_CONFIG", "SMTP_HOST", "", "Servidor SMTP (ej. smtp.gmail.com)", 1, true],
    ["SMTP_CONFIG", "SMTP_PORT", "587", "Puerto SMTP (587 TLS / 465 SSL)", 2, true],
    ["SMTP_CONFIG", "SMTP_SECURE", "false", "Usar SSL directo (true solo para puerto 465)", 3, true],
    ["SMTP_CONFIG", "SMTP_USER", "", "Correo electrónico remitente SMTP", 4, true],
    ["SMTP_CONFIG", "SMTP_PASS", "", "Contraseña o clave de aplicación SMTP", 5, true],
    ["SMTP_CONFIG", "MAIL_FROM", "", "Nombre y correo visible en el remitente", 6, true],
    ["SMTP_CONFIG", "MAIL_MODE", "auto", "Modo de envío: auto, smtp o simulado", 7, true]
];

async function asegurarTablaParametros(client = pool) {
    if (tablaInicializada) return;
    try {
        await client.query(`
            CREATE TABLE IF NOT EXISTS public.parametros_sistema (
                parametro_id SERIAL PRIMARY KEY,
                categoria VARCHAR(50) NOT NULL,
                codigo VARCHAR(80) NOT NULL,
                valor VARCHAR(255) NOT NULL,
                descripcion VARCHAR(250),
                orden INTEGER NOT NULL DEFAULT 1,
                activo BOOLEAN NOT NULL DEFAULT TRUE,
                actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_parametros_categoria_codigo UNIQUE (categoria, codigo)
            );
        `);

        for (const [categoria, codigo, valor, descripcion, orden, activo] of VALORES_INICIALES) {
            await client.query(
                `INSERT INTO public.parametros_sistema (categoria, codigo, valor, descripcion, orden, activo)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (categoria, codigo) DO NOTHING`,
                [categoria, codigo, valor, descripcion, orden, activo]
            );
        }
        tablaInicializada = true;
    } catch (e) {
        console.warn("[WARN] asegurarTablaParametros:", e.message);
    }
}

/**
 * Devuelve un arreglo de strings con los valores activos de una categoría, ordenados por `orden`.
 * Si por algún motivo no hay filas, devuelve `respaldo`.
 */
async function obtenerValoresCategoria(categoria, respaldo = []) {
    await asegurarTablaParametros();
    try {
        const res = await pool.query(
            `SELECT valor FROM public.parametros_sistema
              WHERE categoria = $1 AND activo = true
              ORDER BY orden ASC, parametro_id ASC`,
            [categoria]
        );
        if (res.rows.length === 0) return respaldo;
        return res.rows.map((r) => r.valor);
    } catch (_) {
        return respaldo;
    }
}

/**
 * Devuelve los niveles académicos activos con su orden numérico [{ valor, orden, codigo }].
 */
async function obtenerNivelesAcademicos() {
    await asegurarTablaParametros();
    try {
        const res = await pool.query(
            `SELECT codigo, valor, orden, descripcion
               FROM public.parametros_sistema
              WHERE categoria = 'NIVEL_ACADEMICO' AND activo = true
              ORDER BY orden ASC, parametro_id ASC`
        );
        if (res.rows.length > 0) return res.rows;
    } catch (_) { /* fallback */ }
    return [
        { codigo: "NIVEL_1", valor: "Iniciación", orden: 1 },
        { codigo: "NIVEL_2", valor: "Profesionalización", orden: 2 },
        { codigo: "NIVEL_3", valor: "Especialización", orden: 3 }
    ];
}

/**
 * Obtiene un parámetro escalar de CONFIG_GENERAL (ej. CUPO_MAXIMO_HORARIO, PERIODO_ACTIVO).
 */
async function obtenerConfigGeneral(codigo, valorPorDefecto) {
    await asegurarTablaParametros();
    try {
        const res = await pool.query(
            `SELECT valor FROM public.parametros_sistema
              WHERE categoria = 'CONFIG_GENERAL' AND codigo = $1 AND activo = true
              LIMIT 1`,
            [codigo]
        );
        if (res.rows.length > 0 && res.rows[0].valor !== "") {
            return res.rows[0].valor;
        }
    } catch (_) { /* fallback */ }
    return valorPorDefecto;
}

module.exports = {
    asegurarTablaParametros,
    obtenerValoresCategoria,
    obtenerNivelesAcademicos,
    obtenerConfigGeneral
};
