// src/controllers/parametrosControllers.js
// Controlador de Parámetros del Sistema y Configuración de Correo (SMTP) para el Administrador.

const pool = require("../db");
const {
    asegurarTablaParametros,
    obtenerValoresCategoria,
    obtenerNivelesAcademicos,
    obtenerConfigGeneral
} = require("../utils/parametrosCore");
const { enviarCorreo, modoAsync, cargarConfigSmtp, invalidarCacheMailer } = require("../services/mailer");
const { encrypt } = require("../encryptionService");
const { emailValido, normalizarEmail } = require("../utils/validaciones");

const CATEGORIAS_PERMITIDAS = [
    "MODALIDAD",
    "TIPO_TITULACION",
    "NIVEL_ACADEMICO",
    "METODO_PAGO",
    "PERIODO_ACADEMICO",
    "UNIDAD_MEDIDA",
    "CONFIG_GENERAL"
];

// 1. GET /api/parametros/catalogo (Cualquier usuario autenticado)
async function obtenerCatalogosActivos(req, res) {
    try {
        await asegurarTablaParametros();
        const [
            modalidades,
            tipos_titulacion,
            niveles_academicos,
            metodos_pago,
            periodos_academicos,
            unidades_medida,
            cupoMaximo,
            periodoActivo,
            notificarMoraAuto
        ] = await Promise.all([
            obtenerValoresCategoria("MODALIDAD", ["Presencial", "Intensivo", "Virtual"]),
            obtenerValoresCategoria("TIPO_TITULACION", ["Titulación", "Certificación"]),
            obtenerNivelesAcademicos(),
            obtenerValoresCategoria("METODO_PAGO", ["EFECTIVO", "TRANSFERENCIA", "DEUNA", "OTRO"]),
            obtenerValoresCategoria("PERIODO_ACADEMICO", ["2026-I", "2026-II", "2027-I"]),
            obtenerValoresCategoria("UNIDAD_MEDIDA", ["gramos", "kilogramos", "ml", "litros", "unidad"]),
            obtenerConfigGeneral("CUPO_MAXIMO_HORARIO", "6"),
            obtenerConfigGeneral("PERIODO_ACTIVO", "2026-II"),
            obtenerConfigGeneral("NOTIFICAR_MORA_AUTO", "true")
        ]);

        res.json({
            modalidades,
            tipos_titulacion,
            niveles_academicos,
            metodos_pago,
            periodos_academicos,
            unidades_medida,
            config_general: {
                cupo_maximo_horario: Number(cupoMaximo) || 6,
                periodo_activo: periodoActivo || "2026-II",
                notificar_mora_auto: String(notificarMoraAuto).toLowerCase() === "true"
            }
        });
    } catch (error) {
        console.error("[ERROR] obtenerCatalogosActivos:", error);
        res.status(500).json({ error: "Error al cargar los catálogos del sistema." });
    }
}

// 2. GET /api/parametros (Solo Admin)
async function listarParametrosAdmin(req, res) {
    try {
        await asegurarTablaParametros();
        const result = await pool.query(
            `SELECT parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en
               FROM public.parametros_sistema
              WHERE categoria <> 'SMTP_CONFIG'
              ORDER BY categoria ASC, orden ASC, parametro_id ASC`
        );

        const smtpCfg = await cargarConfigSmtp();
        const modoCorreo = await modoAsync();

        res.json({
            parametros: result.rows,
            smtp: {
                SMTP_HOST: smtpCfg.SMTP_HOST || "",
                SMTP_PORT: smtpCfg.SMTP_PORT || "587",
                SMTP_SECURE: String(smtpCfg.SMTP_SECURE || "false") === "true",
                SMTP_USER: smtpCfg.SMTP_USER || "",
                SMTP_PASS_CONFIGURADO: Boolean(smtpCfg.SMTP_PASS && smtpCfg.SMTP_PASS.length > 0),
                MAIL_FROM: smtpCfg.MAIL_FROM || "",
                MAIL_MODE: smtpCfg.MAIL_MODE || "auto",
                modo_efectivo: modoCorreo
            }
        });
    } catch (error) {
        console.error("[ERROR] listarParametrosAdmin:", error);
        res.status(500).json({ error: "Error al listar los parámetros del sistema." });
    }
}

// 3. POST /api/parametros (Solo Admin)
async function crearParametro(req, res) {
    try {
        await asegurarTablaParametros();
        const categoria = String(req.body?.categoria || "").trim().toUpperCase();
        const valor = String(req.body?.valor || "").trim();
        const descripcion = req.body?.descripcion ? String(req.body.descripcion).trim().slice(0, 250) : null;
        const orden = Number.isInteger(Number(req.body?.orden)) ? Number(req.body.orden) : 1;
        const activo = req.body?.activo === undefined ? true : Boolean(req.body.activo);

        if (!CATEGORIAS_PERMITIDAS.includes(categoria)) {
            return res.status(400).json({ error: `Categoría inválida. Debe ser una de: ${CATEGORIAS_PERMITIDAS.join(", ")}.` });
        }
        if (valor.length < 1 || valor.length > 120) {
            return res.status(400).json({ error: "El valor del parámetro es obligatorio (1 a 120 caracteres)." });
        }

        const codigoRaw = req.body?.codigo
            ? String(req.body.codigo).trim()
            : valor.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-zA-Z0-9]+/g, "_");
        const codigo = codigoRaw.toUpperCase().slice(0, 80);

        const dup = await pool.query(
            `SELECT 1 FROM public.parametros_sistema
              WHERE categoria = $1 AND (LOWER(codigo) = LOWER($2) OR LOWER(valor) = LOWER($3))`,
            [categoria, codigo, valor]
        );
        if (dup.rows.length > 0) {
            return res.status(409).json({ error: `Ya existe el parámetro "${valor}" en la categoría ${categoria}.` });
        }

        const result = await pool.query(
            `INSERT INTO public.parametros_sistema (categoria, codigo, valor, descripcion, orden, activo, actualizado_en)
             VALUES ($1, $2, $3, $4, $5, $6, NOW())
             RETURNING *`,
            [categoria, codigo, valor, descripcion, orden, activo]
        );

        res.status(201).json({
            message: "Parámetro agregado correctamente.",
            parametro: result.rows[0]
        });
    } catch (error) {
        console.error("[ERROR] crearParametro:", error);
        res.status(500).json({ error: "Error al crear el parámetro." });
    }
}

// 4. PUT /api/parametros/:id (Solo Admin)
async function actualizarParametro(req, res) {
    const { id } = req.params;
    try {
        await asegurarTablaParametros();
        const previo = await pool.query(
            `SELECT * FROM public.parametros_sistema WHERE parametro_id = $1`,
            [id]
        );
        if (previo.rows.length === 0) {
            return res.status(404).json({ error: "Parámetro no encontrado." });
        }

        const actual = previo.rows[0];
        const valor = req.body?.valor !== undefined ? String(req.body.valor).trim() : actual.valor;
        const descripcion = req.body?.descripcion !== undefined
            ? (req.body.descripcion ? String(req.body.descripcion).trim().slice(0, 250) : null)
            : actual.descripcion;
        const orden = req.body?.orden !== undefined && Number.isInteger(Number(req.body.orden))
            ? Number(req.body.orden)
            : actual.orden;
        const activo = req.body?.activo !== undefined ? Boolean(req.body.activo) : actual.activo;

        if (!valor || valor.length > 120) {
            return res.status(400).json({ error: "El valor del parámetro no puede estar vacío." });
        }

        if (actual.codigo === "CUPO_MAXIMO_HORARIO") {
            const n = Number(valor);
            if (!Number.isInteger(n) || n < 1 || n > 100) {
                return res.status(400).json({ error: "El cupo máximo por horario debe ser un entero entre 1 y 100." });
            }
        }

        const result = await pool.query(
            `UPDATE public.parametros_sistema
                SET valor = $1,
                    descripcion = $2,
                    orden = $3,
                    activo = $4,
                    actualizado_en = NOW()
              WHERE parametro_id = $5
              RETURNING *`,
            [valor, descripcion, orden, activo, id]
        );

        // Si se modificó el orden de un nivel académico, sincronizar nivel_orden en asignaturas
        if (actual.categoria === "NIVEL_ACADEMICO") {
            await pool.query(
                `UPDATE public.asignaturas SET nivel_orden = $1, nivel = $2 WHERE nivel = $3`,
                [orden, valor, actual.valor]
            ).catch(() => {});
        }

        res.json({
            message: "Parámetro actualizado correctamente.",
            parametro: result.rows[0]
        });
    } catch (error) {
        console.error("[ERROR] actualizarParametro:", error);
        res.status(500).json({ error: "Error al actualizar el parámetro." });
    }
}

// 5. DELETE /api/parametros/:id (Solo Admin)
async function eliminarParametro(req, res) {
    const { id } = req.params;
    try {
        await asegurarTablaParametros();
        const previo = await pool.query(
            `SELECT * FROM public.parametros_sistema WHERE parametro_id = $1`,
            [id]
        );
        if (previo.rows.length === 0) {
            return res.status(404).json({ error: "Parámetro no encontrado." });
        }

        if (["CONFIG_GENERAL", "SMTP_CONFIG"].includes(previo.rows[0].categoria)) {
            return res.status(400).json({ error: "Los parámetros base de configuración general no se pueden eliminar, solo editar." });
        }

        await pool.query(`DELETE FROM public.parametros_sistema WHERE parametro_id = $1`, [id]);
        res.json({ message: "Parámetro eliminado correctamente." });
    } catch (error) {
        console.error("[ERROR] eliminarParametro:", error);
        res.status(500).json({ error: "Error al eliminar el parámetro." });
    }
}

// 6. PUT /api/parametros/smtp/configurar (Solo Admin)
async function guardarConfiguracionSmtp(req, res) {
    try {
        await asegurarTablaParametros();
        const {
            SMTP_HOST,
            SMTP_PORT,
            SMTP_SECURE,
            SMTP_USER,
            SMTP_PASS,
            MAIL_FROM,
            MAIL_MODE,
            NOTIFICAR_MORA_AUTO
        } = req.body || {};

        const pares = [
            ["SMTP_HOST", String(SMTP_HOST ?? "").trim()],
            ["SMTP_PORT", String(SMTP_PORT ?? "587").trim()],
            ["SMTP_SECURE", String(Boolean(SMTP_SECURE))],
            ["SMTP_USER", String(SMTP_USER ?? "").trim()],
            ["MAIL_FROM", String(MAIL_FROM ?? "").trim()],
            ["MAIL_MODE", ["auto", "smtp", "simulado"].includes(String(MAIL_MODE || "").toLowerCase()) ? String(MAIL_MODE).toLowerCase() : "auto"]
        ];

        // Solo sobreescribir la contraseña si el admin envió una nueva (no vacía ni máscara);
        // se almacena cifrada con AES-256-CBC (prefijo "enc:") en parametros_sistema.
        if (typeof SMTP_PASS === "string" && SMTP_PASS.trim() !== "" && SMTP_PASS !== "********") {
            pares.push(["SMTP_PASS", `enc:${encrypt(SMTP_PASS.trim())}`]);
        }

        for (const [codigo, valor] of pares) {
            await pool.query(
                `INSERT INTO public.parametros_sistema (categoria, codigo, valor, orden, activo, actualizado_en)
                 VALUES ('SMTP_CONFIG', $1, $2, 1, true, NOW())
                 ON CONFLICT (categoria, codigo)
                 DO UPDATE SET valor = EXCLUDED.valor, actualizado_en = NOW()`,
                [codigo, valor]
            );
        }

        if (NOTIFICAR_MORA_AUTO !== undefined) {
            await pool.query(
                `UPDATE public.parametros_sistema
                    SET valor = $1, actualizado_en = NOW()
                  WHERE categoria = 'CONFIG_GENERAL' AND codigo = 'NOTIFICAR_MORA_AUTO'`,
                [String(Boolean(NOTIFICAR_MORA_AUTO))]
            );
        }

        invalidarCacheMailer();
        const modoEfectivo = await modoAsync();

        res.json({
            message: "Configuración de correo guardada correctamente.",
            modo_efectivo: modoEfectivo
        });
    } catch (error) {
        console.error("[ERROR] guardarConfiguracionSmtp:", error);
        res.status(500).json({ error: "Error al guardar la configuración de correo." });
    }
}

// 7. POST /api/parametros/smtp/probar (Solo Admin)
async function probarEnvioCorreo(req, res) {
    const para = normalizarEmail(req.body?.email);
    if (!emailValido(para)) {
        return res.status(400).json({ error: "Ingresa un correo electrónico destinatario válido para la prueba." });
    }

    try {
        invalidarCacheMailer();
        const r = await enviarCorreo({
            para,
            asunto: "NovaCuisine: Prueba de configuración de correo",
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 520px; padding: 20px; border: 1px solid #e0e0e0; border-radius: 10px;">
                    <h3 style="color: #1a1a1a; margin-top: 0;">Conexión de correo operativa</h3>
                    <p>Este es un correo de prueba enviado desde el panel de <strong>Parámetros del Sistema de NovaCuisine</strong>.</p>
                    <p style="font-size: 13px; color: #555;">Tanto los códigos de recuperación de contraseña como las notificaciones de mora utilizarán esta configuración.</p>
                </div>
            `,
            texto: "Prueba de correo de NovaCuisine exitosa. El envío para recuperación de contraseña y avisos de mora está activo."
        });

        res.json({
            message: r.estado === "SIMULADO"
                ? "Prueba ejecutada en MODO SIMULADO (configura SMTP_HOST, usuario y contraseña de aplicación para envíos reales)."
                : `Correo de prueba enviado exitosamente a ${para}.`,
            estado: r.estado,
            detalle: r.detalle
        });
    } catch (error) {
        console.error("[ERROR] probarEnvioCorreo:", error.message);
        res.status(502).json({
            error: `Fallo al conectar con el servidor SMTP: ${error.message}`
        });
    }
}

module.exports = {
    obtenerCatalogosActivos,
    listarParametrosAdmin,
    crearParametro,
    actualizarParametro,
    eliminarParametro,
    guardarConfiguracionSmtp,
    probarEnvioCorreo
};
