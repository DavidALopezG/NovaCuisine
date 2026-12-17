// src/controllers/portalControllers.js
// Gestión del Portal Web Institucional (Landing pública + Mini-CMS Admin)
const fs = require("fs");
const path = require("path");
const pool = require("../db");
const { BASE_UPLOADS_DIR } = require("../middleware/uploadArchivos");
const { textoEnRango, fechaISOValida, enteroPositivo } = require("../utils/validaciones");

const CATEGORIAS_PERMITIDAS = ["Eventos", "Admisiones", "Comunicados", "IPAR", "Noticias"];

function limpiarTexto(val, max = 300) {
    return String(val ?? "").trim().slice(0, max);
}

function esUrlImagenSegura(url) {
    if (!url) return true;
    const u = String(url).trim();
    if (u.length > 300) return false;
    return (
        u.startsWith("assets/") ||
        u.startsWith("/assets/") ||
        u.startsWith("/uploads/portal/") ||
        /^https?:\/\/[^\s"'<>]+$/i.test(u)
    );
}

function esUrlExternaSegura(url) {
    if (!url) return true;
    const u = String(url).trim();
    if (u.length > 300) return false;
    return /^https?:\/\/[^\s"'<>]+$/i.test(u) || u.startsWith("#") || u.startsWith("/");
}

async function asegurarConfiguracionBase() {
    await pool.query(
        `INSERT INTO public.portal_configuracion (config_id) VALUES (1) ON CONFLICT (config_id) DO NOTHING`
    );
}

async function obtenerUsuarioNombre(req) {
    try {
        if (!req.user?.id) return "Administrador";
        const r = await pool.query(
            `SELECT nombre_completo FROM public.usuarios WHERE usuario_id = $1`,
            [req.user.id]
        );
        return r.rows[0]?.nombre_completo || `Usuario #${req.user.id}`;
    } catch {
        return "Administrador";
    }
}

function intentarBorrarArchivoPortal(imagenUrl) {
    if (!imagenUrl || !String(imagenUrl).startsWith("/uploads/portal/")) return;
    const nombre = path.basename(String(imagenUrl));
    const ruta = path.join(BASE_UPLOADS_DIR, "portal", nombre);
    if (fs.existsSync(ruta)) {
        fs.unlink(ruta, () => {});
    }
}

/**
 * GET /api/portal/publico
 * Endpoint público para la landing page (sin autenticación).
 */
const obtenerPortalPublico = async (req, res) => {
    try {
        await asegurarConfiguracionBase();

        const [configRes, noticiasRes, titulacionesRes] = await Promise.all([
            pool.query(`SELECT * FROM public.portal_configuracion WHERE config_id = 1`),
            pool.query(
                `SELECT noticia_id, titulo, categoria, resumen, contenido, imagen_url,
                        destacada, publicada, fecha_publicacion, fecha_expiracion, orden
                 FROM public.portal_noticias
                 WHERE publicada = true
                   AND (fecha_expiracion IS NULL OR fecha_expiracion >= CURRENT_DATE)
                 ORDER BY destacada DESC, orden ASC, fecha_publicacion DESC, noticia_id DESC
                 LIMIT 24`
            ),
            pool.query(
                `SELECT titulacion_id, nombre_titulacion, tipo, duracion_meses
                 FROM public.titulaciones
                 ORDER BY titulacion_id ASC`
            )
        ]);

        return res.json({
            configuracion: configRes.rows[0] || null,
            noticias: noticiasRes.rows,
            titulaciones: titulacionesRes.rows
        });
    } catch (err) {
        console.error("[ERROR] obtenerPortalPublico:", err);
        return res.status(500).json({ error: "No se pudo cargar la información del portal web." });
    }
};

/**
 * GET /api/portal/admin
 * Devuelve configuración completa y todas las noticias (incluyendo borradores y expiradas).
 */
const obtenerPortalAdmin = async (req, res) => {
    try {
        await asegurarConfiguracionBase();

        const [configRes, noticiasRes] = await Promise.all([
            pool.query(`SELECT * FROM public.portal_configuracion WHERE config_id = 1`),
            pool.query(
                `SELECT noticia_id, titulo, categoria, resumen, contenido, imagen_url,
                        destacada, publicada, fecha_publicacion, fecha_expiracion,
                        orden, creado_en, actualizado_en, actualizado_por
                 FROM public.portal_noticias
                 ORDER BY destacada DESC, orden ASC, fecha_publicacion DESC, noticia_id DESC`
            )
        ]);

        return res.json({
            configuracion: configRes.rows[0] || null,
            noticias: noticiasRes.rows,
            categorias: CATEGORIAS_PERMITIDAS
        });
    } catch (err) {
        console.error("[ERROR] obtenerPortalAdmin:", err);
        return res.status(500).json({ error: "Error al cargar la gestión del portal web." });
    }
};

/**
 * PUT /api/portal/configuracion
 * Actualiza los textos, aviso superior, portada, indicadores y datos de contacto.
 */
const actualizarConfiguracion = async (req, res) => {
    try {
        await asegurarConfiguracionBase();
        const b = req.body || {};

        if (!textoEnRango(b.hero_titulo, 3, 160)) {
            return res.status(400).json({ error: "El título principal de portada debe tener entre 3 y 160 caracteres." });
        }
        if (!textoEnRango(b.hero_subtitulo, 10, 1200)) {
            return res.status(400).json({ error: "El subtítulo de portada debe tener entre 10 y 1200 caracteres." });
        }
        if (b.hero_imagen_url && !esUrlImagenSegura(b.hero_imagen_url)) {
            return res.status(400).json({ error: "La URL de imagen de portada no es válida." });
        }
        if (b.instituto_imagen_url && !esUrlImagenSegura(b.instituto_imagen_url)) {
            return res.status(400).json({ error: "La URL de imagen institucional no es válida." });
        }
        for (const campoUrl of ["aviso_cta_url", "facebook_url", "instagram_url"]) {
            if (b[campoUrl] && !esUrlExternaSegura(b[campoUrl])) {
                return res.status(400).json({ error: `El enlace en ${campoUrl} debe iniciar con https:// o http://.` });
            }
        }

        const autor = await obtenerUsuarioNombre(req);
        const whatsappLimpio = String(b.whatsapp_numero ?? "").replace(/[^\d]/g, "").slice(0, 20) || "593986012599";

        const r = await pool.query(
            `UPDATE public.portal_configuracion SET
                aviso_activo          = $1,
                aviso_etiqueta        = $2,
                aviso_texto           = $3,
                aviso_cta_texto       = $4,
                aviso_cta_url         = $5,
                hero_eyebrow          = $6,
                hero_titulo           = $7,
                hero_titulo_destacado = $8,
                hero_subtitulo        = $9,
                hero_imagen_url       = $10,
                ind1_titulo           = $11,
                ind1_subtitulo        = $12,
                ind2_titulo           = $13,
                ind2_subtitulo        = $14,
                ind3_titulo           = $15,
                ind3_subtitulo        = $16,
                instituto_cita        = $17,
                instituto_descripcion = $18,
                instituto_imagen_url  = $19,
                direccion             = $20,
                ciudad                = $21,
                telefono              = $22,
                whatsapp_numero       = $23,
                correo_publico        = $24,
                horario_lunes_viernes = $25,
                horario_sabados       = $26,
                facebook_url          = $27,
                instagram_url         = $28,
                instagram_handle      = $29,
                actualizado_en        = NOW(),
                actualizado_por       = $30
             WHERE config_id = 1
             RETURNING *`,
            [
                Boolean(b.aviso_activo),
                limpiarTexto(b.aviso_etiqueta, 40) || "NOVA 2026",
                limpiarTexto(b.aviso_texto, 260),
                limpiarTexto(b.aviso_cta_texto, 60) || "Consultar por WhatsApp",
                limpiarTexto(b.aviso_cta_url, 300),
                limpiarTexto(b.hero_eyebrow, 120),
                limpiarTexto(b.hero_titulo, 160),
                limpiarTexto(b.hero_titulo_destacado, 120),
                limpiarTexto(b.hero_subtitulo, 1200),
                limpiarTexto(b.hero_imagen_url, 300) || "assets/imagenes/portal/hero-gastronomia.jpg",
                limpiarTexto(b.ind1_titulo, 80),
                limpiarTexto(b.ind1_subtitulo, 140),
                limpiarTexto(b.ind2_titulo, 80),
                limpiarTexto(b.ind2_subtitulo, 140),
                limpiarTexto(b.ind3_titulo, 80),
                limpiarTexto(b.ind3_subtitulo, 140),
                limpiarTexto(b.instituto_cita, 220),
                limpiarTexto(b.instituto_descripcion, 1200),
                limpiarTexto(b.instituto_imagen_url, 300) || "assets/imagenes/portal/pasteleria-barismo.jpg",
                limpiarTexto(b.direccion, 200),
                limpiarTexto(b.ciudad, 120),
                limpiarTexto(b.telefono, 40),
                whatsappLimpio,
                limpiarTexto(b.correo_publico, 120),
                limpiarTexto(b.horario_lunes_viernes, 100),
                limpiarTexto(b.horario_sabados, 100),
                limpiarTexto(b.facebook_url, 250),
                limpiarTexto(b.instagram_url, 250),
                limpiarTexto(b.instagram_handle, 80),
                autor
            ]
        );

        return res.json({
            mensaje: "Configuración del portal web actualizada correctamente.",
            configuracion: r.rows[0]
        });
    } catch (err) {
        console.error("[ERROR] actualizarConfiguracion:", err);
        return res.status(500).json({ error: "No se pudo guardar la configuración del portal." });
    }
};

/**
 * POST /api/portal/imagen
 * Sube una imagen para portada o noticias en /uploads/portal/
 */
const subirImagenPortal = async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: "Debes adjuntar una imagen (jpg, png o webp, máx. 5 MB)." });
        }
        const imagen_url = `/uploads/portal/${req.file.filename}`;
        return res.status(201).json({
            mensaje: "Imagen subida correctamente.",
            imagen_url
        });
    } catch (err) {
        console.error("[ERROR] subirImagenPortal:", err);
        return res.status(500).json({ error: "Error al subir la imagen del portal." });
    }
};

/**
 * POST /api/portal/noticias
 * Crea una nueva noticia o comunicado.
 */
const crearNoticia = async (req, res) => {
    const client = await pool.connect();
    try {
        const b = req.body || {};
        if (!textoEnRango(b.titulo, 4, 180)) {
            return res.status(400).json({ error: "El título de la noticia debe tener entre 4 y 180 caracteres." });
        }
        if (!textoEnRango(b.resumen, 10, 360)) {
            return res.status(400).json({ error: "El resumen debe tener entre 10 y 360 caracteres." });
        }
        if (!textoEnRango(b.contenido, 10, 5000)) {
            return res.status(400).json({ error: "El contenido completo debe tener al menos 10 caracteres." });
        }

        const categoria = CATEGORIAS_PERMITIDAS.includes(b.categoria) ? b.categoria : "Noticias";
        const imagenUrl = limpiarTexto(b.imagen_url, 300) || "assets/imagenes/portal/academia-taller.jpg";
        if (!esUrlImagenSegura(imagenUrl)) {
            return res.status(400).json({ error: "La URL de la imagen de la noticia no es válida." });
        }

        const fechaPub = b.fecha_publicacion ? fechaISOValida(b.fecha_publicacion) : null;
        if (b.fecha_publicacion && !fechaPub) {
            return res.status(400).json({ error: "La fecha de publicación no tiene un formato válido (YYYY-MM-DD)." });
        }
        const fechaExp = b.fecha_expiracion ? fechaISOValida(b.fecha_expiracion) : null;
        if (b.fecha_expiracion && !fechaExp) {
            return res.status(400).json({ error: "La fecha de caducidad no tiene un formato válido (YYYY-MM-DD)." });
        }

        const destacada = Boolean(b.destacada);
        const publicada = b.publicada === undefined ? true : Boolean(b.publicada);
        const orden = enteroPositivo(b.orden) ? Number(b.orden) : 1;
        const autor = await obtenerUsuarioNombre(req);

        await client.query("BEGIN");
        if (destacada) {
            await client.query(`UPDATE public.portal_noticias SET destacada = false WHERE destacada = true`);
        }

        const r = await client.query(
            `INSERT INTO public.portal_noticias (
                titulo, categoria, resumen, contenido, imagen_url,
                destacada, publicada, fecha_publicacion, fecha_expiracion,
                orden, actualizado_por
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8::date, CURRENT_DATE), $9::date, $10, $11)
             RETURNING *`,
            [
                limpiarTexto(b.titulo, 180),
                categoria,
                limpiarTexto(b.resumen, 360),
                limpiarTexto(b.contenido, 5000),
                imagenUrl,
                destacada,
                publicada,
                fechaPub,
                fechaExp,
                orden,
                autor
            ]
        );
        await client.query("COMMIT");

        return res.status(201).json({
            mensaje: "Noticia publicada correctamente.",
            noticia: r.rows[0]
        });
    } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        console.error("[ERROR] crearNoticia:", err);
        return res.status(500).json({ error: "No se pudo crear la noticia." });
    } finally {
        client.release();
    }
};

/**
 * PUT /api/portal/noticias/:id
 * Actualiza una noticia existente.
 */
const actualizarNoticia = async (req, res) => {
    const client = await pool.connect();
    try {
        const id = Number(req.params.id);
        const b = req.body || {};

        if (!textoEnRango(b.titulo, 4, 180)) {
            return res.status(400).json({ error: "El título de la noticia debe tener entre 4 y 180 caracteres." });
        }
        if (!textoEnRango(b.resumen, 10, 360)) {
            return res.status(400).json({ error: "El resumen debe tener entre 10 y 360 caracteres." });
        }
        if (!textoEnRango(b.contenido, 10, 5000)) {
            return res.status(400).json({ error: "El contenido completo debe tener al menos 10 caracteres." });
        }

        const categoria = CATEGORIAS_PERMITIDAS.includes(b.categoria) ? b.categoria : "Noticias";
        const imagenUrl = limpiarTexto(b.imagen_url, 300) || "assets/imagenes/portal/academia-taller.jpg";
        if (!esUrlImagenSegura(imagenUrl)) {
            return res.status(400).json({ error: "La URL de la imagen no es válida." });
        }

        const fechaPub = b.fecha_publicacion ? fechaISOValida(b.fecha_publicacion) : null;
        if (b.fecha_publicacion && !fechaPub) {
            return res.status(400).json({ error: "La fecha de publicación no es válida." });
        }
        const fechaExp = b.fecha_expiracion ? fechaISOValida(b.fecha_expiracion) : null;
        if (b.fecha_expiracion && !fechaExp) {
            return res.status(400).json({ error: "La fecha de caducidad no es válida." });
        }

        const destacada = Boolean(b.destacada);
        const publicada = b.publicada === undefined ? true : Boolean(b.publicada);
        const orden = enteroPositivo(b.orden) ? Number(b.orden) : 1;
        const autor = await obtenerUsuarioNombre(req);

        await client.query("BEGIN");
        const existe = await client.query(
            `SELECT noticia_id, imagen_url FROM public.portal_noticias WHERE noticia_id = $1`,
            [id]
        );
        if (existe.rows.length === 0) {
            await client.query("ROLLBACK");
            return res.status(404).json({ error: "La noticia indicada no existe." });
        }

        if (destacada) {
            await client.query(
                `UPDATE public.portal_noticias SET destacada = false WHERE destacada = true AND noticia_id <> $1`,
                [id]
            );
        }

        const r = await client.query(
            `UPDATE public.portal_noticias SET
                titulo            = $1,
                categoria         = $2,
                resumen           = $3,
                contenido         = $4,
                imagen_url        = $5,
                destacada         = $6,
                publicada         = $7,
                fecha_publicacion = COALESCE($8::date, fecha_publicacion),
                fecha_expiracion  = $9::date,
                orden             = $10,
                actualizado_en    = NOW(),
                actualizado_por   = $11
             WHERE noticia_id = $12
             RETURNING *`,
            [
                limpiarTexto(b.titulo, 180),
                categoria,
                limpiarTexto(b.resumen, 360),
                limpiarTexto(b.contenido, 5000),
                imagenUrl,
                destacada,
                publicada,
                fechaPub,
                fechaExp,
                orden,
                autor,
                id
            ]
        );
        await client.query("COMMIT");

        return res.json({
            mensaje: "Noticia actualizada correctamente.",
            noticia: r.rows[0]
        });
    } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        console.error("[ERROR] actualizarNoticia:", err);
        return res.status(500).json({ error: "No se pudo actualizar la noticia." });
    } finally {
        client.release();
    }
};

/**
 * PATCH /api/portal/noticias/:id/estado
 * Cambio rápido de visibilidad (publicada) o destaque (destacada).
 */
const cambiarEstadoNoticia = async (req, res) => {
    const client = await pool.connect();
    try {
        const id = Number(req.params.id);
        const { publicada, destacada } = req.body || {};
        const autor = await obtenerUsuarioNombre(req);

        await client.query("BEGIN");
        const existe = await client.query(
            `SELECT * FROM public.portal_noticias WHERE noticia_id = $1`,
            [id]
        );
        if (existe.rows.length === 0) {
            await client.query("ROLLBACK");
            return res.status(404).json({ error: "La noticia no existe." });
        }

        const actual = existe.rows[0];
        const nuevaPublicada = typeof publicada === "boolean" ? publicada : actual.publicada;
        const nuevaDestacada = typeof destacada === "boolean" ? destacada : actual.destacada;

        if (nuevaDestacada) {
            await client.query(
                `UPDATE public.portal_noticias SET destacada = false WHERE destacada = true AND noticia_id <> $1`,
                [id]
            );
        }

        const r = await client.query(
            `UPDATE public.portal_noticias
             SET publicada = $1, destacada = $2, actualizado_en = NOW(), actualizado_por = $3
             WHERE noticia_id = $4
             RETURNING *`,
            [nuevaPublicada, nuevaDestacada, autor, id]
        );
        await client.query("COMMIT");

        return res.json({
            mensaje: "Estado de la noticia actualizado.",
            noticia: r.rows[0]
        });
    } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        console.error("[ERROR] cambiarEstadoNoticia:", err);
        return res.status(500).json({ error: "No se pudo actualizar el estado de la noticia." });
    } finally {
        client.release();
    }
};

/**
 * DELETE /api/portal/noticias/:id
 * Elimina una noticia del portal.
 */
const eliminarNoticia = async (req, res) => {
    try {
        const id = Number(req.params.id);
        const r = await pool.query(
            `DELETE FROM public.portal_noticias WHERE noticia_id = $1 RETURNING noticia_id, imagen_url`,
            [id]
        );
        if (r.rows.length === 0) {
            return res.status(404).json({ error: "La noticia indicada no existe." });
        }

        const imgUrl = r.rows[0].imagen_url;
        if (imgUrl && imgUrl.startsWith("/uploads/portal/")) {
            const uso = await pool.query(
                `SELECT 1 FROM public.portal_noticias WHERE imagen_url = $1
                 UNION
                 SELECT 1 FROM public.portal_configuracion WHERE hero_imagen_url = $1 OR instituto_imagen_url = $1
                 LIMIT 1`,
                [imgUrl]
            );
            if (uso.rows.length === 0) {
                intentarBorrarArchivoPortal(imgUrl);
            }
        }

        return res.json({ mensaje: "Noticia eliminada correctamente." });
    } catch (err) {
        console.error("[ERROR] eliminarNoticia:", err);
        return res.status(500).json({ error: "No se pudo eliminar la noticia." });
    }
};

module.exports = {
    obtenerPortalPublico,
    obtenerPortalAdmin,
    actualizarConfiguracion,
    subirImagenPortal,
    crearNoticia,
    actualizarNoticia,
    cambiarEstadoNoticia,
    eliminarNoticia
};
