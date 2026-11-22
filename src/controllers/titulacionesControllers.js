// src/controllers/titulacionesControllers.js
const pool = require("../db");
const { obtenerValoresCategoria, obtenerNivelesAcademicos } = require("../utils/parametrosCore");

async function validarTitulacion({ nombre_titulacion, tipo, duracion_meses }) {
    const nombre = String(nombre_titulacion || "").trim();
    if (nombre.length < 3 || nombre.length > 120) {
        return { error: "El nombre de la titulación debe tener entre 3 y 120 caracteres." };
    }
    const tiposValidos = await obtenerValoresCategoria("TIPO_TITULACION", ["Titulación", "Certificación"]);
    if (!tipo || !tiposValidos.includes(tipo)) {
        return { error: `El tipo debe ser uno de: ${tiposValidos.join(", ")}.` };
    }
    let duracion = null;
    if (duracion_meses !== null && duracion_meses !== undefined && duracion_meses !== "") {
        duracion = Number(duracion_meses);
        if (!Number.isInteger(duracion) || duracion < 1 || duracion > 120) {
            return { error: "duracion_meses debe ser un número entero entre 1 y 120." };
        }
    }
    return { nombre, tipo: tipo || null, duracion };
}

async function obtenerTitulaciones(req, res) {
    try {
        const result = await pool.query(
            `SELECT t.titulacion_id, t.nombre_titulacion, t.tipo, t.duracion_meses,
                    (SELECT COUNT(*)::int FROM public.asignaturas a WHERE a.titulacion_id = t.titulacion_id) AS total_asignaturas
             FROM public.titulaciones t
             ORDER BY t.nombre_titulacion ASC`
        );
        res.json(result.rows);
    } catch (error) {
        console.error("🔴 Error al obtener titulaciones:", error);
        res.status(500).json({ error: "Error al obtener las titulaciones." });
    }
}

async function crearTitulacion(req, res) {
    const v = await validarTitulacion(req.body);
    if (v.error) {
        return res.status(400).json({ error: v.error });
    }

    const asignaturasIniciales = Array.isArray(req.body?.asignaturas) ? req.body.asignaturas : [];

    const client = await pool.connect();
    try {
        await client.query("BEGIN");

        const dup = await client.query(
            `SELECT 1 FROM public.titulaciones WHERE LOWER(TRIM(nombre_titulacion)) = LOWER($1)`, [v.nombre]
        );
        if (dup.rows.length > 0) {
            await client.query("ROLLBACK");
            return res.status(409).json({ error: "Esa titulación ya existe." });
        }

        const result = await client.query(
            `INSERT INTO public.titulaciones (nombre_titulacion, tipo, duracion_meses)
             VALUES ($1, $2, $3) RETURNING *`,
            [v.nombre, v.tipo, v.duracion]
        );
        const titulacionCreada = result.rows[0];
        const asignaturasCreadas = [];

        if (asignaturasIniciales.length > 0) {
            await client.query(`
                ALTER TABLE public.asignaturas ADD COLUMN IF NOT EXISTS nivel_orden INTEGER NOT NULL DEFAULT 1;
                ALTER TABLE public.asignaturas ADD COLUMN IF NOT EXISTS prerrequisito_id INTEGER REFERENCES public.asignaturas(asignatura_id) ON DELETE SET NULL;
            `);
            const nivelesCat = await obtenerNivelesAcademicos();
            const mapaNivelOrden = new Map(nivelesCat.map(n => [n.valor, Number(n.orden) || 1]));
            const nombresVistos = new Set();

            for (const item of asignaturasIniciales) {
                const nomAsig = String(item?.nombre_asignatura || "").trim();
                if (!nomAsig) continue;
                if (nomAsig.length < 3 || nomAsig.length > 120) {
                    await client.query("ROLLBACK");
                    return res.status(400).json({ error: `La asignatura "${nomAsig}" debe tener entre 3 y 120 caracteres.` });
                }
                const claveNom = nomAsig.toLowerCase();
                if (nombresVistos.has(claveNom)) {
                    await client.query("ROLLBACK");
                    return res.status(400).json({ error: `La asignatura "${nomAsig}" está repetida en el pensum.` });
                }
                nombresVistos.add(claveNom);

                const nivelTexto = item?.nivel || (nivelesCat[0]?.valor || "Iniciación");
                const nivelOrden = Number(item?.nivel_orden) || mapaNivelOrden.get(nivelTexto) || 1;

                const insAsig = await client.query(
                    `INSERT INTO public.asignaturas (nombre_asignatura, titulacion_id, nivel, nivel_orden, es_electiva)
                     VALUES ($1, $2, $3, $4, $5) RETURNING *`,
                    [nomAsig, titulacionCreada.titulacion_id, nivelTexto, nivelOrden, Boolean(item?.es_electiva)]
                );
                asignaturasCreadas.push(insAsig.rows[0]);
            }
        }

        await client.query("COMMIT");
        res.status(201).json({
            message: asignaturasCreadas.length > 0
                ? `Titulación creada junto con ${asignaturasCreadas.length} asignatura(s) en su malla.`
                : "Titulación creada.",
            titulacion: titulacionCreada,
            asignaturas: asignaturasCreadas
        });
    } catch (error) {
        await client.query("ROLLBACK");
        if (error.code === "23505") {
            return res.status(409).json({ error: "Esa titulación o alguna de sus asignaturas ya existe." });
        }
        console.error("🔴 Error al crear titulación:", error);
        res.status(500).json({ error: "Error interno al crear la titulación." });
    } finally {
        client.release();
    }
}

async function actualizarTitulacion(req, res) {
    const { id } = req.params;
    const v = await validarTitulacion(req.body);
    if (v.error) {
        return res.status(400).json({ error: v.error });
    }

    try {
        const dup = await pool.query(
            `SELECT 1 FROM public.titulaciones
             WHERE LOWER(TRIM(nombre_titulacion)) = LOWER($1) AND titulacion_id <> $2`,
            [v.nombre, id]
        );
        if (dup.rows.length > 0) {
            return res.status(409).json({ error: "Ya existe otra titulación con ese nombre." });
        }

        const result = await pool.query(
            `UPDATE public.titulaciones
                SET nombre_titulacion = $1,
                    tipo = $2,
                    duracion_meses = $3
              WHERE titulacion_id = $4 RETURNING *`,
            [v.nombre, v.tipo, v.duracion, id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Titulación no encontrada." });
        }

        res.json({ message: "Titulación actualizada.", titulacion: result.rows[0] });
    } catch (error) {
        console.error("🔴 Error al actualizar titulación:", error);
        res.status(500).json({ error: "Error interno al actualizar la titulación." });
    }
}

async function eliminarTitulacion(req, res) {
    const { id } = req.params;

    try {
        const result = await pool.query(
            `DELETE FROM public.titulaciones WHERE titulacion_id = $1 RETURNING *`,
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Titulación no encontrada." });
        }

        res.json({ message: "Titulación eliminada.", titulacion: result.rows[0] });
    } catch (error) {
        if (error.code === "23503") {
            return res.status(409).json({
                error: "No se puede eliminar: hay asignaturas o estudiantes vinculados a esta titulación."
            });
        }
        console.error("🔴 Error al eliminar titulación:", error);
        res.status(500).json({ error: "Error interno al eliminar la titulación." });
    }
}

module.exports = {
    obtenerTitulaciones,
    crearTitulacion,
    actualizarTitulacion,
    eliminarTitulacion
};
