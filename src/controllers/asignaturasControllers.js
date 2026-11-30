// src/controllers/asignaturasControllers.js
const pool = require("../db");
const { textoEnRango, enteroPositivo } = require("../utils/validaciones");
const { obtenerNivelesAcademicos } = require("../utils/parametrosCore");

let columnasAsignaturasListas = false;
async function asegurarColumnasAsignaturas() {
  if (columnasAsignaturasListas) return;
  try {
    await pool.query(`
      ALTER TABLE public.asignaturas
        ADD COLUMN IF NOT EXISTS nivel_orden INTEGER NOT NULL DEFAULT 1;
      ALTER TABLE public.asignaturas
        ADD COLUMN IF NOT EXISTS prerrequisito_id INTEGER REFERENCES public.asignaturas(asignatura_id) ON DELETE SET NULL;
    `);
    columnasAsignaturasListas = true;
  } catch (_) {
    // Ignorar si ya existen
  }
}

/** Valida el cuerpo de crear/editar asignatura. Devuelve { error } o { nivel_orden, prerrequisito_id }. */
async function validarAsignatura({ nombre_asignatura, titulacion_id, nivel, prerrequisito_id }, excluirId = null) {
  await asegurarColumnasAsignaturas();

  if (!textoEnRango(nombre_asignatura, 3, 100)) {
    return { error: "El nombre de la asignatura debe tener entre 3 y 100 caracteres." };
  }
  if (!titulacion_id) {
    return { error: "Selecciona la titulación a la que pertenece la asignatura." };
  }
  if (!enteroPositivo(titulacion_id)) {
    return { error: "titulacion_id inválido." };
  }
  if (!nivel) {
    return { error: "Selecciona el nivel del pensum." };
  }

  const nivelesCat = await obtenerNivelesAcademicos();
  const nivelEncontrado = nivelesCat.find(n => n.valor === nivel);
  if (!nivelEncontrado) {
    return { error: `El nivel debe ser uno de: ${nivelesCat.map(n => n.valor).join(", ")}.` };
  }
  const nivelOrden = Number(nivelEncontrado.orden) || 1;

  const t = await pool.query(`SELECT 1 FROM public.titulaciones WHERE titulacion_id = $1`, [titulacion_id]);
  if (t.rows.length === 0) {
    return { error: "La titulación seleccionada no existe." };
  }

  let preId = null;
  if (prerrequisito_id !== null && prerrequisito_id !== undefined && prerrequisito_id !== "") {
    if (!enteroPositivo(prerrequisito_id)) {
      return { error: "El prerrequisito seleccionado no es válido." };
    }
    preId = Number(prerrequisito_id);
    if (excluirId && Number(excluirId) === preId) {
      return { error: "Una asignatura no puede ser prerrequisito de sí misma." };
    }
    const preRes = await pool.query(
      `SELECT asignatura_id, nombre_asignatura, titulacion_id, nivel_orden
         FROM public.asignaturas WHERE asignatura_id = $1`,
      [preId]
    );
    if (preRes.rows.length === 0) {
      return { error: "La asignatura prerrequisito seleccionada no existe." };
    }
    const pre = preRes.rows[0];
    if (Number(pre.titulacion_id) !== Number(titulacion_id)) {
      return { error: "La asignatura prerrequisito debe pertenecer a la misma titulación." };
    }
    if (Number(pre.nivel_orden || 1) >= nivelOrden) {
      return { error: `El prerrequisito "${pre.nombre_asignatura}" debe ser de un nivel inferior al de esta asignatura.` };
    }
  }

  return { error: null, nivel_orden: nivelOrden, prerrequisito_id: preId };
}

async function obtenerAsignaturas(req, res) {
  await asegurarColumnasAsignaturas();
  try {
    const result = await pool.query(
      `SELECT a.asignatura_id, a.nombre_asignatura, a.titulacion_id, a.nivel,
              COALESCE(a.nivel_orden,
                CASE a.nivel
                  WHEN 'Iniciación' THEN 1
                  WHEN 'Profesionalización' THEN 2
                  WHEN 'Especialización' THEN 3
                  ELSE 1
                END
              ) AS nivel_orden,
              a.es_electiva,
              a.prerrequisito_id,
              p.nombre_asignatura AS prerrequisito_nombre
       FROM public.asignaturas a
       LEFT JOIN public.asignaturas p ON p.asignatura_id = a.prerrequisito_id
       ORDER BY
         COALESCE(a.nivel_orden,
           CASE a.nivel
             WHEN 'Iniciación' THEN 1
             WHEN 'Profesionalización' THEN 2
             WHEN 'Especialización' THEN 3
             ELSE 4
           END
         ) ASC,
         a.nombre_asignatura ASC`
    );
    res.json(result.rows);
  } catch (error) {
    console.error("[ERROR] Error al obtener asignaturas:", error);
    res.status(500).json({ error: "Error al obtener las asignaturas." });
  }
}

async function crearAsignatura(req, res) {
  const { nombre_asignatura, titulacion_id, nivel, es_electiva, prerrequisito_id } = req.body;

  try {
    const val = await validarAsignatura({ nombre_asignatura, titulacion_id, nivel, prerrequisito_id });
    if (val.error) {
      return res.status(400).json({ error: val.error });
    }

    // Duplicado por nombre dentro de la misma titulación (sin distinguir mayúsculas)
    const dup = await pool.query(
      `SELECT 1 FROM public.asignaturas
       WHERE LOWER(TRIM(nombre_asignatura)) = LOWER(TRIM($1)) AND titulacion_id = $2`,
      [nombre_asignatura, titulacion_id]
    );
    if (dup.rows.length > 0) {
      return res.status(409).json({ error: "Ya existe una asignatura con ese nombre en esa titulación." });
    }

    const result = await pool.query(
      `INSERT INTO public.asignaturas (nombre_asignatura, titulacion_id, nivel, nivel_orden, es_electiva, prerrequisito_id)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [String(nombre_asignatura).trim(), titulacion_id, nivel, val.nivel_orden, !!es_electiva, val.prerrequisito_id]
    );
    res.status(201).json({ message: "Asignatura creada.", asignatura: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ error: "Esa asignatura ya existe." });
    }
    console.error("[ERROR] Error al crear asignatura:", error);
    res.status(500).json({ error: "Error interno al crear la asignatura." });
  }
}

async function actualizarAsignatura(req, res) {
  const { id } = req.params;
  const { nombre_asignatura, titulacion_id, nivel, es_electiva, prerrequisito_id } = req.body;

  try {
    const val = await validarAsignatura({ nombre_asignatura, titulacion_id, nivel, prerrequisito_id }, id);
    if (val.error) {
      return res.status(400).json({ error: val.error });
    }

    // Si cambia de titulación, no debe tener grupos/horarios ya creados (quedarían inconsistentes)
    const previa = await pool.query(
      `SELECT titulacion_id FROM public.asignaturas WHERE asignatura_id = $1`, [id]
    );
    if (previa.rows.length === 0) {
      return res.status(404).json({ error: "Asignatura no encontrada." });
    }
    if (Number(previa.rows[0].titulacion_id) !== Number(titulacion_id)) {
      const h = await pool.query(
        `SELECT COUNT(*)::int AS total FROM public.horarios_clase WHERE asignatura_id = $1`, [id]
      );
      if (h.rows[0].total > 0) {
        return res.status(409).json({
          error: `No se puede cambiar la titulación: la asignatura ya tiene ${h.rows[0].total} grupo(s)/horario(s).`
        });
      }
    }

    const dup = await pool.query(
      `SELECT 1 FROM public.asignaturas
       WHERE LOWER(TRIM(nombre_asignatura)) = LOWER(TRIM($1)) AND titulacion_id = $2 AND asignatura_id <> $3`,
      [nombre_asignatura, titulacion_id, id]
    );
    if (dup.rows.length > 0) {
      return res.status(409).json({ error: "Ya existe otra asignatura con ese nombre en esa titulación." });
    }

    const result = await pool.query(
      `UPDATE public.asignaturas
          SET nombre_asignatura = $1,
              titulacion_id = $2,
              nivel = $3,
              nivel_orden = $4,
              es_electiva = $5,
              prerrequisito_id = $6
        WHERE asignatura_id = $7 RETURNING *`,
      [String(nombre_asignatura).trim(), titulacion_id, nivel, val.nivel_orden, !!es_electiva, val.prerrequisito_id, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: "Asignatura no encontrada." });
    }

    res.json({ message: "Asignatura actualizada.", asignatura: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ error: "Ya existe otra asignatura con ese nombre." });
    }
    console.error("[ERROR] Error al actualizar asignatura:", error);
    res.status(500).json({ error: "Error interno al actualizar la asignatura." });
  }
}

async function eliminarAsignatura(req, res) {
  const { id } = req.params;

  try {
    const result = await pool.query(
      `DELETE FROM public.asignaturas WHERE asignatura_id = $1 RETURNING *`,
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: "Asignatura no encontrada." });
    }

    res.json({ message: "Asignatura eliminada.", asignatura: result.rows[0] });
  } catch (error) {
    if (error.code === "23503") {
      return res.status(409).json({
        error: "No se puede eliminar: hay horarios/grupos o recetas vinculados a esta asignatura."
      });
    }
    console.error("[ERROR] Error al eliminar asignatura:", error);
    res.status(500).json({ error: "Error interno al eliminar la asignatura." });
  }
}

module.exports = {
  obtenerAsignaturas,
  crearAsignatura,
  actualizarAsignatura,
  eliminarAsignatura
};
