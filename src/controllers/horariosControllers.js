// src/controllers/horariosControllers.js
const pool = require("../db");
const { esHoraValida, DIAS_VALIDOS } = require("../utils/validaciones");
const {
    obtenerValoresCategoria,
    obtenerConfigGeneral
} = require("../utils/parametrosCore");

const ESTADOS_ACADEMICOS_VALIDOS = ["CURSANDO", "APROBADO", "REPROBADO"];
const normalizarHora = (h) => (typeof h === "string" && /^\d{2}:\d{2}$/.test(h) ? `${h}:00` : h);

let columnasPeriodoVerificadas = false;
async function asegurarColumnasHorarios() {
    if (columnasPeriodoVerificadas) return;
    try {
        await pool.query(`
            ALTER TABLE public.horarios_clase
              ADD COLUMN IF NOT EXISTS periodo_academico VARCHAR(30) NOT NULL DEFAULT '2026-II';
            ALTER TABLE public.horarios_clase
              ADD COLUMN IF NOT EXISTS vigente BOOLEAN NOT NULL DEFAULT true;
            ALTER TABLE public.horarios_clase
              ADD COLUMN IF NOT EXISTS grupo_codigo VARCHAR(60);

            UPDATE public.horarios_clase
               SET grupo_codigo = 'GRP-' || asignatura_id || '-' || COALESCE(docente_id::text, '0') || '-' ||
                                  COALESCE(periodo_academico, '2026-II') || '-' ||
                                  REPLACE(hora_inicio::text, ':', '') || '-' || REPLACE(hora_fin::text, ':', '')
             WHERE grupo_codigo IS NULL;

            ALTER TABLE public.matriculas_horario
              ADD COLUMN IF NOT EXISTS estado_academico VARCHAR(20) NOT NULL DEFAULT 'CURSANDO';
            ALTER TABLE public.matriculas_horario
              ADD COLUMN IF NOT EXISTS nota_final NUMERIC(5,2);

            ALTER TABLE public.asignaturas
              ADD COLUMN IF NOT EXISTS nivel_orden INTEGER NOT NULL DEFAULT 1;
            ALTER TABLE public.asignaturas
              ADD COLUMN IF NOT EXISTS prerrequisito_id INTEGER REFERENCES public.asignaturas(asignatura_id) ON DELETE SET NULL;

            -- Sincronizar matrículas existentes entre bloques hermanos del mismo grupo_codigo
            INSERT INTO public.matriculas_horario (horario_id, estudiante_id, estado_academico, nota_final)
            SELECT h2.horario_id, m.estudiante_id, COALESCE(m.estado_academico, 'CURSANDO'), m.nota_final
              FROM public.matriculas_horario m
              JOIN public.horarios_clase h1 ON h1.horario_id = m.horario_id
              JOIN public.horarios_clase h2 ON h2.grupo_codigo = h1.grupo_codigo AND h2.horario_id <> h1.horario_id
              WHERE h1.grupo_codigo IS NOT NULL
            ON CONFLICT (horario_id, estudiante_id) DO NOTHING;
        `);
        columnasPeriodoVerificadas = true;
    } catch (e) {
        console.warn("[WARN] asegurarColumnasHorarios:", e.message);
    }
}

/**
 * Devuelve todos los bloques de horario (días hermanos) que pertenecen al mismo grupo de clase.
 */
async function obtenerHorariosDelMismoGrupo(client, horarioBase) {
    if (horarioBase.grupo_codigo) {
        const res = await client.query(
            `SELECT horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, grupo_codigo
               FROM public.horarios_clase
              WHERE grupo_codigo = $1
              ORDER BY horario_id ASC`,
            [horarioBase.grupo_codigo]
        );
        if (res.rows.length > 0) return res.rows;
    }
    const res = await client.query(
        `SELECT horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, grupo_codigo
           FROM public.horarios_clase
          WHERE asignatura_id = $1
            AND COALESCE(docente_id::text, '') = COALESCE($2::text, '')
            AND COALESCE(periodo_academico, '2026-II') = COALESCE($3, '2026-II')
            AND hora_inicio = $4
            AND hora_fin = $5
          ORDER BY horario_id ASC`,
        [
            horarioBase.asignatura_id,
            horarioBase.docente_id || null,
            horarioBase.periodo_academico || "2026-II",
            horarioBase.hora_inicio,
            horarioBase.hora_fin
        ]
    );
    return res.rows.length > 0 ? res.rows : [horarioBase];
}

async function validarDatosHorario({ asignatura_id, dia_semana, hora_inicio, hora_fin, docente_id }) {
    if (!DIAS_VALIDOS.includes(dia_semana)) {
        return `dia_semana debe ser uno de: ${DIAS_VALIDOS.join(", ")}.`;
    }
    if (!esHoraValida(hora_inicio) || !esHoraValida(hora_fin)) {
        return "hora_inicio y hora_fin deben tener formato HH:MM (24 h).";
    }
    const asig = await pool.query(`SELECT 1 FROM public.asignaturas WHERE asignatura_id = $1`, [asignatura_id]);
    if (asig.rows.length === 0) {
        return "La asignatura seleccionada no existe.";
    }
    if (docente_id) {
        const doc = await pool.query(
            `SELECT rol_id, activo FROM public.usuarios WHERE usuario_id = $1`,
            [docente_id]
        );
        if (doc.rows.length === 0) return "El docente seleccionado no existe.";
        if (Number(doc.rows[0].rol_id) !== 2) return "El usuario seleccionado no tiene rol de Docente.";
        if (doc.rows[0].activo === false) return "El docente seleccionado está desactivado.";
    }
    return null;
}

    async function validarHorarioSinConflicto({ dia_semana, hora_inicio, hora_fin, docente_id, aula, periodo_academico, excluirHorarioId, excluirHorarioIds }) {
        if (hora_fin <= hora_inicio) {
            return "La hora de fin debe ser posterior a la hora de inicio.";
        }

        const condiciones = [`dia_semana = $1`, `hora_inicio < $2`, `hora_fin > $3`, `vigente = true`];
        const params = [dia_semana, hora_fin, hora_inicio];

        if (periodo_academico) {
            params.push(String(periodo_academico).trim());
            condiciones.push(`periodo_academico = $${params.length}`);
        }

        const condicionesChoque = [];
        if (docente_id) {
            params.push(docente_id);
            condicionesChoque.push(`docente_id = $${params.length}`);
        }
        if (aula) {
            params.push(String(aula).trim().toLowerCase());
            condicionesChoque.push(`LOWER(TRIM(aula)) = $${params.length}`);
        }
        if (condicionesChoque.length === 0) {
            return null;
        }
        condiciones.push(`(${condicionesChoque.join(" OR ")})`);

        let query = `SELECT horario_id FROM public.horarios_clase WHERE ${condiciones.join(" AND ")}`;
            if (Array.isArray(excluirHorarioIds) && excluirHorarioIds.length > 0) {
                params.push(excluirHorarioIds.map(Number));
                query += ` AND NOT (horario_id = ANY($${params.length}::int[]))`;
            } else if (excluirHorarioId) {
                params.push(excluirHorarioId);
                query += ` AND horario_id <> $${params.length}`;
            }

            const choque = await pool.query(query, params);
            if (choque.rows.length > 0) {
                return "Ya existe otro bloque de horario en ese día/hora para el mismo docente o la misma aula.";
            }
            return null;
        }

        /* ============================================================
           1. POST /api/horarios  (Admin/Docente)
           Crea uno o varios bloques de horario para una asignatura y los
           vincula bajo el mismo `grupo_codigo` para que la matrícula de
           estudiantes sea compartida automáticamente en todos sus días.
           ============================================================ */
        async function crearHorario(req, res) {
            await asegurarColumnasHorarios();
            const { asignatura_id, dia_semana, dias_semana, aula } = req.body;
            let { docente_id, modalidad, periodo_academico, vigente } = req.body;
            const hora_inicio = normalizarHora(req.body.hora_inicio);
            const hora_fin = normalizarHora(req.body.hora_fin);

            const listaDias = Array.isArray(dias_semana) && dias_semana.length > 0
                ? [...new Set(dias_semana.map((d) => String(d).trim()).filter(Boolean))]
                : (dia_semana ? [String(dia_semana).trim()] : []);

            if (!asignatura_id || listaDias.length === 0 || !hora_inicio || !hora_fin) {
                return res.status(400).json({
                    error: "asignatura_id, al menos un día de la semana, hora_inicio y hora_fin son obligatorios."
                });
            }

            const modalidadesPermitidas = await obtenerValoresCategoria("MODALIDAD", ["Presencial", "Intensivo", "Virtual"]);
            modalidad = modalidad ? String(modalidad).trim() : (modalidadesPermitidas[0] || "Presencial");
            if (!modalidadesPermitidas.includes(modalidad)) {
                return res.status(400).json({
                    error: `La modalidad debe ser una de: ${modalidadesPermitidas.join(", ")}.`
                });
            }

            const periodoDefecto = await obtenerConfigGeneral("PERIODO_ACTIVO", "2026-II");
            const periodoFinal = (periodo_academico && String(periodo_academico).trim())
                ? String(periodo_academico).trim().slice(0, 30)
                : periodoDefecto;
            const vigenteFinal = vigente === undefined ? true : Boolean(vigente);

            if (req.user.rol === 2) {
                if (docente_id && String(docente_id) !== String(req.user.id)) {
                    return res.status(403).json({ error: "Un docente solo puede crear horarios asignados a sí mismo." });
                }
                docente_id = req.user.id;
            }

            const grupoCodigo = `GRP-${asignatura_id}-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 90 + 10)}`;

            const client = await pool.connect();
            try {
                for (const d of listaDias) {
                    const errorDatos = await validarDatosHorario({ asignatura_id, dia_semana: d, hora_inicio, hora_fin, docente_id });
                    if (errorDatos) {
                        return res.status(400).json({ error: errorDatos });
                    }
                    const errorConflicto = await validarHorarioSinConflicto({
                        dia_semana: d, hora_inicio, hora_fin, docente_id, aula, periodo_academico: periodoFinal
                    });
                    if (errorConflicto) {
                        return res.status(409).json({ error: `${d}: ${errorConflicto}` });
                    }
                }

                await client.query("BEGIN");
                const creados = [];
                for (const d of listaDias) {
                    const result = await client.query(
                        `INSERT INTO public.horarios_clase
                    (asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 RETURNING *`,
                        [asignatura_id, docente_id || null, d, hora_inicio, hora_fin, aula ? String(aula).trim() : null, modalidad, periodoFinal, vigenteFinal, grupoCodigo]
                    );
                    creados.push(result.rows[0]);
                }
                await client.query("COMMIT");

                res.status(201).json({
                    message: creados.length > 1
                        ? `Grupo creado en ${creados.length} días (${listaDias.join(", ")}) bajo la misma matrícula compartida.`
                        : "Horario creado correctamente.",
                    horario: creados[0],
                    horarios: creados
                });
            } catch (error) {
                await client.query("ROLLBACK");
                console.error("[ERROR] Error al crear horario:", error);
                res.status(500).json({ error: "Error interno al crear el horario." });
            } finally {
                client.release();
            }
        }

        /* ============================================================
           2. GET /api/horarios  (Admin ve todos, Docente solo los suyos)
           ============================================================ */
        async function obtenerHorarios(req, res) {
            await asegurarColumnasHorarios();
            try {
                const filtroDocente = req.user.rol === 2;
                const cupoMaxParam = Number(await obtenerConfigGeneral("CUPO_MAXIMO_HORARIO", "6")) || 6;

                const result = await pool.query(
                    `SELECT h.horario_id, h.dia_semana, h.hora_inicio, h.hora_fin, h.aula, h.modalidad,
                    h.periodo_academico, h.vigente, h.grupo_codigo,
                    a.asignatura_id, a.nombre_asignatura, a.titulacion_id, a.nivel,
                    COALESCE(a.nivel_orden, 1) AS nivel_orden,
                    u.usuario_id AS docente_id, u.nombre_completo AS docente_nombre,
                    (
                      SELECT COUNT(DISTINCT m.estudiante_id)::int
                        FROM public.matriculas_horario m
                        JOIN public.horarios_clase hx ON hx.horario_id = m.horario_id
                       WHERE (h.grupo_codigo IS NOT NULL AND hx.grupo_codigo = h.grupo_codigo)
                          OR hx.horario_id = h.horario_id
                    ) AS alumnos_matriculados,
                    (
                      SELECT string_agg(hx.dia_semana, ', ' ORDER BY hx.horario_id)
                        FROM public.horarios_clase hx
                       WHERE h.grupo_codigo IS NOT NULL AND hx.grupo_codigo = h.grupo_codigo
                    ) AS dias_grupo,
                    $1::int AS cupo_maximo
             FROM public.horarios_clase h
             JOIN public.asignaturas a ON h.asignatura_id = a.asignatura_id
             LEFT JOIN public.usuarios u ON h.docente_id = u.usuario_id
             ${filtroDocente ? "WHERE h.docente_id = $2" : ""}
             ORDER BY h.vigente DESC, h.periodo_academico DESC, a.nombre_asignatura ASC, h.horario_id ASC`,
                    filtroDocente ? [cupoMaxParam, req.user.id] : [cupoMaxParam]
                );

                res.json(result.rows);
            } catch (error) {
                console.error("[ERROR] Error al obtener horarios:", error);
                res.status(500).json({ error: "Error al obtener los horarios." });
            }
        }

        /* ============================================================
           3. DELETE /api/horarios/:id  (Admin/Docente)
           Elimina el grupo completo (todos los días sincronizados bajo el
           mismo grupo_codigo) si no tiene estudiantes matriculados.
           ============================================================ */
        async function eliminarHorario(req, res) {
            await asegurarColumnasHorarios();
            const { id } = req.params;

            try {
                const existente = await pool.query(
                    `SELECT horario_id, asignatura_id, docente_id, periodo_academico, hora_inicio, hora_fin, grupo_codigo
               FROM public.horarios_clase WHERE horario_id = $1`,
                    [id]
                );

                if (existente.rows.length === 0) {
                    return res.status(404).json({ error: "Horario no encontrado." });
                }

                if (req.user.rol === 2 && String(existente.rows[0].docente_id) !== String(req.user.id)) {
                    return res.status(403).json({ error: "No puedes eliminar un grupo/horario que no te pertenece." });
                }

                const hermanos = await obtenerHorariosDelMismoGrupo(pool, existente.rows[0]);
                const idsGrupo = hermanos.map(h => h.horario_id);

                const matriculas = await pool.query(
                        `SELECT COUNT(DISTINCT estudiante_id)::int AS total
               FROM public.matriculas_horario
              WHERE horario_id = ANY($1::int[])`,
                    [idsGrupo]
                );
                if (matriculas.rows[0].total > 0) {
                    return res.status(409).json({
                        error: `No se puede eliminar: el grupo tiene ${matriculas.rows[0].total} estudiante(s) matriculado(s). Retíralos primero.`
                    });
                }

                const result = await pool.query(
                        `DELETE FROM public.horarios_clase WHERE horario_id = ANY($1::int[]) RETURNING *`,
                    [idsGrupo]
                );

                res.json({ message: "Grupo eliminado correctamente.", horario: result.rows[0], eliminados: result.rows.length });
            } catch (error) {
                if (error.code === "23503") {
                    return res.status(409).json({ error: "No se puede eliminar: el grupo tiene registros vinculados." });
                }
                console.error("[ERROR] Error al eliminar horario:", error);
                res.status(500).json({ error: "Error interno al eliminar el horario." });
            }
        }

        /* ============================================================
           3b. PUT /api/horarios/:id  (Admin/Docente)
           Actualiza el grupo completo (incluyendo sincronización de días
           si se envía `dias_semana`).
           ============================================================ */
        async function actualizarHorario(req, res) {
            await asegurarColumnasHorarios();
            const { id } = req.params;
            const { asignatura_id, dia_semana, dias_semana, aula } = req.body;
            let { docente_id, modalidad, periodo_academico, vigente } = req.body;
            const hora_inicio = normalizarHora(req.body.hora_inicio);
            const hora_fin = normalizarHora(req.body.hora_fin);

                const listaDias = Array.isArray(dias_semana) && dias_semana.length > 0
                    ? [...new Set(dias_semana.map((d) => String(d).trim()).filter(Boolean))]
                    : (dia_semana ? [String(dia_semana).trim()] : []);

                if (!asignatura_id || listaDias.length === 0 || !hora_inicio || !hora_fin) {
                    return res.status(400).json({
            error: "asignatura_id, al menos un día de la semana, hora_inicio y hora_fin son obligatorios."
                    });
                }

                const modalidadesPermitidas = await obtenerValoresCategoria("MODALIDAD", ["Presencial", "Intensivo", "Virtual"]);
                if (modalidad && !modalidadesPermitidas.includes(String(modalidad).trim())) {
                    return res.status(400).json({
                        error: `La modalidad debe ser una de: ${modalidadesPermitidas.join(", ")}.`
                    });
                }

                const client = await pool.connect();
                try {
        const existente = await client.query(
            `SELECT horario_id, asignatura_id, docente_id, modalidad, periodo_academico, vigente, hora_inicio, hora_fin, grupo_codigo
               FROM public.horarios_clase WHERE horario_id = $1`,
            [id]
        );

        if (existente.rows.length === 0) {
            return res.status(404).json({ error: "Horario no encontrado." });
        }

        if (req.user.rol === 2) {
            if (String(existente.rows[0].docente_id) !== String(req.user.id)) {
                return res.status(403).json({ error: "No puedes editar un grupo/horario que no te pertenece." });
            }
            docente_id = existente.rows[0].docente_id;
        }

        const hermanos = await obtenerHorariosDelMismoGrupo(client, existente.rows[0]);
        const idsGrupo = hermanos.map(h => h.horario_id);
        const grupoCodigo = existente.rows[0].grupo_codigo
            || `GRP-${asignatura_id}-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 90 + 10)}`;

        modalidad = modalidad ? String(modalidad).trim() : (existente.rows[0].modalidad || "Presencial");
        const periodoFinal = (periodo_academico && String(periodo_academico).trim())
            ? String(periodo_academico).trim().slice(0, 30)
            : (existente.rows[0].periodo_academico || "2026-II");
        const vigenteFinal = vigente === undefined
            ? (existente.rows[0].vigente !== false)
            : Boolean(vigente);

        const docenteFinal = docente_id || existente.rows[0].docente_id;

        for (const d of listaDias) {
            const errorDatos = await validarDatosHorario({
                asignatura_id, dia_semana: d, hora_inicio, hora_fin, docente_id: docenteFinal
            });
            if (errorDatos) {
                return res.status(400).json({ error: errorDatos });
            }

            const errorConflicto = await validarHorarioSinConflicto({
                dia_semana: d, hora_inicio, hora_fin,
                docente_id: docenteFinal,
                aula,
                periodo_academico: periodoFinal,
                excluirHorarioIds: idsGrupo
            });
            if (errorConflicto) {
                return res.status(409).json({ error: `${ d }: ${ errorConflicto }` });
            }
        }

        const matriculados = await client.query(
            `SELECT DISTINCT ON(m.estudiante_id)
                    m.estudiante_id, COALESCE(m.estado_academico, 'CURSANDO') AS estado_academico, m.nota_final,
                        e.nombre, e.apellido
               FROM public.matriculas_horario m
               JOIN public.estudiantes e ON e.estudiante_id = m.estudiante_id
              WHERE m.horario_id = ANY($1:: int[])`,
            [idsGrupo]
        );

        if (!req.body.forzar && matriculados.rows.length > 0) {
            const afectadosSet = new Set();
            for (const est of matriculados.rows) {
                for (const d of listaDias) {
                    const cruces = await buscarConflictoHorarioEstudiante(
                        client,
                        est.estudiante_id,
                        { horario_id: Number(id), dia_semana: d, hora_inicio, hora_fin },
                        idsGrupo
                    );
                    if (cruces.length > 0) afectadosSet.add(`${ est.nombre } ${ est.apellido }`);
                }
            }
            if (afectadosSet.size > 0) {
                const afectados = [...afectadosSet];
                return res.status(409).json({
                    error: `Con este cambio ${ afectados.length } estudiante(s) matriculado(s) tendrían cruce de horario: ${ afectados.slice(0, 5).join(", ") }${ afectados.length > 5 ? "…" : "" }.`,
                    tipo: "CRUCE_HORARIO_MATRICULADOS",
                    afectados
                });
            }
        }

        await client.query("BEGIN");

        const aulaFinal = aula ? String(aula).trim() : null;
        const actualizados = [];

        // 1. Actualizar o insertar cada día seleccionado
        for (const d of listaDias) {
            const existenteDia = hermanos.find(h => h.dia_semana === d);
            if (existenteDia) {
                const up = await client.query(
                    `UPDATE public.horarios_clase
                        SET asignatura_id = $1,
                        docente_id = $2,
                        dia_semana = $3,
                        hora_inicio = $4,
                        hora_fin = $5,
                        aula = $6,
                        modalidad = $7,
                        periodo_academico = $8,
                        vigente = $9,
                        grupo_codigo = $10
                      WHERE horario_id = $11
                      RETURNING * `,
                    [asignatura_id, docenteFinal, d, hora_inicio, hora_fin, aulaFinal, modalidad, periodoFinal, vigenteFinal, grupoCodigo, existenteDia.horario_id]
                );
                actualizados.push(up.rows[0]);
            } else {
                const ins = await client.query(
                    `INSERT INTO public.horarios_clase
                        (asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo)
                     VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                     RETURNING * `,
                    [asignatura_id, docenteFinal, d, hora_inicio, hora_fin, aulaFinal, modalidad, periodoFinal, vigenteFinal, grupoCodigo]
                );
                const nuevoBloque = ins.rows[0];
                actualizados.push(nuevoBloque);

                // Sincronizar alumnos ya matriculados en el grupo hacia el nuevo día
                for (const est of matriculados.rows) {
                    await client.query(
                        `INSERT INTO public.matriculas_horario(horario_id, estudiante_id, estado_academico, nota_final)
                         VALUES($1, $2, $3, $4)
                         ON CONFLICT(horario_id, estudiante_id) DO NOTHING`,
                        [nuevoBloque.horario_id, est.estudiante_id, est.estado_academico, est.nota_final]
                    );
                }
            }
        }

        // 2. Eliminar los días que fueron desmarcados del grupo
        const diasQuitados = hermanos.filter(h => !listaDias.includes(h.dia_semana));
        if (diasQuitados.length > 0) {
            const idsQuitados = diasQuitados.map(h => h.horario_id);
            await client.query(`DELETE FROM public.matriculas_horario WHERE horario_id = ANY($1:: int[])`, [idsQuitados]);
            await client.query(`DELETE FROM public.horarios_clase WHERE horario_id = ANY($1:: int[])`, [idsQuitados]);
        }

        await client.query("COMMIT");

        res.json({
            message: "Grupo y horario actualizados correctamente.",
            horario: actualizados[0],
            horarios: actualizados
        });
    } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        console.error("[ERROR] Error al actualizar horario:", error);
        res.status(500).json({ error: "Error interno al actualizar el horario." });
    } finally {
        client.release();
    }
}

/* ============================================================
   4. GET /api/horarios/mi-horario  (Estudiante)
   ============================================================ */
async function obtenerMiHorario(req, res) {
    await asegurarColumnasHorarios();
    try {
        const estudiante_id = req.user.id;

        const result = await pool.query(
            `SELECT h.horario_id, h.dia_semana, h.hora_inicio, h.hora_fin, h.aula,
                        h.modalidad, h.periodo_academico, h.vigente, h.grupo_codigo,
                        a.nombre_asignatura, a.nivel,
                        COALESCE(m.estado_academico, 'CURSANDO') AS estado_academico,
                        m.nota_final,
                        u.nombre_completo AS docente_nombre
             FROM public.matriculas_horario m
             JOIN public.horarios_clase h ON m.horario_id = h.horario_id
             JOIN public.asignaturas a ON h.asignatura_id = a.asignatura_id
             LEFT JOIN public.usuarios u ON h.docente_id = u.usuario_id
             WHERE m.estudiante_id = $1
               AND COALESCE(h.vigente, true) = true
             ORDER BY h.hora_inicio, h.dia_semana`,
            [estudiante_id]
        );

        res.json(result.rows);
    } catch (error) {
        console.error("[ERROR] Error al obtener mi horario:", error);
        res.status(500).json({ error: "Error al obtener tu horario." });
    }
}

/* ============================================================
   5. GET /api/horarios/:id/estudiantes  (Admin/Docente)
   Lista los estudiantes matriculados en el grupo (unificados entre
   todos los días que comparten `grupo_codigo`).
   ============================================================ */
async function obtenerEstudiantesDeHorario(req, res) {
    await asegurarColumnasHorarios();
    const { id } = req.params;

    try {
        const horario = await pool.query(
            `SELECT horario_id, asignatura_id, docente_id, periodo_academico, hora_inicio, hora_fin, grupo_codigo
               FROM public.horarios_clase WHERE horario_id = $1`,
            [id]
        );
        if (horario.rows.length === 0) {
            return res.status(404).json({ error: "Horario no encontrado." });
        }
        if (req.user.rol === 2 && String(horario.rows[0].docente_id) !== String(req.user.id)) {
            return res.status(403).json({ error: "No puedes ver la matrícula de un grupo que no te pertenece." });
        }

        const hermanos = await obtenerHorariosDelMismoGrupo(pool, horario.rows[0]);
        const idsGrupo = hermanos.map(h => h.horario_id);

        const result = await pool.query(
            `SELECT DISTINCT ON(e.estudiante_id)
                    m.matricula_id,
                        e.estudiante_id,
                        e.codigo_estudiante,
                        e.nombre,
                        e.apellido,
                        m.fecha_matricula,
                        COALESCE(m.estado_academico, 'CURSANDO') AS estado_academico,
                        m.nota_final
             FROM public.matriculas_horario m
             JOIN public.estudiantes e ON m.estudiante_id = e.estudiante_id
             WHERE m.horario_id = ANY($1:: int[])
             ORDER BY e.estudiante_id, m.horario_id ASC`,
            [idsGrupo]
        );

        const ordenados = result.rows.sort((a, b) =>
            `${ a.apellido } ${ a.nombre }`.localeCompare(`${ b.apellido } ${ b.nombre }`)
        );

        res.json(ordenados);
    } catch (error) {
        console.error("[ERROR] Error al obtener estudiantes del horario:", error);
        res.status(500).json({ error: "Error al obtener los estudiantes matriculados." });
    }
}

async function buscarConflictoHorarioEstudiante(client, estudianteId, horarioDestino, excluirIds = []) {
    const idsExcluidos = excluirIds.length > 0 ? excluirIds : [horarioDestino.horario_id];
    const result = await client.query(
        `SELECT h.horario_id, h.dia_semana, h.hora_inicio, h.hora_fin, a.nombre_asignatura
         FROM public.matriculas_horario m
         JOIN public.horarios_clase h ON h.horario_id = m.horario_id
         LEFT JOIN public.asignaturas a ON a.asignatura_id = h.asignatura_id
         WHERE m.estudiante_id = $1
           AND NOT(h.horario_id = ANY($2:: int[]))
           AND COALESCE(h.vigente, true) = true
           AND h.dia_semana = $3
           AND h.hora_inicio < $4
           AND h.hora_fin > $5`,
        [
            estudianteId,
            idsExcluidos,
            horarioDestino.dia_semana,
            horarioDestino.hora_fin,
            horarioDestino.hora_inicio
        ]
    );
    return result.rows;
}

/**
 * Verifica que el estudiante cumpla la prelación por niveles:
 * 1) Si la asignatura tiene `prerrequisito_id`, debe tener esa asignatura en estado 'APROBADO'.
 * 2) Si la asignatura pertenece a un nivel > 1 (`nivel_orden > 1`), debe haber aprobado
 *    las asignaturas obligatorias del nivel inmediato anterior (`nivel_orden - 1`) de esa titulación.
 */
async function verificarPrelacionNivelEstudiante(client, estudianteId, asignaturaId) {
    const asigRes = await client.query(
        `SELECT a.asignatura_id, a.nombre_asignatura, a.titulacion_id, a.nivel,
                        COALESCE(a.nivel_orden,
                            CASE a.nivel
                    WHEN 'Iniciación' THEN 1
                    WHEN 'Profesionalización' THEN 2
                    WHEN 'Especialización' THEN 3
                    ELSE 1
                  END
                        ) AS nivel_orden,
                        a.prerrequisito_id,
                        p.nombre_asignatura AS prerrequisito_nombre
           FROM public.asignaturas a
           LEFT JOIN public.asignaturas p ON p.asignatura_id = a.prerrequisito_id
          WHERE a.asignatura_id = $1`,
        [asignaturaId]
    );
    if (asigRes.rows.length === 0) return null;

    const asig = asigRes.rows[0];
    const nivelOrden = Number(asig.nivel_orden) || 1;

    // 1. Verificar prerrequisito directo si existe
    if (asig.prerrequisito_id) {
        const aprPre = await client.query(
            `SELECT 1
               FROM public.matriculas_horario m
               JOIN public.horarios_clase h ON h.horario_id = m.horario_id
              WHERE m.estudiante_id = $1
                AND h.asignatura_id = $2
                AND m.estado_academico = 'APROBADO'
              LIMIT 1`,
            [estudianteId, asig.prerrequisito_id]
        );
        if (aprPre.rows.length === 0) {
            return {
                error: `No se puede matricular en "${asig.nombre_asignatura}"(${ asig.nivel }): el estudiante aún no ha aprobado la asignatura prerrequisito "${asig.prerrequisito_nombre}".`,
                pendientes: [asig.prerrequisito_nombre]
            };
        }
    }

    // 2. Si es de nivel > 1, verificar que haya aprobado las materias obligatorias del nivel anterior
    if (nivelOrden > 1 && asig.titulacion_id) {
        const previasRes = await client.query(
            `SELECT a.asignatura_id, a.nombre_asignatura, a.nivel
               FROM public.asignaturas a
              WHERE a.titulacion_id = $1
                AND COALESCE(a.es_electiva, false) = false
                AND COALESCE(a.nivel_orden,
                            CASE a.nivel
                    WHEN 'Iniciación' THEN 1
                    WHEN 'Profesionalización' THEN 2
                    WHEN 'Especialización' THEN 3
                    ELSE 1
                  END
                        ) = $2`,
            [asig.titulacion_id, nivelOrden - 1]
        );

        if (previasRes.rows.length > 0) {
            const aprobadasRes = await client.query(
                `SELECT DISTINCT h.asignatura_id
                   FROM public.matriculas_horario m
                   JOIN public.horarios_clase h ON h.horario_id = m.horario_id
                  WHERE m.estudiante_id = $1
                    AND m.estado_academico = 'APROBADO'
                    AND h.asignatura_id = ANY($2:: int[])`,
                [estudianteId, previasRes.rows.map(r => r.asignatura_id)]
            );
            const idsAprobadas = new Set(aprobadasRes.rows.map(r => Number(r.asignatura_id)));
            const faltantes = previasRes.rows.filter(r => !idsAprobadas.has(Number(r.asignatura_id)));

            if (faltantes.length > 0) {
                const nombresFaltantes = faltantes.map(f => f.nombre_asignatura);
                const nombreNivelPrevio = faltantes[0].nivel || `Nivel ${ nivelOrden - 1}`;
                return {
                    error: `No se puede matricular en "${asig.nombre_asignatura}"(${ asig.nivel }): el estudiante aún no ha aprobado el nivel anterior(${ nombreNivelPrevio }).Asignatura(s) pendiente(s) de aprobar: ${ nombresFaltantes.join(", ") }.`,
                    pendientes: nombresFaltantes
                };
            }
        }
    }

    return null;
}

/* ============================================================
   6. POST /api/horarios/:id/estudiantes  (Admin/Docente)
   Matricula al estudiante en TODOS los bloques hermanos del mismo
   grupo (ej. Lunes y Miércoles) y valida prelación de niveles.
   ============================================================ */
async function matricularEstudiante(req, res) {
    await asegurarColumnasHorarios();
    const { id } = req.params;
    const { estudiante_id, forzar } = req.body;

    if (!estudiante_id) {
        return res.status(400).json({ error: "estudiante_id es obligatorio." });
    }

    const cupoMaximo = Number(await obtenerConfigGeneral("CUPO_MAXIMO_HORARIO", "6")) || 6;

    const client = await pool.connect();
    try {
        await client.query("BEGIN");

        const horario = await client.query(
            `SELECT horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, periodo_academico, grupo_codigo
               FROM public.horarios_clase WHERE horario_id = $1 FOR UPDATE`,
            [id]
        );
        if (horario.rows.length === 0) {
            await client.query("ROLLBACK");
            return res.status(404).json({ error: "Horario no encontrado." });
        }
        if (req.user.rol === 2 && String(horario.rows[0].docente_id) !== String(req.user.id)) {
            await client.query("ROLLBACK");
            return res.status(403).json({ error: "No puedes matricular estudiantes en un grupo que no te pertenece." });
        }

        const hermanos = await obtenerHorariosDelMismoGrupo(client, horario.rows[0]);
        const idsGrupo = hermanos.map(h => h.horario_id);

        // El estudiante debe existir y tener la cuenta activa
        const est = await client.query(
            `SELECT e.titulacion_id, COALESCE(u.activo, true) AS activo
               FROM public.estudiantes e
               LEFT JOIN public.usuarios u ON u.usuario_id = e.estudiante_id
              WHERE e.estudiante_id = $1`,
            [estudiante_id]
        );
        if (est.rows.length === 0) {
            await client.query("ROLLBACK");
            return res.status(404).json({ error: "El estudiante no existe." });
        }
        if (est.rows[0].activo === false) {
            await client.query("ROLLBACK");
            return res.status(400).json({ error: "El estudiante tiene la cuenta desactivada." });
        }

        // Control de prelación por niveles: no puede matricularse en Nivel 2/3 si no aprobó el nivel anterior
        const errorPrelacion = await verificarPrelacionNivelEstudiante(
            client,
            estudiante_id,
            horario.rows[0].asignatura_id
        );
        if (errorPrelacion) {
            await client.query("ROLLBACK");
            return res.status(409).json({
                error: errorPrelacion.error,
                tipo: "NIVEL_NO_APROBADO",
                pendientes: errorPrelacion.pendientes
            });
        }

        // No puede estar cursando o haber aprobado ya en OTRO grupo distinto de la misma asignatura
        const mismaAsig = await client.query(
            `SELECT h2.horario_id, COALESCE(m.estado_academico, 'CURSANDO') AS estado_academico
               FROM public.horarios_clase h2
               JOIN public.matriculas_horario m ON m.horario_id = h2.horario_id AND m.estudiante_id = $2
              WHERE h2.asignatura_id = $1
                AND NOT(h2.horario_id = ANY($3:: int[]))
                AND COALESCE(m.estado_academico, 'CURSANDO') <> 'REPROBADO'`,
            [horario.rows[0].asignatura_id, estudiante_id, idsGrupo]
        );
        if (mismaAsig.rows.length > 0) {
            await client.query("ROLLBACK");
            const yaAprobada = mismaAsig.rows.some(r => r.estado_academico === "APROBADO");
            return res.status(409).json({
                error: yaAprobada
                    ? "El estudiante ya aprobó esta asignatura anteriormente."
                    : "El estudiante ya está matriculado en otro grupo de esta misma asignatura.",
                tipo: "MISMA_ASIGNATURA"
            });
        }

        // Cruce de horario a nivel de estudiante en cualquiera de los días del grupo
        if (!forzar) {
            const todosCruces = [];
            for (const hDia of hermanos) {
                const crucesDia = await buscarConflictoHorarioEstudiante(client, estudiante_id, hDia, idsGrupo);
                todosCruces.push(...crucesDia);
            }
            if (todosCruces.length > 0) {
                await client.query("ROLLBACK");
                return res.status(409).json({
                    error: "El estudiante ya tiene otro grupo matriculado que se cruza en día y hora con este horario.",
                    tipo: "CRUCE_HORARIO_ESTUDIANTE",
                    cruces: todosCruces
                });
            }
        }

        const conteo = await client.query(
            `SELECT COUNT(DISTINCT estudiante_id)::int AS total
               FROM public.matriculas_horario
              WHERE horario_id = ANY($1:: int[])
                AND estudiante_id <> $2`,
            [idsGrupo, estudiante_id]
        );
        if (conteo.rows[0].total >= cupoMaximo) {
            await client.query("ROLLBACK");
            return res.status(409).json({
                error: `Cupo máximo alcanzado(${ cupoMaximo } estudiantes) para este grupo.`
            });
        }

        let primeraMatricula = null;
        for (const hDia of hermanos) {
            const ins = await client.query(
                `INSERT INTO public.matriculas_horario(horario_id, estudiante_id, estado_academico)
                VALUES($1, $2, 'CURSANDO')
                 ON CONFLICT(horario_id, estudiante_id) DO NOTHING
                RETURNING * `,
                [hDia.horario_id, estudiante_id]
            );
            if (!primeraMatricula && ins.rows.length > 0) {
                primeraMatricula = ins.rows[0];
            }
        }

        await client.query("COMMIT");

        const diasTexto = hermanos.map(h => h.dia_semana).join(", ");
        res.status(201).json({
            message: hermanos.length > 1
                ? `Estudiante matriculado en todos los días del grupo(${ diasTexto }).`
                : "Estudiante matriculado correctamente.",
            matricula: primeraMatricula,
            dias_sincronizados: hermanos.length
        });
    } catch (error) {
        await client.query("ROLLBACK");
        if (error.code === "23503") {
            return res.status(400).json({ error: "El horario o el estudiante no existen." });
        }
        console.error("[ERROR] Error al matricular estudiante:", error);
        res.status(500).json({ error: "Error interno al matricular al estudiante." });
    } finally {
        client.release();
    }
}

/* ============================================================
   7. DELETE /api/horarios/:id/estudiantes/:estudiante_id  (Admin/Docente)
   Retira al estudiante de TODOS los bloques hermanos del grupo.
   ============================================================ */
async function retirarEstudiante(req, res) {
    await asegurarColumnasHorarios();
    const { id, estudiante_id } = req.params;

    try {
        const horario = await pool.query(
            `SELECT horario_id, asignatura_id, docente_id, periodo_academico, hora_inicio, hora_fin, grupo_codigo
               FROM public.horarios_clase WHERE horario_id = $1`,
            [id]
        );
        if (horario.rows.length === 0) {
            return res.status(404).json({ error: "Horario no encontrado." });
        }
        if (req.user.rol === 2 && String(horario.rows[0].docente_id) !== String(req.user.id)) {
            return res.status(403).json({ error: "No puedes retirar estudiantes de un grupo que no te pertenece." });
        }

        const hermanos = await obtenerHorariosDelMismoGrupo(pool, horario.rows[0]);
        const idsGrupo = hermanos.map(h => h.horario_id);

        const result = await pool.query(
            `DELETE FROM public.matriculas_horario
              WHERE horario_id = ANY($1:: int[]) AND estudiante_id = $2
                RETURNING * `,
            [idsGrupo, estudiante_id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "El estudiante no estaba matriculado en este grupo." });
        }

        res.json({
            message: hermanos.length > 1
                ? `Estudiante retirado de todos los días del grupo(${ hermanos.map(h => h.dia_semana).join(", ") }).`
                : "Estudiante retirado del grupo.",
            matricula: result.rows[0]
        });
    } catch (error) {
        console.error("[ERROR] Error al retirar estudiante:", error);
        res.status(500).json({ error: "Error interno al retirar al estudiante." });
    }
}

/* ============================================================
   8. PUT /api/horarios/:id/estudiantes/:estudiante_id/estado (Admin/Docente)
   Actualiza el estado académico ('CURSANDO', 'APROBADO', 'REPROBADO')
   y opcionalmente nota_final del estudiante en todos los días del grupo.
   ============================================================ */
async function actualizarEstadoAcademico(req, res) {
    await asegurarColumnasHorarios();
    const { id, estudiante_id } = req.params;
    const estado_academico = String(req.body?.estado_academico || "").trim().toUpperCase();
    const nota_final = req.body?.nota_final !== undefined && req.body?.nota_final !== null && req.body?.nota_final !== ""
        ? Number(req.body.nota_final)
        : null;

    if (!ESTADOS_ACADEMICOS_VALIDOS.includes(estado_academico)) {
        return res.status(400).json({
            error: `El estado académico debe ser uno de: ${ ESTADOS_ACADEMICOS_VALIDOS.join(", ") }.`
        });
    }
    if (nota_final !== null && (!Number.isFinite(nota_final) || nota_final < 0 || nota_final > 100)) {
        return res.status(400).json({ error: "La nota final debe estar entre 0 y 100." });
    }

    try {
        const horario = await pool.query(
            `SELECT horario_id, asignatura_id, docente_id, periodo_academico, hora_inicio, hora_fin, grupo_codigo
               FROM public.horarios_clase WHERE horario_id = $1`,
            [id]
        );
        if (horario.rows.length === 0) {
            return res.status(404).json({ error: "Horario no encontrado." });
        }
        if (req.user.rol === 2 && String(horario.rows[0].docente_id) !== String(req.user.id)) {
            return res.status(403).json({ error: "No puedes calificar estudiantes de un grupo que no te pertenece." });
        }

        const hermanos = await obtenerHorariosDelMismoGrupo(pool, horario.rows[0]);
        const idsGrupo = hermanos.map(h => h.horario_id);

        const result = await pool.query(
            `UPDATE public.matriculas_horario
                SET estado_academico = $1,
                    nota_final = COALESCE($2, nota_final)
              WHERE horario_id = ANY($3:: int[]) AND estudiante_id = $4
                RETURNING * `,
            [estado_academico, nota_final, idsGrupo, estudiante_id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "El estudiante no está matriculado en este grupo." });
        }

        res.json({
            message: `Estado académico actualizado a ${ estado_academico }.`,
            matricula: result.rows[0]
        });
    } catch (error) {
        console.error("[ERROR] actualizarEstadoAcademico:", error);
        res.status(500).json({ error: "Error al actualizar el estado académico del estudiante." });
    }
}

module.exports = {
    crearHorario,
    obtenerHorarios,
    actualizarHorario,
    eliminarHorario,
    obtenerMiHorario,
    obtenerEstudiantesDeHorario,
    matricularEstudiante,
    retirarEstudiante,
    actualizarEstadoAcademico
};
