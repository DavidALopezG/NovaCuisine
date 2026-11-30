const pool = require("../db");
const bcrypt = require("bcrypt");
const { normalizarEmail, emailValido, cedulaEcuatorianaValida, contrasenaValida } = require("../utils/validaciones");

/** Verifica formato de email/cédula y que la titulación exista. Devuelve mensaje de error o null. */
async function validarDatosEstudiante({ email, cedula, titulacion_id, nombre, apellido }) {
    if (!nombre || String(nombre).trim().length < 2 || !apellido || String(apellido).trim().length < 1) {
        return "nombre y apellido no pueden estar vacíos.";
    }
    if (!emailValido(email)) return "El correo electrónico no es válido.";
    if (cedula && !cedulaEcuatorianaValida(cedula)) return "La cédula no es una cédula ecuatoriana válida.";
    if (!titulacion_id) return "Selecciona la titulación del estudiante.";
    const t = await pool.query(`SELECT 1 FROM public.titulaciones WHERE titulacion_id = $1`, [titulacion_id]);
    if (t.rows.length === 0) return "La titulación seleccionada no existe.";
    return null;
}

// Edad mínima de ingreso según requisitos institucionales
const EDAD_MINIMA_INGRESO = 16;

function calcularEdad(fechaNacimiento) {
    if (!fechaNacimiento) return null;
    if (Number.isNaN(new Date(fechaNacimiento).getTime())) return -1;
    const hoy = new Date();
    const nacimiento = new Date(fechaNacimiento);
    let edad = hoy.getFullYear() - nacimiento.getFullYear();
    const mesDiff = hoy.getMonth() - nacimiento.getMonth();
    if (mesDiff < 0 || (mesDiff === 0 && hoy.getDate() < nacimiento.getDate())) {
        edad--;
    }
    return edad;
}

// 1. Crear Estudiante (si el usuario no existe aún en public.usuarios, lo crea automáticamente en la misma transacción)
async function crearEstudiante(req, res) {
    const { usuario_id, codigo_estudiante, nombre, apellido, titulacion_id, cedula, fecha_nacimiento, contrasena } = req.body;
    const email = normalizarEmail(req.body.email);
    const usuarioIdFinal = String(usuario_id || cedula || "").trim();

    if (!usuarioIdFinal || !nombre || !apellido || !email) {
        return res.status(400).json({
            error: "La cédula, nombre, apellido y correo electrónico son obligatorios."
        });
    }

    if (contrasena && String(contrasena).trim() !== "" && !contrasenaValida(contrasena)) {
        return res.status(400).json({
            error: "La contraseña debe tener mínimo 8 caracteres, con letras y números."
        });
    }

    if (fecha_nacimiento) {
        const edad = calcularEdad(fecha_nacimiento);
        if (edad !== null && (edad < 0 || edad > 100)) {
            return res.status(400).json({ error: "La fecha de nacimiento no es válida." });
        }
        if (edad !== null && edad < EDAD_MINIMA_INGRESO) {
            return res.status(400).json({
                error: `El estudiante debe tener al menos ${EDAD_MINIMA_INGRESO} años para inscribirse (edad calculada: ${edad}).`
            });
        }
    }

    const client = await pool.connect();
    try {
        const errorDatos = await validarDatosEstudiante({ email, cedula: cedula || usuarioIdFinal, titulacion_id, nombre, apellido });
        if (errorDatos) {
            return res.status(400).json({ error: errorDatos });
        }

        const codigo = (codigo_estudiante && String(codigo_estudiante).trim())
            ? String(codigo_estudiante).trim()
            : `EST-${Date.now().toString().slice(-4)}${Math.floor(Math.random() * 90 + 10)}`;

        const cedulaFinal = String(cedula || usuarioIdFinal).trim();
        const nombreCompleto = `${String(nombre).trim()} ${String(apellido).trim()}`.trim();

        await client.query("BEGIN");

        // Verificar si el usuario ya existe en public.usuarios; si no, crearlo con rol Estudiante (3)
        const userCheck = await client.query(
            `SELECT usuario_id FROM public.usuarios WHERE usuario_id = $1`,
            [usuarioIdFinal]
        );
        if (userCheck.rows.length === 0) {
            const passInicial = (contrasena && String(contrasena).trim() !== "")
                ? String(contrasena).trim()
                : `Nova${cedulaFinal}`;
            const contrasenaHash = await bcrypt.hash(passInicial, 10);
            await client.query(
                `INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo)
                 VALUES ($1, $2, $3, $4, 3, true)`,
                [usuarioIdFinal, nombreCompleto, email, contrasenaHash]
            );
        }

        const result = await client.query(
            `INSERT INTO public.estudiantes
            (estudiante_id, usuario_id, codigo_estudiante, nombre, apellido, email, titulacion_id, cedula, fecha_nacimiento, fecha_ingreso)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
             RETURNING *`,
            [usuarioIdFinal, usuarioIdFinal, codigo, String(nombre).trim(), String(apellido).trim(), email, titulacion_id, cedulaFinal, fecha_nacimiento || null]
        );

        await client.query("COMMIT");

        res.status(201).json({
            message: "Estudiante y credenciales de acceso registrados correctamente.",
            estudiante: result.rows[0]
        });

    } catch (error) {
        await client.query("ROLLBACK");
        if (error.code === "23505") {
            if (error.detail && error.detail.toLowerCase().includes("email")) {
                return res.status(409).json({ error: "Ya existe un estudiante o usuario con ese correo electrónico." });
            }
            if (error.detail && error.detail.toLowerCase().includes("cedula")) {
                return res.status(409).json({ error: "Ya existe un estudiante con esa cédula." });
            }
            if (error.detail && error.detail.toLowerCase().includes("codigo")) {
                return res.status(409).json({ error: "El código de estudiante ya está en uso." });
            }
            return res.status(409).json({ error: "Ya existe un estudiante registrado con esa cédula / ID." });
        }
        if (error.code === "23503") {
            return res.status(400).json({ error: "Error de referencia con el usuario o titulación." });
        }
        console.error("[ERROR] Error al crear estudiante:", error);
        res.status(500).json({ error: "Error interno al crear estudiante." });
    } finally {
        client.release();
    }
}


// 2. Obtener todos los estudiantes
async function obtenerEstudiantes(req, res) {
    try {
        const result = await pool.query(
            `SELECT e.estudiante_id, e.codigo_estudiante, e.nombre, e.apellido, e.email, e.titulacion_id,
                    e.cedula, e.fecha_nacimiento, e.fecha_ingreso, e.foto_ruta,
                    COALESCE((
                        SELECT SUM(co.monto_total - co.monto_pagado)
                        FROM public.cobros_obligaciones co
                        WHERE co.estudiante_id = e.estudiante_id
                    ), 0) AS saldo_pendiente
             FROM public.estudiantes e
             ORDER BY e.estudiante_id ASC`
        );

        // El Docente necesita listar estudiantes (matricular, asignar recetas) pero NO ver
        // el saldo adeudado ni la fecha de nacimiento: son datos financieros / personales.
        if (req.user.rol === 2) {
            return res.json(result.rows.map(({ saldo_pendiente, fecha_nacimiento, ...resto }) => resto));
        }

        res.json(result.rows);

    } catch (error) {
        console.error("[ERROR] Error al obtener estudiantes:", error);
        res.status(500).json({ error: "Error al obtener estudiantes." });
    }
}


// 3. Obtener estudiante por ID
async function obtenerEstudiantePorId(req, res) {
    const { id } = req.params;

    try {
        const result = await pool.query(
            `SELECT * FROM public.estudiantes WHERE estudiante_id = $1`,
            [id]
        );

        if (result.rows.length === 0)
            return res.status(404).json({ error: "Estudiante no encontrado." });

        res.json(result.rows[0]);

    } catch (error) {
        console.error("[ERROR] Error al obtener estudiante:", error);
        res.status(500).json({ error: "Error interno al obtener estudiante." });
    }
}


// 4. Actualizar Estudiante
async function actualizarEstudiante(req, res) {
    const { id } = req.params;
    const { codigo_estudiante, nombre, apellido, titulacion_id, cedula, fecha_nacimiento } = req.body;
    const email = normalizarEmail(req.body.email);

    if (fecha_nacimiento) {
        const edad = calcularEdad(fecha_nacimiento);
        if (edad !== null && (edad < 0 || edad > 100)) {
            return res.status(400).json({ error: "La fecha de nacimiento no es válida." });
        }
        if (edad !== null && edad < EDAD_MINIMA_INGRESO) {
            return res.status(400).json({
                error: `El estudiante debe tener al menos ${EDAD_MINIMA_INGRESO} años (edad calculada: ${edad}).`
            });
        }
    }

    const codigoFinal = String(codigo_estudiante ?? "").trim();
    if (codigoFinal.length < 3 || codigoFinal.length > 20) {
        return res.status(400).json({ error: "El código de estudiante debe tener entre 3 y 20 caracteres." });
    }

    try {
        const errorDatos = await validarDatosEstudiante({ email, cedula, titulacion_id, nombre, apellido });
        if (errorDatos) {
            return res.status(400).json({ error: errorDatos });
        }

        const result = await pool.query(
            `UPDATE public.estudiantes
             SET codigo_estudiante = $1,
                 nombre = $2,
                 apellido = $3,
                 email = $4,
                 titulacion_id = $5,
                 cedula = COALESCE($6, cedula),
                 fecha_nacimiento = COALESCE($7, fecha_nacimiento)
             WHERE estudiante_id = $8
             RETURNING *`,
            [codigoFinal, String(nombre).trim(), String(apellido).trim(), email, titulacion_id, cedula || null, fecha_nacimiento || null, id]
        );

        if (result.rows.length === 0)
            return res.status(404).json({ error: "Estudiante no encontrado." });

        // Sincronizar nombre_completo y correo con public.usuarios
        const nombreCompleto = `${String(nombre).trim()} ${String(apellido).trim()}`.trim();
        await pool.query(
            `UPDATE public.usuarios
             SET nombre_completo = $1, email = $2
             WHERE usuario_id = $3`,
            [nombreCompleto, email, id]
        );

        res.json({
            message: "Estudiante actualizado correctamente.",
            estudiante: result.rows[0]
        });

    } catch (error) {
        if (error.code === "23505") {
            const d = (error.detail || "").toLowerCase();
            if (d.includes("cedula")) return res.status(409).json({ error: "Ya existe otro estudiante con esa cédula." });
            if (d.includes("email")) return res.status(409).json({ error: "Ya existe otro estudiante con ese correo electrónico." });
            if (d.includes("codigo")) return res.status(409).json({ error: "Ya existe otro estudiante con ese código." });
            return res.status(409).json({ error: "Ya existe otro estudiante con esos datos." });
        }
        console.error("[ERROR] Error al actualizar estudiante:", error);
        res.status(500).json({ error: "Error interno al actualizar estudiante." });
    }
}

// 4b. Subir/actualizar foto tipo carnet del estudiante
async function subirFotoEstudiante(req, res) {
    const { id } = req.params;

    if (!req.file) {
        return res.status(400).json({ error: "Debes adjuntar una imagen (jpg, jpeg o png)." });
    }

    try {
        const rutaPublica = `/uploads/estudiantes/${req.file.filename}`;
        const result = await pool.query(
            `UPDATE public.estudiantes SET foto_ruta = $1 WHERE estudiante_id = $2 RETURNING estudiante_id, foto_ruta`,
            [rutaPublica, id]
        );

        if (result.rows.length === 0) {
            require("fs").unlink(req.file.path, () => {}); // el archivo ya se había guardado en disco
            return res.status(404).json({ error: "Estudiante no encontrado." });
        }

        res.json({ message: "Foto actualizada correctamente.", foto_ruta: result.rows[0].foto_ruta });
    } catch (error) {
        console.error("[ERROR] Error al subir foto de estudiante:", error);
        res.status(500).json({ error: "Error interno al subir la foto." });
    }
}


// 5. Eliminar estudiante (borrado real o puedes cambiarlo a baja lógica)
async function eliminarEstudiante(req, res) {
    const { id } = req.params;

    try {
        // Verificar dependencias antes de eliminar
        const cobros = await pool.query(
            `SELECT COUNT(*) FROM public.cobros_obligaciones WHERE estudiante_id = $1`, [id]
        );
        const recetas = await pool.query(
            `SELECT COUNT(*) FROM public.estudiante_receta_acceso WHERE estudiante_id = $1`, [id]
        );

        const matriculas = await pool.query(
            `SELECT COUNT(*) FROM public.matriculas_horario WHERE estudiante_id = $1`, [id]
        );

        const totalCobros     = parseInt(cobros.rows[0].count);
        const totalRecetas    = parseInt(recetas.rows[0].count);
        const totalMatriculas = parseInt(matriculas.rows[0].count);

        if (totalCobros > 0 || totalRecetas > 0 || totalMatriculas > 0) {
            return res.status(409).json({
                error: `No se puede eliminar: el estudiante tiene ${totalCobros} cobro(s), ${totalRecetas} receta(s) asignada(s) y ${totalMatriculas} matrícula(s) en grupos. Desactiva su cuenta en lugar de eliminarla.`
            });
        }

        // Sin dependencias: proceder con el borrado
        const result = await pool.query(
            `DELETE FROM public.estudiantes WHERE estudiante_id = $1 RETURNING *`,
            [id]
        );

        if (result.rows.length === 0)
            return res.status(404).json({ error: "Estudiante no encontrado." });

        // También desactivar el usuario vinculado
        await pool.query(
            `UPDATE public.usuarios SET activo = false WHERE usuario_id = $1`, [id]
        );

        res.json({
            message: "Estudiante eliminado y usuario desactivado.",
            estudiante: result.rows[0]
        });

    } catch (error) {
        console.error("[ERROR] Error al eliminar estudiante:", error);
        res.status(500).json({ error: "Error interno al eliminar estudiante." });
    }
}

// 6. Perfil del estudiante autenticado (datos reales para "Mi Perfil")
async function obtenerMiPerfil(req, res) {
    const estudiante_id = req.user.id;

    try {
        const datosResult = await pool.query(
            `SELECT e.estudiante_id, e.codigo_estudiante, e.nombre, e.apellido, e.email,
                    e.fecha_ingreso, t.nombre_titulacion, u.activo
             FROM public.estudiantes e
             LEFT JOIN public.titulaciones t ON e.titulacion_id = t.titulacion_id
             LEFT JOIN public.usuarios u ON e.usuario_id = u.usuario_id
             WHERE e.estudiante_id = $1`,
            [estudiante_id]
        );

        if (datosResult.rows.length === 0) {
            return res.status(404).json({ error: "No se encontró el perfil del estudiante." });
        }

        const progresoResult = await pool.query(
            `SELECT a.nombre_asignatura,
                    COUNT(*)::int AS total_recetas,
                    SUM(CASE WHEN v.estado = 'APROBADA' THEN 1 ELSE 0 END)::int AS recetas_aprobadas
             FROM public.estudiante_receta_acceso era
             JOIN public.recetas r ON era.receta_id = r.receta_id
             LEFT JOIN public.asignaturas a ON r.asignatura_id = a.asignatura_id
             LEFT JOIN LATERAL (
                  SELECT * FROM public.recetas_versiones rv
                  WHERE rv.receta_id = r.receta_id
                  ORDER BY rv.version_id DESC
                  LIMIT 1
             ) v ON true
             WHERE era.estudiante_id = $1
             GROUP BY a.nombre_asignatura
             ORDER BY a.nombre_asignatura ASC`,
            [estudiante_id]
        );

        const progresoPorAsignatura = progresoResult.rows;
        const totalRecetas = progresoPorAsignatura.reduce((acc, p) => acc + p.total_recetas, 0);
        const totalAprobadas = progresoPorAsignatura.reduce((acc, p) => acc + p.recetas_aprobadas, 0);
        const porcentajeAvance = totalRecetas > 0 ? Math.round((totalAprobadas / totalRecetas) * 100) : 0;

        res.json({
            perfil: datosResult.rows[0],
            progresoPorAsignatura,
            resumenAcademico: {
                total_recetas: totalRecetas,
                recetas_aprobadas: totalAprobadas,
                porcentaje_avance: porcentajeAvance
            }
        });

    } catch (error) {
        console.error("[ERROR] Error al obtener el perfil del estudiante:", error);
        res.status(500).json({ error: "Error interno al obtener el perfil." });
    }
}


// 7. Detalle de un estudiante para el expediente del Administrador
//    (incluye las recetas que tiene asignadas y su saldo pendiente real)
async function obtenerDetalleEstudiante(req, res) {
    const { id } = req.params;

    try {
        const estudianteResult = await pool.query(
            `SELECT e.*, t.nombre_titulacion,
                    COALESCE((
                        SELECT SUM(co.monto_total - co.monto_pagado)
                        FROM public.cobros_obligaciones co
                        WHERE co.estudiante_id = e.estudiante_id
                    ), 0) AS saldo_pendiente
             FROM public.estudiantes e
             LEFT JOIN public.titulaciones t ON e.titulacion_id = t.titulacion_id
             WHERE e.estudiante_id = $1`,
            [id]
        );

        if (estudianteResult.rows.length === 0) {
            return res.status(404).json({ error: "Estudiante no encontrado." });
        }

        const recetasResult = await pool.query(
            `SELECT r.receta_id, r.nombre, a.nombre_asignatura, era.fecha_acceso, v.estado AS estado_version
             FROM public.estudiante_receta_acceso era
             JOIN public.recetas r ON era.receta_id = r.receta_id
             LEFT JOIN public.asignaturas a ON r.asignatura_id = a.asignatura_id
             LEFT JOIN LATERAL (
                  SELECT * FROM public.recetas_versiones rv
                  WHERE rv.receta_id = r.receta_id
                  ORDER BY rv.version_id DESC
                  LIMIT 1
             ) v ON true
             WHERE era.estudiante_id = $1
             ORDER BY era.fecha_acceso DESC`,
            [id]
        );

        res.json({
            estudiante: estudianteResult.rows[0],
            recetas: recetasResult.rows
        });

    } catch (error) {
        console.error("[ERROR] Error al obtener el detalle del estudiante:", error);
        res.status(500).json({ error: "Error interno al obtener el detalle del estudiante." });
    }
}


module.exports = {
    crearEstudiante,
    obtenerEstudiantes,
    obtenerEstudiantePorId,
    actualizarEstudiante,
    subirFotoEstudiante,
    eliminarEstudiante,
    obtenerMiPerfil,
    obtenerDetalleEstudiante
};
