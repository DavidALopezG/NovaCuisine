const pool = require("../db");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { encrypt } = require("../encryptionService");
const { requireEnv } = require("../config/env");
const { enviarCorreo, modo } = require("../services/mailer");
const { normalizarEmail, emailValido, cedulaEcuatorianaValida, contrasenaValida } = require("../utils/validaciones");

require("dotenv").config();
const JWT_SECRET = requireEnv("JWT_SECRET");

const MINUTOS_EXPIRACION_CODIGO = 15;
const MAX_INTENTOS_CODIGO = 5;
let tablaRecuperacionLista = false;

async function asegurarTablaRecuperacion() {
  if (tablaRecuperacionLista) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS public.recuperacion_contrasena (
      recuperacion_id SERIAL PRIMARY KEY,
      email VARCHAR(120) NOT NULL,
      codigo_hash VARCHAR(128) NOT NULL,
      expira_en TIMESTAMP NOT NULL,
      intentos INTEGER NOT NULL DEFAULT 0,
      usado BOOLEAN NOT NULL DEFAULT FALSE,
      creado_en TIMESTAMP NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_recuperacion_email ON public.recuperacion_contrasena (LOWER(email));
  `);
  tablaRecuperacionLista = true;
}

function hashCodigo(codigo) {
  return crypto.createHash("sha256").update(String(codigo || "").trim()).digest("hex");
}

function escaparHtml(texto) {
  return String(texto ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));
}

function armarCorreoRecuperacion({ nombre, codigo, minutos }) {
  const nombreSeguro = escaparHtml(nombre || "Usuario");
  const asunto = `NovaCuisine: Código de recuperación de contraseña (${codigo})`;
  const html = `
    <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 540px; margin: 0 auto; border: 1px solid #e5e5e5; border-radius: 12px; overflow: hidden; background-color: #ffffff;">
      <div style="background-color: #1a1a1a; padding: 22px 28px; text-align: center; border-bottom: 3px solid #b8860b;">
        <span style="color: #b8860b; font-size: 11px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase;">Portal Académico y Financiero</span>
        <h2 style="color: #f6f5f7; margin: 6px 0 0; font-size: 22px;">NovaCuisine</h2>
      </div>
      <div style="padding: 28px; color: #222222; line-height: 1.6;">
        <p style="margin-top: 0;">Hola <strong>${nombreSeguro}</strong>,</p>
        <p>Hemos recibido una solicitud para restablecer la contraseña de tu cuenta en <strong>NovaCuisine</strong>. Ingresa el siguiente código de verificación en el apartado de recuperación del inicio de sesión:</p>
        <div style="margin: 24px 0; padding: 18px; background-color: #f9f6f0; border: 2px dashed #b8860b; border-radius: 10px; text-align: center;">
          <span style="display: block; font-size: 11px; text-transform: uppercase; letter-spacing: 1.5px; color: #666; margin-bottom: 6px;">Tu código de verificación</span>
          <span style="font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #1a1a1a; font-family: monospace;">${codigo}</span>
        </div>
        <p style="font-size: 13px; color: #555555;">
          ⏳ Este código es válido por <strong>${minutos} minutos</strong> y solo puede utilizarse una vez.
        </p>
        <p style="font-size: 12.5px; color: #777777; margin-bottom: 0;">
          Si tú no solicitaste este cambio, puedes ignorar este correo de forma segura; tu contraseña actual no será modificada.
        </p>
      </div>
      <div style="background-color: #f6f5f7; padding: 14px 28px; text-align: center; font-size: 12px; color: #666666;">
        Instituto Gastronómico NovaCuisine · Seguridad de Cuentas
      </div>
    </div>
  `;
  const texto = [
    `Hola ${nombre || "Usuario"},`,
    "",
    "Recibimos una solicitud para restablecer tu contraseña en NovaCuisine.",
    `Tu código de recuperación es: ${codigo}`,
    "",
    `Este código expira en ${minutos} minutos.`,
    "Si no solicitaste este código, ignora este mensaje."
  ].join("\n");

  return { asunto, html, texto };
}

// 📌 REGISTRO DE USUARIO (Uso interno administrativo)
async function register(req, res) {
  const { nombre_completo, usuario_id, contrasena, titulacion_id } = req.body;
  const email = normalizarEmail(req.body.email);

  if (!nombre_completo || String(nombre_completo).trim().length < 3 || String(nombre_completo).length > 100) {
    return res.status(400).json({ error: "El nombre completo es obligatorio (3 a 100 caracteres)." });
  }
  if (!cedulaEcuatorianaValida(usuario_id)) {
    return res.status(400).json({ error: "La cédula ingresada no es válida." });
  }
  if (!emailValido(email)) {
    return res.status(400).json({ error: "El correo electrónico no es válido." });
  }
  if (!contrasenaValida(contrasena)) {
    return res.status(400).json({ error: "La contraseña debe tener mínimo 8 caracteres, con letras y números." });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    let titulacionFinal = titulacion_id ? Number(titulacion_id) : null;
    if (!titulacionFinal) {
      const titRes = await client.query(`SELECT titulacion_id FROM public.titulaciones ORDER BY titulacion_id ASC LIMIT 1`);
      if (titRes.rows.length === 0) {
        await client.query("ROLLBACK");
        return res.status(400).json({ error: "No existen titulaciones registradas en el sistema." });
      }
      titulacionFinal = titRes.rows[0].titulacion_id;
    }

    const partes = nombre_completo.trim().split(/\s+/);
    const nombre = partes[0];
    const apellido = partes.slice(1).join(" ") || " ";
    const contrasenaHash = await bcrypt.hash(contrasena, 10);

    await client.query(
      `INSERT INTO usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [usuario_id, nombre_completo.trim(), email, contrasenaHash, 3, true]
    );

    await client.query(
      `INSERT INTO usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro)
       VALUES ($1, $2, $3, $4)`,
      [usuario_id, encrypt(nombre_completo.trim()), encrypt(email), new Date()]
    );

    // 10 caracteres exactos ('EST-' + 4 dígitos de tiempo + 2 aleatorios) compatible con VARCHAR(10) y VARCHAR(20)
    const codigoEstudiante = `EST-${Date.now().toString().slice(-4)}${Math.floor(Math.random() * 90 + 10)}`;

    await client.query(
      `INSERT INTO estudiantes (estudiante_id, usuario_id, nombre, apellido, email, titulacion_id, fecha_ingreso, codigo_estudiante, cedula)
       VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7, $8)`,
      [usuario_id, usuario_id, nombre, apellido, email, titulacionFinal, codigoEstudiante, usuario_id]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Usuario y estudiante creados correctamente.",
      codigo_estudiante: codigoEstudiante
    });

  } catch (err) {
    await client.query("ROLLBACK");
    console.error("🔴 register:", err.message);
    if (err.code === "23505") {
      if (err.detail && err.detail.includes("email")) {
        return res.status(409).json({ error: "Ya existe una cuenta con ese correo electrónico." });
      }
      if (err.detail && err.detail.toLowerCase().includes("codigo")) {
        return res.status(409).json({ error: "No se pudo generar el código de estudiante, intenta de nuevo." });
      }
      return res.status(409).json({ error: "Ya existe una cuenta registrada con esa cédula." });
    }
    res.status(500).json({ error: "Error al crear el usuario/estudiante." });
  } finally {
    client.release();
  }
}


// 📌 LOGIN
async function login(req, res) {
  const email = normalizarEmail(req.body.email);
  const { contrasena } = req.body;

  if (!email || !contrasena || typeof contrasena !== "string") {
    return res.status(400).json({ error: "Correo y contraseña son obligatorios." });
  }

  try {
    const result = await pool.query(`SELECT * FROM usuarios WHERE LOWER(email) = $1`, [email]);

    // Mensaje único: no revela si el correo existe o no (evita enumeración de usuarios)
    const MENSAJE_CREDENCIALES = "Correo o contraseña incorrectos.";

    if (result.rows.length === 0) {
      return res.status(401).json({ error: MENSAJE_CREDENCIALES });
    }

    const user = result.rows[0];

    const isMatch = await bcrypt.compare(contrasena, user.contrasena_hash);
    if (!isMatch) {
      return res.status(401).json({ error: MENSAJE_CREDENCIALES });
    }

    if (user.activo === false) {
      return res.status(403).json({ error: "Tu cuenta está desactivada. Contacta al administrador." });
    }

    const token = jwt.sign(
      { id: user.usuario_id, rol: user.rol_id },
      JWT_SECRET,
      { expiresIn: "2h" }
    );

    res.json({
      message: "Inicio de sesión exitoso.",
      token,
      nombre_completo: user.nombre_completo,
      rol: user.rol_id,
      usuario: {
        id: user.usuario_id,
        nombre: user.nombre_completo,
        email: user.email,
        rol_id: user.rol_id
      }
    });

  } catch (error) {
    console.error("🔴 Error en login:", error);
    res.status(500).json({ error: "Error en el login." });
  }
}

// 📌 PASO 1: SOLICITAR CÓDIGO DE RECUPERACIÓN POR CORREO
async function solicitarCodigoRecuperacion(req, res) {
  const email = normalizarEmail(req.body?.email);

  if (!emailValido(email)) {
    return res.status(400).json({ error: "Ingresa un correo electrónico válido." });
  }

  try {
    await asegurarTablaRecuperacion();

    const userRes = await pool.query(
      `SELECT usuario_id, nombre_completo, email, activo FROM public.usuarios WHERE LOWER(email) = $1 LIMIT 1`,
      [email]
    );

    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: "No encontramos ninguna cuenta registrada con ese correo electrónico." });
    }

    const user = userRes.rows[0];
    if (user.activo === false) {
      return res.status(403).json({ error: "Tu cuenta se encuentra inactiva. Contacta a Administración." });
    }

    const codigo = String(crypto.randomInt(100000, 1000000));
    const codigoHash = hashCodigo(codigo);

    // Invalidar códigos previos sin usar para este correo
    await pool.query(
      `UPDATE public.recuperacion_contrasena
          SET usado = true
        WHERE LOWER(email) = $1 AND usado = false`,
      [email]
    );

    const insRes = await pool.query(
      `INSERT INTO public.recuperacion_contrasena (email, codigo_hash, expira_en)
       VALUES ($1, $2, NOW() + ($3::int * INTERVAL '1 minute'))
       RETURNING recuperacion_id`,
      [email, codigoHash, MINUTOS_EXPIRACION_CODIGO]
    );
    const recuperacionId = insRes.rows[0].recuperacion_id;

    const correo = armarCorreoRecuperacion({
      nombre: user.nombre_completo,
      codigo,
      minutos: MINUTOS_EXPIRACION_CODIGO
    });

    try {
      const envio = await enviarCorreo({
        para: user.email,
        asunto: correo.asunto,
        html: correo.html,
        texto: correo.texto
      });

      if (envio.estado === "SIMULADO") {
        console.log(`🔑 [MODO SIMULADO] Código de recuperación para ${email}: ${codigo}`);
      }

      return res.json({
        message: envio.estado === "SIMULADO"
          ? "Código de recuperación generado (modo demostración sin servidor SMTP configurado)."
          : "Hemos enviado un código de 6 dígitos a tu correo electrónico.",
        modo: modo(),
        expira_minutos: MINUTOS_EXPIRACION_CODIGO,
        ...(envio.estado === "SIMULADO" ? { codigo_simulado: codigo } : {})
      });
    } catch (mailErr) {
      console.error("🔴 Error enviando correo de recuperación:", mailErr.message);
      await pool.query(`DELETE FROM public.recuperacion_contrasena WHERE recuperacion_id = $1`, [recuperacionId]).catch(() => {});
      return res.status(502).json({
        error: "No se pudo enviar el correo de recuperación. Verifica la configuración SMTP del servidor."
      });
    }
  } catch (error) {
    console.error("🔴 solicitarCodigoRecuperacion:", error);
    res.status(500).json({ error: "Error al procesar la solicitud de recuperación." });
  }
}

// 📌 PASO 2: VERIFICAR CÓDIGO DE RECUPERACIÓN
async function verificarCodigoRecuperacion(req, res) {
  const email = normalizarEmail(req.body?.email);
  const codigo = String(req.body?.codigo || "").trim();

  if (!emailValido(email)) {
    return res.status(400).json({ error: "Ingresa un correo electrónico válido." });
  }
  if (!/^\d{6}$/.test(codigo)) {
    return res.status(400).json({ error: "El código de verificación debe tener 6 dígitos numéricos." });
  }

  try {
    await asegurarTablaRecuperacion();

    const recRes = await pool.query(
      `SELECT recuperacion_id, codigo_hash, intentos, (expira_en > NOW()) AS vigente
         FROM public.recuperacion_contrasena
        WHERE LOWER(email) = $1 AND usado = false
        ORDER BY creado_en DESC
        LIMIT 1`,
      [email]
    );

    if (recRes.rows.length === 0 || !recRes.rows[0].vigente) {
      return res.status(400).json({ error: "El código ha expirado o no existe. Solicita un nuevo código." });
    }

    const registro = recRes.rows[0];
    if (registro.intentos >= MAX_INTENTOS_CODIGO) {
      await pool.query(`UPDATE public.recuperacion_contrasena SET usado = true WHERE recuperacion_id = $1`, [registro.recuperacion_id]);
      return res.status(400).json({ error: "Superaste el número máximo de intentos. Solicita un nuevo código." });
    }

    if (hashCodigo(codigo) !== registro.codigo_hash) {
      const nuevosIntentos = registro.intentos + 1;
      await pool.query(
        `UPDATE public.recuperacion_contrasena
            SET intentos = $1, usado = ($1 >= $2)
          WHERE recuperacion_id = $3`,
        [nuevosIntentos, MAX_INTENTOS_CODIGO, registro.recuperacion_id]
      );
      const restantes = MAX_INTENTOS_CODIGO - nuevosIntentos;
      return res.status(400).json({
        error: restantes > 0
          ? `El código ingresado es incorrecto. Te quedan ${restantes} intento(s).`
          : "Código incorrecto. Se agotaron los intentos, solicita un nuevo código."
      });
    }

    res.json({
      message: "Código verificado correctamente. Ahora puedes ingresar tu nueva contraseña.",
      valido: true
    });
  } catch (error) {
    console.error("🔴 verificarCodigoRecuperacion:", error);
    res.status(500).json({ error: "Error al verificar el código de recuperación." });
  }
}

// 📌 PASO 3: RESTABLECER CONTRASEÑA CON EL CÓDIGO
async function restablecerContrasena(req, res) {
  const email = normalizarEmail(req.body?.email);
  const codigo = String(req.body?.codigo || "").trim();
  const nuevaContrasena = req.body?.nueva_contrasena ?? req.body?.contrasena;

  if (!emailValido(email)) {
    return res.status(400).json({ error: "El correo electrónico no es válido." });
  }
  if (!/^\d{6}$/.test(codigo)) {
    return res.status(400).json({ error: "El código de verificación debe tener 6 dígitos." });
  }
  if (!contrasenaValida(nuevaContrasena)) {
    return res.status(400).json({ error: "La nueva contraseña debe tener mínimo 8 caracteres, con letras y números." });
  }

  const client = await pool.connect();
  try {
    await asegurarTablaRecuperacion();
    await client.query("BEGIN");

    const recRes = await client.query(
      `SELECT recuperacion_id, codigo_hash, intentos, (expira_en > NOW()) AS vigente
         FROM public.recuperacion_contrasena
        WHERE LOWER(email) = $1 AND usado = false
        ORDER BY creado_en DESC
        LIMIT 1
        FOR UPDATE`,
      [email]
    );

    if (recRes.rows.length === 0 || !recRes.rows[0].vigente) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "El código ha expirado o ya fue utilizado. Solicita uno nuevo." });
    }

    const registro = recRes.rows[0];
    if (registro.intentos >= MAX_INTENTOS_CODIGO) {
      await client.query(`UPDATE public.recuperacion_contrasena SET usado = true WHERE recuperacion_id = $1`, [registro.recuperacion_id]);
      await client.query("COMMIT");
      return res.status(400).json({ error: "Superaste el número máximo de intentos. Solicita un nuevo código." });
    }

    if (hashCodigo(codigo) !== registro.codigo_hash) {
      const nuevosIntentos = registro.intentos + 1;
      await client.query(
        `UPDATE public.recuperacion_contrasena
            SET intentos = $1, usado = ($1 >= $2)
          WHERE recuperacion_id = $3`,
        [nuevosIntentos, MAX_INTENTOS_CODIGO, registro.recuperacion_id]
      );
      await client.query("COMMIT");
      return res.status(400).json({ error: "El código de verificación es incorrecto." });
    }

    const contrasenaHash = await bcrypt.hash(nuevaContrasena, 10);
    const updUser = await client.query(
      `UPDATE public.usuarios
          SET contrasena_hash = $1
        WHERE LOWER(email) = $2 AND activo = true
        RETURNING usuario_id, nombre_completo, email`,
      [contrasenaHash, email]
    );

    if (updUser.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "No se pudo actualizar la contraseña porque la cuenta no existe o está inactiva." });
    }

    await client.query(
      `UPDATE public.recuperacion_contrasena
          SET usado = true
        WHERE LOWER(email) = $1 AND usado = false`,
      [email]
    );

    await client.query("COMMIT");

    res.json({
      message: "Tu contraseña ha sido actualizada exitosamente. Ya puedes iniciar sesión."
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("🔴 restablecerContrasena:", error);
    res.status(500).json({ error: "Error interno al restablecer la contraseña." });
  } finally {
    client.release();
  }
}

module.exports = {
  register,
  login,
  solicitarCodigoRecuperacion,
  verificarCodigoRecuperacion,
  restablecerContrasena
};
