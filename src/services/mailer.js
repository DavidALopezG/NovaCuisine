// src/services/mailer.js
// Envío de correo con nodemailer: lee primero la configuración SMTP guardada por el
// Administrador en public.parametros_sistema (categoría SMTP_CONFIG) y usa las variables
// de entorno (.env) como respaldo.
// Si no hay SMTP_HOST configurado (ni en BD ni en .env) o si MAIL_MODE=simulado, opera
// en modo "simulado" automáticamente para que el sistema nunca falle en entornos sin SMTP.

const pool = require("../db");
const { decrypt } = require("../encryptionService");

const PREFIJO_CIFRADO = "enc:";

function descifrarSmtpPass(valor) {
    const str = String(valor ?? "");
    if (!str.startsWith(PREFIJO_CIFRADO)) return str;
    try {
        return decrypt(str.slice(PREFIJO_CIFRADO.length));
    } catch (e) {
        console.warn("[WARN] No se pudo descifrar SMTP_PASS almacenado:", e.message);
        return "";
    }
}

let cacheSmtp = null;
let cacheExpiraEn = 0;

function invalidarCacheMailer() {
    cacheSmtp = null;
    cacheExpiraEn = 0;
}

async function cargarConfigSmtp() {
    const ahora = Date.now();
    if (cacheSmtp && ahora < cacheExpiraEn) {
        return cacheSmtp;
    }

    const cfg = {
        SMTP_HOST: (process.env.SMTP_HOST || "").trim(),
        SMTP_PORT: (process.env.SMTP_PORT || "587").trim(),
        SMTP_SECURE: (process.env.SMTP_SECURE || "false").trim(),
        SMTP_USER: (process.env.SMTP_USER || "").trim(),
        SMTP_PASS: process.env.SMTP_PASS || "",
        MAIL_FROM: (process.env.MAIL_FROM || "").trim(),
        MAIL_MODE: (process.env.MAIL_MODE || "auto").trim().toLowerCase()
    };

    try {
        const res = await pool.query(
            `SELECT codigo, valor FROM public.parametros_sistema
              WHERE categoria = 'SMTP_CONFIG' AND activo = true`
        );
        for (const row of res.rows) {
            const val = String(row.valor ?? "").trim();
            if (val !== "") {
                cfg[row.codigo] = row.codigo === "SMTP_PASS" ? descifrarSmtpPass(row.valor) : val;
            }
        }
    } catch (_) {
        // Si la tabla aún no existe durante el arranque inicial, usa .env
    }

    cacheSmtp = cfg;
    cacheExpiraEn = ahora + 30 * 1000;
    return cfg;
}

function modoActualSync() {
    const m = (cacheSmtp?.MAIL_MODE || process.env.MAIL_MODE || "").toLowerCase();
    if (m === "simulado") return "simulado";
    const host = (cacheSmtp?.SMTP_HOST || process.env.SMTP_HOST || "").trim();
    return host ? "smtp" : "simulado";
}

function modo() {
    return modoActualSync();
}

async function modoAsync() {
    const cfg = await cargarConfigSmtp();
    if ((cfg.MAIL_MODE || "").toLowerCase() === "simulado") return "simulado";
    return cfg.SMTP_HOST ? "smtp" : "simulado";
}

async function crearTransporte() {
    const cfg = await cargarConfigSmtp();
    const nodemailer = require("nodemailer");
    const port = parseInt(cfg.SMTP_PORT || "587", 10);
    const secure = String(cfg.SMTP_SECURE || "false").toLowerCase() === "true" || port === 465;

    return {
        cfg,
        transporter: nodemailer.createTransport({
            host: cfg.SMTP_HOST,
            port,
            secure,
            auth: cfg.SMTP_USER ? { user: cfg.SMTP_USER, pass: cfg.SMTP_PASS } : undefined,
            connectionTimeout: 10000,
            socketTimeout: 15000
        })
    };
}

/** Devuelve { estado: 'ENVIADO' | 'SIMULADO', detalle } o lanza Error si el envío falla. */
async function enviarCorreo({ para, asunto, html, texto }) {
    const modoEnvio = await modoAsync();
    if (modoEnvio === "simulado") {
        return { estado: "SIMULADO", detalle: "Modo simulado: configura SMTP en Parámetros del Sistema o en .env para enviar correos reales." };
    }
    const { cfg, transporter } = await crearTransporte();
    const info = await transporter.sendMail({
        from: cfg.MAIL_FROM || cfg.SMTP_USER || "no-reply@novacuisine.edu.ec",
        to: para,
        subject: asunto,
        html,
        text: texto
    });
    return { estado: "ENVIADO", detalle: String(info.messageId || "").slice(0, 200) };
}

module.exports = { enviarCorreo, modo, modoAsync, cargarConfigSmtp, invalidarCacheMailer };
