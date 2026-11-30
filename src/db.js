// src/db.js
const { Pool } = require("pg");
require("dotenv").config();
const { requireEnv } = require("./config/env");

// APP_MODE / DB_MODE permite alternar facilmente entre "local", "cloud" o "auto" (por defecto).
// - "local": Fuerza el uso de DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME locales.
// - "cloud": Usa CLOUD_DATABASE_URL / DATABASE_URL o variables PG* / CLOUD_DB_* de Railway.
// - "auto":  Si detecta entorno Railway (RAILWAY_ENVIRONMENT / DATABASE_URL / PGPASSWORD), usa Cloud; si no, usa Local.
const rawMode = (process.env.DB_MODE || process.env.APP_MODE || "auto").trim().toLowerCase();
const isRailwayRuntime = Boolean(
  process.env.RAILWAY_ENVIRONMENT ||
  process.env.RAILWAY_PROJECT_ID ||
  process.env.RAILWAY_SERVICE_ID
);

const effectiveMode =
  rawMode === "cloud" ? "cloud" :
  rawMode === "local" && !isRailwayRuntime ? "local" :
  (isRailwayRuntime || process.env.DATABASE_URL || process.env.PGPASSWORD || process.env.CLOUD_DATABASE_URL)
    ? "cloud"
    : "local";

const poolLimits = {
  max:                     parseInt(process.env.DB_POOL_MAX || "25", 10),
  idleTimeoutMillis:       parseInt(process.env.DB_POOL_IDLE_MS || "30000", 10),
  connectionTimeoutMillis: parseInt(process.env.DB_POOL_CONN_TIMEOUT_MS || "10000", 10),
};

function buildPoolConfig() {
  if (effectiveMode === "cloud") {
    const connUrl = (process.env.CLOUD_DATABASE_URL || process.env.DATABASE_URL || "").trim();
    if (connUrl) {
      const needsSsl =
        process.env.DB_SSL === "true" ||
        connUrl.includes(".rlwy.net") ||
        connUrl.includes(".railway.app");
      return {
        connectionString: connUrl,
        ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {}),
        ...poolLimits,
      };
    }

    const host = process.env.CLOUD_DB_HOST || process.env.PGHOST || process.env.DB_HOST || "localhost";
    const port = parseInt(process.env.CLOUD_DB_PORT || process.env.PGPORT || process.env.DB_PORT || "5432", 10);
    const user = process.env.CLOUD_DB_USER || process.env.PGUSER || process.env.DB_USER || "postgres";
    const database = process.env.CLOUD_DB_NAME || process.env.PGDATABASE || process.env.DB_NAME || "railway";
    const password =
      process.env.CLOUD_DB_PASSWORD ||
      process.env.PGPASSWORD ||
      process.env.DB_PASSWORD ||
      requireEnv("DB_PASSWORD");
    const needsSsl =
      process.env.DB_SSL === "true" ||
      host.includes(".rlwy.net") ||
      host.includes(".railway.app");

    return {
      user,
      host,
      database,
      password,
      port,
      ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {}),
      ...poolLimits,
    };
  }

  // Modo LOCAL
  return {
    user:     process.env.DB_USER     || "postgres",
    host:     process.env.DB_HOST     || "localhost",
    database: process.env.DB_NAME     || "NOVACUISINE1",
    password: process.env.DB_PASSWORD || process.env.PGPASSWORD || requireEnv("DB_PASSWORD"),
    port:     parseInt(process.env.DB_PORT || "5433", 10),
    ...poolLimits,
  };
}

const poolConfig = buildPoolConfig();
const pool = new Pool(poolConfig);

const dbLabel = poolConfig.connectionString
  ? poolConfig.connectionString.replace(/:([^:@/]+)@/, ":****@")
  : `${poolConfig.user}@${poolConfig.host}:${poolConfig.port}/${poolConfig.database}`;

console.log(`[DB] Modo=${effectiveMode.toUpperCase()} | Destino=${dbLabel}`);

pool.on("error", (err) => {
  console.error("[DB] Error inesperado en cliente inactivo del pool:", err.message);
});

pool.effectiveMode = effectiveMode;
module.exports = pool;
