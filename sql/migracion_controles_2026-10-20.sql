-- migracion_controles_2026-10-20.sql
-- Restricciones CHECK y ajustes de esquema como "segunda línea de defensa":
-- Idempotente: se puede ejecutar varias veces sin fallar.

DO $$
DECLARE
  r RECORD;
BEGIN
  -- 1. Ampliar codigo_estudiante a VARCHAR(20) para soportar códigos de más de 10 caracteres
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'estudiantes' AND column_name = 'codigo_estudiante'
      AND character_maximum_length < 20
  ) THEN
    ALTER TABLE public.estudiantes ALTER COLUMN codigo_estudiante TYPE VARCHAR(20);
    RAISE NOTICE 'Columna estudiantes.codigo_estudiante ampliada a VARCHAR(20)';
  END IF;

  -- 2. Reemplazar UNIQUE global de asignaturas por UNIQUE (nombre_asignatura, titulacion_id)
  IF EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'asignaturas_nombre_asignatura_key'
  ) THEN
    ALTER TABLE public.asignaturas DROP CONSTRAINT asignaturas_nombre_asignatura_key;
  END IF;

  IF to_regclass('public.asignaturas') IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_asignaturas_nombre_titulacion') THEN
    ALTER TABLE public.asignaturas
      ADD CONSTRAINT uq_asignaturas_nombre_titulacion UNIQUE (nombre_asignatura, titulacion_id);
  END IF;

  -- 3. Agregar periodo_academico y vigente a horarios_clase para gestión por periodos académicos
  IF to_regclass('public.horarios_clase') IS NOT NULL THEN
    ALTER TABLE public.horarios_clase
      ADD COLUMN IF NOT EXISTS periodo_academico VARCHAR(30) NOT NULL DEFAULT '2026-II';
    ALTER TABLE public.horarios_clase
      ADD COLUMN IF NOT EXISTS vigente BOOLEAN NOT NULL DEFAULT true;
  END IF;

  -- 3b. Tabla para códigos de recuperación de contraseña por correo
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

  -- 3c. Tabla de Parámetros Dinámicos del Sistema (administrable por rol Admin)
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

  INSERT INTO public.parametros_sistema (categoria, codigo, valor, descripcion, orden, activo)
  VALUES
    ('MODALIDAD', 'PRESENCIAL', 'Presencial', 'Clases presenciales en taller/aula', 1, true),
    ('MODALIDAD', 'INTENSIVO', 'Intensivo', 'Modalidad intensiva de jornada concentrada', 2, true),
    ('MODALIDAD', 'VIRTUAL', 'Virtual', 'Clases teóricas o demostrativas en línea', 3, true),
    ('TIPO_TITULACION', 'TITULACION', 'Titulación', 'Programa completo de carrera gastronómica', 1, true),
    ('TIPO_TITULACION', 'CERTIFICACION', 'Certificación', 'Curso o certificación especializada', 2, true),
    ('NIVEL_ACADEMICO', 'NIVEL_1', 'Iniciación', 'Nivel 1 - Fundamentos e Iniciación (Orden 1)', 1, true),
    ('NIVEL_ACADEMICO', 'NIVEL_2', 'Profesionalización', 'Nivel 2 - Profesionalización (Exige Nivel 1 aprobado)', 2, true),
    ('NIVEL_ACADEMICO', 'NIVEL_3', 'Especialización', 'Nivel 3 - Especialización (Exige Nivel 2 aprobado)', 3, true),
    ('METODO_PAGO', 'EFECTIVO', 'EFECTIVO', 'Pago en efectivo en caja', 1, true),
    ('METODO_PAGO', 'TRANSFERENCIA', 'TRANSFERENCIA', 'Transferencia bancaria', 2, true),
    ('METODO_PAGO', 'DEUNA', 'DEUNA', 'Pago electrónico mediante Deuna', 3, true),
    ('METODO_PAGO', 'OTRO', 'OTRO', 'Otro medio de pago autorizado', 4, true),
    ('PERIODO_ACADEMICO', '2026-I', '2026-I', 'Primer periodo académico 2026', 1, true),
    ('PERIODO_ACADEMICO', '2026-II', '2026-II', 'Segundo periodo académico 2026', 2, true),
    ('PERIODO_ACADEMICO', '2027-I', '2027-I', 'Primer periodo académico 2027', 3, true),
    ('UNIDAD_MEDIDA', 'GRAMOS', 'gramos', 'Gramos (g)', 1, true),
    ('UNIDAD_MEDIDA', 'KILOGRAMOS', 'kilogramos', 'Kilogramos (kg)', 2, true),
    ('UNIDAD_MEDIDA', 'ML', 'ml', 'Mililitros (ml)', 3, true),
    ('UNIDAD_MEDIDA', 'LITROS', 'litros', 'Litros (l)', 4, true),
    ('UNIDAD_MEDIDA', 'UNIDAD', 'unidad', 'Unidades (u)', 5, true),
    ('CONFIG_GENERAL', 'CUPO_MAXIMO_HORARIO', '6', 'Cupo máximo de estudiantes por grupo/horario', 1, true),
    ('CONFIG_GENERAL', 'PERIODO_ACTIVO', '2026-II', 'Periodo académico activo por defecto', 2, true),
    ('CONFIG_GENERAL', 'NOTIFICAR_MORA_AUTO', 'true', 'Enviar notificación por correo al detectar mora', 3, true),
    ('SMTP_CONFIG', 'SMTP_HOST', '', 'Servidor SMTP (ej. smtp.gmail.com)', 1, true),
    ('SMTP_CONFIG', 'SMTP_PORT', '587', 'Puerto SMTP (587 para TLS, 465 para SSL)', 2, true),
    ('SMTP_CONFIG', 'SMTP_SECURE', 'false', 'Usar SSL directo (true solo para puerto 465)', 3, true),
    ('SMTP_CONFIG', 'SMTP_USER', '', 'Usuario / Correo remitente SMTP', 4, true),
    ('SMTP_CONFIG', 'SMTP_PASS', '', 'Contraseña de aplicación SMTP', 5, true),
    ('SMTP_CONFIG', 'MAIL_FROM', '', 'Nombre y correo visible en el remitente', 6, true),
    ('SMTP_CONFIG', 'MAIL_MODE', 'auto', 'Modo de envío: auto, smtp o simulado', 7, true)
  ON CONFLICT (categoria, codigo) DO NOTHING;

  -- 3d. Columnas de prelación y orden de niveles en asignaturas
  IF to_regclass('public.asignaturas') IS NOT NULL THEN
    ALTER TABLE public.asignaturas
      ADD COLUMN IF NOT EXISTS nivel_orden INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE public.asignaturas
      ADD COLUMN IF NOT EXISTS prerrequisito_id INTEGER REFERENCES public.asignaturas(asignatura_id) ON DELETE SET NULL;

    UPDATE public.asignaturas
       SET nivel_orden = CASE
         WHEN nivel = 'Iniciación' THEN 1
         WHEN nivel = 'Profesionalización' THEN 2
         WHEN nivel = 'Especialización' THEN 3
         ELSE COALESCE(nivel_orden, 1)
       END
     WHERE nivel_orden IS NULL OR nivel_orden = 1;
  END IF;

  -- 3e. Agrupación multi-día en horarios_clase y estado académico en matriculas_horario
  IF to_regclass('public.horarios_clase') IS NOT NULL THEN
    ALTER TABLE public.horarios_clase
      ADD COLUMN IF NOT EXISTS grupo_codigo VARCHAR(60);

    UPDATE public.horarios_clase
       SET grupo_codigo = 'GRP-' || asignatura_id || '-' || COALESCE(docente_id::text, '0') || '-' ||
                          COALESCE(periodo_academico, '2026-II') || '-' ||
                          REPLACE(hora_inicio::text, ':', '') || '-' || REPLACE(hora_fin::text, ':', '')
     WHERE grupo_codigo IS NULL;
  END IF;

  IF to_regclass('public.matriculas_horario') IS NOT NULL THEN
    ALTER TABLE public.matriculas_horario
      ADD COLUMN IF NOT EXISTS estado_academico VARCHAR(20) NOT NULL DEFAULT 'CURSANDO';
    ALTER TABLE public.matriculas_horario
      ADD COLUMN IF NOT EXISTS nota_final NUMERIC(5,2);
  END IF;

  -- 4. Restricciones CHECK
  FOR r IN SELECT * FROM (VALUES
    ('insumos_costos',          'chk_insumo_costo_no_negativo',   'costo_unitario >= 0'),
    ('receta_version_insumos',  'chk_rvi_cantidad_no_negativa',   'cantidad >= 0'),
    ('receta_articulos_menaje', 'chk_menaje_cantidad_positiva',   'cantidad_requerida > 0'),
    ('recetas_versiones',       'chk_version_precio_no_negativo', 'precio_venta_sugerido IS NULL OR precio_venta_sugerido >= 0'),
    ('recetas',                 'chk_receta_porciones',           'porciones BETWEEN 1 AND 500'),
    ('cobros_obligaciones',     'chk_obl_montos_validos',         'monto_total >= 0 AND monto_pagado >= 0 AND recargo_acumulado >= 0'),
    ('cobros_obligaciones',     'chk_obl_pagado_no_excede_total', 'monto_pagado <= monto_total'),
    ('cobros_pagos',            'chk_pago_monto_positivo',        'monto > 0')
  ) AS t(tabla, nombre, condicion)
  LOOP
    IF to_regclass('public.' || r.tabla) IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = r.nombre) THEN
      EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I CHECK (%s) NOT VALID', r.tabla, r.nombre, r.condicion);
      RAISE NOTICE 'Restricción creada: %', r.nombre;
    END IF;
  END LOOP;
END $$;

