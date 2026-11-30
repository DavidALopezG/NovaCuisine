-- migracion_auditoria_2026-11-27.sql
-- Correcciones de integridad, compatibilidad con parámetros dinámicos e índices de rendimiento (k6 / ISO 25010).
-- Idempotente: se puede ejecutar múltiples veces sin errores.

DO $$
BEGIN
  -- 1. Liberar restricciones CHECK rígidas que chocan con parametros_sistema (ej. modalidad 'Virtual' o nuevos niveles)
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'horarios_clase_modalidad_check') THEN
    ALTER TABLE public.horarios_clase DROP CONSTRAINT horarios_clase_modalidad_check;
  END IF;

  IF to_regclass('public.horarios_clase') IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_horarios_modalidad_no_vacia') THEN
    ALTER TABLE public.horarios_clase
      ADD CONSTRAINT chk_horarios_modalidad_no_vacia CHECK (modalidad IS NULL OR LENGTH(TRIM(modalidad)) > 0) NOT VALID;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'asignaturas_nivel_check') THEN
    ALTER TABLE public.asignaturas DROP CONSTRAINT asignaturas_nivel_check;
  END IF;

  IF to_regclass('public.asignaturas') IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_asignaturas_nivel_no_vacio') THEN
    ALTER TABLE public.asignaturas
      ADD CONSTRAINT chk_asignaturas_nivel_no_vacio CHECK (nivel IS NULL OR LENGTH(TRIM(nivel)) > 0) NOT VALID;
  END IF;

  -- 2. Normalizar estado en cobros_obligaciones (corrige registros en minúsculas como 'Pagado' -> 'PAGADO')
  IF to_regclass('public.cobros_obligaciones') IS NOT NULL THEN
    UPDATE public.cobros_obligaciones
       SET estado = UPPER(TRIM(estado))
     WHERE estado IS NOT NULL
       AND estado <> UPPER(TRIM(estado));

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_obl_estado_valido') THEN
      ALTER TABLE public.cobros_obligaciones
        ADD CONSTRAINT chk_obl_estado_valido CHECK (estado IN ('PENDIENTE', 'PARCIAL', 'PAGADO')) NOT VALID;
    END IF;
  END IF;
END $$;

-- 3. Índices de rendimiento para consultas frecuentes del módulo de cobros y evaluación k6 (E1-E5)
CREATE INDEX IF NOT EXISTS idx_cobros_obl_est_estado
  ON public.cobros_obligaciones (estudiante_id, estado);

CREATE INDEX IF NOT EXISTS idx_cobros_obl_vencimiento
  ON public.cobros_obligaciones (fecha_vencimiento);

CREATE INDEX IF NOT EXISTS idx_cobros_obl_plan_id
  ON public.cobros_obligaciones (plan_id);

CREATE INDEX IF NOT EXISTS idx_cobros_pagos_obligacion_id
  ON public.cobros_pagos (obligacion_id);

CREATE INDEX IF NOT EXISTS idx_cobros_pagos_fecha_desc
  ON public.cobros_pagos (fecha_pago DESC);
