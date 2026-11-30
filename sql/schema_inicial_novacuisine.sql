--
-- PostgreSQL database dump
--

-- Dumped from database version 16.3
-- Dumped by pg_dump version 16.3

-- Started on 2026-11-11 22:44:44

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SET search_path TO public;
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- TOC entry 257 (class 1255 OID 64793)
-- Name: calcular_costo_version(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.calcular_costo_version(p_version_id integer) RETURNS numeric
    LANGUAGE plpgsql
    AS $$
DECLARE
    costo_total NUMERIC(10, 2);
BEGIN
    SELECT COALESCE(SUM(rvi.cantidad * ic.costo_unitario), 0)
    INTO costo_total
    FROM RECETA_VERSION_INSUMOS rvi
    JOIN INSUMOS_COSTOS ic ON rvi.insumo_id = ic.insumo_id
    WHERE rvi.version_id = p_version_id;

    RETURN costo_total;
END;
$$;


--
-- TOC entry 258 (class 1255 OID 64794)
-- Name: trigger_actualizar_costo(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.trigger_actualizar_costo() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE RECETAS_VERSIONES
    SET costo_unitario = calcular_costo_version(NEW.version_id)
    WHERE version_id = NEW.version_id;
    RETURN NEW;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- TOC entry 224 (class 1259 OID 64478)
-- Name: asignaturas; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.asignaturas (
    asignatura_id integer NOT NULL,
    nombre_asignatura character varying(100) NOT NULL,
    titulacion_id integer,
    nivel text,
    es_electiva boolean DEFAULT false NOT NULL,
    nivel_orden integer DEFAULT 1 NOT NULL,
    prerrequisito_id integer,
    CONSTRAINT asignaturas_nivel_check CHECK (((nivel IS NULL) OR (nivel = ANY (ARRAY['Iniciación'::text, 'Profesionalización'::text, 'Especialización'::text]))))
);


--
-- TOC entry 223 (class 1259 OID 64477)
-- Name: asignaturas_asignatura_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.asignaturas_asignatura_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5169 (class 0 OID 0)
-- Dependencies: 223
-- Name: asignaturas_asignatura_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.asignaturas_asignatura_id_seq OWNED BY public.asignaturas.asignatura_id;


--
-- TOC entry 252 (class 1259 OID 64948)
-- Name: cobros_ajustes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cobros_ajustes (
    ajuste_id integer NOT NULL,
    tipo character varying(20) NOT NULL,
    obligacion_id integer,
    plan_id integer,
    monto numeric(10,2),
    detalle character varying(400),
    usuario text,
    fecha timestamp without time zone DEFAULT now() NOT NULL
);


--
-- TOC entry 251 (class 1259 OID 64947)
-- Name: cobros_ajustes_ajuste_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cobros_ajustes_ajuste_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5170 (class 0 OID 0)
-- Dependencies: 251
-- Name: cobros_ajustes_ajuste_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cobros_ajustes_ajuste_id_seq OWNED BY public.cobros_ajustes.ajuste_id;


--
-- TOC entry 246 (class 1259 OID 64902)
-- Name: cobros_configuracion; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cobros_configuracion (
    id smallint DEFAULT 1 NOT NULL,
    recargo_activo boolean DEFAULT false NOT NULL,
    recargo_tipo character varying(12) DEFAULT 'PORCENTAJE'::character varying NOT NULL,
    recargo_valor numeric(8,2) DEFAULT 5 NOT NULL,
    recargo_tope_porcentaje numeric(6,2),
    recargo_desde date DEFAULT CURRENT_DATE NOT NULL,
    actualizado_en timestamp without time zone DEFAULT now() NOT NULL,
    actualizado_por text,
    CONSTRAINT cobros_configuracion_id_check CHECK ((id = 1)),
    CONSTRAINT cobros_configuracion_recargo_tipo_check CHECK (((recargo_tipo)::text = ANY ((ARRAY['PORCENTAJE'::character varying, 'FIJO'::character varying])::text[]))),
    CONSTRAINT cobros_configuracion_recargo_tope_porcentaje_check CHECK (((recargo_tope_porcentaje IS NULL) OR (recargo_tope_porcentaje > (0)::numeric))),
    CONSTRAINT cobros_configuracion_recargo_valor_check CHECK ((recargo_valor >= (0)::numeric))
);


--
-- TOC entry 250 (class 1259 OID 64930)
-- Name: cobros_notificaciones; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cobros_notificaciones (
    notificacion_id integer NOT NULL,
    estudiante_id character varying(10) NOT NULL,
    email character varying(160),
    asunto character varying(200) NOT NULL,
    estado character varying(10) NOT NULL,
    detalle character varying(300),
    enviado_por text,
    enviado_en timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT cobros_notificaciones_estado_check CHECK (((estado)::text = ANY ((ARRAY['ENVIADO'::character varying, 'SIMULADO'::character varying, 'ERROR'::character varying])::text[])))
);


--
-- TOC entry 249 (class 1259 OID 64929)
-- Name: cobros_notificaciones_notificacion_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cobros_notificaciones_notificacion_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5171 (class 0 OID 0)
-- Dependencies: 249
-- Name: cobros_notificaciones_notificacion_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cobros_notificaciones_notificacion_id_seq OWNED BY public.cobros_notificaciones.notificacion_id;


--
-- TOC entry 222 (class 1259 OID 64465)
-- Name: cobros_obligaciones; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cobros_obligaciones (
    obligacion_id integer NOT NULL,
    estudiante_id character varying(10) NOT NULL,
    fecha_vencimiento date NOT NULL,
    monto_total numeric(100,2) NOT NULL,
    monto_pagado numeric(100,2) DEFAULT 0.00,
    estado character varying(20) NOT NULL,
    fecha_pago timestamp without time zone,
    comprobante_ruta text,
    comprobante_monto_declarado numeric(10,2),
    comprobante_estado text,
    comprobante_fecha_subida timestamp without time zone,
    comprobante_observacion text,
    concepto character varying(120),
    plan_id integer,
    numero_cuota smallint,
    tipo character varying(12) DEFAULT 'OTRO'::character varying NOT NULL,
    monto_base numeric(10,2),
    recargo_acumulado numeric(10,2) DEFAULT 0 NOT NULL,
    recargo_meses_aplicados smallint DEFAULT 0 NOT NULL,
    CONSTRAINT chk_obl_tipo CHECK (((tipo)::text = ANY ((ARRAY['MATRICULA'::character varying, 'MENSUALIDAD'::character varying, 'OTRO'::character varying])::text[]))),
    CONSTRAINT cobros_obligaciones_comprobante_estado_check CHECK (((comprobante_estado IS NULL) OR (comprobante_estado = ANY (ARRAY['PENDIENTE'::text, 'APROBADO'::text, 'RECHAZADO'::text]))))
);


--
-- TOC entry 221 (class 1259 OID 64464)
-- Name: cobros_obligaciones_obligacion_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cobros_obligaciones_obligacion_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5172 (class 0 OID 0)
-- Dependencies: 221
-- Name: cobros_obligaciones_obligacion_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cobros_obligaciones_obligacion_id_seq OWNED BY public.cobros_obligaciones.obligacion_id;


--
-- TOC entry 245 (class 1259 OID 64882)
-- Name: cobros_pagos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cobros_pagos (
    pago_id integer NOT NULL,
    obligacion_id integer NOT NULL,
    monto numeric(10,2) NOT NULL,
    fecha_pago timestamp without time zone DEFAULT now() NOT NULL,
    registrado_por text,
    origen character varying(20) DEFAULT 'MANUAL'::character varying NOT NULL,
    metodo_pago character varying(30),
    lote uuid,
    CONSTRAINT cobros_pagos_monto_check CHECK ((monto > (0)::numeric))
);


--
-- TOC entry 244 (class 1259 OID 64881)
-- Name: cobros_pagos_pago_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cobros_pagos_pago_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5173 (class 0 OID 0)
-- Dependencies: 244
-- Name: cobros_pagos_pago_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cobros_pagos_pago_id_seq OWNED BY public.cobros_pagos.pago_id;


--
-- TOC entry 248 (class 1259 OID 64920)
-- Name: cobros_planes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cobros_planes (
    plan_id integer NOT NULL,
    estudiante_id character varying(10) NOT NULL,
    nombre character varying(120) NOT NULL,
    observacion character varying(300),
    creado_por text,
    creado_en timestamp without time zone DEFAULT now() NOT NULL
);


--
-- TOC entry 247 (class 1259 OID 64919)
-- Name: cobros_planes_plan_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cobros_planes_plan_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5174 (class 0 OID 0)
-- Dependencies: 247
-- Name: cobros_planes_plan_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cobros_planes_plan_id_seq OWNED BY public.cobros_planes.plan_id;


--
-- TOC entry 237 (class 1259 OID 64762)
-- Name: estudiante_receta_acceso; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.estudiante_receta_acceso (
    estudiante_id character varying(255) NOT NULL,
    receta_id integer NOT NULL,
    fecha_acceso timestamp without time zone DEFAULT CURRENT_TIMESTAMP
);


--
-- TOC entry 220 (class 1259 OID 64452)
-- Name: estudiantes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.estudiantes (
    estudiante_id character varying(10) NOT NULL,
    codigo_estudiante character varying(20) NOT NULL,
    nombre character varying(50) NOT NULL,
    apellido character varying(50) NOT NULL,
    email character varying(100),
    titulacion_id integer,
    fecha_ingreso timestamp without time zone,
    usuario_id character varying(255),
    cedula text,
    fecha_nacimiento date,
    foto_ruta text
);


--
-- TOC entry 241 (class 1259 OID 64812)
-- Name: horarios_clase; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.horarios_clase (
    horario_id integer NOT NULL,
    asignatura_id integer NOT NULL,
    docente_id character varying(10),
    dia_semana character varying(15) NOT NULL,
    hora_inicio time without time zone NOT NULL,
    hora_fin time without time zone NOT NULL,
    aula character varying(50),
    modalidad text DEFAULT 'Presencial'::text NOT NULL,
    periodo_academico character varying(30) DEFAULT '2026-II'::character varying NOT NULL,
    vigente boolean DEFAULT true NOT NULL,
    grupo_codigo character varying(60),
    CONSTRAINT horarios_clase_modalidad_check CHECK ((modalidad = ANY (ARRAY['Presencial'::text, 'Intensivo'::text])))
);


--
-- TOC entry 240 (class 1259 OID 64811)
-- Name: horarios_clase_horario_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.horarios_clase_horario_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5175 (class 0 OID 0)
-- Dependencies: 240
-- Name: horarios_clase_horario_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.horarios_clase_horario_id_seq OWNED BY public.horarios_clase.horario_id;


--
-- TOC entry 233 (class 1259 OID 64548)
-- Name: insumos_costos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.insumos_costos (
    insumo_id integer NOT NULL,
    nombre_insumo character varying(100) NOT NULL,
    costo_unitario numeric(10,4) NOT NULL,
    unidad_medida character varying(20) NOT NULL
);


--
-- TOC entry 232 (class 1259 OID 64547)
-- Name: insumos_costos_insumo_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.insumos_costos_insumo_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5176 (class 0 OID 0)
-- Dependencies: 232
-- Name: insumos_costos_insumo_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.insumos_costos_insumo_id_seq OWNED BY public.insumos_costos.insumo_id;


--
-- TOC entry 230 (class 1259 OID 64525)
-- Name: inventario_articulos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.inventario_articulos (
    articulo_id integer NOT NULL,
    nombre character varying(100) NOT NULL,
    tipo character varying(50) NOT NULL,
    stock_actual integer DEFAULT 0,
    ubicacion character varying(50)
);


--
-- TOC entry 229 (class 1259 OID 64524)
-- Name: inventario_articulos_articulo_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.inventario_articulos_articulo_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5177 (class 0 OID 0)
-- Dependencies: 229
-- Name: inventario_articulos_articulo_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.inventario_articulos_articulo_id_seq OWNED BY public.inventario_articulos.articulo_id;


--
-- TOC entry 243 (class 1259 OID 64844)
-- Name: matriculas_horario; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.matriculas_horario (
    matricula_id integer NOT NULL,
    horario_id integer NOT NULL,
    estudiante_id character varying NOT NULL,
    fecha_matricula timestamp without time zone DEFAULT now() NOT NULL,
    estado_academico character varying(20) DEFAULT 'CURSANDO'::character varying NOT NULL,
    nota_final numeric(5,2)
);


--
-- TOC entry 242 (class 1259 OID 64843)
-- Name: matriculas_horario_matricula_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.matriculas_horario_matricula_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5178 (class 0 OID 0)
-- Dependencies: 242
-- Name: matriculas_horario_matricula_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.matriculas_horario_matricula_id_seq OWNED BY public.matriculas_horario.matricula_id;


--
-- TOC entry 236 (class 1259 OID 64750)
-- Name: pagos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pagos (
    pago_id integer NOT NULL,
    obligacion_id integer NOT NULL,
    monto_pagado numeric(10,2) NOT NULL,
    fecha_pago date DEFAULT CURRENT_DATE NOT NULL,
    metodo_pago character varying(50),
    comprobante character varying(100),
    descripcion character varying(150)
);


--
-- TOC entry 235 (class 1259 OID 64749)
-- Name: pagos_pago_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.pagos_pago_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5179 (class 0 OID 0)
-- Dependencies: 235
-- Name: pagos_pago_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.pagos_pago_id_seq OWNED BY public.pagos.pago_id;


--
-- TOC entry 256 (class 1259 OID 64996)
-- Name: parametros_sistema; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.parametros_sistema (
    parametro_id integer NOT NULL,
    categoria character varying(50) NOT NULL,
    codigo character varying(80) NOT NULL,
    valor character varying(255) NOT NULL,
    descripcion character varying(250),
    orden integer DEFAULT 1 NOT NULL,
    activo boolean DEFAULT true NOT NULL,
    actualizado_en timestamp without time zone DEFAULT now() NOT NULL
);


--
-- TOC entry 255 (class 1259 OID 64995)
-- Name: parametros_sistema_parametro_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.parametros_sistema_parametro_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5180 (class 0 OID 0)
-- Dependencies: 255
-- Name: parametros_sistema_parametro_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.parametros_sistema_parametro_id_seq OWNED BY public.parametros_sistema.parametro_id;


--
-- TOC entry 231 (class 1259 OID 64532)
-- Name: receta_articulos_menaje; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.receta_articulos_menaje (
    version_id integer NOT NULL,
    articulo_id integer NOT NULL,
    cantidad_requerida integer NOT NULL
);


--
-- TOC entry 238 (class 1259 OID 64778)
-- Name: receta_version_insumos; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.receta_version_insumos (
    version_id integer NOT NULL,
    insumo_id integer NOT NULL,
    cantidad numeric(10,4) NOT NULL
);


--
-- TOC entry 226 (class 1259 OID 64487)
-- Name: recetas; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.recetas (
    receta_id integer NOT NULL,
    nombre character varying(150) NOT NULL,
    porciones integer NOT NULL,
    tiempo_prep_min integer,
    asignatura_id integer,
    usuario_creador_id character varying(50),
    fecha_creacion timestamp without time zone DEFAULT CURRENT_TIMESTAMP
);


--
-- TOC entry 225 (class 1259 OID 64486)
-- Name: recetas_receta_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.recetas_receta_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5181 (class 0 OID 0)
-- Dependencies: 225
-- Name: recetas_receta_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.recetas_receta_id_seq OWNED BY public.recetas.receta_id;


--
-- TOC entry 228 (class 1259 OID 64505)
-- Name: recetas_versiones; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.recetas_versiones (
    version_id integer NOT NULL,
    receta_id integer NOT NULL,
    numero_version character varying(10) NOT NULL,
    contenido_json text,
    costo_unitario numeric(10,2) DEFAULT 0.00,
    precio_venta_sugerido numeric(10,2) DEFAULT 0.00,
    estado character varying(20) DEFAULT 'BORRADOR'::character varying,
    fecha_version timestamp without time zone DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_recetas_versiones_estado CHECK (((estado)::text = ANY ((ARRAY['BORRADOR'::character varying, 'APROBADA'::character varying, 'REEMPLAZADA'::character varying])::text[])))
);


--
-- TOC entry 227 (class 1259 OID 64504)
-- Name: recetas_versiones_version_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.recetas_versiones_version_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5182 (class 0 OID 0)
-- Dependencies: 227
-- Name: recetas_versiones_version_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.recetas_versiones_version_id_seq OWNED BY public.recetas_versiones.version_id;


--
-- TOC entry 254 (class 1259 OID 64985)
-- Name: recuperacion_contrasena; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.recuperacion_contrasena (
    recuperacion_id integer NOT NULL,
    email character varying(120) NOT NULL,
    codigo_hash character varying(128) NOT NULL,
    expira_en timestamp without time zone NOT NULL,
    intentos integer DEFAULT 0 NOT NULL,
    usado boolean DEFAULT false NOT NULL,
    creado_en timestamp without time zone DEFAULT now() NOT NULL
);


--
-- TOC entry 253 (class 1259 OID 64984)
-- Name: recuperacion_contrasena_recuperacion_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.recuperacion_contrasena_recuperacion_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5183 (class 0 OID 0)
-- Dependencies: 253
-- Name: recuperacion_contrasena_recuperacion_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.recuperacion_contrasena_recuperacion_id_seq OWNED BY public.recuperacion_contrasena.recuperacion_id;


--
-- TOC entry 216 (class 1259 OID 64420)
-- Name: roles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.roles (
    rol_id integer NOT NULL,
    nombre_rol character varying(50) NOT NULL
);


--
-- TOC entry 215 (class 1259 OID 64419)
-- Name: roles_rol_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.roles_rol_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5184 (class 0 OID 0)
-- Dependencies: 215
-- Name: roles_rol_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.roles_rol_id_seq OWNED BY public.roles.rol_id;


--
-- TOC entry 219 (class 1259 OID 64444)
-- Name: titulaciones; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.titulaciones (
    titulacion_id integer NOT NULL,
    nombre_titulacion character varying(100) NOT NULL,
    tipo character varying(20),
    duracion_meses integer
);


--
-- TOC entry 218 (class 1259 OID 64443)
-- Name: titulaciones_titulacion_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.titulaciones_titulacion_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- TOC entry 5185 (class 0 OID 0)
-- Dependencies: 218
-- Name: titulaciones_titulacion_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.titulaciones_titulacion_id_seq OWNED BY public.titulaciones.titulacion_id;


--
-- TOC entry 217 (class 1259 OID 64428)
-- Name: usuarios; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usuarios (
    usuario_id character varying(10) NOT NULL,
    nombre_completo character varying(100) NOT NULL,
    email character varying(100) NOT NULL,
    contrasena_hash character varying(255) NOT NULL,
    rol_id integer NOT NULL,
    activo boolean DEFAULT true
);


--
-- TOC entry 234 (class 1259 OID 64631)
-- Name: usuarios_encriptados; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usuarios_encriptados (
    usuario_id character varying(10) NOT NULL,
    nombre_encriptado text NOT NULL,
    email_encriptado text NOT NULL,
    fecha_registro timestamp without time zone DEFAULT CURRENT_TIMESTAMP
);


--
-- TOC entry 239 (class 1259 OID 64806)
-- Name: vista_estado_cobros; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vista_estado_cobros AS
 SELECT e.estudiante_id,
    (((e.nombre)::text || ' '::text) || (e.apellido)::text) AS nombre_completo,
    co.obligacion_id,
    co.fecha_vencimiento,
    co.monto_total,
    co.monto_pagado,
    (co.monto_total - co.monto_pagado) AS saldo_pendiente,
        CASE
            WHEN (co.monto_pagado >= co.monto_total) THEN 'PAGADO'::text
            WHEN (co.fecha_vencimiento < CURRENT_DATE) THEN 'VENCIDO'::text
            ELSE 'PENDIENTE'::text
        END AS estado_calculado
   FROM (public.cobros_obligaciones co
     JOIN public.estudiantes e ON (((co.estudiante_id)::text = (e.estudiante_id)::text)));


--
-- TOC entry 4810 (class 2604 OID 64481)
-- Name: asignaturas asignatura_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asignaturas ALTER COLUMN asignatura_id SET DEFAULT nextval('public.asignaturas_asignatura_id_seq'::regclass);


--
-- TOC entry 4847 (class 2604 OID 64951)
-- Name: cobros_ajustes ajuste_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_ajustes ALTER COLUMN ajuste_id SET DEFAULT nextval('public.cobros_ajustes_ajuste_id_seq'::regclass);


--
-- TOC entry 4845 (class 2604 OID 64933)
-- Name: cobros_notificaciones notificacion_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_notificaciones ALTER COLUMN notificacion_id SET DEFAULT nextval('public.cobros_notificaciones_notificacion_id_seq'::regclass);


--
-- TOC entry 4805 (class 2604 OID 64468)
-- Name: cobros_obligaciones obligacion_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_obligaciones ALTER COLUMN obligacion_id SET DEFAULT nextval('public.cobros_obligaciones_obligacion_id_seq'::regclass);


--
-- TOC entry 4834 (class 2604 OID 64885)
-- Name: cobros_pagos pago_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_pagos ALTER COLUMN pago_id SET DEFAULT nextval('public.cobros_pagos_pago_id_seq'::regclass);


--
-- TOC entry 4843 (class 2604 OID 64923)
-- Name: cobros_planes plan_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_planes ALTER COLUMN plan_id SET DEFAULT nextval('public.cobros_planes_plan_id_seq'::regclass);


--
-- TOC entry 4827 (class 2604 OID 64815)
-- Name: horarios_clase horario_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.horarios_clase ALTER COLUMN horario_id SET DEFAULT nextval('public.horarios_clase_horario_id_seq'::regclass);


--
-- TOC entry 4822 (class 2604 OID 64551)
-- Name: insumos_costos insumo_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.insumos_costos ALTER COLUMN insumo_id SET DEFAULT nextval('public.insumos_costos_insumo_id_seq'::regclass);


--
-- TOC entry 4820 (class 2604 OID 64528)
-- Name: inventario_articulos articulo_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inventario_articulos ALTER COLUMN articulo_id SET DEFAULT nextval('public.inventario_articulos_articulo_id_seq'::regclass);


--
-- TOC entry 4831 (class 2604 OID 64847)
-- Name: matriculas_horario matricula_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.matriculas_horario ALTER COLUMN matricula_id SET DEFAULT nextval('public.matriculas_horario_matricula_id_seq'::regclass);


--
-- TOC entry 4824 (class 2604 OID 64753)
-- Name: pagos pago_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pagos ALTER COLUMN pago_id SET DEFAULT nextval('public.pagos_pago_id_seq'::regclass);


--
-- TOC entry 4853 (class 2604 OID 64999)
-- Name: parametros_sistema parametro_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.parametros_sistema ALTER COLUMN parametro_id SET DEFAULT nextval('public.parametros_sistema_parametro_id_seq'::regclass);


--
-- TOC entry 4813 (class 2604 OID 64490)
-- Name: recetas receta_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas ALTER COLUMN receta_id SET DEFAULT nextval('public.recetas_receta_id_seq'::regclass);


--
-- TOC entry 4815 (class 2604 OID 64508)
-- Name: recetas_versiones version_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas_versiones ALTER COLUMN version_id SET DEFAULT nextval('public.recetas_versiones_version_id_seq'::regclass);


--
-- TOC entry 4849 (class 2604 OID 64988)
-- Name: recuperacion_contrasena recuperacion_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recuperacion_contrasena ALTER COLUMN recuperacion_id SET DEFAULT nextval('public.recuperacion_contrasena_recuperacion_id_seq'::regclass);


--
-- TOC entry 4802 (class 2604 OID 64423)
-- Name: roles rol_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.roles ALTER COLUMN rol_id SET DEFAULT nextval('public.roles_rol_id_seq'::regclass);


--
-- TOC entry 4804 (class 2604 OID 64447)
-- Name: titulaciones titulacion_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.titulaciones ALTER COLUMN titulacion_id SET DEFAULT nextval('public.titulaciones_titulacion_id_seq'::regclass);


--
-- TOC entry 5132 (class 0 OID 64478)
-- Dependencies: 224
-- Data for Name: asignaturas; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('6', 'Cata de Vinos y Maridaje Culinario', '3', 'Especialización', 't', '3', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('5', 'Chocolatería Fina y Bombonería de Autor', '2', 'Profesionalización', 'f', '2', '12');
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('1', 'Técnicas Culinarias Fundamentales', '1', NULL, 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('4', 'Masas Fermentadas y Panadería Rústica', '2', NULL, 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('3', 'Cocina Ecuatoriana de Autor y Vanguardia', '1', 'Iniciación', 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('2', 'Cocina Francesa y Europea Clásica', '1', 'Iniciación', 't', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('7', 'Técnicas Culinarias Fundamentales', '3', 'Iniciación', 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('8', 'Cocteleria', '4', 'Iniciación', 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('9', 'Cocteleria II', '4', 'Iniciación', 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('10', 'Barismo inicio', '4', 'Iniciación', 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('11', 'Cocteleria III', '4', 'Iniciación', 'f', '1', NULL);
INSERT INTO public.asignaturas (asignatura_id, nombre_asignatura, titulacion_id, nivel, es_electiva, nivel_orden, prerrequisito_id) VALUES ('12', 'Chocolateria Basico', '2', 'Iniciación', 'f', '1', NULL);


--
-- TOC entry 5159 (class 0 OID 64948)
-- Dependencies: 252
-- Data for Name: cobros_ajustes; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.cobros_ajustes (ajuste_id, tipo, obligacion_id, plan_id, monto, detalle, usuario, fecha) VALUES ('1', 'EDICION', '13', NULL, NULL, 'concepto "null" → "Primer pago"', '1720000001', '2026-10-06 21:05:10.352393');
INSERT INTO public.cobros_ajustes (ajuste_id, tipo, obligacion_id, plan_id, monto, detalle, usuario, fecha) VALUES ('2', 'EDICION', '13', NULL, NULL, 'base $350.00 → $360.00', '1720000001', '2026-10-06 21:05:48.616961');


--
-- TOC entry 5153 (class 0 OID 64902)
-- Dependencies: 246
-- Data for Name: cobros_configuracion; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.cobros_configuracion (id, recargo_activo, recargo_tipo, recargo_valor, recargo_tope_porcentaje, recargo_desde, actualizado_en, actualizado_por) VALUES ('1', 'f', 'PORCENTAJE', '5.00', NULL, '2026-10-06', '2026-10-06 20:53:53.752185', NULL);


--
-- TOC entry 5157 (class 0 OID 64930)
-- Dependencies: 250
-- Data for Name: cobros_notificaciones; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.cobros_notificaciones (notificacion_id, estudiante_id, email, asunto, estado, detalle, enviado_por, enviado_en) VALUES ('1', '1750000003', 'valentina.paredes@novacuisine.com', 'NovaCuisine: tienes 1 pago(s) vencido(s) por $350.00', 'SIMULADO', 'Modo simulado: no se envió ningún correo real.', '1720000001', '2026-10-06 21:03:29.081781');
INSERT INTO public.cobros_notificaciones (notificacion_id, estudiante_id, email, asunto, estado, detalle, enviado_por, enviado_en) VALUES ('2', '1750000003', 'valentina.paredes@novacuisine.com', 'NovaCuisine: tienes 1 pago(s) vencido(s) por $200.00', 'SIMULADO', 'Modo simulado: no se envió ningún correo real.', '1720000001', '2026-10-10 02:58:16.796447');
INSERT INTO public.cobros_notificaciones (notificacion_id, estudiante_id, email, asunto, estado, detalle, enviado_por, enviado_en) VALUES ('3', '2100108121', 'gala@ex.com', 'NovaCuisine: tienes 1 pago(s) vencido(s) por $20.00', 'SIMULADO', 'Modo simulado: no se envió ningún correo real.', '1720000001', '2026-11-10 15:42:29.561922');
INSERT INTO public.cobros_notificaciones (notificacion_id, estudiante_id, email, asunto, estado, detalle, enviado_por, enviado_en) VALUES ('4', '1750000005', 'camila.salazar@novacuisine.com', 'NovaCuisine: tienes 1 pago(s) vencido(s) por $114.11', 'SIMULADO', 'Modo simulado: no se envió ningún correo real.', '1720000001', '2026-11-10 15:42:29.569353');
INSERT INTO public.cobros_notificaciones (notificacion_id, estudiante_id, email, asunto, estado, detalle, enviado_por, enviado_en) VALUES ('5', '2100108127', 'das@exadsa.comerddt', 'NovaCuisine: tienes 1 pago(s) vencido(s) por $0.00', 'SIMULADO', 'Modo simulado: no se envió ningún correo real.', '1720000001', '2026-11-10 15:42:29.573013');
INSERT INTO public.cobros_notificaciones (notificacion_id, estudiante_id, email, asunto, estado, detalle, enviado_por, enviado_en) VALUES ('6', '1750000003', 'valentina.paredes@novacuisine.com', 'NovaCuisine: tienes 1 pago(s) vencido(s) por $200.00', 'SIMULADO', 'Modo simulado: no se envió ningún correo real.', '1720000001', '2026-11-10 15:42:29.577052');


--
-- TOC entry 5130 (class 0 OID 64465)
-- Dependencies: 222
-- Data for Name: cobros_obligaciones; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('20', '2100108121', '2026-10-20', '20.00', '20.00', 'PAGADO', '2026-11-10 15:55:06.894068', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '20.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('21', '1750000004', '2026-11-10', '350.00', '350.00', 'PAGADO', '2026-11-10 16:49:28.498276', NULL, NULL, NULL, NULL, NULL, 'Matrícula', '1', '1', 'MATRICULA', '350.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('28', '1750000004', '2027-06-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:31.863745', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 7 - junio 2027', '1', '8', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('27', '1750000004', '2027-05-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:34.502301', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 6 - mayo 2027', '1', '7', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('22', '1750000004', '2026-12-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:38.139732', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 1 - diciembre 2026', '1', '2', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('23', '1750000004', '2027-01-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:53.861149', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 2 - enero 2027', '1', '3', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('24', '1750000004', '2027-02-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:56.52944', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 3 - febrero 2027', '1', '4', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('25', '1750000004', '2027-03-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:57.082126', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 4 - marzo 2027', '1', '5', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('26', '1750000004', '2027-04-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:57.592443', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 5 - abril 2027', '1', '6', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('29', '1750000004', '2027-07-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:58.076034', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 8 - julio 2027', '1', '9', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('30', '1750000004', '2027-08-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:58.600948', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 9 - agosto 2027', '1', '10', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('31', '1750000004', '2027-09-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:59.084215', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 10 - septiembre 2027', '1', '11', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('32', '1750000004', '2027-10-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:49:59.576086', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 11 - octubre 2027', '1', '12', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('33', '1750000004', '2027-11-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:00.080189', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 12 - noviembre 2027', '1', '13', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('34', '1750000004', '2027-12-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:00.477444', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 13 - diciembre 2027', '1', '14', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('35', '1750000004', '2028-01-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:00.841576', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 14 - enero 2028', '1', '15', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('2', '2100108127', '2026-02-26', '200.00', '200.00', 'Pagado', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '200.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('1', '1750000001', '2026-02-15', '450.00', '450.00', 'PAGADO', '2026-02-10 00:00:00', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '450.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('4', '1750000002', '2026-02-15', '450.00', '450.00', 'PAGADO', '2026-02-14 00:00:00', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '450.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('9', '1750000004', '2026-02-15', '450.00', '450.00', 'PAGADO', '2026-02-05 00:00:00', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '450.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('36', '1750000004', '2028-02-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:01.009214', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 15 - febrero 2028', '1', '16', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('37', '1750000004', '2028-03-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:01.328726', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 16 - marzo 2028', '1', '17', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('7', '1750000003', '2025-12-15', '280.00', '280.00', 'PAGADO', '2026-08-20 06:21:43.735262', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('11', '1750000001', '2026-05-14', '280.00', '280.00', 'PAGADO', '2026-08-20 06:21:52.237271', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('3', '1750000001', '2026-04-15', '280.00', '280.00', 'PAGADO', '2026-08-20 06:22:02.916654', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('17', '1750000005', '2026-08-29', '150.00', '150.00', 'PAGADO', '2026-08-20 06:26:19.851956', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('16', '1750000006', '2026-11-18', '280.00', '180.00', 'PARCIAL', '2026-11-11 17:56:57.564948', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('19', '1750000003', '2026-01-21', '280.00', '280.00', 'PAGADO', '2026-10-04 16:23:22.143895', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('8', '1750000003', '2026-01-15', '280.00', '280.00', 'PAGADO', '2026-10-05 03:50:26.926616', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('12', '1750000002', '2026-05-14', '280.00', '280.00', 'PAGADO', '2026-10-05 03:51:46.211514', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '280.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('5', '2100108121', '2026-08-29', '150.00', '150.00', 'PAGADO', '2026-10-05 03:54:07.304656', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('6', '0650287386', '2026-08-29', '350.00', '350.00', 'PAGADO', '2026-10-05 03:57:08.840022', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '350.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('10', '1750000005', '2026-09-30', '400.00', '400.00', 'PAGADO', '2026-10-05 03:58:23.716267', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '400.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('15', '1750000005', '2026-07-14', '400.00', '400.00', 'PAGADO', '2026-10-05 03:59:14.933132', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '400.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('13', '1750000003', '2026-06-29', '360.00', '160.00', 'PARCIAL', '2026-10-06 21:06:10.788794', NULL, NULL, NULL, NULL, NULL, 'Primer pago', NULL, NULL, 'OTRO', '360.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('18', '1750000005', '2026-08-29', '150.00', '35.89', 'PARCIAL', '2026-10-10 02:57:32.242593', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('14', '1750000004', '2026-06-29', '350.00', '350.00', 'PAGADO', '2026-11-09 21:26:08.250659', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'OTRO', '350.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('38', '1750000004', '2028-04-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:01.713955', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 17 - abril 2028', '1', '18', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('39', '1750000004', '2028-05-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:01.917989', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 18 - mayo 2028', '1', '19', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('40', '1750000004', '2028-06-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:02.236247', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 19 - junio 2028', '1', '20', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('41', '1750000004', '2028-07-09', '150.00', '150.00', 'PAGADO', '2026-11-10 16:50:02.530706', NULL, NULL, NULL, NULL, NULL, 'Mensualidad 20 - julio 2028', '1', '21', 'MENSUALIDAD', '150.00', '0.00', '0');
INSERT INTO public.cobros_obligaciones (obligacion_id, estudiante_id, fecha_vencimiento, monto_total, monto_pagado, estado, fecha_pago, comprobante_ruta, comprobante_monto_declarado, comprobante_estado, comprobante_fecha_subida, comprobante_observacion, concepto, plan_id, numero_cuota, tipo, monto_base, recargo_acumulado, recargo_meses_aplicados) VALUES ('42', '0650287386', '2026-12-31', '120.00', '0.00', 'PENDIENTE', NULL, NULL, NULL, NULL, NULL, NULL, 'Uniforme cocina', NULL, NULL, 'OTRO', '120.00', '0.00', '0');


--
-- TOC entry 5152 (class 0 OID 64882)
-- Dependencies: 245
-- Data for Name: cobros_pagos; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('1', '11', '280.00', '2026-08-20 06:21:52.237271', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('2', '17', '150.00', '2026-08-20 06:26:19.851956', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('3', '12', '230.00', '2026-08-20 06:27:23.608136', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('4', '2', '200.00', '2026-10-05 03:49:31.155253', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('5', '5', '20.00', '2026-08-19 04:22:14.156173', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('6', '19', '280.00', '2026-10-04 16:23:22.143895', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('7', '4', '450.00', '2026-02-14 00:00:00', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('8', '1', '450.00', '2026-02-10 00:00:00', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('9', '3', '280.00', '2026-08-20 06:22:02.916654', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('10', '9', '450.00', '2026-02-05 00:00:00', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('11', '7', '280.00', '2026-08-20 06:21:43.735262', NULL, 'MIGRADO', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('12', '5', '130.00', '2026-10-05 03:54:07.304656', '1720000001', 'MANUAL', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('13', '6', '350.00', '2026-10-05 03:57:08.840022', '1720000001', 'MANUAL', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('14', '10', '400.00', '2026-10-05 03:58:23.716267', '1720000001', 'MANUAL', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('15', '15', '400.00', '2026-10-05 03:59:14.933132', '1720000001', 'MANUAL', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('16', '13', '150.00', '2026-10-06 21:05:33.88484', '1720000001', 'MANUAL', 'EFECTIVO', '8839ddac-ac7a-4c76-90b7-40e9c699584c');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('17', '13', '10.00', '2026-10-06 21:06:10.788794', '1720000001', 'MANUAL', 'OTRO', '165efdee-d3bd-4df9-8836-a62f49dcd48e');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('18', '18', '10.00', '2026-10-10 02:57:07.094489', '1720000001', 'MANUAL', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('19', '18', '25.89', '2026-10-10 02:57:32.242593', '1720000001', 'MANUAL', NULL, NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('20', '14', '350.00', '2026-11-09 21:26:08.250659', '1720000001', 'MANUAL', 'EFECTIVO', '994a0ca7-cdf3-4973-8ddc-2d9d0ad28b99');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('21', '20', '20.00', '2026-11-10 15:55:06.894068', '1720000001', 'MANUAL', 'EFECTIVO', 'e75d5ad5-b6c9-4634-9705-8bcb27980b3c');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('22', '21', '350.00', '2026-11-10 16:49:28.498276', '1720000001', 'MANUAL', 'EFECTIVO', NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('23', '28', '150.00', '2026-11-10 16:49:31.863745', '1720000001', 'MANUAL', 'EFECTIVO', NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('24', '27', '150.00', '2026-11-10 16:49:34.502301', '1720000001', 'MANUAL', 'EFECTIVO', NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('25', '22', '150.00', '2026-11-10 16:49:38.139732', '1720000001', 'MANUAL', 'DEUNA', NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('26', '23', '100.00', '2026-11-10 16:49:46.789379', '1720000001', 'MANUAL', 'EFECTIVO', NULL);
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('27', '23', '50.00', '2026-11-10 16:49:53.861149', '1720000001', 'MANUAL', 'EFECTIVO', '04ae20aa-a9dd-4d96-974f-963dcf1dec32');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('28', '24', '150.00', '2026-11-10 16:49:56.52944', '1720000001', 'MANUAL', 'EFECTIVO', 'dabc9c93-3a13-4d3b-909c-6bdb621614e3');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('29', '25', '150.00', '2026-11-10 16:49:57.082126', '1720000001', 'MANUAL', 'EFECTIVO', '23f197fa-1655-441f-8785-9105980b5615');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('30', '26', '150.00', '2026-11-10 16:49:57.592443', '1720000001', 'MANUAL', 'EFECTIVO', '7c0d8e37-96d3-4744-80a5-abd5853674b5');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('31', '29', '150.00', '2026-11-10 16:49:58.076034', '1720000001', 'MANUAL', 'EFECTIVO', '1e79b2b7-5080-48ef-8223-07cd1d84bbb4');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('32', '30', '150.00', '2026-11-10 16:49:58.600948', '1720000001', 'MANUAL', 'EFECTIVO', '4e434b61-83bf-4804-b50a-9ef8917e5564');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('33', '31', '150.00', '2026-11-10 16:49:59.084215', '1720000001', 'MANUAL', 'EFECTIVO', 'd9cad778-0562-4a2d-8728-3792efca8bf4');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('34', '32', '150.00', '2026-11-10 16:49:59.576086', '1720000001', 'MANUAL', 'EFECTIVO', 'f5733f5e-be53-47e1-b9e9-7732c4ea71da');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('35', '33', '150.00', '2026-11-10 16:50:00.080189', '1720000001', 'MANUAL', 'EFECTIVO', '4dc2c820-1c75-484b-b369-66c675731910');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('36', '34', '150.00', '2026-11-10 16:50:00.477444', '1720000001', 'MANUAL', 'EFECTIVO', '09a2ccd0-0814-4b1d-af15-0b994a8f9f88');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('37', '35', '150.00', '2026-11-10 16:50:00.841576', '1720000001', 'MANUAL', 'EFECTIVO', 'a612b194-fc1e-4c2f-853d-651f7542ea9a');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('38', '36', '150.00', '2026-11-10 16:50:01.009214', '1720000001', 'MANUAL', 'EFECTIVO', '35773008-7780-48ee-b3cb-aa1cd5df2679');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('39', '37', '150.00', '2026-11-10 16:50:01.328726', '1720000001', 'MANUAL', 'EFECTIVO', 'ff2f1614-f3b0-452a-91d2-d776d20df0be');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('40', '38', '150.00', '2026-11-10 16:50:01.713955', '1720000001', 'MANUAL', 'EFECTIVO', '260c42f8-1f34-4de6-9688-e1e1246f857e');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('41', '39', '150.00', '2026-11-10 16:50:01.917989', '1720000001', 'MANUAL', 'EFECTIVO', '1e74086a-a421-4b61-bc2f-42eac5fc46a1');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('42', '40', '150.00', '2026-11-10 16:50:02.236247', '1720000001', 'MANUAL', 'EFECTIVO', 'b571f09b-b9da-4755-995b-df4a8c9ef510');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('43', '41', '150.00', '2026-11-10 16:50:02.530706', '1720000001', 'MANUAL', 'EFECTIVO', 'b1715789-876d-434a-9877-ec47c1df2c1f');
INSERT INTO public.cobros_pagos (pago_id, obligacion_id, monto, fecha_pago, registrado_por, origen, metodo_pago, lote) VALUES ('44', '16', '180.00', '2026-11-11 17:56:57.564948', '1720000001', 'MANUAL', 'EFECTIVO', NULL);


--
-- TOC entry 5155 (class 0 OID 64920)
-- Dependencies: 248
-- Data for Name: cobros_planes; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.cobros_planes (plan_id, estudiante_id, nombre, observacion, creado_por, creado_en) VALUES ('1', '1750000004', 'Plan Vacacional', NULL, '1720000001', '2026-11-09 21:30:53.639915');


--
-- TOC entry 5145 (class 0 OID 64762)
-- Dependencies: 237
-- Data for Name: estudiante_receta_acceso; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('0605056831', '1', '2026-06-18 12:46:52.123541');
INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('1750000001', '1', '2026-08-19 04:29:24.174637');
INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('1750000002', '1', '2026-08-19 04:29:24.174637');
INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('1750000003', '1', '2026-08-19 04:29:24.174637');
INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('1750000005', '1', '2026-08-21 00:23:59.403239');
INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('1750000005', '5', '2026-08-21 00:31:13.801113');
INSERT INTO public.estudiante_receta_acceso (estudiante_id, receta_id, fecha_acceso) VALUES ('0650287386', '5', '2026-08-26 02:59:55.746264');


--
-- TOC entry 5128 (class 0 OID 64452)
-- Dependencies: 220
-- Data for Name: estudiantes; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('2100108121', 'EST-032', 'David', 'Lopez', 'gala@ex.com', '1', '2001-02-21 00:00:00', '2100108121', '2100108121', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('2100108127', 'EST-16911', 'Monica', 'Galandadad3', 'das@exadsa.comerddt', '1', '2025-11-26 06:35:16.916732', '2100108127', '2100108127', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('1750000001', 'EST-00101', 'Ana Sofía', 'Torres', 'ana.torres@novacuisine.com', '1', '2026-01-15 00:00:00', '1750000001', '1750000001', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('1750000002', 'EST-00102', 'Mateo Sebastián', 'Morales', 'mateo.morales@novacuisine.com', '1', '2026-01-15 00:00:00', '1750000002', '1750000002', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('1750000003', 'EST-00103', 'Valentina Rocío', 'Paredes', 'valentina.paredes@novacuisine.com', '2', '2025-09-10 00:00:00', '1750000003', '1750000003', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('1750000004', 'EST-00104', 'Diego Alejandro', 'Castro', 'diego.castro@novacuisine.com', '2', '2025-09-10 00:00:00', '1750000004', '1750000004', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('1750000006', 'EST-00106', 'Lucas Gabriel', 'Romero', 'lucas.romero@novacuisine.com', '1', '2026-02-01 00:00:00', '1750000006', '1750000006', NULL, NULL);
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('0605056831', 'EST-78192', 'Duncan', 'Willy', 'duncan@gingangu.com', '1', '2026-04-29 19:42:58.19311', '0605056831', '0605056831', NULL, '/uploads/estudiantes/1791600860020-234471031.jpg');
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('1750000005', 'EST-00105', 'Camila Isabel', 'Salazar', 'camila.salazar@novacuisine.com', '3', '2026-02-01 00:00:00', '1750000005', '1750000005', NULL, '/uploads/estudiantes/1791600877711-293135650.png');
INSERT INTO public.estudiantes (estudiante_id, codigo_estudiante, nombre, apellido, email, titulacion_id, fecha_ingreso, usuario_id, cedula, fecha_nacimiento, foto_ruta) VALUES ('0650287386', 'EST-74443', 'Alejandra', 'Oquendo', 'alejandradaniela052006@gmail.com', '1', '2026-04-28 16:27:54.447898', '0650287386', '0650287386', NULL, NULL);


--
-- TOC entry 5148 (class 0 OID 64812)
-- Dependencies: 241
-- Data for Name: horarios_clase; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('1', '1', '2100108126', 'Lunes', '00:51:00', '00:52:00', 'Cocina centro', 'Presencial', '2026-II', 't', 'GRP-1-2100108126-2026-II-005100-005200');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('2', '1', '2100108126', 'Martes', '13:53:00', '13:54:00', 'Centro', 'Presencial', '2026-II', 't', 'GRP-1-2100108126-2026-II-135300-135400');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('3', '1', '2100108126', 'Martes', '17:20:00', '19:20:00', 'Cocina centro', 'Presencial', '2026-II', 't', 'GRP-1-2100108126-2026-II-172000-192000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('4', '4', '1720000004', 'Jueves', '08:00:00', '12:00:00', 'Taller de Panadería Artesanal', 'Presencial', '2026-II', 't', 'GRP-4-1720000004-2026-II-080000-120000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('5', '5', '1720000004', 'Viernes', '14:00:00', '18:00:00', 'Taller de Pastelería Fría', 'Presencial', '2026-II', 't', 'GRP-5-1720000004-2026-II-140000-180000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('6', '6', '1720000003', 'Sábado', '09:00:00', '13:00:00', 'Laboratorio de Bebidas', 'Presencial', '2026-II', 't', 'GRP-6-1720000003-2026-II-090000-130000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('7', '4', '1720000002', 'Lunes', '10:28:00', '12:28:00', 'Sala medio', 'Presencial', '2026-II', 't', 'GRP-4-1720000002-2026-II-102800-122800');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('9', '3', '1720000002', 'Miércoles', '07:09:00', '09:09:00', 'Central', 'Presencial', '2026-II', 't', 'GRP-3-1720000002-2026-II-070900-090900');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('10', '4', '1720000002', 'Lunes', '17:00:00', '20:00:00', NULL, 'Presencial', '2026-II', 't', 'GRP-4-1720000002-2026-II-170000-200000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('11', '11', '1720000002', 'Lunes', '14:00:00', '16:00:00', 'Bar', 'Presencial', '2026-II', 't', 'GRP-11-1720000002-2026-II-140000-160000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('12', '11', '1720000002', 'Miércoles', '14:00:00', '16:00:00', 'Bar', 'Presencial', '2026-II', 't', 'GRP-11-1720000002-2026-II-140000-160000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('13', '11', '1720000002', 'Viernes', '14:00:00', '16:00:00', 'Bar', 'Presencial', '2026-II', 't', 'GRP-11-1720000002-2026-II-140000-160000');
INSERT INTO public.horarios_clase (horario_id, asignatura_id, docente_id, dia_semana, hora_inicio, hora_fin, aula, modalidad, periodo_academico, vigente, grupo_codigo) VALUES ('14', '6', '1720000002', 'Sábado', '18:51:00', '20:52:00', NULL, 'Presencial', '2026-Ik', 'f', 'GRP-6-575298-43');


--
-- TOC entry 5141 (class 0 OID 64548)
-- Dependencies: 233
-- Data for Name: insumos_costos; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('1', 'Harina de Trigo Especial 000', '1.2000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('2', 'Mantequilla sin Sal 82% MG', '4.5000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('3', 'Chocolate Cobertura 70% Cacao', '14.0000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('4', 'Crema de Leche 35% MG', '3.8000', 'litro');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('5', 'Lomo Fino de Res Premium', '11.5000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('6', 'Aceite de Oliva Extra Virgen', '9.0000', 'litro');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('7', 'Sal en Escamas Marina', '2.5000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('8', 'Huevos Frescos AAA', '0.1800', 'unidad');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('9', 'Azúcar Blanca Refinada', '1.1000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('10', 'Levadura Fresca de Panadería', '3.0000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('11', 'Vainilla Natural en Vaina', '2.5000', 'unidad');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('12', 'Camarón Pelado y Desvenado', '8.5000', 'kg');
INSERT INTO public.insumos_costos (insumo_id, nombre_insumo, costo_unitario, unidad_medida) VALUES ('13', 'Harina trigo', '2.0000', 'g');


--
-- TOC entry 5138 (class 0 OID 64525)
-- Dependencies: 230
-- Data for Name: inventario_articulos; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- TOC entry 5150 (class 0 OID 64844)
-- Dependencies: 243
-- Data for Name: matriculas_horario; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('1', '1', '2100108121', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('2', '1', '2100108127', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('3', '1', '0650287386', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('4', '1', '0605056831', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('5', '1', '1750000001', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('6', '1', '1750000002', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('7', '1', '1750000006', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('8', '2', '2100108121', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('9', '2', '2100108127', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('10', '2', '0650287386', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('11', '2', '0605056831', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('12', '2', '1750000001', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('13', '2', '1750000002', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('14', '2', '1750000006', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('15', '3', '2100108121', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('16', '3', '2100108127', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('17', '3', '0650287386', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('18', '3', '0605056831', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('19', '3', '1750000001', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('20', '3', '1750000002', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('21', '3', '1750000006', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('22', '4', '1750000003', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('23', '4', '1750000004', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('24', '5', '1750000003', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('25', '5', '1750000004', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('26', '6', '1750000005', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('27', '7', '1750000003', '2026-08-21 19:06:04.18048', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('29', '7', '1750000004', '2026-08-22 20:06:49.350703', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('33', '9', '0605056831', '2026-08-22 20:10:07.54972', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('34', '9', '0650287386', '2026-08-22 20:10:10.66161', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('36', '9', '2100108121', '2026-08-22 20:10:19.335944', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('39', '9', '1750000001', '2026-08-22 20:10:56.197834', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('43', '9', '1750000005', '2026-08-22 20:28:40.711262', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('44', '7', '1750000005', '2026-10-04 16:26:25.075601', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('45', '10', '1750000005', '2026-10-04 16:28:12.498317', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('46', '13', '1750000002', '2026-11-09 21:46:36.253301', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('47', '13', '1750000001', '2026-11-09 21:46:44.27822', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('48', '13', '1750000004', '2026-11-09 21:46:53.58672', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('49', '13', '1750000005', '2026-11-09 21:52:22.360388', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('50', '12', '1750000002', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('51', '11', '1750000002', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('52', '12', '1750000001', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('53', '11', '1750000001', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('54', '12', '1750000004', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('55', '11', '1750000004', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('56', '12', '1750000005', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);
INSERT INTO public.matriculas_horario (matricula_id, horario_id, estudiante_id, fecha_matricula, estado_academico, nota_final) VALUES ('57', '11', '1750000005', '2026-11-10 16:17:55.935323', 'CURSANDO', NULL);


--
-- TOC entry 5144 (class 0 OID 64750)
-- Dependencies: 236
-- Data for Name: pagos; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- TOC entry 5163 (class 0 OID 64996)
-- Dependencies: 256
-- Data for Name: parametros_sistema; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('1', 'MODALIDAD', 'PRESENCIAL', 'Presencial', 'Clases presenciales en taller/aula', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('2', 'MODALIDAD', 'INTENSIVO', 'Intensivo', 'Modalidad intensiva de jornada concentrada', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('3', 'MODALIDAD', 'VIRTUAL', 'Virtual', 'Clases teóricas o demostrativas en línea', '3', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('4', 'TIPO_TITULACION', 'TITULACION', 'Titulación', 'Programa completo de carrera gastronómica', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('5', 'TIPO_TITULACION', 'CERTIFICACION', 'Certificación', 'Curso o certificación especializada', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('6', 'NIVEL_ACADEMICO', 'NIVEL_1', 'Iniciación', 'Nivel 1 - Fundamentos e Iniciación (Orden 1)', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('7', 'NIVEL_ACADEMICO', 'NIVEL_2', 'Profesionalización', 'Nivel 2 - Profesionalización (Exige Nivel 1 aprobado)', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('8', 'NIVEL_ACADEMICO', 'NIVEL_3', 'Especialización', 'Nivel 3 - Especialización (Exige Nivel 2 aprobado)', '3', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('9', 'METODO_PAGO', 'EFECTIVO', 'EFECTIVO', 'Pago en efectivo en caja', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('10', 'METODO_PAGO', 'TRANSFERENCIA', 'TRANSFERENCIA', 'Transferencia bancaria', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('11', 'METODO_PAGO', 'DEUNA', 'DEUNA', 'Pago electrónico mediante Deuna', '3', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('12', 'METODO_PAGO', 'OTRO', 'OTRO', 'Otro medio de pago autorizado', '4', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('13', 'PERIODO_ACADEMICO', '2026-I', '2026-I', 'Primer periodo académico 2026', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('14', 'PERIODO_ACADEMICO', '2026-II', '2026-II', 'Segundo periodo académico 2026', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('15', 'PERIODO_ACADEMICO', '2027-I', '2027-I', 'Primer periodo académico 2027', '3', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('16', 'UNIDAD_MEDIDA', 'GRAMOS', 'gramos', 'Gramos (g)', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('17', 'UNIDAD_MEDIDA', 'KILOGRAMOS', 'kilogramos', 'Kilogramos (kg)', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('18', 'UNIDAD_MEDIDA', 'ML', 'ml', 'Mililitros (ml)', '3', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('19', 'UNIDAD_MEDIDA', 'LITROS', 'litros', 'Litros (l)', '4', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('20', 'UNIDAD_MEDIDA', 'UNIDAD', 'unidad', 'Unidades (u)', '5', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('21', 'CONFIG_GENERAL', 'CUPO_MAXIMO_HORARIO', '6', 'Cupo máximo de estudiantes por grupo/horario', '1', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('22', 'CONFIG_GENERAL', 'PERIODO_ACTIVO', '2026-II', 'Periodo académico activo por defecto', '2', 't', '2026-11-10 16:16:59.628196');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('61', 'PERIODO_ACADEMICO', 'PERIODO_3', 'Periodo 3', NULL, '4', 't', '2026-11-10 16:42:52.108208');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('28', 'SMTP_CONFIG', 'SMTP_PASS', '', 'Contraseña de aplicación SMTP', '5', 't', '2026-11-11 14:26:21.519022');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('24', 'SMTP_CONFIG', 'SMTP_HOST', 'smtppro.zoho.com', 'Servidor SMTP (ej. smtp.gmail.com)', '1', 't', '2026-11-11 14:27:33.338217');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('25', 'SMTP_CONFIG', 'SMTP_PORT', '587', 'Puerto SMTP (587 para TLS, 465 para SSL)', '2', 't', '2026-11-11 14:27:33.39252');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('26', 'SMTP_CONFIG', 'SMTP_SECURE', 'false', 'Usar SSL directo (true solo para puerto 465)', '3', 't', '2026-11-11 14:27:33.424258');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('27', 'SMTP_CONFIG', 'SMTP_USER', 'lopez.david@bytebloomec.com', 'Usuario / Correo remitente SMTP', '4', 't', '2026-11-11 14:27:33.425269');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('29', 'SMTP_CONFIG', 'MAIL_FROM', '', 'Nombre y correo visible en el remitente', '6', 't', '2026-11-11 14:27:33.425843');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('30', 'SMTP_CONFIG', 'MAIL_MODE', 'auto', 'Modo de envío: auto, smtp o simulado', '7', 't', '2026-11-11 14:27:33.426324');
INSERT INTO public.parametros_sistema (parametro_id, categoria, codigo, valor, descripcion, orden, activo, actualizado_en) VALUES ('23', 'CONFIG_GENERAL', 'NOTIFICAR_MORA_AUTO', 'false', 'Enviar notificación por correo al detectar mora', '3', 't', '2026-11-11 14:27:33.426754');


--
-- TOC entry 5139 (class 0 OID 64532)
-- Dependencies: 231
-- Data for Name: receta_articulos_menaje; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- TOC entry 5146 (class 0 OID 64778)
-- Dependencies: 238
-- Data for Name: receta_version_insumos; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('1', '1', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('1', '2', '0.5000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('1', '8', '2.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('1', '9', '0.1000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('1', '10', '0.0400');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('5', '6', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('5', '10', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('5', '8', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('6', '6', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('6', '8', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('6', '10', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('7', '6', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('7', '8', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('7', '10', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('11', '6', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('11', '8', '1.0000');
INSERT INTO public.receta_version_insumos (version_id, insumo_id, cantidad) VALUES ('11', '10', '1.0000');


--
-- TOC entry 5134 (class 0 OID 64487)
-- Dependencies: 226
-- Data for Name: recetas; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.recetas (receta_id, nombre, porciones, tiempo_prep_min, asignatura_id, usuario_creador_id, fecha_creacion) VALUES ('1', 'Croissants Franceses Artesanales', '12', '180', '1', '0650287386', '2026-06-17 05:16:30.805912');
INSERT INTO public.recetas (receta_id, nombre, porciones, tiempo_prep_min, asignatura_id, usuario_creador_id, fecha_creacion) VALUES ('5', 'Pan Masa madre', '1', '15', '4', '1720000002', '2026-08-21 00:30:57.364295');


--
-- TOC entry 5136 (class 0 OID 64505)
-- Dependencies: 228
-- Data for Name: recetas_versiones; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.recetas_versiones (version_id, receta_id, numero_version, contenido_json, costo_unitario, precio_venta_sugerido, estado, fecha_version) VALUES ('1', '1', '1.0', NULL, '4.04', '0.00', 'APROBADA', '2026-06-17 05:16:30.805912');
INSERT INTO public.recetas_versiones (version_id, receta_id, numero_version, contenido_json, costo_unitario, precio_venta_sugerido, estado, fecha_version) VALUES ('5', '5', '1.0', '{"pasos":["Mezclar ingredientes","agregar agua","hornear","comer"]}', '12.18', '0.00', 'REEMPLAZADA', '2026-08-21 00:30:57.364295');
INSERT INTO public.recetas_versiones (version_id, receta_id, numero_version, contenido_json, costo_unitario, precio_venta_sugerido, estado, fecha_version) VALUES ('6', '5', '1.1', '{"pasos":["cocinar","comer"]}', '12.18', '0.00', 'REEMPLAZADA', '2026-08-21 00:34:56.301499');
INSERT INTO public.recetas_versiones (version_id, receta_id, numero_version, contenido_json, costo_unitario, precio_venta_sugerido, estado, fecha_version) VALUES ('7', '5', '1.2', '{"pasos":["Mezclar","cocinar"]}', '12.18', '0.00', 'REEMPLAZADA', '2026-08-22 00:13:46.668439');
INSERT INTO public.recetas_versiones (version_id, receta_id, numero_version, contenido_json, costo_unitario, precio_venta_sugerido, estado, fecha_version) VALUES ('11', '5', '1.3', '{"pasos":["Mezclar","cocinar","moler"]}', '12.18', '0.00', 'APROBADA', '2026-10-05 04:15:36.774781');


--
-- TOC entry 5161 (class 0 OID 64985)
-- Dependencies: 254
-- Data for Name: recuperacion_contrasena; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.recuperacion_contrasena (recuperacion_id, email, codigo_hash, expira_en, intentos, usado, creado_en) VALUES ('1', 'escoffier@novacuisine.com', '4514be9c4524814585f7d58b2cc88ea5a62e8ac4b1a5e4f863aded35d77bf482', '2026-11-10 15:49:33.324008', '0', 't', '2026-11-10 15:34:33.324008');
INSERT INTO public.recuperacion_contrasena (recuperacion_id, email, codigo_hash, expira_en, intentos, usado, creado_en) VALUES ('2', 'admin@novacuisine.com', 'b91d8a160ada17f79b46e0969b5ca961f31bf6a8f81f9f35f7cf5dc36d821f3f', '2026-11-10 16:50:57.609707', '0', 't', '2026-11-10 16:35:57.609707');
INSERT INTO public.recuperacion_contrasena (recuperacion_id, email, codigo_hash, expira_en, intentos, usado, creado_en) VALUES ('3', 'alejandradaniela052006@gmail.com', 'da9cbbdaa38e6548a6ef558e82c6655b64e3624b420a3af6b74050a2c6879b9a', '2026-11-11 18:14:00.219964', '0', 't', '2026-11-11 17:59:00.219964');


--
-- TOC entry 5124 (class 0 OID 64420)
-- Dependencies: 216
-- Data for Name: roles; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.roles (rol_id, nombre_rol) VALUES ('1', 'Administrador');
INSERT INTO public.roles (rol_id, nombre_rol) VALUES ('2', 'Profesor');
INSERT INTO public.roles (rol_id, nombre_rol) VALUES ('3', 'Estudiante');


--
-- TOC entry 5127 (class 0 OID 64444)
-- Dependencies: 219
-- Data for Name: titulaciones; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.titulaciones (titulacion_id, nombre_titulacion, tipo, duracion_meses) VALUES ('2', 'Pastelería y Panadería Profesional', 'Titulación', '6');
INSERT INTO public.titulaciones (titulacion_id, nombre_titulacion, tipo, duracion_meses) VALUES ('3', 'Gestión de Alimentos y Bebidas (Sommelier y Barista)', 'Titulación', '12');
INSERT INTO public.titulaciones (titulacion_id, nombre_titulacion, tipo, duracion_meses) VALUES ('1', 'Gastronomía y Artes Culinarias', 'Titulación', '12');
INSERT INTO public.titulaciones (titulacion_id, nombre_titulacion, tipo, duracion_meses) VALUES ('4', 'Barismo', 'Certificación', '15');


--
-- TOC entry 5125 (class 0 OID 64428)
-- Dependencies: 217
-- Data for Name: usuarios; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108125', 'Monica Galandada', 'das@exadsa.comerd', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 'f');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1720000002', 'Auguste Escoffier', 'escoffier@novacuisine.com', '$2b$10$qxhJnnyMiP3Ie.I/GexVY.lBHZEIWnYAG01XoI82.yYAo0fqmFoAq', '2', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1720000001', 'Carlos Mendoza', 'admin@novacuisine.com', '$2b$10$VZgD6Xhpx43EO6qWE9tA7egjxBySX8CiMbEWPlQ6l2qVl5Ta/tALC', '1', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('0650287386', 'Alejandra Oquendo', 'alejandradaniela052006@gmail.com', '$2b$10$OvmY6pw2I5cd6peBH4u9h.uW4UH9AeBXdWs99GUmTA8QyqraOYbLS', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108121', 'Monica Galan', 'das@exa.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '1', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108122', 'Monica Galan', 'das@exadsa.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108123', 'Monica Galanda', 'das@exadsa.come', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108124', 'Monica Galandad', 'das@exadsa.comer', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108127', 'Monica Galandadad3', 'das@exadsa.comerddt', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('2100108126', 'Monica Galandadad', 'das@exadsa.comerdd', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '2', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('0605056831', 'Duncan Willy', 'duncan@gingangu.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '1', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1720000003', 'Paul Bocuse', 'bocuse@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '2', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1720000004', 'Dominique Ansel', 'ansel@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '2', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1750000001', 'Ana Sofía Torres', 'ana.torres@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1750000002', 'Mateo Sebastián Morales', 'mateo.morales@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1750000003', 'Valentina Rocío Paredes', 'valentina.paredes@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1750000004', 'Diego Alejandro Castro', 'diego.castro@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1750000006', 'Lucas Gabriel Romero', 'lucas.romero@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');
INSERT INTO public.usuarios (usuario_id, nombre_completo, email, contrasena_hash, rol_id, activo) VALUES ('1750000005', 'Camila Isabel Salazar', 'camila.salazar@novacuisine.com', '$2b$10$kq5DKJxxTlyWOoHPFwl9X.BEaVrbA2pGegwSAnAu2gY7qp6JwtRLm', '3', 't');


--
-- TOC entry 5142 (class 0 OID 64631)
-- Dependencies: 234
-- Data for Name: usuarios_encriptados; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('2100108122', '4CN8IcjawnB7WTMNkew57w==', 'bOncxoI8nP1lfAvxMRQfPg==', '2025-11-26 01:26:02.552');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('2100108123', 'LKuXw9w7PD1VjWik7betgw==', 'q7f0z5Skd2y/iyzecjY6sQ==', '2025-11-26 01:30:48.618');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('2100108124', 'uABuzFGjDiAvgkfm8QvGdA==', 'usfSL7w02e2nWxVycyQ8LFaC8Xjj+1tYcIDdkMMetWc=', '2025-11-26 01:31:23.953');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('2100108125', 'TbembF5PdeB6Injhv8t6lgldv8OepPICGsaDv0gl970=', 'usfSL7w02e2nWxVycyQ8LNKZnPcj3T5Ggavs65302G4=', '2025-11-26 01:32:31.469');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('2100108126', 'TbembF5PdeB6Injhv8t6ljoc01N//bjmWic+E01XYw0=', 'usfSL7w02e2nWxVycyQ8LJMUPg3xnmKNkjutT2Qv8qg=', '2025-11-26 01:34:32.368');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('2100108127', 'TbembF5PdeB6Injhv8t6linWb357Wt10eYADozilO8c=', 'usfSL7w02e2nWxVycyQ8LAzCsQ4zcL2x+HwA3THAujA=', '2025-11-26 01:35:16.909');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('0650287386', 'abOnmdIuPaV0+v89vWlWSAHs1jm5iaH6C7VKNYXtVNI=', 'z1JZNZnkzymOjEWxw9B+Zzp+wY+Njh2IYE+xDCrJG6o=', '2026-04-28 11:27:54.439');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('0605056831', 'PieZrPazyNx9b2OIRo2TWw==', 'w0ubH+q+q1DUTVmicCR+xKquyQOkSlU4Kiza0TMwgOk=', '2026-04-29 14:42:58.187');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1720000001', 'o4x2CLijWZDrd36x9CDBiA==', 'uIn47eoi7Fq4Mzj1BFhcH8hrPL0Uw8pXbz+lBZD7kbA=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1720000002', 'in9TiwXbH8bg1cm0IceGQFoPfSG5RS+VCfeCAXmGw3g=', 'nc0aG3zrKREljUgEJCjHrqNywlb1OMdePeS4fi8/clI=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1720000003', 'Dw+pfmfhI4jFn9kGyQ1mdg==', 'yEziNuu1uqZ5+3CIZsO6AU3H97MwkLZdvs6Wi9Soe28=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1720000004', 'mB1QUcJgKx10E1HTmKRvYg==', 'Qq9uJpUq2fGJCkY/d5oQGQXL8gG4pmjA95vxTjmoW88=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1750000001', 'rwGzXN/OpPSk4ydWJK0GjGKMOmoK3IqCUCc+Hd5oHao=', 'oO3WFrinVd9HUwpqF6eumET9LeKovwYHFpYdjUTYeOI=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1750000002', 'A6b2cq5LW3gsd7CJ+a+yB7JZeZn4u3SHoLB+kMgcluc=', 'o0jusmS7oS9UHBLf5ag+L9Y8ZM5K4oOK2KgSX/AMgO8=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1750000003', 'n529rc+xAXxD+9O5VhvbbGGfauzd5gKmjMdRne2ig3o=', 'RChKigYDjOwrr1SVK+zbEzHpOKlnCZhuV5ZPxBGyccerDn2r6cPEx776rlB+zlcE', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1750000004', 'YkBAl0Otxg5LaYuBcUH8v/dk56qa3pEzqfgtI3bWZak=', 'QDn1z+JoouWRie2OJcyj3WdbnX3sPW4RroDvGWdBOU8=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1750000005', '061IkxIaaTewb12yYJcvNocWE3zg2YUeJUqvz4gkqOo=', '8pGZoxwWk0bPAcS1Hv0XNRT4cHxbM3qw/UBTotvT/hY=', '2026-08-19 04:29:24.174637');
INSERT INTO public.usuarios_encriptados (usuario_id, nombre_encriptado, email_encriptado, fecha_registro) VALUES ('1750000006', '0NGHipINw6yc9sSgAS7dizBliB9QyjmB1lioZdPE9Hc=', 'j3kj/Agd1/SoFN+gOeIBWPtyjkVOFpLFFhDO1na68Eo=', '2026-08-19 04:29:24.174637');


--
-- TOC entry 5186 (class 0 OID 0)
-- Dependencies: 223
-- Name: asignaturas_asignatura_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.asignaturas_asignatura_id_seq', 12, true);


--
-- TOC entry 5187 (class 0 OID 0)
-- Dependencies: 251
-- Name: cobros_ajustes_ajuste_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.cobros_ajustes_ajuste_id_seq', 2, true);


--
-- TOC entry 5188 (class 0 OID 0)
-- Dependencies: 249
-- Name: cobros_notificaciones_notificacion_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.cobros_notificaciones_notificacion_id_seq', 6, true);


--
-- TOC entry 5189 (class 0 OID 0)
-- Dependencies: 221
-- Name: cobros_obligaciones_obligacion_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.cobros_obligaciones_obligacion_id_seq', 42, true);


--
-- TOC entry 5190 (class 0 OID 0)
-- Dependencies: 244
-- Name: cobros_pagos_pago_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.cobros_pagos_pago_id_seq', 44, true);


--
-- TOC entry 5191 (class 0 OID 0)
-- Dependencies: 247
-- Name: cobros_planes_plan_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.cobros_planes_plan_id_seq', 1, true);


--
-- TOC entry 5192 (class 0 OID 0)
-- Dependencies: 240
-- Name: horarios_clase_horario_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.horarios_clase_horario_id_seq', 14, true);


--
-- TOC entry 5193 (class 0 OID 0)
-- Dependencies: 232
-- Name: insumos_costos_insumo_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.insumos_costos_insumo_id_seq', 13, true);


--
-- TOC entry 5194 (class 0 OID 0)
-- Dependencies: 229
-- Name: inventario_articulos_articulo_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.inventario_articulos_articulo_id_seq', 1, false);


--
-- TOC entry 5195 (class 0 OID 0)
-- Dependencies: 242
-- Name: matriculas_horario_matricula_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.matriculas_horario_matricula_id_seq', 81, true);


--
-- TOC entry 5196 (class 0 OID 0)
-- Dependencies: 235
-- Name: pagos_pago_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.pagos_pago_id_seq', 1, false);


--
-- TOC entry 5197 (class 0 OID 0)
-- Dependencies: 255
-- Name: parametros_sistema_parametro_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.parametros_sistema_parametro_id_seq', 314, true);


--
-- TOC entry 5198 (class 0 OID 0)
-- Dependencies: 225
-- Name: recetas_receta_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.recetas_receta_id_seq', 6, true);


--
-- TOC entry 5199 (class 0 OID 0)
-- Dependencies: 227
-- Name: recetas_versiones_version_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.recetas_versiones_version_id_seq', 11, true);


--
-- TOC entry 5200 (class 0 OID 0)
-- Dependencies: 253
-- Name: recuperacion_contrasena_recuperacion_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.recuperacion_contrasena_recuperacion_id_seq', 3, true);


--
-- TOC entry 5201 (class 0 OID 0)
-- Dependencies: 215
-- Name: roles_rol_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.roles_rol_id_seq', 1, false);


--
-- TOC entry 5202 (class 0 OID 0)
-- Dependencies: 218
-- Name: titulaciones_titulacion_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.titulaciones_titulacion_id_seq', 4, true);


--
-- TOC entry 4902 (class 2606 OID 64483)
-- Name: asignaturas asignaturas_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asignaturas
    ADD CONSTRAINT asignaturas_pkey PRIMARY KEY (asignatura_id);


--
-- TOC entry 4869 (class 2606 OID 64970)
-- Name: insumos_costos chk_insumo_costo_no_negativo; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.insumos_costos
    ADD CONSTRAINT chk_insumo_costo_no_negativo CHECK ((costo_unitario >= (0)::numeric)) NOT VALID;


--
-- TOC entry 4868 (class 2606 OID 64972)
-- Name: receta_articulos_menaje chk_menaje_cantidad_positiva; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.receta_articulos_menaje
    ADD CONSTRAINT chk_menaje_cantidad_positiva CHECK ((cantidad_requerida > 0)) NOT VALID;


--
-- TOC entry 4857 (class 2606 OID 64899)
-- Name: cobros_obligaciones chk_obl_monto_total_pos; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.cobros_obligaciones
    ADD CONSTRAINT chk_obl_monto_total_pos CHECK ((monto_total > (0)::numeric)) NOT VALID;


--
-- TOC entry 4858 (class 2606 OID 64975)
-- Name: cobros_obligaciones chk_obl_montos_validos; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.cobros_obligaciones
    ADD CONSTRAINT chk_obl_montos_validos CHECK (((monto_total >= (0)::numeric) AND (monto_pagado >= (0)::numeric) AND (recargo_acumulado >= (0)::numeric))) NOT VALID;


--
-- TOC entry 4859 (class 2606 OID 64976)
-- Name: cobros_obligaciones chk_obl_pagado_no_excede_total; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.cobros_obligaciones
    ADD CONSTRAINT chk_obl_pagado_no_excede_total CHECK ((monto_pagado <= monto_total)) NOT VALID;


--
-- TOC entry 4860 (class 2606 OID 64900)
-- Name: cobros_obligaciones chk_obl_pagado_rango; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.cobros_obligaciones
    ADD CONSTRAINT chk_obl_pagado_rango CHECK (((monto_pagado >= (0)::numeric) AND (monto_pagado <= monto_total))) NOT VALID;


--
-- TOC entry 4861 (class 2606 OID 64966)
-- Name: cobros_obligaciones chk_obl_recargo_pos; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.cobros_obligaciones
    ADD CONSTRAINT chk_obl_recargo_pos CHECK ((recargo_acumulado >= (0)::numeric)) NOT VALID;


--
-- TOC entry 4872 (class 2606 OID 64977)
-- Name: cobros_pagos chk_pago_monto_positivo; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.cobros_pagos
    ADD CONSTRAINT chk_pago_monto_positivo CHECK ((monto > (0)::numeric)) NOT VALID;


--
-- TOC entry 4865 (class 2606 OID 64974)
-- Name: recetas chk_receta_porciones; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.recetas
    ADD CONSTRAINT chk_receta_porciones CHECK (((porciones >= 1) AND (porciones <= 500))) NOT VALID;


--
-- TOC entry 4870 (class 2606 OID 64971)
-- Name: receta_version_insumos chk_rvi_cantidad_no_negativa; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.receta_version_insumos
    ADD CONSTRAINT chk_rvi_cantidad_no_negativa CHECK ((cantidad >= (0)::numeric)) NOT VALID;


--
-- TOC entry 4867 (class 2606 OID 64973)
-- Name: recetas_versiones chk_version_precio_no_negativo; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.recetas_versiones
    ADD CONSTRAINT chk_version_precio_no_negativo CHECK (((precio_venta_sugerido IS NULL) OR (precio_venta_sugerido >= (0)::numeric))) NOT VALID;


--
-- TOC entry 4947 (class 2606 OID 64956)
-- Name: cobros_ajustes cobros_ajustes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_ajustes
    ADD CONSTRAINT cobros_ajustes_pkey PRIMARY KEY (ajuste_id);


--
-- TOC entry 4939 (class 2606 OID 64918)
-- Name: cobros_configuracion cobros_configuracion_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_configuracion
    ADD CONSTRAINT cobros_configuracion_pkey PRIMARY KEY (id);


--
-- TOC entry 4944 (class 2606 OID 64939)
-- Name: cobros_notificaciones cobros_notificaciones_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_notificaciones
    ADD CONSTRAINT cobros_notificaciones_pkey PRIMARY KEY (notificacion_id);


--
-- TOC entry 4897 (class 2606 OID 64471)
-- Name: cobros_obligaciones cobros_obligaciones_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_obligaciones
    ADD CONSTRAINT cobros_obligaciones_pkey PRIMARY KEY (obligacion_id);


--
-- TOC entry 4936 (class 2606 OID 64892)
-- Name: cobros_pagos cobros_pagos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_pagos
    ADD CONSTRAINT cobros_pagos_pkey PRIMARY KEY (pago_id);


--
-- TOC entry 4941 (class 2606 OID 64928)
-- Name: cobros_planes cobros_planes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_planes
    ADD CONSTRAINT cobros_planes_pkey PRIMARY KEY (plan_id);


--
-- TOC entry 4924 (class 2606 OID 64767)
-- Name: estudiante_receta_acceso estudiante_receta_acceso_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiante_receta_acceso
    ADD CONSTRAINT estudiante_receta_acceso_pkey PRIMARY KEY (estudiante_id, receta_id);


--
-- TOC entry 4893 (class 2606 OID 64979)
-- Name: estudiantes estudiantes_codigo_estudiante_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiantes
    ADD CONSTRAINT estudiantes_codigo_estudiante_key UNIQUE (codigo_estudiante);


--
-- TOC entry 4895 (class 2606 OID 64456)
-- Name: estudiantes estudiantes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiantes
    ADD CONSTRAINT estudiantes_pkey PRIMARY KEY (estudiante_id);


--
-- TOC entry 4928 (class 2606 OID 64817)
-- Name: horarios_clase horarios_clase_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.horarios_clase
    ADD CONSTRAINT horarios_clase_pkey PRIMARY KEY (horario_id);


--
-- TOC entry 4916 (class 2606 OID 64555)
-- Name: insumos_costos insumos_costos_nombre_insumo_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.insumos_costos
    ADD CONSTRAINT insumos_costos_nombre_insumo_key UNIQUE (nombre_insumo);


--
-- TOC entry 4918 (class 2606 OID 64553)
-- Name: insumos_costos insumos_costos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.insumos_costos
    ADD CONSTRAINT insumos_costos_pkey PRIMARY KEY (insumo_id);


--
-- TOC entry 4912 (class 2606 OID 64531)
-- Name: inventario_articulos inventario_articulos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inventario_articulos
    ADD CONSTRAINT inventario_articulos_pkey PRIMARY KEY (articulo_id);


--
-- TOC entry 4932 (class 2606 OID 64854)
-- Name: matriculas_horario matriculas_horario_horario_id_estudiante_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.matriculas_horario
    ADD CONSTRAINT matriculas_horario_horario_id_estudiante_id_key UNIQUE (horario_id, estudiante_id);


--
-- TOC entry 4934 (class 2606 OID 64852)
-- Name: matriculas_horario matriculas_horario_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.matriculas_horario
    ADD CONSTRAINT matriculas_horario_pkey PRIMARY KEY (matricula_id);


--
-- TOC entry 4922 (class 2606 OID 64756)
-- Name: pagos pagos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pagos
    ADD CONSTRAINT pagos_pkey PRIMARY KEY (pago_id);


--
-- TOC entry 4952 (class 2606 OID 65006)
-- Name: parametros_sistema parametros_sistema_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.parametros_sistema
    ADD CONSTRAINT parametros_sistema_pkey PRIMARY KEY (parametro_id);


--
-- TOC entry 4914 (class 2606 OID 64536)
-- Name: receta_articulos_menaje receta_articulos_menaje_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.receta_articulos_menaje
    ADD CONSTRAINT receta_articulos_menaje_pkey PRIMARY KEY (version_id, articulo_id);


--
-- TOC entry 4926 (class 2606 OID 64782)
-- Name: receta_version_insumos receta_version_insumos_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.receta_version_insumos
    ADD CONSTRAINT receta_version_insumos_pkey PRIMARY KEY (version_id, insumo_id);


--
-- TOC entry 4906 (class 2606 OID 64493)
-- Name: recetas recetas_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas
    ADD CONSTRAINT recetas_pkey PRIMARY KEY (receta_id);


--
-- TOC entry 4908 (class 2606 OID 64516)
-- Name: recetas_versiones recetas_versiones_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas_versiones
    ADD CONSTRAINT recetas_versiones_pkey PRIMARY KEY (version_id);


--
-- TOC entry 4910 (class 2606 OID 64518)
-- Name: recetas_versiones recetas_versiones_receta_id_numero_version_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas_versiones
    ADD CONSTRAINT recetas_versiones_receta_id_numero_version_key UNIQUE (receta_id, numero_version);


--
-- TOC entry 4950 (class 2606 OID 64993)
-- Name: recuperacion_contrasena recuperacion_contrasena_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recuperacion_contrasena
    ADD CONSTRAINT recuperacion_contrasena_pkey PRIMARY KEY (recuperacion_id);


--
-- TOC entry 4880 (class 2606 OID 64427)
-- Name: roles roles_nombre_rol_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_nombre_rol_key UNIQUE (nombre_rol);


--
-- TOC entry 4882 (class 2606 OID 64425)
-- Name: roles roles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_pkey PRIMARY KEY (rol_id);


--
-- TOC entry 4888 (class 2606 OID 64451)
-- Name: titulaciones titulaciones_nombre_titulacion_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.titulaciones
    ADD CONSTRAINT titulaciones_nombre_titulacion_key UNIQUE (nombre_titulacion);


--
-- TOC entry 4890 (class 2606 OID 64449)
-- Name: titulaciones titulaciones_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.titulaciones
    ADD CONSTRAINT titulaciones_pkey PRIMARY KEY (titulacion_id);


--
-- TOC entry 4904 (class 2606 OID 64981)
-- Name: asignaturas uq_asignaturas_nombre_titulacion; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asignaturas
    ADD CONSTRAINT uq_asignaturas_nombre_titulacion UNIQUE (nombre_asignatura, titulacion_id);


--
-- TOC entry 4954 (class 2606 OID 65008)
-- Name: parametros_sistema uq_parametros_categoria_codigo; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.parametros_sistema
    ADD CONSTRAINT uq_parametros_categoria_codigo UNIQUE (categoria, codigo);


--
-- TOC entry 4884 (class 2606 OID 64437)
-- Name: usuarios usuarios_email_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usuarios
    ADD CONSTRAINT usuarios_email_key UNIQUE (email);


--
-- TOC entry 4920 (class 2606 OID 64645)
-- Name: usuarios_encriptados usuarios_encriptados_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usuarios_encriptados
    ADD CONSTRAINT usuarios_encriptados_pkey PRIMARY KEY (usuario_id);


--
-- TOC entry 4886 (class 2606 OID 64612)
-- Name: usuarios usuarios_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usuarios
    ADD CONSTRAINT usuarios_pkey PRIMARY KEY (usuario_id);


--
-- TOC entry 4891 (class 1259 OID 64877)
-- Name: estudiantes_cedula_unica_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX estudiantes_cedula_unica_idx ON public.estudiantes USING btree (cedula) WHERE (cedula IS NOT NULL);


--
-- TOC entry 4945 (class 1259 OID 64941)
-- Name: idx_cobros_notif_estudiante; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_cobros_notif_estudiante ON public.cobros_notificaciones USING btree (estudiante_id, enviado_en DESC);


--
-- TOC entry 4898 (class 1259 OID 64968)
-- Name: idx_cobros_obl_est_venc; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_cobros_obl_est_venc ON public.cobros_obligaciones USING btree (estudiante_id, fecha_vencimiento);


--
-- TOC entry 4899 (class 1259 OID 64967)
-- Name: idx_cobros_obl_plan; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_cobros_obl_plan ON public.cobros_obligaciones USING btree (plan_id);


--
-- TOC entry 4937 (class 1259 OID 64898)
-- Name: idx_cobros_pagos_obligacion; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_cobros_pagos_obligacion ON public.cobros_pagos USING btree (obligacion_id);


--
-- TOC entry 4942 (class 1259 OID 64940)
-- Name: idx_cobros_planes_estudiante; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_cobros_planes_estudiante ON public.cobros_planes USING btree (estudiante_id);


--
-- TOC entry 4929 (class 1259 OID 64865)
-- Name: idx_matriculas_horario_estudiante; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_matriculas_horario_estudiante ON public.matriculas_horario USING btree (estudiante_id);


--
-- TOC entry 4930 (class 1259 OID 64866)
-- Name: idx_matriculas_horario_horario; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_matriculas_horario_horario ON public.matriculas_horario USING btree (horario_id);


--
-- TOC entry 4948 (class 1259 OID 64994)
-- Name: idx_recuperacion_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_recuperacion_email ON public.recuperacion_contrasena USING btree (lower((email)::text));


--
-- TOC entry 4900 (class 1259 OID 64969)
-- Name: uq_cobros_obl_plan_cuota; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_cobros_obl_plan_cuota ON public.cobros_obligaciones USING btree (plan_id, numero_cuota) WHERE (plan_id IS NOT NULL);


--
-- TOC entry 4978 (class 2620 OID 64795)
-- Name: receta_version_insumos trg_costo_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_costo_version AFTER INSERT OR UPDATE ON public.receta_version_insumos FOR EACH ROW EXECUTE FUNCTION public.trigger_actualizar_costo();


--
-- TOC entry 4960 (class 2606 OID 65010)
-- Name: asignaturas asignaturas_prerrequisito_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asignaturas
    ADD CONSTRAINT asignaturas_prerrequisito_id_fkey FOREIGN KEY (prerrequisito_id) REFERENCES public.asignaturas(asignatura_id) ON DELETE SET NULL;


--
-- TOC entry 4961 (class 2606 OID 64744)
-- Name: asignaturas asignaturas_titulacion_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asignaturas
    ADD CONSTRAINT asignaturas_titulacion_id_fkey FOREIGN KEY (titulacion_id) REFERENCES public.titulaciones(titulacion_id);


--
-- TOC entry 4958 (class 2606 OID 64472)
-- Name: cobros_obligaciones cobros_obligaciones_estudiante_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_obligaciones
    ADD CONSTRAINT cobros_obligaciones_estudiante_id_fkey FOREIGN KEY (estudiante_id) REFERENCES public.estudiantes(estudiante_id);


--
-- TOC entry 4959 (class 2606 OID 64960)
-- Name: cobros_obligaciones cobros_obligaciones_plan_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_obligaciones
    ADD CONSTRAINT cobros_obligaciones_plan_id_fkey FOREIGN KEY (plan_id) REFERENCES public.cobros_planes(plan_id) ON DELETE RESTRICT;


--
-- TOC entry 4976 (class 2606 OID 64893)
-- Name: cobros_pagos cobros_pagos_obligacion_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_pagos
    ADD CONSTRAINT cobros_pagos_obligacion_id_fkey FOREIGN KEY (obligacion_id) REFERENCES public.cobros_obligaciones(obligacion_id) ON DELETE RESTRICT;


--
-- TOC entry 4968 (class 2606 OID 64768)
-- Name: estudiante_receta_acceso estudiante_receta_acceso_estudiante_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiante_receta_acceso
    ADD CONSTRAINT estudiante_receta_acceso_estudiante_id_fkey FOREIGN KEY (estudiante_id) REFERENCES public.estudiantes(estudiante_id);


--
-- TOC entry 4969 (class 2606 OID 64773)
-- Name: estudiante_receta_acceso estudiante_receta_acceso_receta_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiante_receta_acceso
    ADD CONSTRAINT estudiante_receta_acceso_receta_id_fkey FOREIGN KEY (receta_id) REFERENCES public.recetas(receta_id);


--
-- TOC entry 4956 (class 2606 OID 64459)
-- Name: estudiantes estudiantes_titulacion_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiantes
    ADD CONSTRAINT estudiantes_titulacion_id_fkey FOREIGN KEY (titulacion_id) REFERENCES public.titulaciones(titulacion_id);


--
-- TOC entry 4957 (class 2606 OID 64739)
-- Name: estudiantes estudiantes_usuario_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.estudiantes
    ADD CONSTRAINT estudiantes_usuario_id_fkey FOREIGN KEY (usuario_id) REFERENCES public.usuarios(usuario_id);


--
-- TOC entry 4977 (class 2606 OID 64942)
-- Name: cobros_planes fk_cobros_planes_estudiante; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cobros_planes
    ADD CONSTRAINT fk_cobros_planes_estudiante FOREIGN KEY (estudiante_id) REFERENCES public.estudiantes(estudiante_id);


--
-- TOC entry 4972 (class 2606 OID 64818)
-- Name: horarios_clase horarios_clase_asignatura_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.horarios_clase
    ADD CONSTRAINT horarios_clase_asignatura_id_fkey FOREIGN KEY (asignatura_id) REFERENCES public.asignaturas(asignatura_id);


--
-- TOC entry 4973 (class 2606 OID 64823)
-- Name: horarios_clase horarios_clase_docente_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.horarios_clase
    ADD CONSTRAINT horarios_clase_docente_id_fkey FOREIGN KEY (docente_id) REFERENCES public.usuarios(usuario_id);


--
-- TOC entry 4974 (class 2606 OID 64860)
-- Name: matriculas_horario matriculas_horario_estudiante_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.matriculas_horario
    ADD CONSTRAINT matriculas_horario_estudiante_id_fkey FOREIGN KEY (estudiante_id) REFERENCES public.estudiantes(estudiante_id) ON DELETE CASCADE;


--
-- TOC entry 4975 (class 2606 OID 64855)
-- Name: matriculas_horario matriculas_horario_horario_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.matriculas_horario
    ADD CONSTRAINT matriculas_horario_horario_id_fkey FOREIGN KEY (horario_id) REFERENCES public.horarios_clase(horario_id) ON DELETE CASCADE;


--
-- TOC entry 4967 (class 2606 OID 64757)
-- Name: pagos pagos_obligacion_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pagos
    ADD CONSTRAINT pagos_obligacion_id_fkey FOREIGN KEY (obligacion_id) REFERENCES public.cobros_obligaciones(obligacion_id);


--
-- TOC entry 4965 (class 2606 OID 64542)
-- Name: receta_articulos_menaje receta_articulos_menaje_articulo_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.receta_articulos_menaje
    ADD CONSTRAINT receta_articulos_menaje_articulo_id_fkey FOREIGN KEY (articulo_id) REFERENCES public.inventario_articulos(articulo_id);


--
-- TOC entry 4966 (class 2606 OID 64537)
-- Name: receta_articulos_menaje receta_articulos_menaje_version_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.receta_articulos_menaje
    ADD CONSTRAINT receta_articulos_menaje_version_id_fkey FOREIGN KEY (version_id) REFERENCES public.recetas_versiones(version_id);


--
-- TOC entry 4970 (class 2606 OID 64788)
-- Name: receta_version_insumos receta_version_insumos_insumo_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.receta_version_insumos
    ADD CONSTRAINT receta_version_insumos_insumo_id_fkey FOREIGN KEY (insumo_id) REFERENCES public.insumos_costos(insumo_id);


--
-- TOC entry 4971 (class 2606 OID 64783)
-- Name: receta_version_insumos receta_version_insumos_version_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.receta_version_insumos
    ADD CONSTRAINT receta_version_insumos_version_id_fkey FOREIGN KEY (version_id) REFERENCES public.recetas_versiones(version_id);


--
-- TOC entry 4962 (class 2606 OID 64494)
-- Name: recetas recetas_asignatura_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas
    ADD CONSTRAINT recetas_asignatura_id_fkey FOREIGN KEY (asignatura_id) REFERENCES public.asignaturas(asignatura_id);


--
-- TOC entry 4963 (class 2606 OID 64613)
-- Name: recetas recetas_usuario_creador_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas
    ADD CONSTRAINT recetas_usuario_creador_id_fkey FOREIGN KEY (usuario_creador_id) REFERENCES public.usuarios(usuario_id);


--
-- TOC entry 4964 (class 2606 OID 64519)
-- Name: recetas_versiones recetas_versiones_receta_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recetas_versiones
    ADD CONSTRAINT recetas_versiones_receta_id_fkey FOREIGN KEY (receta_id) REFERENCES public.recetas(receta_id);


--
-- TOC entry 4955 (class 2606 OID 64438)
-- Name: usuarios usuarios_rol_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usuarios
    ADD CONSTRAINT usuarios_rol_id_fkey FOREIGN KEY (rol_id) REFERENCES public.roles(rol_id);


-- Completed on 2026-11-11 22:44:44

--
-- PostgreSQL database dump complete
--

