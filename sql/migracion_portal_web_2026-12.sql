-- ============================================================================
-- Migración Portal Web Institucional (Módulo de Extensión Aislado)
-- Fecha: 2026-12-16
-- Descripción: Crea tablas independientes para la landing pública y gestión
--              de noticias/portada desde el módulo de Administrador sin alterar
--              ninguna tabla existente del núcleo académico-financiero.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.portal_configuracion (
    config_id INTEGER PRIMARY KEY DEFAULT 1 CHECK (config_id = 1),
    aviso_activo BOOLEAN NOT NULL DEFAULT true,
    aviso_etiqueta VARCHAR(40) NOT NULL DEFAULT 'NOVA 2026',
    aviso_texto VARCHAR(260) NOT NULL DEFAULT 'Inscripciones abiertas en Ciencias Gastronómicas & IPAR · Variedad de horarios y facilidades de pago.',
    aviso_cta_texto VARCHAR(60) NOT NULL DEFAULT 'Consultar por WhatsApp',
    aviso_cta_url VARCHAR(300) DEFAULT 'https://api.whatsapp.com/send?phone=593986012599&text=Hola%20Nova%20Cuisine%2C%20deseo%20informaci%C3%B3n%20sobre%20inscripciones',
    hero_eyebrow VARCHAR(120) NOT NULL DEFAULT 'Columna Regni Sapientia · Riobamba, Ecuador',
    hero_titulo VARCHAR(160) NOT NULL DEFAULT 'Pasión con propósito,',
    hero_titulo_destacado VARCHAR(120) NOT NULL DEFAULT 'identidad con técnica.',
    hero_subtitulo TEXT NOT NULL DEFAULT 'Ciencia, tecnología, sabores y saberes esperan por ti. En Nova Cuisine — Escuela de Dirección Gastronómica e IPAR formamos profesionales capaces de liderar cocinas, pastelerías y emprendimientos culinarios.',
    hero_imagen_url VARCHAR(300) NOT NULL DEFAULT 'assets/imagenes/portal/hero-gastronomia.jpg',
    ind1_titulo VARCHAR(80) NOT NULL DEFAULT 'Presencial & Online',
    ind1_subtitulo VARCHAR(140) NOT NULL DEFAULT 'Modalidades flexibles y talleres prácticos',
    ind2_titulo VARCHAR(80) NOT NULL DEFAULT 'Máx. 6 por Estación',
    ind2_subtitulo VARCHAR(140) NOT NULL DEFAULT 'Formación personalizada con chefs instructores',
    ind3_titulo VARCHAR(80) NOT NULL DEFAULT '3 Niveles Progresivos',
    ind3_subtitulo VARCHAR(140) NOT NULL DEFAULT 'Iniciación, Profesionalización y Especialización',
    instituto_cita VARCHAR(220) NOT NULL DEFAULT 'Columna Regni Sapientia — El saber al servicio del arte culinario.',
    instituto_descripcion TEXT NOT NULL DEFAULT 'Más allá de las cocinas y talleres, el sistema web de Nova Cuisine centraliza la vida académica, técnica y financiera del instituto en una sola plataforma segura.',
    instituto_imagen_url VARCHAR(300) NOT NULL DEFAULT 'assets/imagenes/portal/pasteleria-barismo.jpg',
    direccion VARCHAR(200) NOT NULL DEFAULT '5 de Junio & Esmeraldas, Riobamba, Ecuador',
    ciudad VARCHAR(120) NOT NULL DEFAULT 'Riobamba, Chimborazo · Ecuador',
    telefono VARCHAR(40) NOT NULL DEFAULT '098 601 2599',
    whatsapp_numero VARCHAR(30) NOT NULL DEFAULT '593986012599',
    correo_publico VARCHAR(120) NOT NULL DEFAULT 'novacuisine2021@outlook.com',
    horario_lunes_viernes VARCHAR(100) NOT NULL DEFAULT 'Lunes a Viernes: 08:30 – 18:00',
    horario_sabados VARCHAR(100) NOT NULL DEFAULT 'Sábados: 09:00 – 13:00',
    facebook_url VARCHAR(250) NOT NULL DEFAULT 'https://www.facebook.com/novacuisine.edg',
    instagram_url VARCHAR(250) NOT NULL DEFAULT 'https://www.instagram.com/novacuisine_rio',
    instagram_handle VARCHAR(80) NOT NULL DEFAULT '@novacuisine_rio',
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    actualizado_por VARCHAR(120)
);

CREATE TABLE IF NOT EXISTS public.portal_noticias (
    noticia_id SERIAL PRIMARY KEY,
    titulo VARCHAR(180) NOT NULL,
    categoria VARCHAR(40) NOT NULL DEFAULT 'Noticias',
    resumen VARCHAR(360) NOT NULL,
    contenido TEXT NOT NULL,
    imagen_url VARCHAR(300) DEFAULT 'assets/imagenes/portal/academia-taller.jpg',
    destacada BOOLEAN NOT NULL DEFAULT false,
    publicada BOOLEAN NOT NULL DEFAULT true,
    fecha_publicacion DATE NOT NULL DEFAULT CURRENT_DATE,
    fecha_expiracion DATE,
    orden INTEGER NOT NULL DEFAULT 1,
    creado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    actualizado_por VARCHAR(120)
);

CREATE INDEX IF NOT EXISTS idx_portal_noticias_pub
    ON public.portal_noticias (publicada, destacada DESC, orden ASC, fecha_publicacion DESC);

-- Configuración inicial idempotente
INSERT INTO public.portal_configuracion (config_id)
VALUES (1)
ON CONFLICT (config_id) DO NOTHING;

-- Semilla inicial de noticias reales (solo si la tabla está completamente vacía)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.portal_noticias LIMIT 1) THEN
        INSERT INTO public.portal_noticias (
            titulo, categoria, resumen, contenido, imagen_url, destacada, publicada, fecha_publicacion, orden, actualizado_por
        ) VALUES
        (
            'Imposición de Bandas: Candidatas a Srta. Nova Cuisine 2027',
            'Eventos',
            'Una noche inolvidable de emoción, elegancia y talento estudiantil dio inicio al camino hacia la corona en la categoría Diversidad Gastronómica.',
            'La emoción, la elegancia y los sueños se hicieron protagonistas durante la esperada ceremonia de Imposición de Bandas de nuestras candidatas a Srta. Nova Cuisine 2027. Bajo la categoría "Diversidad Gastronómica", representantes de Iniciación, Ciencias Gastronómicas e IPAR iniciaron el camino hacia la corona en una noche llena de orgullo institucional en Riobamba.',
            'assets/imagenes/portal/academia-taller.jpg',
            true,
            true,
            CURRENT_DATE,
            1,
            'Sistema Inicial'
        ),
        (
            'Oferta Académica NOVA 2026: Estudia Ciencias Gastronómicas y Gestión',
            'Admisiones',
            'Inscripciones abiertas con variedad de horarios y facilidades de pago para nuevos aspirantes en Riobamba y modalidad online.',
            '¡Tu futuro culinario comienza hoy! Abrimos inscripciones para nuestra Oferta Académica NOVA 2026 en Gastronomía y Artes Culinarias, con modalidad presencial y online, variedad de horarios y facilidades de pago diseñadas para impulsar tu carrera profesional. Contáctanos al 098 601 2599 o visítanos en 5 de Junio & Esmeraldas.',
            'assets/imagenes/portal/hero-gastronomia.jpg',
            false,
            true,
            CURRENT_DATE,
            2,
            'Sistema Inicial'
        ),
        (
            'Formación Especializada IPAR: Chef Panadero y Pastelero Profesional',
            'IPAR',
            'Domina panadería artesanal, chocolatería, pastelería moderna y técnicas de vanguardia con práctica intensiva en taller.',
            'A través de IPAR, nuestra línea especializada en panadería y pastelería profesional, aprenderás desde masas madre y bollería laminada hasta pastelería de vitrina, chocolatería y montajes de vanguardia con práctica guiada en talleres equipados en Riobamba.',
            'assets/imagenes/portal/pasteleria-barismo.jpg',
            false,
            true,
            CURRENT_DATE,
            3,
            'Sistema Inicial'
        ),
        (
            'Acceso habilitado al Sistema Web Académico, Recetario y Estado de Cuenta',
            'Comunicados',
            'Estudiantes y docentes matriculados pueden ingresar con sus credenciales institucionales para consultar horarios, recetas técnicas y pagos.',
            'Recordamos a todos los estudiantes y docentes que el portal web NovaCuisine está activo las 24 horas para consultar horarios, descargar recetas técnicas autorizadas y revisar estados de cuenta. Si olvidaste tu contraseña, puedes recuperarla en 3 pasos desde la pantalla de inicio de sesión.',
            'assets/imagenes/portal/academia-taller.jpg',
            false,
            true,
            CURRENT_DATE,
            4,
            'Sistema Inicial'
        );
    END IF;
END $$;
