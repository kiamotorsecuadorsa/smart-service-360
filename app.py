"""
Smart Service 360°
Portal de gestión de posventa · Red de Concesionarios KIA Ecuador

Ejecutar local:  streamlit run app.py
Módulos: se agregan en la lista MODULOS (ver final del archivo).
"""

import hashlib
import hmac
import secrets as pysecrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

BASE = Path(__file__).parent
ZONA = timezone(timedelta(hours=-5), "America/Guayaquil")
ROLES = ["Administrador", "Jefe de taller"]
COLUMNAS_USUARIO = ["usuario", "nombre", "rol", "agencia", "activo", "salt", "hash", "creado", "actualizado",
                    "codigo_hash", "codigo_expira", "codigo_intentos"]
MINUTOS_CODIGO = 15
AZUL, NAVY, NARANJA = "#1F6FD1", "#05141F", "#F28C28"

st.set_page_config(page_title="Smart Service 360°", page_icon="🔧", layout="wide")
st.markdown(
    f"""
    <style>
    .marca {{ background: {NAVY}; color: #fff; border-radius: 14px; padding: 18px 24px; margin-bottom: 18px; }}
    .marca h1 {{ color: #fff; font-size: 2rem; margin: 0; padding: 0; }}
    .marca p {{ color: #c9d3dc; margin: 2px 0 0 0; }}
    .tile-desc {{ color: #5b6270; font-size: 0.92rem; min-height: 2.6em; }}
    button[kind="primary"] {{ background-color: {AZUL} !important; border-color: {AZUL} !important; }}
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------------
# Almacenamiento: Google Sheets (vía Apps Script) o CSV local para pruebas
# ---------------------------------------------------------------------------
def _secreto(nombre):
    try:
        return st.secrets[nombre]
    except Exception:
        return None


def usa_google() -> bool:
    return bool(_secreto("sheets_url") and _secreto("sheets_token"))


def _google(payload: dict) -> dict:
    import requests

    r = requests.post(_secreto("sheets_url"), json={**payload, "token": _secreto("sheets_token")}, timeout=60)
    r.raise_for_status()
    data = r.json()
    if not data.get("ok"):
        raise RuntimeError(data.get("error", "Error en Google Sheets"))
    return data


def leer_tabla(hoja: str) -> pd.DataFrame:
    if not usa_google():
        ruta = BASE / f"{hoja}.csv"
        return pd.read_csv(ruta, dtype=str).fillna("") if ruta.exists() else pd.DataFrame()
    filas = _google({"action": "read", "sheets": [hoja]})["data"].get(hoja) or []
    if len(filas) < 1:
        return pd.DataFrame()
    return pd.DataFrame(filas[1:], columns=filas[0]).astype(str)


def guardar_tabla(hoja: str, df: pd.DataFrame):
    """Reemplaza el contenido completo de la hoja."""
    if not usa_google():
        df.to_csv(BASE / f"{hoja}.csv", index=False)
        return
    filas = [list(df.columns)] + [["'" + str(v) if str(v) else "" for v in fila] for fila in df.astype(str).values]
    _google({"action": "replace", "sheet": hoja, "rows": filas})


# ---------------------------------------------------------------------------
# Usuarios y contraseñas (PBKDF2 con sal; nunca se guarda la clave en texto)
# ---------------------------------------------------------------------------
def hash_clave(clave: str, salt: str | None = None):
    salt = salt or pysecrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", clave.encode(), bytes.fromhex(salt), 200_000).hex()
    return salt, h


def clave_temporal() -> str:
    return "SS360-" + pysecrets.token_urlsafe(6)


def ahora() -> str:
    return datetime.now(ZONA).strftime("%Y-%m-%d %H:%M")


@st.cache_data(ttl=60, show_spinner=False)
def usuarios() -> pd.DataFrame:
    df = leer_tabla("Usuarios")
    if df.empty:
        df = pd.DataFrame(columns=COLUMNAS_USUARIO)
    for c in COLUMNAS_USUARIO:
        if c not in df.columns:
            df[c] = ""
    return df


def guardar_usuarios(df: pd.DataFrame):
    guardar_tabla("Usuarios", df[COLUMNAS_USUARIO])
    usuarios.clear()


def enviar_correo(para: str, asunto: str, html: str) -> bool:
    """Envía un correo desde la cuenta de Google del script. En modo local no envía (devuelve False)."""
    if not usa_google():
        return False
    _google({"action": "mail", "to": para, "subject": asunto, "html": html})
    return True


def plantilla(titulo: str, cuerpo: str) -> str:
    return (f'<div style="font-family:Arial,sans-serif;max-width:520px">'
            f'<div style="background:{NAVY};color:#fff;padding:16px 20px;border-radius:10px 10px 0 0">'
            f'<b style="font-size:18px">Smart Service 360°</b></div>'
            f'<div style="border:1px solid #ddd;border-top:none;padding:20px;border-radius:0 0 10px 10px">'
            f'<h3 style="margin-top:0">{titulo}</h3>{cuerpo}'
            f'<p style="color:#888;font-size:12px;margin-top:24px">Si usted no solicitó este correo, ignórelo.</p>'
            f'</div></div>')


def correo_credenciales(correo: str, nombre: str, temp: str, motivo: str) -> bool:
    cuerpo = (f"<p>Hola {nombre},</p><p>{motivo}</p>"
              f"<p><b>Usuario:</b> {correo}<br><b>Contraseña temporal:</b> "
              f"<span style='font-size:18px;background:#eef4fd;padding:2px 8px'>{temp}</span></p>"
              f"<p>Al ingresar, cámbiela en <b>Mi cuenta</b>.</p>")
    try:
        return enviar_correo(correo, "Smart Service 360° · Sus credenciales de acceso",
                             plantilla("Acceso a Smart Service 360°", cuerpo))
    except Exception:
        return False


def validar(usuario: str, clave: str):
    """Devuelve el registro del usuario si las credenciales son correctas."""
    usuario = usuario.strip().lower()
    df = usuarios()
    fila = df[df["usuario"] == usuario]
    if fila.empty:
        # Primer ingreso: administrador inicial definido en los Secrets
        if (usuario == str(_secreto("admin_inicial_usuario") or "").lower() and _secreto("admin_inicial_clave")
                and hmac.compare_digest(clave, _secreto("admin_inicial_clave"))):
            salt, h = hash_clave(clave)
            nuevo = {c: "" for c in COLUMNAS_USUARIO}
            nuevo.update({"usuario": usuario, "nombre": _secreto("admin_inicial_nombre") or usuario,
                          "rol": "Administrador", "agencia": "", "activo": "SI", "salt": salt, "hash": h,
                          "creado": ahora(), "actualizado": ahora()})
            guardar_usuarios(pd.concat([df, pd.DataFrame([nuevo])], ignore_index=True))
            return nuevo
        return None
    r = fila.iloc[0].to_dict()
    if r["activo"] != "SI":
        return None
    _, h = hash_clave(clave, r["salt"])
    return r if hmac.compare_digest(h, r["hash"]) else None


def logo_html(alto: int) -> str:
    """Muestra el logo oficial si se subió al repositorio como logo.png o logo.svg (no se incluye en el código)."""
    import base64
    for nombre, mime in [("logo.svg", "image/svg+xml"), ("logo.png", "image/png")]:
        ruta = BASE / nombre
        if ruta.exists():
            datos = base64.b64encode(ruta.read_bytes()).decode()
            return f'<img src="data:{mime};base64,{datos}" style="height:{alto}px;margin-bottom:18px" alt="logo">'
    return ""


def _fondo_svg() -> str:
    """Fondo abstracto original: ondas finas y anillos '360°'. Devuelve un data-URI."""
    import base64
    import math

    ondas = []
    for k in range(26):
        a = 40 + k * 7
        y0 = 560 + k * 14
        pts = " ".join(f"{x},{y0 - a * math.sin((x + k * 22) / 210) - x * 0.28:.1f}" for x in range(-40, 1700, 20))
        op = 0.05 + 0.10 * (1 - abs(k - 13) / 13)
        ondas.append(f'<polyline points="{pts}" fill="none" stroke="#ffffff" stroke-opacity="{op:.3f}" stroke-width="1.2"/>')
    anillos = "".join(
        f'<circle cx="1400" cy="900" r="{r}" fill="none" stroke="#ffffff" stroke-opacity="{o}" stroke-width="1"/>'
        for r, o in [(150, .10), (205, .07), (260, .05), (315, .035)])
    arco = ('<path d="M 1400 695 A 205 205 0 1 1 1195.5 915" fill="none" stroke="#F28C28" stroke-opacity=".6" '
            'stroke-width="3" stroke-linecap="round"/>')
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="1000" viewBox="0 0 1600 1000">'
           f'{anillos}{arco}{"".join(ondas)}</svg>')
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


def _estilo_login():
    st.markdown(
        f"""
        <style>
        header[data-testid="stHeader"], #MainMenu, footer, [data-testid="stToolbar"] {{ display: none !important; }}
        .stApp {{
            background: url("{_fondo_svg()}") center / cover no-repeat,
                        linear-gradient(135deg, #05141F 0%, #0A2740 55%, #123E66 100%) !important;
        }}
        .block-container {{ max-width: 1180px; padding-top: 15vh; padding-bottom: 4vh; }}
        .hero-pill {{ display: inline-block; border: 1px solid rgba(255,255,255,.35); color: #dfe7ef; font-size: .8rem;
                     letter-spacing: 2px; padding: 6px 14px; border-radius: 30px; text-transform: uppercase; }}
        .hero-t1 {{ color: #fff; font-size: 3.6rem; font-weight: 800; line-height: 1.02; margin-top: 22px; }}
        .hero-t2 {{ font-size: 5.2rem; font-weight: 800; line-height: 1;
                   background: linear-gradient(90deg, #F28C28, #FFC27A); -webkit-background-clip: text;
                   background-clip: text; color: transparent; }}
        .hero-txt {{ color: #c6d2de; font-size: 1.15rem; line-height: 1.6; max-width: 480px; margin-top: 16px; }}
        .hero-feat {{ display: flex; gap: 10px; flex-wrap: wrap; margin-top: 26px; }}
        .hero-feat span {{ background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.14); color: #eef3f8;
                          padding: 8px 14px; border-radius: 10px; font-size: .95rem; }}
        .st-key-tarjeta {{ background: rgba(255,255,255,.97); border-radius: 26px; padding: 34px 34px 22px 34px;
                          box-shadow: 0 30px 80px rgba(0,0,0,.45); }}
        .st-key-tarjeta h3 {{ margin: 0; color: #05141F; font-weight: 800; }}
        .st-key-tarjeta .sub {{ color: #6b7280; margin: 4px 0 14px 0; }}
        .st-key-tarjeta [data-testid="stForm"] {{ border: none; padding: 0; }}
        .st-key-tarjeta input {{ border-radius: 40px !important; padding: 12px 18px !important; }}
        .st-key-tarjeta [data-testid="stTextInput"] > div > div {{ border-radius: 40px !important; }}
        .st-key-tarjeta button[kind="primaryFormSubmit"], .st-key-tarjeta button[kind="primary"] {{
            background: #05141F !important; border-color: #05141F !important; border-radius: 40px !important;
            height: 3rem; font-weight: 700; }}
        .st-key-tarjeta button[kind="primaryFormSubmit"]:hover, .st-key-tarjeta button[kind="primary"]:hover {{
            background: #1F6FD1 !important; border-color: #1F6FD1 !important; }}
        .st-key-tarjeta button[kind="tertiary"] {{ color: #1F6FD1 !important; }}
        .pie {{ color: #9aa7b4; font-size: .8rem; text-align: center; margin-top: 14px; }}
        @media (max-width: 640px) {{
            .block-container {{ padding-top: 4vh; }}
            .hero-t1 {{ font-size: 2.4rem; }} .hero-t2 {{ font-size: 3.4rem; }}
            .hero-pill {{ font-size: .65rem; letter-spacing: 1px; }}
            .hero-feat {{ display: none; }}
            .st-key-tarjeta {{ padding: 24px 20px 14px 20px; }}
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def pantalla_login():
    _estilo_login()
    izq, _, der = st.columns([1.15, 0.1, 0.95], vertical_alignment="center")
    with izq:
        st.markdown(
            f'<div>{logo_html(56)}</div>'
            '<span class="hero-pill">Posventa · Red de Concesionarios KIA Ecuador</span>'
            '<div class="hero-t1">Smart Service</div><div class="hero-t2">360°</div>'
            '<div class="hero-txt">Gestión integral de posventa: productividad, talleres y red de '
            'concesionarios en un solo lugar.</div>'
            '<div class="hero-feat"><span>📈 Productividad</span><span>🛠️ Talleres</span>'
            '<span>👥 Red de concesionarios</span></div>',
            unsafe_allow_html=True,
        )
    with der:
        with st.container(key="tarjeta"):
            if st.session_state.get("modo_login") == "recuperar":
                st.markdown('<h3>Recuperar contraseña</h3><p class="sub">Le enviaremos un código a su correo.</p>',
                            unsafe_allow_html=True)
                recuperar_clave()
                if st.button("← Volver al inicio de sesión", type="tertiary"):
                    for k in ["modo_login", "rec_paso", "rec_correo", "rec_local"]:
                        st.session_state.pop(k, None)
                    st.rerun()
            else:
                st.markdown('<h3>Iniciar sesión</h3><p class="sub">Ingrese con su correo corporativo.</p>',
                            unsafe_allow_html=True)
                with st.form("login"):
                    u = st.text_input("Correo", placeholder="nombre@empresa.com")
                    c = st.text_input("Contraseña", type="password", placeholder="••••••••")
                    entrar = st.form_submit_button("Ingresar", type="primary", use_container_width=True)
                if entrar:
                    try:
                        r = validar(u, c)
                    except Exception as e:
                        st.error(f"No se pudo verificar el usuario: {e}")
                        r = None
                    else:
                        if r:
                            st.session_state.user = {k: r[k] for k in ["usuario", "nombre", "rol", "agencia"]}
                            st.session_state.pagina = "inicio"
                            st.rerun()
                        st.error("Correo o contraseña incorrectos, o usuario desactivado.")
                if st.button("¿Olvidó su contraseña?", type="tertiary"):
                    st.session_state.modo_login = "recuperar"
                    st.rerun()
            if not usa_google():
                st.caption("⚠️ Modo local de pruebas: no se envían correos.")
        st.markdown(f'<div class="pie">© {datetime.now(ZONA).year} Smart Service 360° · Uso interno</div>',
                    unsafe_allow_html=True)


def _solicitar_codigo(correo: str):
    df = usuarios().copy()
    fila = df.index[(df["usuario"] == correo) & (df["activo"] == "SI")]
    if len(fila) == 0:
        return None  # no revelamos si el correo existe
    i = fila[0]
    codigo = f"{pysecrets.randbelow(1_000_000):06d}"
    _, h = hash_clave(codigo, df.loc[i, "salt"])
    df.loc[i, "codigo_hash"] = h
    df.loc[i, "codigo_expira"] = (datetime.now(ZONA) + timedelta(minutes=MINUTOS_CODIGO)).strftime("%Y-%m-%d %H:%M")
    df.loc[i, "codigo_intentos"] = "0"
    guardar_usuarios(df)
    cuerpo = (f"<p>Hola {df.loc[i, 'nombre']},</p><p>Su código para restablecer la contraseña es:</p>"
              f"<p style='font-size:30px;letter-spacing:6px;font-weight:bold;color:{AZUL}'>{codigo}</p>"
              f"<p>Vence en {MINUTOS_CODIGO} minutos.</p>")
    enviado = enviar_correo(correo, "Smart Service 360° · Código para restablecer su contraseña",
                            plantilla("Restablecer contraseña", cuerpo))
    return None if enviado else codigo  # en modo local se devuelve para pruebas


def _confirmar_codigo(correo: str, codigo: str, nueva: str) -> str | None:
    """Devuelve None si todo salió bien, o un mensaje de error."""
    df = usuarios().copy()
    fila = df.index[(df["usuario"] == correo) & (df["activo"] == "SI")]
    if len(fila) == 0 or not df.loc[fila[0], "codigo_hash"]:
        return "El código no es válido o ya venció. Solicite uno nuevo."
    i = fila[0]
    intentos = int(df.loc[i, "codigo_intentos"] or 0)
    vencido = datetime.now(ZONA).strftime("%Y-%m-%d %H:%M") > df.loc[i, "codigo_expira"]
    if vencido or intentos >= 5:
        df.loc[i, ["codigo_hash", "codigo_expira", "codigo_intentos"]] = ["", "", ""]
        guardar_usuarios(df)
        return "El código venció o superó los intentos permitidos. Solicite uno nuevo."
    _, h = hash_clave(codigo.strip(), df.loc[i, "salt"])
    if not hmac.compare_digest(h, df.loc[i, "codigo_hash"]):
        df.loc[i, "codigo_intentos"] = str(intentos + 1)
        guardar_usuarios(df)
        return "Código incorrecto."
    df.loc[i, ["salt", "hash"]] = hash_clave(nueva)
    df.loc[i, ["codigo_hash", "codigo_expira", "codigo_intentos"]] = ["", "", ""]
    df.loc[i, "actualizado"] = ahora()
    guardar_usuarios(df)
    return None


def recuperar_clave():
    paso = st.session_state.get("rec_paso", 1)
    if paso == 1:
        with st.form("rec1"):
            correo = st.text_input("Su correo").strip().lower()
            if st.form_submit_button("Enviarme un código", use_container_width=True):
                try:
                    local = _solicitar_codigo(correo)
                except Exception as e:
                    st.error(f"No se pudo enviar el código: {e}")
                    return
                st.session_state.rec_correo = correo
                st.session_state.rec_paso = 2
                st.session_state.rec_local = local
                st.rerun()
    else:
        st.info(f"Si **{st.session_state.rec_correo}** está registrado, recibirá un código de 6 dígitos "
                f"(revise también la carpeta de spam). Vence en {MINUTOS_CODIGO} minutos.")
        if st.session_state.get("rec_local"):
            st.caption(f"Modo local de pruebas · código: {st.session_state.rec_local}")
        with st.form("rec2"):
            codigo = st.text_input("Código de 6 dígitos", max_chars=6)
            n1 = st.text_input("Nueva contraseña (mínimo 8 caracteres)", type="password")
            n2 = st.text_input("Repita la nueva contraseña", type="password")
            if st.form_submit_button("Cambiar contraseña", type="primary", use_container_width=True):
                if len(n1) < 8 or n1 != n2:
                    st.error("La contraseña debe tener al menos 8 caracteres y coincidir en ambos campos.")
                else:
                    error = _confirmar_codigo(st.session_state.rec_correo, codigo, n1)
                    if error:
                        st.error(error)
                    else:
                        for k in ["rec_paso", "rec_correo", "rec_local"]:
                            st.session_state.pop(k, None)
                        st.success("✅ Contraseña actualizada. Ya puede ingresar.")
        if st.button("Volver a empezar"):
            for k in ["rec_paso", "rec_correo", "rec_local"]:
                st.session_state.pop(k, None)
            st.rerun()


# ---------------------------------------------------------------------------
# Páginas
# ---------------------------------------------------------------------------
def encabezado(titulo: str, volver=True):
    izq, der = st.columns([4, 1])
    with izq:
        st.markdown(f'<div class="marca"><h1>{titulo}</h1><p>Smart Service 360° · '
                    f'{st.session_state.user["nombre"]} ({st.session_state.user["rol"]})</p></div>',
                    unsafe_allow_html=True)
    with der:
        st.write("")
        if volver and st.button("⬅ Inicio", use_container_width=True):
            st.session_state.pagina = "inicio"
            st.rerun()
        if st.button("Cerrar sesión", use_container_width=True):
            st.session_state.clear()
            st.rerun()


def pagina_inicio():
    encabezado("Smart Service 360°", volver=False)
    rol = st.session_state.user["rol"]
    visibles = [m for m in MODULOS if rol in m["roles"]]
    st.subheader("Módulos")
    for i in range(0, len(visibles), 3):
        for col, m in zip(st.columns(3), visibles[i:i + 3]):
            with col.container(border=True):
                st.markdown(f"### {m['icono']} {m['nombre']}")
                st.markdown(f'<div class="tile-desc">{m["desc"]}</div>', unsafe_allow_html=True)
                if st.button("Abrir", key=f"abrir_{m['id']}", type="primary", use_container_width=True):
                    st.session_state.pagina = m["id"]
                    st.rerun()


def pagina_productividad():
    encabezado("📈 Productividad")
    st.info("Este módulo mostrará los indicadores de productividad de la red. "
            "Se activará cuando se cargue la data.")


def pagina_mi_cuenta():
    encabezado("🔑 Mi cuenta")
    u = st.session_state.user
    st.write(f"**Usuario:** {u['usuario']}  \n**Rol:** {u['rol']}")
    with st.form("cambio_clave", clear_on_submit=True):
        actual = st.text_input("Contraseña actual", type="password")
        n1 = st.text_input("Nueva contraseña (mínimo 8 caracteres)", type="password")
        n2 = st.text_input("Repita la nueva contraseña", type="password")
        if st.form_submit_button("Cambiar contraseña", type="primary"):
            if not validar(u["usuario"], actual):
                st.error("La contraseña actual no es correcta.")
            elif len(n1) < 8 or n1 != n2:
                st.error("La nueva contraseña debe tener al menos 8 caracteres y coincidir en ambos campos.")
            else:
                df = usuarios().copy()
                i = df.index[df["usuario"] == u["usuario"]][0]
                df.loc[i, ["salt", "hash"]] = hash_clave(n1)
                df.loc[i, "actualizado"] = ahora()
                guardar_usuarios(df)
                st.success("Contraseña actualizada.")


def pagina_usuarios():
    encabezado("👥 Usuarios")
    df = usuarios().copy()

    st.subheader("Crear usuario")
    with st.form("nuevo_usuario", clear_on_submit=True):
        a, b = st.columns(2)
        correo = a.text_input("Correo (será su usuario) *").strip().lower()
        nombre = b.text_input("Nombre completo *").strip()
        a, b = st.columns(2)
        rol = a.selectbox("Rol *", ROLES)
        agencia = b.text_input("Agencia (solo para jefes de taller)").strip()
        if st.form_submit_button("Crear usuario", type="primary"):
            if "@" not in correo or not nombre:
                st.error("Ingrese un correo válido y el nombre.")
            elif correo in set(df["usuario"]):
                st.error("Ese usuario ya existe.")
            elif rol == "Jefe de taller" and not agencia:
                st.error("Indique la agencia del jefe de taller.")
            else:
                temp = clave_temporal()
                salt, h = hash_clave(temp)
                fila = {c: "" for c in COLUMNAS_USUARIO}
                fila.update({"usuario": correo, "nombre": nombre, "rol": rol, "agencia": agencia, "activo": "SI",
                             "salt": salt, "hash": h, "creado": ahora(), "actualizado": ahora()})
                guardar_usuarios(pd.concat([df, pd.DataFrame([fila])], ignore_index=True))
                ok = correo_credenciales(correo, nombre, temp, "Se creó su usuario en Smart Service 360°.")
                st.session_state.aviso = (f"Usuario creado: **{correo}** · Contraseña temporal: `{temp}`  \n"
                                          + ("📧 Se le enviaron sus credenciales por correo." if ok else
                                             "⚠️ No se pudo enviar el correo: entréguele la contraseña temporal."))
                st.rerun()
    if st.session_state.get("aviso"):
        st.success(st.session_state.pop("aviso"))

    st.subheader("Usuarios registrados")
    if df.empty:
        st.info("No hay usuarios todavía.")
        return
    st.dataframe(df[["usuario", "nombre", "rol", "agencia", "activo", "creado", "actualizado"]],
                 hide_index=True, use_container_width=True)

    st.subheader("Gestionar un usuario")
    sel = st.selectbox("Usuario", df["usuario"].tolist(), index=None, placeholder="Seleccione…")
    if sel:
        i = df.index[df["usuario"] == sel][0]
        es_yo = sel == st.session_state.user["usuario"]
        a, b = st.columns(2)
        if a.button("🔁 Restablecer contraseña", use_container_width=True):
            temp = clave_temporal()
            df.loc[i, ["salt", "hash"]] = hash_clave(temp)
            df.loc[i, "actualizado"] = ahora()
            guardar_usuarios(df)
            ok = correo_credenciales(sel, df.loc[i, "nombre"], temp, "Se restableció su contraseña.")
            st.session_state.aviso = (f"Nueva contraseña temporal de **{sel}**: `{temp}`  \n"
                                      + ("📧 Se le envió por correo." if ok else "⚠️ No se pudo enviar el correo."))
            st.rerun()
        activo = df.loc[i, "activo"] == "SI"
        if b.button("⛔ Desactivar" if activo else "✅ Activar", use_container_width=True, disabled=es_yo):
            df.loc[i, "activo"] = "NO" if activo else "SI"
            df.loc[i, "actualizado"] = ahora()
            guardar_usuarios(df)
            st.rerun()
        if es_yo:
            st.caption("No puede desactivar su propio usuario.")


# ---------------------------------------------------------------------------
# Registro de módulos: para agregar uno nuevo, añada una entrada aquí y su función
# ---------------------------------------------------------------------------
MODULOS = [
    {"id": "productividad", "nombre": "Productividad", "icono": "📈", "funcion": pagina_productividad,
     "desc": "Indicadores de productividad de talleres y técnicos.", "roles": ["Administrador", "Jefe de taller"]},
    {"id": "usuarios", "nombre": "Usuarios", "icono": "👥", "funcion": pagina_usuarios,
     "desc": "Crear, activar o desactivar usuarios y restablecer contraseñas.", "roles": ["Administrador"]},
    {"id": "cuenta", "nombre": "Mi cuenta", "icono": "🔑", "funcion": pagina_mi_cuenta,
     "desc": "Cambiar mi contraseña.", "roles": ["Administrador", "Jefe de taller"]},
]

# ---------------------------------------------------------------------------
if "user" not in st.session_state:
    pantalla_login()
else:
    pagina = st.session_state.get("pagina", "inicio")
    modulo = next((m for m in MODULOS if m["id"] == pagina and st.session_state.user["rol"] in m["roles"]), None)
    (modulo["funcion"] if modulo else pagina_inicio)()
