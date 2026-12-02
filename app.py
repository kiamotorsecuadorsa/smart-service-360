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
                    "codigo_hash", "codigo_expira", "codigo_intentos", "edita_planes"]
MINUTOS_CODIGO = 15
AZUL, NAVY, NARANJA, TURQUESA = "#1F6FD1", "#05141F", "#F28C28", "#14C3B4"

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
    arco = ('<path d="M 1400 695 A 205 205 0 1 1 1195.5 915" fill="none" stroke="#14C3B4" stroke-opacity=".7" '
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
                   background: linear-gradient(90deg, #14C3B4, #7FEADF); -webkit-background-clip: text;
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
        df.loc[i, ["codigo_hash", "codigo_expira", "codigo_intentos", "edita_planes"]] = ["", "", ""]
        guardar_usuarios(df)
        return "El código venció o superó los intentos permitidos. Solicite uno nuevo."
    _, h = hash_clave(codigo.strip(), df.loc[i, "salt"])
    if not hmac.compare_digest(h, df.loc[i, "codigo_hash"]):
        df.loc[i, "codigo_intentos"] = str(intentos + 1)
        guardar_usuarios(df)
        return "Código incorrecto."
    df.loc[i, ["salt", "hash"]] = hash_clave(nueva)
    df.loc[i, ["codigo_hash", "codigo_expira", "codigo_intentos", "edita_planes"]] = ["", "", ""]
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
def menu_lateral():
    """Barra lateral con los módulos; solo se muestra dentro de un módulo."""
    st.markdown(
        f"""<style>
        [data-testid="stSidebar"] {{ background: {NAVY}; }}
        [data-testid="stSidebar"] * {{ color: #e8eef4; }}
        [data-testid="stSidebar"] .stButton button {{ background: transparent; border: none; justify-content: flex-start;
            text-align: left; padding: .55rem .8rem; border-radius: 10px; font-size: 1rem; }}
        [data-testid="stSidebar"] .stButton button > div {{ justify-content: flex-start; width: 100%; }}
        [data-testid="stSidebar"] .stButton button p {{ text-align: left; width: 100%; }}
        [data-testid="stSidebar"] .stButton button:hover {{ background: rgba(255,255,255,.08); }}
        [data-testid="stSidebar"] .stButton button[kind="primary"] {{ background: rgba(255,255,255,.14) !important;
            border: none !important; font-weight: 700; }}
        .sb-sec {{ color: #8fa0b1 !important; font-size: .78rem; letter-spacing: 1.5px; margin: 14px 0 4px 8px; }}
        .sb-user {{ color: #8fa0b1 !important; font-size: .85rem; margin: 6px 0 0 8px; }}
        </style>""",
        unsafe_allow_html=True,
    )
    u = st.session_state.user
    actual = st.session_state.get("pagina", "inicio")
    with st.sidebar:
        st.markdown(f'<div style="text-align:center">{logo_html(34)}<div style="font-weight:800;font-size:1.25rem;'
                    f'margin-top:-6px">Smart Service <span style="color:{TURQUESA}">360°</span></div>'
                    f'<div class="sb-user" style="margin-left:0">{u["nombre"]} · {u["rol"]}</div></div>',
                    unsafe_allow_html=True)
        st.markdown('<div class="sb-sec">MENÚ</div>', unsafe_allow_html=True)
        if st.button("🏠  Inicio", use_container_width=True, key="sb_inicio"):
            st.session_state.pagina = "inicio"
            st.rerun()
        st.markdown('<div class="sb-sec">MÓDULOS</div>', unsafe_allow_html=True)
        for m in MODULOS:
            if u["rol"] in m["roles"]:
                if st.button(f"{m['icono']}  {m['nombre']}", use_container_width=True, key=f"sb_{m['id']}",
                             type="primary" if m["id"] == actual else "secondary"):
                    st.session_state.pagina = m["id"]
                    st.rerun()
        st.markdown('<div class="sb-sec">SESIÓN</div>', unsafe_allow_html=True)
        if st.button("↩  Cerrar sesión", use_container_width=True, key="sb_salir"):
            st.session_state.clear()
            st.rerun()


def encabezado(titulo: str, volver=True):
    if volver:
        menu_lateral()
        st.markdown(f'<div class="marca"><h1>{titulo}</h1></div>', unsafe_allow_html=True)
        return
    izq, der = st.columns([4, 1])
    with izq:
        st.markdown(f'<div class="marca"><h1>{titulo}</h1><p>{st.session_state.user["nombre"]} '
                    f'({st.session_state.user["rol"]})</p></div>', unsafe_allow_html=True)
    with der:
        st.write("")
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
        _ag = cargar_agencias()
        sel_ag = b.multiselect("Agencias a cargo (solo jefes de taller)", _ag["codigo_form"].tolist(),
                               format_func=lambda c: _ag.set_index("codigo_form").loc[c, "etiqueta"],
                               placeholder="Escriba el código o la ciudad…")
        agencia = "; ".join(sel_ag)
        if st.form_submit_button("Crear usuario", type="primary"):
            if "@" not in correo or not nombre:
                st.error("Ingrese un correo válido y el nombre.")
            elif correo in set(df["usuario"]):
                st.error("Ese usuario ya existe.")
            elif rol == "Jefe de taller" and not agencia:
                st.error("Indique al menos una agencia a cargo del jefe de taller.")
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
    vista = df.assign(edita_planes=df.apply(
        lambda r: "SÍ" if r["rol"] == "Administrador" or str(r["edita_planes"]).upper() == "SI" else "NO", axis=1))
    st.dataframe(vista[["usuario", "nombre", "rol", "agencia", "activo", "edita_planes", "creado", "actualizado"]],
                 hide_index=True, use_container_width=True,
                 column_config={"edita_planes": st.column_config.TextColumn("Crea/edita planes")})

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
        if df.loc[i, "rol"] == "Jefe de taller":
            _ag = cargar_agencias()
            actuales = [c.strip() for c in str(df.loc[i, "agencia"]).split(";") if c.strip() in set(_ag["codigo_form"])]
            nuevas = st.multiselect("🏢 Agencias a cargo", _ag["codigo_form"].tolist(), default=actuales,
                                    format_func=lambda c: _ag.set_index("codigo_form").loc[c, "etiqueta"],
                                    key=f"ag_{sel}")
            if nuevas != actuales and st.button("💾 Guardar agencias", key=f"agg_{sel}"):
                df.loc[i, "agencia"] = "; ".join(nuevas)
                df.loc[i, "actualizado"] = ahora()
                guardar_usuarios(df)
                st.session_state.aviso = f"Agencias de **{sel}** actualizadas."
                st.rerun()
        if df.loc[i, "rol"] == "Administrador":
            st.caption("🔧 Los administradores siempre pueden crear y editar planes de mantenimiento.")
        else:
            tiene = str(df.loc[i, "edita_planes"]).upper() == "SI"
            if st.button("🔧 Quitar permiso para crear y editar planes" if tiene else
                         "🔧 Dar permiso para crear y editar planes", use_container_width=True):
                df.loc[i, "edita_planes"] = "NO" if tiene else "SI"
                df.loc[i, "actualizado"] = ahora()
                guardar_usuarios(df)
                st.session_state.aviso = (f"Permiso para crear/editar planes {'retirado a' if tiene else 'otorgado a'} "
                                          f"**{sel}**.")
                st.rerun()


# ---------------------------------------------------------------------------
# Módulo: Planes de mantenimiento
# ---------------------------------------------------------------------------
import io
import re
from collections import defaultdict
from copy import copy

KMS = [5 * i for i in range(1, 41)]                      # en miles: 5, 10, ... 200
KCOLS = [f"k{k}" for k in KMS]
COLS_PARTES = ["codigo", "catalogo", "descripcion", "pvp", "pvc", "nombre_sap"]
COLS_PLANES = ["codigo_plan", "descripcion", "modelo", "codigo_tempario", "nombre_tempario", "vigencia", "segmento",
               "notas_fabrica"]
COLS_RECETAS = ["codigo_plan", "item", "cantidad", "reembolso", "es_insumo", "tipo_bodega", "tiempo_mo",
                "vigencia"] + KCOLS
PLANTILLA_RECETAS = BASE / "plantilla_recetas.xlsx"
PLANTILLA_TEMPARIO = BASE / "plantilla_tempario.xlsx"
HOJAS_PM = ["PM_Partes", "PM_Planes", "PM_Recetas", "PM_Param", "PM_Historial", "PM_Fabrica"]


def km_codigo(k: int) -> str:
    """5 -> 00000E05 · 10 -> 00001E00 · 105 -> 00000E105 (formato del ERP)."""
    return f"{k // 10:05d}E00" if k % 10 == 0 else f"00000E{k:02d}"


def km_txt(k: int) -> str:
    return f"{k * 1000:,}".replace(",", ".") + " km"


def a_num(v, defecto=0.0):
    if v is None or (isinstance(v, float) and pd.isna(v)):
        return defecto
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().replace("$", "")
    if not s or s == "-":
        return defecto
    if "," in s and "." not in s:
        s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return defecto


# ---------- lectura / escritura ----------
def leer_varias(hojas: list) -> dict:
    if not usa_google():
        return {h: leer_tabla(h) for h in hojas}
    datos = _google({"action": "read", "sheets": hojas})["data"]
    out = {}
    for h in hojas:
        filas = datos.get(h) or []
        out[h] = pd.DataFrame(filas[1:], columns=filas[0]).astype(str) if filas else pd.DataFrame()
    return out


@st.cache_data(ttl=300, show_spinner="Cargando planes…")
def pm_datos() -> dict:
    d = leer_varias(HOJAS_PM)
    partes = d["PM_Partes"].reindex(columns=COLS_PARTES).fillna("")
    for c in ["pvp", "pvc"]:
        partes[c] = partes[c].map(a_num)
    planes = d["PM_Planes"].reindex(columns=COLS_PLANES).fillna("")
    rec = d["PM_Recetas"].reindex(columns=COLS_RECETAS).fillna("")
    for c in ["cantidad", "tiempo_mo"]:
        rec[c] = rec[c].map(a_num)
    # ítems escritos con distinta mayúscula/minúscula que en el maestro (ej. K_NPNFLUIDOPSFIII-s → -S)
    maestro = {c.upper(): c for c in partes["codigo"]}
    validos = set(partes["codigo"])
    rec["item"] = rec["item"].map(lambda c: c if c in validos else maestro.get(str(c).upper(), c))
    param = {"hora_pvp": 39.0, "hora_pvc": 39.0}
    if not d["PM_Param"].empty:
        for _, r in d["PM_Param"].iterrows():
            param[r.iloc[0]] = a_num(r.iloc[1], param.get(r.iloc[0], 0))
    fab = d["PM_Fabrica"].reindex(columns=COLS_FABRICA).fillna("")
    return {"partes": partes, "planes": planes, "recetas": rec, "param": param, "fabrica": fab}


def registrar(accion: str):
    try:
        hist = leer_tabla("PM_Historial")
        nuevo = pd.DataFrame([{"fecha": ahora(), "usuario": st.session_state.user["usuario"], "accion": accion}])
        guardar_tabla("PM_Historial", pd.concat([hist, nuevo], ignore_index=True).tail(2000))
    except Exception:
        pass


def pm_guardar(hoja: str, df: pd.DataFrame, accion: str):
    guardar_tabla(hoja, df)
    registrar(accion)
    pm_datos.clear()


# ---------- importación del Tablero de Precios ----------
def _columnas_tempario():
    """(código, nombre, n.º de columna) de la plantilla del Tempario."""
    import openpyxl
    ws = openpyxl.load_workbook(PLANTILLA_TEMPARIO).worksheets[0]
    return [(str(ws.cell(1, c).value), str(ws.cell(2, c).value), c) for c in range(5, ws.max_column + 1)
            if ws.cell(1, c).value]


def _norm(s):
    return re.sub(r"\s+", " ", str(s).lower().replace("picnato", "picanto")).strip()


def asignar_tempario(descripcion: str, codigo_plan: str, cols):
    """Busca la columna del Tempario que corresponde a una versión; si no existe, propone una nueva."""
    d = _norm(descripcion)
    mejor = None
    for cod, nom, _ in cols:
        n = _norm(nom)
        if cod.upper().startswith("NQ5") and " " in cod:            # Sportage NQ5 MT / AT / AT 4x4
            if "hev" in d or not d.startswith("sportage nq5"):
                continue
            tr = "mt" if " mt" in d else ("at 4x4" if "4x4" in d else "at")
            if cod.lower() == "nq5 " + tr:
                return cod, nom
            continue
        if d.startswith(n) and (mejor is None or len(n) > len(_norm(mejor[1]))):
            mejor = (cod, nom)
    if mejor:
        return mejor
    m = re.match(r"^(.*?)(GSL|DSL|HEV|EV)\d", codigo_plan)
    base = m.group(1) if m else codigo_plan[:4]
    cod = base + (m.group(2) if m and m.group(2) in ("HEV", "EV") else "")
    nom = re.split(r"\s\d", descripcion)[0].strip()
    return cod.strip(), nom


def importar_tablero(archivo):
    import openpyxl
    wb = openpyxl.load_workbook(archivo, data_only=True)
    alertas = []
    hoja_m = next((n for n in wb.sheetnames if n.lower().startswith("maestro de partes")), None)
    if "Repuestos" not in wb.sheetnames or not hoja_m:
        raise ValueError("El archivo debe tener las hojas «Repuestos» y «Maestro de partes…».")

    # Maestro de partes
    ws = wb[hoja_m]
    partes, basura, vistos = [], 0, set()
    for r in range(2, ws.max_row + 1):
        cod = ws.cell(r, 1).value
        pvp_raw, pvc_raw = ws.cell(r, 4).value, ws.cell(r, 5).value
        if not cod:
            continue
        cod = str(cod).strip()
        if "_" not in cod and pvp_raw is None and pvc_raw is None:
            basura += 1
            continue
        if cod in vistos:
            alertas.append(f"Código repetido en el maestro (se tomó el primero): {cod}")
            continue
        vistos.add(cod)
        for nombre, raw in [("PVP", pvp_raw), ("PVC", pvc_raw)]:
            if isinstance(raw, str):
                alertas.append(f"{nombre} escrito como texto en {cod}: «{raw}» (se leyó como {a_num(raw)})")
        pvp, pvc = a_num(pvp_raw), a_num(pvc_raw)
        if pvc > pvp:
            alertas.append(f"PVC mayor que PVP en {cod}: PVP {pvp} · PVC {pvc}")
        elif pvp and pvc == pvp:
            alertas.append(f"PVC igual al PVP en {cod}: {pvp}")
        partes.append({"codigo": cod, "catalogo": ws.cell(r, 2).value or cod.split("_")[0],
                       "descripcion": ws.cell(r, 3).value or "", "pvp": pvp, "pvc": pvc,
                       "nombre_sap": ws.cell(r, 6).value or ""})
    if basura:
        alertas.append(f"Se omitieron {basura} filas del maestro sin código ni precio.")

    # Recetas (hoja Repuestos)
    ws = wb["Repuestos"]
    hdr = [str(ws.cell(1, c).value or "").strip() for c in range(1, ws.max_column + 1)]

    def col(nombre):
        for i, h in enumerate(hdr):
            if h.upper().replace("\n", " ").startswith(nombre):
                return i + 1
        raise ValueError(f"No se encontró la columna «{nombre}» en la hoja Repuestos.")

    c_mod, c_plan, c_vig, c_cod = col("MODELO"), col("CODIGO PLAN"), col("VIGENCIA"), col("CODIGOS")
    c_reem, c_ins, c_bod, c_qty, c_tmo = col("REEMBOLSO"), col("ES INSUMO"), col("TIPO BODEGA"), col("QTY"), col("TIEMPO")
    c_km = {}
    for i, h in enumerate(hdr):
        for k in KMS:
            if h == km_codigo(k) and k not in c_km:
                c_km[k] = i + 1
    if len(c_km) != len(KMS):
        raise ValueError("No se encontraron todas las columnas de kilometraje (00000E05 … 00020E00).")

    cols_t = _columnas_tempario()
    recetas, planes = [], {}
    for r in range(2, ws.max_row + 1):
        plan = ws.cell(r, c_plan).value
        item = ws.cell(r, c_cod).value
        if not plan or not item:
            continue
        plan = str(plan).strip()
        vig = ws.cell(r, c_vig).value
        vig = vig.strftime("%Y-%m-%d") if hasattr(vig, "strftime") else str(vig or "")
        if plan not in planes:
            desc = str(ws.cell(r, c_mod).value or plan)
            ct, nt = asignar_tempario(desc, plan, cols_t)
            planes[plan] = {"codigo_plan": plan, "descripcion": desc, "modelo": nt, "codigo_tempario": ct,
                            "nombre_tempario": nt, "vigencia": vig}
        fila = {"codigo_plan": plan, "item": str(item).strip(), "cantidad": a_num(ws.cell(r, c_qty).value, 1),
                "reembolso": ws.cell(r, c_reem).value or "NO", "es_insumo": ws.cell(r, c_ins).value or "NO",
                "tipo_bodega": ws.cell(r, c_bod).value or "", "tiempo_mo": a_num(ws.cell(r, c_tmo).value),
                "vigencia": vig}
        for k in KMS:
            fila[f"k{k}"] = "SI" if str(ws.cell(r, c_km[k]).value or "").strip().upper() == "SI" else ""
        recetas.append(fila)

    sin_precio = sorted({f["item"] for f in recetas} - vistos)
    for c in sin_precio:
        alertas.append(f"Ítem usado en recetas sin precio en el maestro: {c}")
    return (pd.DataFrame(partes, columns=COLS_PARTES), pd.DataFrame(planes.values(), columns=COLS_PLANES),
            pd.DataFrame(recetas, columns=COLS_RECETAS), alertas)


# ---------- cálculos ----------
def detalle_mantenimiento(datos, plan: str, k: int) -> pd.DataFrame:
    rec = datos["recetas"]
    r = rec[(rec["codigo_plan"] == plan) & (rec[f"k{k}"] == "SI")]
    p = datos["partes"].set_index("codigo")
    filas = []
    for _, x in r.iterrows():
        info = p.loc[x["item"]] if x["item"] in p.index else None
        pvp = float(info["pvp"]) if info is not None else 0.0
        pvc = float(info["pvc"]) if info is not None else 0.0
        filas.append({"Código": x["item"], "Descripción": info["descripcion"] if info is not None else "⚠️ sin precio",
                      "Cantidad": x["cantidad"], "PVP unit.": pvp, "Subtotal PVP": round(pvp * x["cantidad"], 2),
                      "PVC unit.": pvc, "Subtotal PVC": round(pvc * x["cantidad"], 2), "Horas MO": x["tiempo_mo"]})
    return pd.DataFrame(filas)


def resumen_plan(datos, plan: str) -> pd.DataFrame:
    hp, hc = datos["param"]["hora_pvp"], datos["param"]["hora_pvc"]
    filas = []
    for k in KMS:
        d = detalle_mantenimiento(datos, plan, k)
        if d.empty:
            continue
        horas = round(d["Horas MO"].sum(), 2)
        rp, rc = round(d["Subtotal PVP"].sum(), 2), round(d["Subtotal PVC"].sum(), 2)
        filas.append({"Kilometraje": km_txt(k), "km": k, "Ítems": len(d), "Horas MO": horas,
                      "Repuestos PVP": rp, "MO PVP": round(horas * hp, 2), "Total PVP": round(rp + horas * hp, 2),
                      "Repuestos PVC": rc, "MO PVC": round(horas * hc, 2), "Total PVC": round(rc + horas * hc, 2)})
    return pd.DataFrame(filas)


# ---------- generación de archivos para el ERP ----------
def _copiar_estilo(origen, destino):
    if origen.has_style:
        destino.font, destino.border, destino.fill = copy(origen.font), copy(origen.border), copy(origen.fill)
        destino.number_format, destino.alignment = origen.number_format, copy(origen.alignment)


def generar_recetas(datos) -> bytes:
    import openpyxl
    from datetime import datetime as dt
    wb = openpyxl.load_workbook(PLANTILLA_RECETAS)
    ws = wb.worksheets[0]
    modelo = [ws.cell(3, c) for c in range(1, 10 + len(KMS))]
    for r in range(3, ws.max_row + 1):
        for c in range(1, ws.max_column + 1):
            ws.cell(r, c).value = None
    p = datos["partes"].set_index("codigo")
    rec = datos["recetas"]
    orden = {c: i for i, c in enumerate(datos["planes"]["codigo_plan"])}
    rec = rec.assign(_o=rec["codigo_plan"].map(orden).fillna(9999)).sort_values("_o", kind="stable")
    vig = dt.combine(datetime.now(ZONA).date(), dt.min.time())     # vigencia = fecha de descarga
    for i, (_, x) in enumerate(rec.iterrows(), start=3):
        item = x["item"]
        cat = str(p.loc[item, "catalogo"]) if item in p.index else item.split("_")[0]
        valores = ["KIA", x["codigo_plan"], vig, cat, item.split("_", 1)[1] if "_" in item else item,
                   float(x["cantidad"]), x["reembolso"], x["es_insumo"], x["tipo_bodega"]]
        valores += ["SI" if x[f"k{k}"] == "SI" else None for k in KMS]
        for j, v in enumerate(valores, start=1):
            celda = ws.cell(i, j)
            if i > 2027 or not celda.has_style:
                _copiar_estilo(modelo[j - 1], celda)
            celda.value = v
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def horas_por_tempario(datos) -> dict:
    """{codigo_tempario: (nombre, [horas por km])}; si las versiones difieren, toma el MENOR por km
    (entre las versiones que sí tienen mantenimiento en ese kilometraje)."""
    rec, planes = datos["recetas"], datos["planes"]
    grupos = {}
    for _, pl in planes.iterrows():
        r = rec[rec["codigo_plan"] == pl["codigo_plan"]]
        horas = [round(r.loc[r[f"k{k}"] == "SI", "tiempo_mo"].sum(), 2) for k in KMS]
        cod = pl["codigo_tempario"] or pl["codigo_plan"]
        nom, prev = grupos.get(cod, (pl["nombre_tempario"] or pl["descripcion"], [None] * len(KMS)))
        grupos[cod] = (nom, [b if a is None or a == 0 else (a if b == 0 else min(a, b)) for a, b in zip(prev, horas)])
    return {c: (n, [float(h or 0.0) for h in hs]) for c, (n, hs) in grupos.items()}


def versiones_distintas(datos) -> list:
    rec, planes = datos["recetas"], datos["planes"]
    por_grupo = defaultdict(dict)
    for _, pl in planes.iterrows():
        r = rec[rec["codigo_plan"] == pl["codigo_plan"]]
        por_grupo[pl["codigo_tempario"]][pl["descripcion"]] = tuple(
            round(r.loc[r[f"k{k}"] == "SI", "tiempo_mo"].sum(), 2) for k in KMS)
    return [(g, list(v)) for g, v in por_grupo.items() if len(set(v.values())) > 1]


def generar_tempario(datos) -> bytes:
    import openpyxl
    wb = openpyxl.load_workbook(PLANTILLA_TEMPARIO)
    ws = wb.worksheets[0]
    grupos = horas_por_tempario(datos)
    existentes = {str(ws.cell(1, c).value): c for c in range(5, ws.max_column + 1) if ws.cell(1, c).value}
    ultima = ws.max_column
    for cod, (nom, horas) in grupos.items():
        c = existentes.get(cod)
        if c is None:
            ultima += 1
            c = ultima
            for r in range(1, 43):
                _copiar_estilo(ws.cell(r, ultima - 1), ws.cell(r, c))
            ws.cell(1, c).value, ws.cell(2, c).value = cod, nom
            ws.column_dimensions[openpyxl.utils.get_column_letter(c)].width = \
                ws.column_dimensions[openpyxl.utils.get_column_letter(ultima - 1)].width
        for i, k in enumerate(KMS):
            ws.cell(3 + i, c).value = horas[i]
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def excel_resumen(datos, plan: str) -> bytes:
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as w:
        resumen_plan(datos, plan).drop(columns="km").to_excel(w, sheet_name="Resumen", index=False)
        for k in KMS:
            d = detalle_mantenimiento(datos, plan, k)
            if not d.empty:
                d.to_excel(w, sheet_name=f"{k}K", index=False)
    return buf.getvalue()


# ---------- pantallas ----------
def _fmt_dinero(df, cols):
    return {c: st.column_config.NumberColumn(c, format="$ %.2f") for c in cols if c in df.columns}


def dinero(v: float) -> str:
    return "$ " + f"{v:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def num_es(v: float) -> str:
    return f"{v:g}".replace(".", ",")


CSS_PLANES = """
<style>
.pm-card { background:#fff; border:1px solid #E6E9EE; border-radius:18px; padding:22px 24px; box-shadow:0 4px 18px rgba(5,20,31,.06); }
.pm-head { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; }
.pm-modelo { font-size:1.7rem; font-weight:800; color:#05141F; line-height:1.1; }
.pm-version { color:#5b6270; font-size:1.05rem; margin-top:4px; }
.pm-chip { display:inline-block; background:#EEF4FD; color:#1F6FD1; border-radius:20px; padding:4px 12px; font-size:.85rem; margin:8px 6px 0 0; font-weight:600; }
.pm-chip.gris { background:#F2F4F7; color:#5b6270; }
.pm-kpis { display:flex; gap:12px; flex-wrap:wrap; }
.pm-kpi { background:#F7F9FC; border-radius:14px; padding:10px 16px; min-width:120px; }
.pm-kpi small { color:#6b7280; display:block; font-size:.8rem; }
.pm-kpi b { color:#05141F; font-size:1.25rem; }
.pm-det-tit { display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; }
.pm-det-tit h3 { margin:0; color:#05141F; font-size:1.35rem; }
.pm-badge { background:#F28C28; color:#fff; border-radius:20px; padding:4px 12px; font-size:.8rem; font-weight:700; }
.pm-item { display:flex; justify-content:space-between; align-items:center; padding:12px 0; border-bottom:1px solid #EEF0F3; gap:12px; }
.pm-item:last-child { border-bottom:none; }
.pm-item .d { font-weight:600; color:#1f2937; }
.pm-item .c { color:#8a919c; font-size:.82rem; }
.pm-item > div:nth-child(2) { flex:1; }
.pm-ico { width:40px; height:40px; border-radius:11px; background:#E3F8F5; color:#0E9C90; display:flex; align-items:center;
          justify-content:center; flex:none; }
.pm-item .q { color:#5b6270; font-size:.9rem; white-space:nowrap; min-width:120px; text-align:right; }
.pm-item .p { font-weight:700; color:#05141F; white-space:nowrap; text-align:right; min-width:96px; }
.pm-mo { background:#F7F9FC; border-radius:12px; padding:12px 14px; display:flex; justify-content:space-between; margin-top:10px; }
.pm-total { background:#05141F; color:#fff; border-radius:14px; padding:16px 18px; display:flex; justify-content:space-between;
            align-items:center; margin-top:12px; }
.pm-total small { color:#b9c6d3; display:block; }
.pm-total b { font-size:1.9rem; color:#fff; }
.pm-total .alt { text-align:right; color:#b9c6d3; font-size:.9rem; }
.pm-vacio { text-align:center; padding:50px 10px; color:#6b7280; }
.pm-vacio h3 { color:#05141F; margin-bottom:6px; }
.pm-tabla { width:100%; border-collapse:collapse; font-size:.92rem; }
.pm-tabla th { text-align:right; color:#6b7280; font-weight:600; padding:8px 10px; border-bottom:2px solid #E6E9EE; }
.pm-tabla th:first-child, .pm-tabla td:first-child { text-align:left; }
.pm-tabla td { text-align:right; padding:8px 10px; border-bottom:1px solid #F0F2F5; }
.pm-tabla tr.sel td { background:#EEF4FD; font-weight:700; }
.pm-tabla tr.prox td:first-child::after { content:" · próximo"; color:#F28C28; font-weight:700; }
.st-key-pm_sel { background:#fff; border:1px solid #E6E9EE; border-radius:18px; padding:14px 22px 6px 22px;
                 box-shadow:0 4px 18px rgba(5,20,31,.06); }
.pm-paso { display:flex; align-items:center; gap:10px; font-weight:700; color:#05141F; margin:6px 0 4px 0; }
.pm-paso span { background:#05141F; color:#fff; width:28px; height:28px; border-radius:50%; display:inline-flex;
                align-items:center; justify-content:center; font-size:.9rem; }
div[data-testid="stPills"] button { border-radius:20px !important; }
.pm-sis { font-weight:800; color:#05141F; margin:16px 0 4px 0; font-size:1.02rem; }
.pm-act { display:flex; gap:12px; align-items:flex-start; padding:9px 0; border-bottom:1px solid #EEF0F3; }
.pm-act .ok { background:#E3F8F5; color:#0E9C90; border-radius:50%; width:24px; height:24px; display:inline-flex;
              align-items:center; justify-content:center; font-weight:800; flex:none; }
.pm-act .d { font-weight:600; color:#1f2937; }
.pm-act .c { color:#8a919c; font-size:.82rem; }
.pm-matriz { border-collapse:collapse; font-size:.85rem; width:100%; }
.pm-matriz th, .pm-matriz td { padding:6px 6px; text-align:center; border-bottom:1px solid #F0F2F5; white-space:nowrap; }
.pm-matriz th { color:#6b7280; font-weight:600; }
.pm-matriz td { color:#14C3B4; font-size:1rem; }
.pm-matriz .act { text-align:left; color:#1f2937; font-size:.88rem; position:sticky; left:0; background:#fff; min-width:260px; }
.pm-matriz .sel { background:#EEF4FD; }
.pm-matriz tr.grp td { text-align:left; font-weight:800; color:#05141F; background:#F7F9FC; font-size:.9rem; }
</style>
"""


MARGEN_KM = 1000  # tolerancia: con 20.800 km todavía le toca el de 20.000


def _paso(n, texto):
    st.markdown(f'<div class="pm-paso"><span>{n}</span>{texto}</div>', unsafe_allow_html=True)


def html_totales(fila: dict, nivel: str, hora: float, n_items: int) -> str:
    otro = "PVC" if nivel == "PVP" else "PVP"
    return (f'<div class="pm-card"><div style="font-weight:800;color:#05141F;font-size:1.1rem;margin-bottom:10px">'
            f'Resumen</div>'
            f'<div class="pm-mo"><span>🧰 Repuestos ({n_items})</span><b>{dinero(fila[f"Repuestos {nivel}"])}</b></div>'
            f'<div class="pm-mo"><span>🛠️ Mano de obra · {num_es(fila["Horas MO"])} h × {dinero(hora)}</span>'
            f'<b>{dinero(fila[f"MO {nivel}"])}</b></div>'
            f'<div class="pm-total" style="display:block"><small>Total mantenimiento ({nivel})</small>'
            f'<b>{dinero(fila[f"Total {nivel}"])}</b></div>'
            f'<div style="color:#6b7280;font-size:.9rem;margin-top:10px;text-align:center">Total a {otro}: '
            f'<b>{dinero(fila[f"Total {otro}"])}</b></div></div>')


def html_detalle(det: pd.DataFrame, fila: dict, k: int, nivel: str, proximo: bool, hora: float,
                 con_total: bool = True) -> str:
    col_u, col_s = ("PVP unit.", "Subtotal PVP") if nivel == "PVP" else ("PVC unit.", "Subtotal PVC")
    otro = "PVC" if nivel == "PVP" else "PVP"
    items = "".join(
        f'<div class="pm-item"><div class="pm-ico" title="{NOMBRES_TIPO[tipo_repuesto(r["Código"], r["Descripción"])]}">'
        f'{icono_svg(tipo_repuesto(r["Código"], r["Descripción"]))}</div>'
        f'<div><div class="d">{r["Descripción"]}</div><div class="c">{r["Código"]}</div></div>'
        f'<div class="q">{num_es(r["Cantidad"])} × {dinero(r[col_u])}</div><div class="p">{dinero(r[col_s])}</div></div>'
        for _, r in det.iterrows())
    badge = '<span class="pm-badge">Próximo mantenimiento</span>' if proximo else ""
    return (f'<div class="pm-card"><div class="pm-det-tit"><h3>🔧 Mantenimiento {km_txt(k)}</h3>{badge}</div>'
            f'<div class="c" style="color:#8a919c;font-size:.9rem;margin-bottom:6px">{len(det)} ítems · precios a {nivel}</div>'
            f'{items}' + ("" if not con_total else
            f'<div class="pm-mo"><span>🛠️ Mano de obra · {num_es(fila["Horas MO"])} h × {dinero(hora)}</span>'
            f'<b>{dinero(fila[f"MO {nivel}"])}</b></div>'
            f'<div class="pm-total"><div><small>Total mantenimiento ({nivel})</small><b>{dinero(fila[f"Total {nivel}"])}</b></div>'
            f'<div class="alt">Repuestos {dinero(fila[f"Repuestos {nivel}"])}<br>Total {otro}: '
            f'{dinero(fila[f"Total {otro}"])}</div></div>') + '</div>')


def html_resumen(res: pd.DataFrame, nivel: str, sel: int, prox) -> str:
    filas = "".join(
        f'<tr class="{"sel" if r["km"] == sel else ""} {"prox" if r["km"] == prox else ""}"><td>{r["Kilometraje"]}</td>'
        f'<td>{r["Ítems"]}</td><td>{num_es(r["Horas MO"])} h</td><td>{dinero(r[f"Repuestos {nivel}"])}</td>'
        f'<td>{dinero(r[f"MO {nivel}"])}</td><td><b>{dinero(r[f"Total {nivel}"])}</b></td></tr>'
        for _, r in res.iterrows())
    return (f'<table class="pm-tabla"><tr><th>Kilometraje</th><th>Ítems</th><th>Mano de obra</th><th>Repuestos</th>'
            f'<th>MO</th><th>Total {nivel}</th></tr>{filas}</table>')


# ---------- íconos de repuestos (diseño propio, SVG de línea 24×24) ----------
ICONOS_REPUESTO = {
    "aceite_motor": '<path d="M12 3c-3 4-5.5 7-5.5 10a5.5 5.5 0 0 0 11 0C17.5 10 15 7 12 3z"/><path d="M9.5 13.5a2.5 2.5 0 0 0 2.5 2.5"/>',
    "aceite_transmision": '<path d="M9.50 4.30 L10.87 2.63 L12.18 3.03 L12.39 5.18 L13.18 5.82 L15.32 5.61 L15.97 6.82 L14.60 8.49 L14.70 9.50 L16.37 10.87 L15.97 12.18 L13.82 12.39 L13.18 13.18 L13.39 15.32 L12.18 15.97 L10.51 14.60 L9.50 14.70 L8.13 16.37 L6.82 15.97 L6.61 13.82 L5.82 13.18 L3.68 13.39 L3.03 12.18 L4.40 10.51 L4.30 9.50 L2.63 8.13 L3.03 6.82 L5.18 6.61 L5.82 5.82 L5.61 3.68 L6.82 3.03 L8.49 4.40Z"/><circle cx="9.5" cy="9.5" r="2"/><path d="M18.5 13.5c-1.2 1.6-2 2.8-2 4a2 2 0 0 0 4 0c0-1.2-.8-2.4-2-4z"/>',
    "filtro_aceite": '<rect x="6" y="6" width="12" height="15" rx="2"/><path d="M8 3h8v3H8zM9 10v7M12 10v7M15 10v7"/>',
    "filtro_aire": '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M5.5 15l2-6 2 6 2-6 2 6 2-6 2 6"/>',
    "filtro_cabina": '<rect x="3" y="4" width="18" height="10" rx="2"/><path d="M5.5 11.5l2-5 2 5 2-5 2 5 2-5 2 5"/><path d="M6 18h8a2 2 0 1 0-2-2M6 21h5"/>',
    "filtro_combustible": '<rect x="7" y="6" width="10" height="12" rx="3"/><path d="M12 2v4M12 18v4M7 10h10M7 14h10"/>',
    "bujias": '<path d="M10 2h4v3h-4zM8.5 5h7v3h-7zM10 8h4v7h-4zM11 15h2v3h-2zM12 18v2.5h3"/><path d="M17 17l2-1M17.5 20l2 .5"/>',
    "bandas": '<circle cx="6.5" cy="12" r="4"/><circle cx="18" cy="12" r="3"/><path d="M6.5 8 18 9M6.5 16 18 15"/><circle cx="6.5" cy="12" r="1.2"/><circle cx="18" cy="12" r="1"/>',
    "poleas": '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/><path d="M12 6v4M12 14v4M6 12h4M14 12h4"/>',
    "refrigerante": '<path d="M10 4a2 2 0 0 1 4 0v9.3a4 4 0 1 1-4 0z"/><path d="M12 9v6.5"/><path d="M16.5 6h3M16.5 9h3"/>',
    "frenos": '<circle cx="11" cy="12" r="7.5"/><circle cx="11" cy="12" r="2"/><path d="M17 6.5c2 1.3 3.5 3.3 3.5 5.5S19 16.2 17 17.5"/><path d="M11 6.5v1M11 16.5v1M5.5 12h1M15.5 12h1"/>',
    "limpiadores": '<rect x="6" y="9" width="8" height="12" rx="2"/><path d="M8 9V6h4v3M10 6V4h4"/><path d="M17 5h.01M19.5 4h.01M19.5 7h.01M17 8h.01M21.5 5.5h.01"/>',
    "limpiaparabrisas": '<path d="M3 17c2.5-6 15.5-6 18 0"/><path d="M12 17 6.5 9"/><path d="M15.5 6.5c-.8 1-1.3 1.8-1.3 2.5a1.3 1.3 0 0 0 2.6 0c0-.7-.5-1.5-1.3-2.5zM19.5 9.5c-.6.8-1 1.4-1 2a1 1 0 0 0 2 0c0-.6-.4-1.2-1-2z"/>',
    "arandelas": '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3.5"/>',
    "insumos": '<path d="M4 8l8-4 8 4v8l-8 4-8-4z"/><path d="M4 8l8 4 8-4M12 12v8"/>',
}
NOMBRES_TIPO = {
    "aceite_motor": "Aceite de motor", "aceite_transmision": "Aceite de transmisión", "filtro_aceite": "Filtro de aceite",
    "filtro_aire": "Filtro de aire", "filtro_cabina": "Filtro de cabina", "filtro_combustible": "Filtro de combustible",
    "bujias": "Bujías", "bandas": "Bandas y correas", "poleas": "Poleas, tensores y bomba de agua",
    "refrigerante": "Refrigerante", "frenos": "Líquido de frenos", "limpiadores": "Limpiadores y aditivos",
    "limpiaparabrisas": "Limpiaparabrisas", "arandelas": "Empaques y arandelas", "insumos": "Insumos",
}
REGLAS_TIPO = [
    (r"INSUMOS", "insumos"),
    (r"FILTRO DE ACEITE", "filtro_aceite"),
    (r"ACEITE .*(GASOLINA|DIESEL)", "aceite_motor"),
    (r"OPTIMIZADOR", "limpiadores"),
    (r"ACEITE|PSF", "aceite_transmision"),
    (r"FILTRO DE ACEITE", "filtro_aceite"),
    (r"FILTRO (DE )?AIRE", "filtro_aire"),
    (r"PART[IÍ]CULAS|CABINA|POLEN", "filtro_cabina"),
    (r"FILTRO", "filtro_combustible"),
    (r"BUJIA", "bujias"),
    (r"POLEA|TENSOR|BOMBA", "poleas"),
    (r"BANDA|CORREA", "bandas"),
    (r"REFRIGERANTE", "refrigerante"),
    (r"L[IÍ]QUIDO DE FRENOS", "frenos"),
    (r"PARABRISAS", "limpiaparabrisas"),
    (r"ARANDELA|SILIC|EMPAQUE|SELLO", "arandelas"),
    (r"LIMPIADOR|ADITIVO", "limpiadores"),
]


def tipo_repuesto(codigo: str, descripcion: str) -> str:
    texto = f"{descripcion} {codigo}".upper()
    for patron, tipo in REGLAS_TIPO:
        if re.search(patron, texto):
            return tipo
    return "insumos"


def icono_svg(tipo: str, tam: int = 22) -> str:
    return (f'<svg viewBox="0 0 24 24" width="{tam}" height="{tam}" fill="none" stroke="currentColor" '
            f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{ICONOS_REPUESTO[tipo]}</svg>')


# ---------- actividades deducidas de los repuestos ----------
# (patrón sobre la descripción o el código, actividad, sistema). La primera regla que coincide gana.
REGLAS_ACTIVIDAD = [
    (r"INSUMOS MANTENIMIENTO", None, None),
    (r"ARANDELA|FILTRO DE ACEITE|ACEITE .*(GASOLINA|DIESEL)", "Cambio de aceite de motor y filtro de aceite", "Motor"),
    (r"OPTIMIZADOR DE ACEITE", "Aplicación de optimizador de aceite de motor", "Motor"),
    (r"FILTRO (DE )?AIRE MOTOR", "Reemplazo del filtro de aire del motor", "Motor"),
    (r"TRAMPA DE AGUA", "Reemplazo del filtro trampa de agua", "Motor"),
    (r"FILTRO DE COMBUSTIBLE", "Reemplazo del filtro de combustible", "Motor"),
    (r"FILTRO DE VAPORES", "Reemplazo del filtro de vapores", "Motor"),
    (r"BUJIA", "Reemplazo de bujías", "Motor"),
    (r"DISTRIBUCI", "Reemplazo del kit de distribución (correa, tensor y poleas)", "Motor"),
    (r"BOMBA DE AGUA", "Reemplazo de la bomba de agua", "Motor"),
    (r"BANDA DE ACCESORIOS", "Reemplazo de la banda de accesorios (incluye tensor y poleas)", "Motor"),
    (r"REFRIGERANTE", "Cambio de refrigerante del motor", "Motor"),
    (r"CUERPO DE ACELERACI", "Limpieza del cuerpo de aceleración", "Motor"),
    (r"ADMISION Y COMBUSTIBLE", "Limpieza del sistema de admisión y combustible", "Motor"),
    (r"LIMPIADOR SISTEMA DE COMBUSTIBLE", "Limpieza del sistema de combustible", "Motor"),
    (r"CAJA MANUAL", "Cambio de aceite de caja manual", "Transmisión"),
    (r"FILTRO DE PRESION CAJA CVT", "Reemplazo del filtro de presión de caja CVT", "Transmisión"),
    (r"CVT", "Cambio de aceite de caja CVT/IVT", "Transmisión"),
    (r"CAJA AUTOMATICA", "Cambio de aceite de caja automática", "Transmisión"),
    (r"DCT", "Cambio de aceite de caja DCT", "Transmisión"),
    (r"REDUCTOR", "Cambio de aceite del reductor", "Transmisión"),
    (r"TRANSFER", "Cambio de aceite de caja de transferencia", "Transmisión"),
    (r"DIFERENCIAL", "Cambio de aceite de diferencial", "Transmisión"),
    (r"PSF|DIRECCI", "Cambio de fluido de dirección hidráulica", "Dirección"),
    (r"L[IÍ]QUIDO DE FRENOS", "Cambio de líquido de frenos", "Frenos"),
    (r"PIEZAS DE FRENOS", "Limpieza y ajuste de frenos", "Frenos"),
    (r"PART[IÍ]CULAS A/C|CABINA|POLEN", "Reemplazo del filtro de cabina (A/C)", "Climatización"),
    (r"PARABRISAS", "Relleno de líquido limpiaparabrisas", "Carrocería"),
    (r"SILIC", "Aplicación de silicón líquido", "Carrocería"),
]
ICONOS_SISTEMA = {"Motor": "⚙️", "Transmisión": "🔩", "Dirección": "🛞", "Frenos": "🛑", "Climatización": "❄️",
                  "Carrocería": "🚗", "Otros": "🔧"}


def actividad_de(codigo: str, descripcion: str):
    texto = f"{descripcion} {codigo}".upper()
    for patron, act, sistema in REGLAS_ACTIVIDAD:
        if re.search(patron, texto):
            return act, sistema
    return f"Reemplazo de {str(descripcion).strip().lower()}", "Otros"


def actividades(datos, plan: str, k: int) -> list:
    """[(sistema, actividad, [repuestos])] para un mantenimiento, en orden de sistema."""
    det = detalle_mantenimiento(datos, plan, k)
    grupos = {}
    for _, r in det.iterrows():
        act, sis = actividad_de(r["Código"], r["Descripción"])
        if act:
            grupos.setdefault((sis, act), []).append(str(r["Descripción"]))
    orden = list(ICONOS_SISTEMA)
    return sorted([(s, a, i) for (s, a), i in grupos.items()], key=lambda x: (orden.index(x[0]), x[1]))


def html_actividades(lista: list, k: int, proximo: bool) -> str:
    badge = '<span class="pm-badge">Próximo mantenimiento</span>' if proximo else ""
    cuerpo, actual = "", None
    for sis, act, items in lista:
        if sis != actual:
            cuerpo += f'<div class="pm-sis">{ICONOS_SISTEMA.get(sis, "🔧")} {sis}</div>'
            actual = sis
        cuerpo += (f'<div class="pm-act"><span class="ok">✓</span><div><div class="d">{act}</div>'
                   f'<div class="c">{" · ".join(items)}</div></div></div>')
    return (f'<div class="pm-card"><div class="pm-det-tit"><h3>📋 Actividades · {km_txt(k)}</h3>{badge}</div>'
            f'<div style="color:#8a919c;font-size:.9rem;margin-bottom:4px">{len(lista)} actividades</div>{cuerpo}</div>')


def html_matriz(datos, plan: str, res: pd.DataFrame, sel: int, prox) -> str:
    kms = res["km"].tolist()
    filas = {}
    for k in kms:
        for sis, act, _ in actividades(datos, plan, k):
            filas.setdefault((sis, act), set()).add(k)
    orden = list(ICONOS_SISTEMA)
    cab = "".join(f'<th class="{"sel" if k == sel else ""}">{k}K{"<br>⭐" if k == prox else ""}</th>' for k in kms)
    cuerpo, actual = "", None
    for (sis, act), ks in sorted(filas.items(), key=lambda x: (orden.index(x[0][0]), x[0][1])):
        if sis != actual:
            cuerpo += f'<tr class="grp"><td colspan="{len(kms) + 1}">{ICONOS_SISTEMA.get(sis, "🔧")} {sis}</td></tr>'
            actual = sis
        celdas = "".join(f'<td class="{"sel" if k == sel else ""}">{"●" if k in ks else ""}</td>' for k in kms)
        cuerpo += f'<tr><td class="act">{act}</td>{celdas}</tr>'
    return (f'<div class="pm-card" style="padding:16px"><div style="overflow-x:auto"><table class="pm-matriz">'
            f'<tr><th class="act">Actividad</th>{cab}</tr>{cuerpo}</table></div>'
            f'<div style="color:#8a919c;font-size:.85rem;margin-top:8px">● se realiza en ese mantenimiento · '
            f'⭐ próximo mantenimiento</div></div>')


def pm_revisar(datos):
    st.markdown(CSS_PLANES, unsafe_allow_html=True)
    planes = datos["planes"]
    if planes.empty:
        st.info("Todavía no hay planes cargados. Un administrador debe importar el Tablero de Precios "
                "en la pestaña «Importar».")
        return
    with st.container(key="pm_sel"):
        c1, c2, c3, c4 = st.columns([1.1, 1.4, 1, 0.8], gap="medium")
        with c1:
            _paso(1, "Modelo")
            modelo = st.selectbox("Modelo", sorted(planes["modelo"].unique()), index=None,
                                  placeholder="Seleccione modelo", label_visibility="collapsed")
        plan = None
        with c2:
            _paso(2, "Versión")
            if modelo:
                vers = planes[planes["modelo"] == modelo]
                etiqueta = st.selectbox("Versión", vers["descripcion"].tolist(), label_visibility="collapsed")
                fila_plan = vers[vers["descripcion"] == etiqueta].iloc[0]
                plan = fila_plan["codigo_plan"]
            else:
                st.selectbox("Versión", [], placeholder="Primero elija el modelo", disabled=True,
                             label_visibility="collapsed")
        with c3:
            _paso(3, "Kilometraje actual")
            km_actual = st.number_input("Kilometraje actual", min_value=0, step=1000, value=0,
                                        label_visibility="collapsed", disabled=not plan,
                                        help=f"Marca automáticamente el mantenimiento que le corresponde "
                                             f"(con un margen de {MARGEN_KM:,} km).".replace(",", "."))
        with c4:
            _paso(4, "Precios a")
            nivel = st.segmented_control("Precios", ["PVP", "PVC"], default="PVP",
                                         label_visibility="collapsed") or "PVP"
    st.write("")
    if not plan:
        st.markdown('<div class="pm-card pm-vacio"><h3>Seleccione un modelo</h3>'
                    'Luego revise sus mantenimientos, actividades y precios por kilometraje.</div>',
                    unsafe_allow_html=True)
        return
    res = resumen_plan(datos, plan)
    if res.empty:
        st.warning("Este plan no tiene ítems asignados.")
        return
    kms = res["km"].tolist()
    prox = next((k for k in kms if k * 1000 + MARGEN_KM > km_actual), None) if km_actual else None
    st.markdown(
        f'<div class="pm-card"><div class="pm-head"><div><div class="pm-modelo">{modelo}</div>'
        f'<div class="pm-version">{etiqueta}</div><span class="pm-chip">{plan}</span>'
        f'<span class="pm-chip gris">Vigencia {fila_plan["vigencia"]}</span></div>'
        f'<div class="pm-kpis"><div class="pm-kpi"><small>Mantenimientos</small><b>{len(res)}</b></div>'
        f'<div class="pm-kpi"><small>Cobertura</small><b>{km_txt(kms[-1])}</b></div>'
        f'<div class="pm-kpi"><small>Plan completo {nivel}</small><b>{dinero(res[f"Total {nivel}"].sum())}</b></div>'
        f'</div></div></div>', unsafe_allow_html=True)
    st.write("")
    st.markdown("**Elija el mantenimiento**")
    defecto = prox if prox in kms else kms[0]
    if km_actual and prox is None:
        st.info(f"El vehículo ya superó el último mantenimiento del plan ({km_txt(kms[-1])}).")
    k = st.pills("Mantenimiento", kms, default=defecto, format_func=lambda x: f"{x:,}".replace(",", ".") + "K",
                 key=f"pills_{plan}_{prox}", label_visibility="collapsed") or defecto
    fila = res[res["km"] == k].iloc[0].to_dict()
    hora = datos["param"]["hora_pvp"] if nivel == "PVP" else datos["param"]["hora_pvc"]
    t1, t2, t3 = st.tabs(["🧰 Repuestos y precios", "📋 Actividades", "🗓️ Plan completo"])
    with t1:
        st.markdown(html_detalle(detalle_mantenimiento(datos, plan, k), fila, k, nivel, k == prox, hora),
                    unsafe_allow_html=True)
    with t2:
        st.markdown(html_actividades(actividades(datos, plan, k), k, k == prox), unsafe_allow_html=True)
    with t3:
        st.markdown("**Actividades por kilometraje**")
        st.markdown(html_matriz(datos, plan, res, k, prox), unsafe_allow_html=True)
        st.write("")
        st.markdown(f"**Costos por kilometraje ({nivel})**")
        st.markdown(html_resumen(res, nivel, k, prox), unsafe_allow_html=True)
    st.write("")
    st.download_button("⬇️ Descargar este plan en Excel", excel_resumen(datos, plan),
                       file_name=f"Plan_{plan}.xlsx", use_container_width=True)


def pm_descargas(datos):
    if datos["recetas"].empty:
        st.info("Todavía no hay datos cargados.")
        return
    st.write("Archivos con el **formato exacto** de carga al ERP, generados con la información vigente "
             "en Smart Service 360°.")
    a, b = st.columns(2)
    with a.container(border=True):
        st.markdown("#### 📄 Recetas")
        st.caption(f"{datos['recetas']['codigo_plan'].nunique()} planes · {len(datos['recetas'])} líneas")
        if st.button("Generar Recetas", use_container_width=True):
            st.session_state.dl_recetas = generar_recetas(datos)
        if st.session_state.get("dl_recetas"):
            st.download_button("⬇️ Descargar Recetas.xlsx", st.session_state.dl_recetas, type="primary",
                               file_name=f"Recetas_{datetime.now(ZONA):%d-%m-%Y}.xlsx", use_container_width=True)
    with b.container(border=True):
        st.markdown("#### ⏱️ Tempario")
        st.caption(f"{len(horas_por_tempario(datos))} modelos · horas de mano de obra por kilometraje")
        if st.button("Generar Tempario", use_container_width=True):
            st.session_state.dl_tempario = generar_tempario(datos)
        if st.session_state.get("dl_tempario"):
            st.download_button("⬇️ Descargar Tempario.xlsx", st.session_state.dl_tempario, type="primary",
                               file_name=f"Temparios_{datetime.now(ZONA):%d-%m-%Y}.xlsx", use_container_width=True)
        dif = versiones_distintas(datos) if st.session_state.user["rol"] == "Administrador" else []
        if dif:
            with st.expander(f"ℹ️ {len(dif)} modelos tienen versiones con horas distintas"):
                st.caption("El Tempario tiene una sola columna por modelo; se usa el menor tiempo de sus versiones "
                           "en cada kilometraje.")
                for g, v in dif:
                    st.write(f"**{g}:** " + " · ".join(v))


def pm_importar(datos):
    st.write("Cargue el **Tablero de Precios** (hojas «Repuestos» y «Maestro de partes»). "
             "Reemplaza **todos** los planes, recetas y precios guardados en el sistema.")
    archivo = st.file_uploader("Tablero de Precios (.xlsx)", type=["xlsx"])
    if not archivo:
        return
    try:
        with st.spinner("Leyendo el archivo…"):
            partes, planes, recetas, alertas = importar_tablero(archivo)
    except Exception as e:
        st.error(f"No se pudo leer el archivo: {e}")
        return
    a, b, c = st.columns(3)
    a.metric("Repuestos", len(partes))
    b.metric("Planes", len(planes))
    c.metric("Líneas de receta", len(recetas))
    if alertas:
        with st.expander(f"⚠️ {len(alertas)} alertas para revisar", expanded=True):
            for x in alertas:
                st.write("• " + x)
    with st.expander("Ver planes detectados"):
        st.dataframe(planes, hide_index=True, use_container_width=True)
    previos = datos["planes"].set_index("codigo_plan") if not datos["planes"].empty else None
    if previos is not None:      # conservar segmento y notas de fábrica registrados en el sistema
        for c in ["segmento", "notas_fabrica"]:
            planes[c] = planes["codigo_plan"].map(lambda p: previos[c].get(p, "") if c in previos else "")
    ok = st.checkbox("Confirmo que quiero reemplazar los datos actuales con este archivo")
    if st.button("Importar", type="primary", disabled=not ok):
        with st.spinner("Guardando… puede tardar un minuto"):
            guardar_tabla("PM_Partes", partes)
            guardar_tabla("PM_Planes", planes)
            guardar_tabla("PM_Recetas", recetas)
            pm_guardar("PM_Param", pd.DataFrame([{"clave": k, "valor": v} for k, v in datos["param"].items()]),
                       f"Importó Tablero de Precios ({len(planes)} planes, {len(recetas)} líneas)")
        st.success("✅ Datos importados.")
        st.rerun()


# ---------- creación y edición de planes ----------
import unicodedata
from collections import Counter

# Segmentos (definidos por AEKIA) y tiempo objetivo de MO por kilometraje (en miles de km)
SEGMENTOS = ["A", "B", "C", "EV"]
OBJETIVO_SEGMENTO = {"A": {10: 1.7}, "B": {10: 2.0}, "C": {10: 3.0}, "EV": {10: 1.9, 20: 3.2, 100: 4.5}}
SEGMENTO_POR_TEMPARIO = {
    "AB": "A", "QY": "A", "JA": "A", "SC": "A",
    "BDM": "B", "BL7": "B", "YBCUV": "B", "SP2I": "B", "SP2C": "B", "SP3": "B", "KY": "B",
    "NQ5 MT": "C", "NQ5 AT": "C", "NQ5 AT 4x4": "C", "QL": "C", "DEHEV": "C", "MQ4": "C", "SL": "C", "KA4": "C",
    "CK": "C", "DL3HEV": "C", "TK": "C", "SG2HEV": "C", "MQ4HEV": "C", "KA4HEV": "C",
}

# Tiempos por operación (archivo «Códigos de operación y tempario», hoja Tiempos 9.4).
# (patrón sobre la descripción del repuesto, operación, horas por segmento). El primero que coincide gana.
OPERACIONES = [
    (r"NPNINSUMOS|INSUMOS MANTENIMIENTO", "Rutina: alinear, balancear, diagnóstico, batería, luces, suspensión",
     {"A": .6, "B": .6, "C": 1.0, "EV": 1.55}),
    (r"FILTRO DE ACEITE", "Cambiar filtro aceite motor", {"A": .15, "B": .15, "C": .2}),
    (r"FILTRO DE AIRE", "Cambiar filtro aire motor", {"A": .15, "B": .15, "C": .2}),
    (r"FILTRO DE PARTICULAS|FILTRO.*\bA/?C\b|CABINA", "Cambiar filtro ventilación y AC",
     {"A": .2, "B": .2, "C": .3, "EV": .2}),
    (r"FILTRO DE COMBUSTIBLE", "Cambiar filtro combustible", {"A": .65, "B": .65, "C": .65}),
    (r"REDUCTOR", "Cambiar líquido conjunto reductor", {"EV": .3}),
    (r"CAJA MANUAL", "Cambiar aceite transmisión manual", {"A": .2, "B": .2, "C": .25}),
    (r"CAJA AUTOMATICA|SP-IV|DCTF", "Cambiar aceite transmisión automática", {"A": .3, "B": .3, "C": .4, "EV": .3}),
    (r"^ACEITE\b(?!.*(DIFERENCIAL|TRANSFER|CVT|IVT))", "Cambiar aceite motor", {"A": .15, "B": .15, "C": .2}),
    (r"CUERPO DE ACELERACION", "Limpiar cuerpo aceleración", {"A": .25, "B": .25, "C": .3}),
    (r"PIEZAS DE FRENOS", "Limpiar, revisar y regular frenos", {"A": .3, "B": .3, "C": .4, "EV": .5}),
    (r"LIMPIADOR SISTEMA DE COMBUSTIBLE", "Aplicar limpiador sistema combustible", {"A": .05, "B": .05, "C": .1}),
    (r"ARANDELA", "Cambiar arandela tapón cárter", {"A": .1, "B": .1, "C": .15}),
    (r"SILICON", "Lubricar cerraduras y bisagras", {"A": .05, "B": .05, "C": .15, "EV": .15}),
    (r"BANDA DE ACCESORIOS", "Cambiar banda de accesorios y AC", {"A": .35, "B": .35, "C": .35}),
    (r"BUJIA", "Cambiar bujías de encendido", {"A": .3, "B": .3, "C": .3}),
    (r"LIQUIDO DE FRENOS", "Cambiar líquido frenos", {"A": .25, "B": .25, "C": .3, "EV": .8}),
    (r"REFRIGERANTE", "Cambiar refrigerante", {"A": .35, "B": .35, "C": .35, "EV": 1.0}),
]

# Frecuencias de fábrica: componentes que se piden según el tipo de plan
FAB_GENERAL_ICE = ["ACEITE Y FILTRO", "FILTRO AIRE MOTOR", "FILTRO COMBUSTIBLE", "BANDA ACCESORIOS", "BUJÍAS",
                   "ACEITE MT", "ACEITE AT", "REFRIGERANTE", "FILTRO AC", "LÍQUIDO DE FRENOS"]
FAB_GENERAL_HEV = ["REFRIGERANTE INVERSOR", "LUBRICANTE CONJUNTO REDUCTOR", "FLUIDO DE ACTUADOR", "ACEITE DCT"]
FAB_SEVERA_ICE = ["ACEITE Y FILTRO", "FILTRO AIRE MOTOR", "BANDA ACCESORIOS", "BUJÍAS", "ACEITE MT", "ACEITE AT",
                  "FILTRO AC"]
FAB_GENERAL_EV = ["REFRIGERANTE", "ACEITE DE REDUCTOR", "FILTRO DE AC", "LÍQUIDO DE FRENOS"]
FAB_SEVERA_EV = ["ACEITE DE REDUCTOR", "FILTRO DE AC"]
CONDICIONES = ["General Market", "Severe Conditions"]
COLS_FABRICA = ["codigo_plan", "condicion", "componente", "frecuencia"]
FREC_VALIDA = re.compile(r"^(\d+|I\(\d+(-\d+)?\)|\d+\(\d+\)|NRS|NSR|-|\(\+\)F)$")
INSUMO_FIJO = "N_NPNINSUMOS"


def _h(v) -> str:
    return f"{float(v):.2f}".replace(".", ",")


def _sin_tildes(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode()
    return re.sub(r"\s+", " ", s.upper()).strip()


def tipo_plan(codigo: str) -> str:
    c = str(codigo).upper()
    if "DSL" in c:
        return "DSL"
    if "HEV" in c:
        return "HEV"
    if re.search(r"EV\d", c):
        return "EV"
    return "GSL"


def kms_del_plan(codigo: str) -> list:
    """Los diésel van cada 5.000 km; gasolina, híbridos y eléctricos cada 10.000 km."""
    return KMS if tipo_plan(codigo) == "DSL" else [k for k in KMS if k % 10 == 0]


def componentes_fabrica(codigo: str, condicion: str) -> list:
    tipo, es4x4 = tipo_plan(codigo), str(codigo).strip().endswith("44")
    if tipo == "EV":
        return FAB_GENERAL_EV if condicion == CONDICIONES[0] else FAB_SEVERA_EV
    if condicion == CONDICIONES[0]:
        lista = FAB_GENERAL_ICE + (FAB_GENERAL_HEV if tipo == "HEV" else [])
    else:
        lista = FAB_SEVERA_ICE + (["ACEITE DCT"] if tipo == "HEV" else [])
    return lista + (["ACEITE DIFERENCIAL Y TRANSFER"] if es4x4 else [])


def segmento_de(plan_row) -> str:
    seg = str(plan_row.get("segmento", "") or "").strip()
    if seg:
        return seg
    if tipo_plan(plan_row.get("codigo_plan", "")) == "EV":
        return "EV"
    return SEGMENTO_POR_TEMPARIO.get(str(plan_row.get("codigo_tempario", "")).strip(), "")


def buscar_parte(datos, codigo: str):
    """Devuelve (código tal como está en el maestro, fila) sin importar mayúsculas; (código, None) si no existe."""
    codigo = str(codigo or "").strip()
    p = datos["partes"]
    idx = datos.get("_idx_partes")
    if idx is None:
        idx = {c.upper(): i for i, c in zip(p.index, p["codigo"])}
        datos["_idx_partes"] = idx
    i = idx.get(codigo.upper())
    return (p.loc[i, "codigo"], p.loc[i]) if i is not None else (codigo, None)


def _historico_tiempos(datos) -> dict:
    """Tiempos usados hoy en el Tablero, agrupados por (segmento, descripción) y (segmento, tipo de repuesto)."""
    if "_hist_t" in datos:
        return datos["_hist_t"]
    seg = {r["codigo_plan"]: segmento_de(r) for _, r in datos["planes"].iterrows()}
    desc = dict(zip(datos["partes"]["codigo"], datos["partes"]["descripcion"]))
    h = defaultdict(Counter)
    for _, x in datos["recetas"].iterrows():
        s, d = seg.get(x["codigo_plan"], ""), desc.get(x["item"], "")
        t = round(float(x["tiempo_mo"]), 2)
        for clave in [("d", s, _sin_tildes(d)), ("t", s, tipo_repuesto(x["item"], d)),
                      ("d", "*", _sin_tildes(d)), ("t", "*", tipo_repuesto(x["item"], d))]:
            h[clave][t] += 1
    datos["_hist_t"] = h
    return h


def sugerir_tiempo(datos, codigo: str, descripcion: str, segmento: str):
    """(horas sugeridas, de dónde sale). Primero la tabla de tiempos por segmento; si la operación no está,
    el tiempo más usado en el Tablero para repuestos del mismo tipo y segmento."""
    d = _sin_tildes(descripcion) or _sin_tildes(codigo)
    if segmento:
        for patron, op, tiempos in OPERACIONES:
            if re.search(patron, d) or re.search(patron, _sin_tildes(codigo)):
                if segmento in tiempos:
                    return tiempos[segmento], f"Tabla de tiempos · {op}"
                break
    if not d or d == _sin_tildes(codigo):
        return None, "Sin referencia (código no está en el maestro)"
    h = _historico_tiempos(datos)
    tipo = tipo_repuesto(codigo, descripcion)
    for clave, txt in [(("d", segmento, d), "mismo repuesto"), (("t", segmento, tipo), "mismo tipo de repuesto")]:
        if segmento and h.get(clave):
            return h[clave].most_common(1)[0][0], f"Tablero actual · {txt}, segmento {segmento}"
    for clave, txt in [(("d", "*", d), "mismo repuesto"), (("t", "*", tipo), "mismo tipo de repuesto")]:
        if h.get(clave):
            return h[clave].most_common(1)[0][0], f"Tablero actual · {txt}, otros segmentos"
    return None, "Sin referencia"


# ---------- permisos ----------
def puede_editar_planes() -> bool:
    u = st.session_state.user
    if u.get("rol") == "Administrador":
        return True
    df = usuarios()
    fila = df[df["usuario"] == u.get("usuario")]
    return not fila.empty and str(fila.iloc[0].get("edita_planes", "")).upper() == "SI"


# ---------- formulario de plan ----------
CSS_FORM = """
<style>
[class*="st-key-pmf_"] { background:#fff; border:1px solid #E6E9EE; border-radius:18px; padding:16px 22px 10px 22px;
                         box-shadow:0 4px 18px rgba(5,20,31,.06); margin-bottom:6px; }
.pmf-tit { display:flex; align-items:center; gap:10px; font-weight:800; color:#05141F; font-size:1.12rem; margin:2px 0 2px 0; }
.pmf-tit span { background:#05141F; color:#fff; width:30px; height:30px; border-radius:50%; display:inline-flex;
                align-items:center; justify-content:center; font-size:.95rem; flex:none; }
.pmf-sub { color:#6b7280; font-size:.9rem; margin:0 0 10px 40px; }
.pmf-chip { display:inline-block; background:#E3F8F5; color:#0E9C90; border-radius:20px; padding:4px 12px;
            font-size:.85rem; font-weight:700; margin:4px 6px 0 0; }
.pmf-chip.azul { background:#EEF4FD; color:#1F6FD1; }
.pmf-chip.gris { background:#F2F4F7; color:#5b6270; }
.pmf-kpi { background:#F7F9FC; border-radius:14px; padding:10px 16px; }
.pmf-kpi small { color:#6b7280; display:block; font-size:.8rem; }
.pmf-kpi b { color:#05141F; font-size:1.2rem; }
</style>
"""


def _titulo(n, texto, sub=""):
    st.markdown(f'<div class="pmf-tit"><span>{n}</span>{texto}</div>'
                + (f'<div class="pmf-sub">{sub}</div>' if sub else ""), unsafe_allow_html=True)


def _columnas_tempario_actuales(datos) -> dict:
    """{código de columna: (nombre, [versiones])} uniendo la plantilla del ERP y los planes del sistema."""
    cols = {}
    try:
        for cod, nom, _ in _columnas_tempario():
            cols[cod] = (nom, [])
    except Exception:
        pass
    for _, p in datos["planes"].iterrows():
        cod = str(p["codigo_tempario"]).strip()
        if not cod:
            continue
        nom = cols.get(cod, (p["nombre_tempario"] or p["descripcion"], []))[0]
        cols.setdefault(cod, (nom, []))
        cols[cod] = (nom, cols[cod][1] + [p["descripcion"]])
    return dict(sorted(cols.items(), key=lambda kv: kv[1][0].lower()))


def _base_items(datos, plan: str | None) -> pd.DataFrame:
    cols = ["item", "cantidad", "es_insumo", "tiempo_mo"] + KCOLS
    if plan:
        r = datos["recetas"][datos["recetas"]["codigo_plan"] == plan]
        df = pd.DataFrame({"item": r["item"].values, "cantidad": r["cantidad"].astype(float).values,
                           "es_insumo": (r["es_insumo"].str.upper() == "SI").values,
                           "tiempo_mo": r["tiempo_mo"].astype(float).values})
        for kc in KCOLS:
            df[kc] = (r[kc] == "SI").values
    else:
        df = pd.DataFrame([{"item": INSUMO_FIJO, "cantidad": 1.0, "es_insumo": True, "tiempo_mo": None,
                            **{kc: False for kc in KCOLS}}])
    return df[cols].reset_index(drop=True)


def _base_fabrica(datos, plan: str | None, codigo: str, condicion: str) -> pd.DataFrame:
    fab = datos.get("fabrica", pd.DataFrame(columns=COLS_FABRICA))
    if plan:
        f = fab[(fab["codigo_plan"] == plan) & (fab["condicion"] == condicion)]
        if not f.empty:
            return f[["componente", "frecuencia"]].reset_index(drop=True)
    return pd.DataFrame({"componente": componentes_fabrica(codigo, condicion), "frecuencia": ""})


def _limpiar_estado(prefijo: str):
    for k in [k for k in st.session_state if str(k).startswith(prefijo)]:
        del st.session_state[k]


def formulario_plan(datos, modo: str, plan: str | None = None, origen: str | None = None):
    """modo = 'crear' o 'editar'. 'origen' = plan del que se copian repuestos y frecuencias al crear."""
    st.markdown(CSS_FORM, unsafe_allow_html=True)
    planes = datos["planes"]
    fila = planes.set_index("codigo_plan").loc[plan].to_dict() if plan else {}
    base_plan = plan or origen
    pref = f"pmf{modo}_{plan or origen or 'vacio'}_"
    hoy = datetime.now(ZONA)

    # ① Datos del plan
    with st.container(key=f"pmf_1_{modo}"):
        _titulo(1, "Datos del plan", "Modelo, código, segmento y vigencia.")
        a, b, c = st.columns([1.5, 1.2, 1.1], gap="medium")
        desc = a.text_input("Modelo / versión *", value=fila.get("descripcion", ""), key=pref + "desc",
                            placeholder="Ej. Seltos SP3 1.6 GDI HEV").strip()
        if modo == "crear":
            cod = b.text_input("Código del plan *", key=pref + "cod", placeholder="Ej. SP3HEV1600A42")
            cod = re.sub(r"\s+", " ", cod.strip().upper())
        else:
            cod = plan
            b.text_input("Código del plan", value=plan, disabled=True, key=pref + "cod_ro")
        seg_actual = segmento_de({**fila, "codigo_plan": cod}) if (plan or cod) else ""
        if modo == "crear" and origen and not seg_actual:
            seg_actual = segmento_de(planes.set_index("codigo_plan").loc[origen].to_dict() | {"codigo_plan": cod})
        with c:
            segmento = st.segmented_control("Segmento *", SEGMENTOS, default=seg_actual or None, key=pref + "seg")
        chips = []
        if cod:
            tipo = tipo_plan(cod)
            paso = "5.000" if tipo == "DSL" else "10.000"
            chips.append(f'<span class="pmf-chip azul">{tipo} · mantenimientos cada {paso} km</span>')
        if segmento:
            obj = " · ".join(f"{k}K: {_h(v)} h" for k, v in OBJETIVO_SEGMENTO[segmento].items())
            chips.append(f'<span class="pmf-chip">Segmento {segmento} · tiempo objetivo {obj}</span>')
        chips.append(f'<span class="pmf-chip gris">Vigencia: {hoy:%d/%m/%Y} · en el ERP sale la fecha de descarga</span>')
        st.markdown("".join(chips), unsafe_allow_html=True)

    # ② Columna del Tempario
    cols_t = _columnas_tempario_actuales(datos)
    with st.container(key=f"pmf_2_{modo}"):
        _titulo(2, "Columna del Tempario",
                "En el Tempario del ERP las versiones de un mismo modelo comparten una columna de horas. "
                "Elija la columna existente o cree una nueva si es un modelo nuevo.")
        NUEVA = "__nueva__"
        if fila.get("codigo_tempario"):
            sug_cod, sug_nom = fila["codigo_tempario"], fila.get("nombre_tempario", "")
        elif desc or cod:
            sug_cod, sug_nom = asignar_tempario(desc, cod, [(k, v[0], 0) for k, v in cols_t.items()])
        else:
            sug_cod, sug_nom = None, ""
        opciones = list(cols_t) + [NUEVA]

        def etiqueta(k):
            if k == NUEVA:
                return "➕ Crear una columna nueva"
            nom, vers = cols_t[k]
            return f"{k} · {nom}  ({len(vers)} {'versión' if len(vers) == 1 else 'versiones'})"

        idx = opciones.index(sug_cod) if sug_cod in cols_t else (len(opciones) - 1 if sug_cod else None)
        a, b, c = st.columns([1.6, 1, 1.2], gap="medium")
        elegido = a.selectbox("Columna", opciones, index=idx, format_func=etiqueta, placeholder="Seleccione…",
                              key=pref + f"temp_{sug_cod}")
        if elegido == NUEVA:
            t_cod = b.text_input("Código de la columna *", value=sug_cod or "", key=pref + f"tcod_{sug_cod}").strip()
            t_nom = c.text_input("Nombre del modelo *", value=sug_nom, key=pref + f"tnom_{sug_cod}").strip()
            if t_cod in cols_t:
                st.warning(f"La columna {t_cod} ya existe: elíjala en la lista en lugar de crearla.")
        elif elegido:
            t_cod, t_nom = elegido, cols_t[elegido][0]
            otras = [v for v in cols_t[elegido][1] if v != fila.get("descripcion")]
            with b:
                st.caption("Comparte la columna con: " + (", ".join(otras) if otras else "ninguna otra versión"))
            if otras:
                c.caption("Si las versiones tienen horas distintas, el Tempario usa el menor tiempo.")
        else:
            t_cod, t_nom = "", ""

    # ③ Frecuencias de fábrica
    with st.container(key=f"pmf_3_{modo}"):
        _titulo(3, "Frecuencias de fábrica",
                "Respaldo del plan de fábrica para justificar los ajustes. Se registran las dos condiciones.")
        with st.popover("¿Cómo se escriben?"):
            st.markdown("- **10** → cambiar cada 10.000 km\n- **I(30)** → inspeccionar cada 30.000 km\n"
                        "- **I(90-30)** → primera inspección a 90.000 km y luego cada 30.000\n"
                        "- **210(30)** → primer cambio a 210.000 km y luego cada 30.000\n"
                        "- **NRS** → no requiere servicio · **-** → no aplica\n"
                        "- **(+)F** → con más frecuencia (condiciones severas)")
        clave_tipo = f"{tipo_plan(cod)}{'44' if cod.endswith('44') else ''}" if cod else "x"
        fab_ed = {}
        a, b = st.columns(2, gap="large")
        for col, cond in zip([a, b], CONDICIONES):
            with col:
                st.markdown(f"**{cond}**")
                kbase = pref + f"fabbase_{cond}_{clave_tipo}"
                if kbase not in st.session_state:
                    st.session_state[kbase] = _base_fabrica(datos, base_plan, cod or (base_plan or ""), cond)
                fab_ed[cond] = st.data_editor(
                    st.session_state[kbase], num_rows="dynamic", hide_index=True, use_container_width=True,
                    key=pref + f"fab_{cond}_{clave_tipo}",
                    column_config={"componente": st.column_config.TextColumn("Componente", required=True),
                                   "frecuencia": st.column_config.TextColumn("Frecuencia (miles de km)")})
        notas = st.text_area("Notas / sugeribles (opcional)", value=fila.get("notas_fabrica", ""), height=80,
                             key=pref + "notas", placeholder="Ej. Bujías convencionales cada 20.000 km")

    # ④ Repuestos y frecuencias
    kms = kms_del_plan(cod or base_plan or "")
    with st.container(key=f"pmf_4_{modo}"):
        _titulo(4, "Repuestos y frecuencias",
                "Escriba solo el código: el nombre, catálogo, reembolso (NO) y bodega (CUSTODIA) se asignan solos. "
                "Deje «Horas MO» vacío para usar el tiempo sugerido. Marque con visto los mantenimientos.")
        kbase = pref + "items_base"
        if kbase not in st.session_state:
            st.session_state[kbase] = _base_items(datos, base_plan)
        cfg = {"item": st.column_config.TextColumn("Código", required=True, width="medium"),
               "cantidad": st.column_config.NumberColumn("Cant.", min_value=0, format="%.2f", width="small"),
               "es_insumo": st.column_config.CheckboxColumn("Insumo", width="small"),
               "tiempo_mo": st.column_config.NumberColumn("Horas MO", min_value=0, format="%.2f", width="small")}
        cfg.update({f"k{k}": st.column_config.CheckboxColumn(f"{k}K", width="small") for k in KMS})
        items = st.data_editor(st.session_state[kbase], num_rows="dynamic", hide_index=True,
                               use_container_width=True, column_config=cfg, key=pref + "items",
                               column_order=["item", "cantidad", "es_insumo", "tiempo_mo"] + [f"k{k}" for k in kms])

    # ⑤ Revisión y alertas
    hp = datos["param"].get("hora_pvp", 39.0)
    filas, errores, avisos = [], [], []
    items = items.copy()
    items["item"] = items["item"].fillna("").astype(str).str.strip()
    items = items[items["item"] != ""]
    for _, x in items.iterrows():
        codigo, parte = buscar_parte(datos, x["item"])
        descp = parte["descripcion"] if parte is not None else ""
        sug, fuente = sugerir_tiempo(datos, codigo, descp, segmento) if segmento else (None, "Elija el segmento")
        horas = x["tiempo_mo"] if pd.notna(x["tiempo_mo"]) else (sug if sug is not None else 0.0)
        cant = float(x["cantidad"]) if pd.notna(x["cantidad"]) else 0.0
        marcados = [k for k in kms if bool(x[f"k{k}"])]
        alerta = []
        if parte is None:
            alerta.append("No existe en el maestro de partes")
        if cant <= 0:
            alerta.append("Falta la cantidad")
        if not marcados:
            alerta.append("Sin mantenimientos marcados")
        if sug is not None and pd.notna(x["tiempo_mo"]) and abs(float(x["tiempo_mo"]) - sug) > 0.001:
            alerta.append(f"Horas distintas a la sugerida ({_h(sug)} h)")
        pvp = float(parte["pvp"]) if parte is not None else 0.0
        filas.append({"Código": codigo, "Descripción": descp or "⚠️ no encontrado",
                      "Catálogo": codigo.split("_")[0] if "_" in codigo else "",
                      "Insumo": "SÍ" if bool(x["es_insumo"]) else "NO", "Cant.": cant,
                      "Subtotal rep.": round(pvp * cant, 2), "Horas MO": float(horas),
                      "Sugerido": sug, "Subtotal MO": round(float(horas) * hp, 2),
                      "Frecuencia": ", ".join(f"{k}K" for k in marcados) if len(marcados) <= 6
                      else f"{len(marcados)} mantenimientos", "Alertas": " · ".join(alerta),
                      "_fuente": fuente, "_k": marcados, "_insumo": bool(x["es_insumo"])})
    rev = pd.DataFrame(filas)

    with st.container(key=f"pmf_5_{modo}"):
        _titulo(5, "Revisión y alertas", "Las alertas no bloquean el guardado, salvo los datos obligatorios.")
        if rev.empty:
            st.info("Agregue repuestos en el paso 4.")
        else:
            st.dataframe(rev.drop(columns=["_fuente", "_k", "_insumo"]), hide_index=True, use_container_width=True,
                         column_config={"Subtotal rep.": st.column_config.NumberColumn(format="$ %.2f"),
                                        "Subtotal MO": st.column_config.NumberColumn(format="$ %.2f"),
                                        "Horas MO": st.column_config.NumberColumn(format="%.2f"),
                                        "Sugerido": st.column_config.NumberColumn(format="%.2f")})
            # totales por mantenimiento
            tot = []
            for k in kms:
                sel = rev[rev["_k"].map(lambda l: k in l)]
                if sel.empty:
                    continue
                h = round(sel["Horas MO"].sum(), 2)
                tot.append({"Mantenimiento": km_txt(k), "km": k, "Ítems": len(sel), "Horas MO": h,
                            "Repuestos": round(sel["Subtotal rep."].sum(), 2), "Mano de obra": round(h * hp, 2),
                            "Total PVP": round(sel["Subtotal rep."].sum() + h * hp, 2)})
            tot = pd.DataFrame(tot)
            if not tot.empty:
                with st.expander("Ver totales por mantenimiento (a PVP)"):
                    st.dataframe(tot.drop(columns="km"), hide_index=True, use_container_width=True,
                                 column_config={c: st.column_config.NumberColumn(format="$ %.2f")
                                                for c in ["Repuestos", "Mano de obra", "Total PVP"]})
            # alerta de tiempo por segmento
            if segmento:
                for k, objetivo in OBJETIVO_SEGMENTO[segmento].items():
                    h = float(tot.loc[tot["km"] == k, "Horas MO"].sum()) if not tot.empty else 0.0
                    if abs(h - objetivo) > 0.005:
                        dif = h - objetivo
                        avisos.append(f"⏱️ Mantenimiento de {km_txt(k)}: {_h(h)} h de MO; el objetivo del "
                                      f"segmento {segmento} es {_h(objetivo)} h "
                                      f"({_h(abs(dif))} h {'más' if dif > 0 else 'menos'}).")
            n_alert = int((rev["Alertas"] != "").sum())
            if n_alert:
                avisos.append(f"🔎 {n_alert} repuestos tienen alertas (columna «Alertas» de la tabla).")
            # recordatorio de insumos
            if INSUMO_FIJO not in set(rev["Código"]):
                errores.append(f"Falta {INSUMO_FIJO} (INSUMOS MANTENIMIENTO): debe estar en todos los planes. "
                               "Agréguelo en el paso 4 y marque si es insumo.")
            if segmento:
                mismos = [p for p, s in ((r["codigo_plan"], segmento_de(r)) for _, r in planes.iterrows())
                          if s == segmento and p != plan]
                if mismos:
                    rec = datos["recetas"]
                    frec = rec[rec["codigo_plan"].isin(mismos) & rec["item"].str.startswith("N_")]
                    cuenta = frec.groupby("item")["codigo_plan"].nunique()
                    faltan = [c for c, n in cuenta.items() if n >= len(mismos) * 0.6 and c not in set(rev["Código"])]
                    if faltan:
                        desc_p = dict(zip(datos["partes"]["codigo"], datos["partes"]["descripcion"]))
                        avisos.append(f"💡 Otros planes del segmento {segmento} suelen llevar: "
                                      + ", ".join(f"{c} ({desc_p.get(c, '')})" for c in faltan))
        # datos obligatorios
        if not desc:
            errores.append("Escriba el modelo / versión.")
        if not cod:
            errores.append("Escriba el código del plan.")
        elif modo == "crear" and cod in set(planes["codigo_plan"]):
            errores.append(f"El código {cod} ya existe: edítelo en «Editar plan».")
        if not segmento:
            errores.append("Elija el segmento.")
        if not t_cod or not t_nom:
            errores.append("Elija o cree la columna del Tempario.")
        fab_final = []
        for cond, ed in fab_ed.items():
            ed = ed.fillna("")
            ed = ed[ed["componente"].astype(str).str.strip() != ""]
            vacios = ed[ed["frecuencia"].astype(str).str.strip() == ""]["componente"].tolist()
            if vacios:
                msg = f"Frecuencias de fábrica ({cond}) sin completar: {', '.join(vacios)}."
                (errores if modo == "crear" else avisos).append(msg if modo == "crear" else "📋 " + msg)
            raros = [f"{r.componente}: «{r.frecuencia}»" for r in ed.itertuples()
                     if str(r.frecuencia).strip() and not FREC_VALIDA.match(str(r.frecuencia).strip().upper())]
            if raros:
                avisos.append(f"✍️ Revise el formato en {cond}: " + "; ".join(raros))
            fab_final += [{"codigo_plan": cod, "condicion": cond, "componente": str(r.componente).strip().upper(),
                           "frecuencia": str(r.frecuencia).strip().upper()} for r in ed.itertuples()]
        if rev.empty:
            errores.append("Agregue al menos un repuesto.")

        for e in errores:
            st.error(e)
        for a_ in avisos:
            st.warning(a_)

        texto = "💾 Crear plan" if modo == "crear" else "💾 Guardar cambios"
        if st.button(texto, type="primary", disabled=bool(errores), key=pref + "guardar"):
            fecha = hoy.strftime("%Y-%m-%d")
            nuevo_plan = {"codigo_plan": cod, "descripcion": desc, "modelo": t_nom, "codigo_tempario": t_cod,
                          "nombre_tempario": t_nom, "vigencia": fecha, "segmento": segmento,
                          "notas_fabrica": notas.strip()}
            lineas = []
            for _, r in rev.iterrows():
                lin = {"codigo_plan": cod, "item": r["Código"], "cantidad": r["Cant."], "reembolso": "NO",
                       "es_insumo": "SI" if r["_insumo"] else "NO", "tipo_bodega": "CUSTODIA",
                       "tiempo_mo": r["Horas MO"], "vigencia": fecha}
                lin.update({f"k{k}": ("SI" if k in r["_k"] else "") for k in KMS})
                lineas.append(lin)
            pl = planes.reindex(columns=COLS_PLANES).fillna("").copy()
            if modo == "crear":
                pl = pd.concat([pl, pd.DataFrame([nuevo_plan])], ignore_index=True)
            else:
                i = pl.index[pl["codigo_plan"] == cod][0]
                for k_, v_ in nuevo_plan.items():
                    pl.loc[i, k_] = v_
            rec = pd.concat([datos["recetas"][datos["recetas"]["codigo_plan"] != cod],
                             pd.DataFrame(lineas, columns=COLS_RECETAS)], ignore_index=True)
            fab = datos.get("fabrica", pd.DataFrame(columns=COLS_FABRICA))
            fab = pd.concat([fab[fab["codigo_plan"] != cod], pd.DataFrame(fab_final, columns=COLS_FABRICA)],
                            ignore_index=True)
            with st.spinner("Guardando…"):
                guardar_tabla("PM_Planes", pl.reindex(columns=COLS_PLANES).fillna(""))
                guardar_tabla("PM_Recetas", rec[COLS_RECETAS])
                guardar_tabla("PM_Fabrica", fab[COLS_FABRICA])
                registrar(("Creó" if modo == "crear" else "Editó") + f" el plan {cod} ({desc}) · {len(lineas)} ítems"
                          + (f" · {len(avisos)} alertas" if avisos else ""))
                pm_datos.clear()
            _limpiar_estado(f"pmf{modo}_")
            st.session_state.pm_aviso = f"✅ Plan {cod} {'creado' if modo == 'crear' else 'actualizado'}."
            st.rerun()


def pm_maestro(datos):
    """Maestro de partes con formulario: buscar, editar, agregar o eliminar un repuesto."""
    st.markdown(CSS_FORM, unsafe_allow_html=True)
    if st.session_state.get("pm_aviso_m"):
        st.success(st.session_state.pop("pm_aviso_m"))
    partes = datos["partes"].copy()
    rec = datos["recetas"]
    desc_plan = dict(zip(datos["planes"]["codigo_plan"], datos["planes"]["descripcion"]))
    modo = st.segmented_control("Acción", ["✏️ Editar un repuesto", "➕ Agregar repuesto nuevo"],
                                default="✏️ Editar un repuesto", key="pmm_modo", label_visibility="collapsed")
    nuevo = modo == "➕ Agregar repuesto nuevo"
    fila = {}
    if not nuevo:
        etiquetas = {c: f"{c} · {d}" for c, d in zip(partes["codigo"], partes["descripcion"])}
        cod = st.selectbox("Buscar repuesto", list(etiquetas), index=None, format_func=etiquetas.get,
                           placeholder="Escriba el código o la descripción…", key="pmm_buscar")
        if not cod:
            st.caption(f"{len(partes)} repuestos en el maestro. Busque uno para ver y editar sus datos.")
        else:
            fila = partes[partes["codigo"] == cod].iloc[0].to_dict()

    if nuevo or fila:
        k = "pmm_" + ("nuevo" if nuevo else fila["codigo"]) + "_"
        with st.container(key="pmf_m"):
            _titulo("📦", "Nuevo repuesto" if nuevo else fila["descripcion"],
                    "El catálogo se toma solo de la letra del prefijo del código (K_ → K)." if nuevo else
                    "Los cambios se aplican a todos los planes que usan este repuesto.")
            a, b = st.columns([1.2, 1], gap="medium")
            if nuevo:
                codigo = a.text_input("Código *", key=k + "cod", placeholder="Ej. K_263002Y500").strip()
                codigo = codigo[:1].upper() + codigo[1:]
            else:
                codigo = fila["codigo"]
                a.text_input("Código", value=codigo, disabled=True, key=k + "cod_ro")
            cat = codigo.split("_")[0].upper() if "_" in codigo else ""
            b.text_input("Catálogo (automático)", value=cat, disabled=True, key=k + f"cat_{cat}")
            descripcion = st.text_input("Descripción *", value=fila.get("descripcion", ""), key=k + "desc",
                                        placeholder="Ej. FILTRO DE ACEITE").strip().upper()
            nombre_sap = st.text_input("Nombre SAP", value=fila.get("nombre_sap", ""), key=k + "sap",
                                       placeholder="Ej. FILTRO ACEITE").strip().upper()
            a, b, c = st.columns(3, gap="medium")
            pvp = a.number_input("PVP ($) *", min_value=0.0, step=0.01, format="%.2f",
                                 value=float(fila.get("pvp", 0) or 0), key=k + "pvp")
            pvc = b.number_input("PVC ($) *", min_value=0.0, step=0.01, format="%.2f",
                                 value=float(fila.get("pvc", 0) or 0), key=k + "pvc")
            with c:
                dif = (pvp - pvc) / pvp * 100 if pvp else 0
                st.markdown(f'<div class="pmf-kpi"><small>Diferencia PVP vs PVC</small>'
                            f'<b>{dinero(pvp - pvc)} · {dif:.1f} %</b></div>'.replace(f"{dif:.1f}", f"{dif:.1f}".replace(".", ","))
                            if pvp else '<div class="pmf-kpi"><small>Diferencia PVP vs PVC</small><b>—</b></div>',
                            unsafe_allow_html=True)

            usos = sorted(rec.loc[rec["item"] == codigo, "codigo_plan"].unique()) if codigo else []
            if not nuevo:
                if usos:
                    with st.expander(f"Se usa en {len(usos)} {'plan' if len(usos) == 1 else 'planes'}"):
                        st.markdown("\n".join(f"- {desc_plan.get(p, p)} · `{p}`" for p in usos))
                else:
                    st.caption("Este repuesto no se usa en ningún plan.")

            errores, avisos = [], []
            if nuevo:
                if not codigo:
                    errores.append("Escriba el código.")
                elif not re.match(r"^[A-Za-z]_\S+$", codigo):
                    errores.append("El código debe empezar con la letra del catálogo y un guion bajo (ej. K_…).")
                elif codigo.upper() in {c.upper() for c in partes["codigo"]}:
                    errores.append(f"El código {codigo} ya existe en el maestro: búsquelo en «Editar un repuesto».")
            if not descripcion:
                errores.append("Escriba la descripción.")
            if pvp <= 0:
                errores.append("Escriba el PVP.")
            if pvc > pvp:
                errores.append("El PVC no puede ser mayor que el PVP.")
            elif pvp and pvc == pvp:
                avisos.append("El PVC es igual al PVP: revise si es correcto.")
            elif pvp and pvc == 0:
                avisos.append("El PVC está en 0.")
            if not nombre_sap:
                avisos.append("No tiene nombre SAP.")
            for e in errores:
                st.error(e)
            for w in avisos:
                st.warning(w)

            a, b, _ = st.columns([1, 1, 2])
            if a.button("💾 Agregar repuesto" if nuevo else "💾 Guardar cambios", type="primary",
                        disabled=bool(errores), use_container_width=True, key=k + "guardar") and not errores:
                datos_fila = {"codigo": codigo, "catalogo": cat, "descripcion": descripcion, "pvp": round(pvp, 2),
                              "pvc": round(pvc, 2), "nombre_sap": nombre_sap}
                if nuevo:
                    partes = pd.concat([partes, pd.DataFrame([datos_fila])], ignore_index=True)
                    accion = f"Agregó el repuesto {codigo} ({descripcion}) · PVP {pvp:.2f} · PVC {pvc:.2f}"
                else:
                    i = partes.index[partes["codigo"] == codigo][0]
                    cambios = [f"{c.upper() if c in ('pvp', 'pvc') else c}: {partes.loc[i, c]} → {v}"
                               for c, v in datos_fila.items() if str(partes.loc[i, c]) != str(v)]
                    for c, v in datos_fila.items():
                        partes.loc[i, c] = v
                    accion = f"Editó el repuesto {codigo}: " + ("; ".join(cambios) or "sin cambios")
                pm_guardar("PM_Partes", partes[COLS_PARTES], accion)
                _limpiar_estado("pmm_")
                st.session_state.pm_aviso_m = f"✅ Repuesto {codigo} {'agregado' if nuevo else 'actualizado'}."
                st.rerun()
            if not nuevo:
                if b.button("🗑️ Eliminar", disabled=bool(usos), use_container_width=True, key=k + "eliminar",
                            help="Solo se puede eliminar si ningún plan lo usa." if usos else None):
                    st.session_state[k + "confirmar"] = True
                if st.session_state.get(k + "confirmar"):
                    st.warning(f"¿Seguro que desea eliminar {codigo} del maestro?")
                    x, y, _ = st.columns([1, 1, 2])
                    if x.button("Sí, eliminar", type="primary", key=k + "si"):
                        pm_guardar("PM_Partes", partes[partes["codigo"] != codigo][COLS_PARTES],
                                   f"Eliminó el repuesto {codigo} ({fila['descripcion']})")
                        _limpiar_estado("pmm_")
                        st.session_state.pm_aviso_m = f"🗑️ Repuesto {codigo} eliminado."
                        st.rerun()
                    if y.button("Cancelar", key=k + "no"):
                        st.session_state[k + "confirmar"] = False
                        st.rerun()

    with st.expander("📋 Ver todo el maestro"):
        st.dataframe(partes, hide_index=True, use_container_width=True, column_config={
            "codigo": "Código", "catalogo": "Catálogo", "descripcion": "Descripción", "nombre_sap": "Nombre SAP",
            "pvp": st.column_config.NumberColumn("PVP", format="$ %.2f"),
            "pvc": st.column_config.NumberColumn("PVC", format="$ %.2f")})



def pm_editar(datos):
    if st.session_state.get("pm_aviso"):
        st.success(st.session_state.pop("pm_aviso"))
    es_admin = st.session_state.user["rol"] == "Administrador"
    nombres = ["✏️ Editar plan", "➕ Crear plan"] + (["📦 Maestro de partes", "⚙️ Parámetros", "🕘 Historial"] if es_admin else [])
    sub = st.tabs(nombres)
    planes = datos["planes"]
    etiqueta = lambda c: f"{planes.set_index('codigo_plan').loc[c, 'descripcion']} · {c}"

    with sub[0]:
        plan = st.selectbox("Plan a editar", planes["codigo_plan"].tolist(), index=None, format_func=etiqueta,
                            placeholder="Escriba o elija el modelo…", key="pm_ed_plan")
        if plan:
            formulario_plan(datos, "editar", plan=plan)

    with sub[1]:
        origen = st.selectbox("Partir de un plan existente (opcional)", planes["codigo_plan"].tolist(), index=None,
                              format_func=etiqueta, placeholder="Plan en blanco",
                              help="Copia repuestos, frecuencias y datos de fábrica de otro plan para ahorrar tiempo.",
                              key="pm_cr_origen")
        formulario_plan(datos, "crear", origen=origen)

    if not es_admin:
        return
    with sub[2]:
        pm_maestro(datos)
    with sub[3]:
        with st.form("param"):
            a, b = st.columns(2)
            hp = a.number_input("Hora hombre a PVP ($)", value=float(datos["param"]["hora_pvp"]), min_value=0.0)
            hc = b.number_input("Hora hombre a PVC ($)", value=float(datos["param"]["hora_pvc"]), min_value=0.0)
            if st.form_submit_button("💾 Guardar", type="primary"):
                pm_guardar("PM_Param", pd.DataFrame([{"clave": "hora_pvp", "valor": hp},
                                                     {"clave": "hora_pvc", "valor": hc}]),
                           f"Cambió hora hombre: PVP {hp} · PVC {hc}")
                st.success("Parámetros guardados.")
                st.rerun()
    with sub[4]:
        hist = leer_tabla("PM_Historial")
        if hist.empty:
            st.info("Sin cambios registrados.")
        else:
            st.dataframe(hist.iloc[::-1], hide_index=True, use_container_width=True)


def pagina_planes():
    encabezado("🔧 Planes de mantenimiento")
    try:
        datos = pm_datos()
    except Exception as e:
        st.error(f"No se pudieron cargar los datos: {e}")
        return
    es_admin = st.session_state.user["rol"] == "Administrador"
    edita = puede_editar_planes()
    nombres = ["🔎 Revisar plan", "⬇️ Descargas ERP"] + (["✏️ Editar"] if edita else []) + \
        (["📥 Importar"] if es_admin else [])
    tabs = st.tabs(nombres)
    with tabs[0]:
        pm_revisar(datos)
    with tabs[1]:
        pm_descargas(datos)
    if edita:
        with tabs[2]:
            if datos["planes"].empty:
                st.info("Primero importe el Tablero de Precios.")
            else:
                pm_editar(datos)
    if es_admin:
        with tabs[-1]:
            pm_importar(datos)


# ---------------------------------------------------------------------------
# Registro de módulos: para agregar uno nuevo, añada una entrada aquí y su función
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Módulo Personal: personal de cada agencia y días laborados por mes
# ---------------------------------------------------------------------------
import calendar as _cal
from datetime import date

CARGOS = ["Jefe de taller", "Asesor de servicio", "Asesor de entregas", "Técnico", "Control de calidad",
          "Analista de garantías", "Lavador"]
CARGOS_CON_CORREO = ["Jefe de taller", "Asesor de servicio", "Asesor de entregas", "Control de calidad",
                     "Analista de garantías"]
NIVELES_CERTIFICACION = ["Sin certificación", "Certificación (nivel inicial)", "Experto", "Master"]
ESPECIALIDADES_EXPERTO = ["Chasis", "Motor", "Electricidad"]
NIVELES_EV = ["NA", "Certificación EV", "Experto EV"]
SIN_DDMS = "No tiene (técnico nuevo)"
MOTIVOS_BAJA = ["Renuncia", "Desvinculación", "Traslado a otra agencia", "Jubilación", "Otro"]
HORAS_DIA = 8
DIAS_SEM = ["Lun", "Mar", "Mié", "Jue", "Vie", "Sáb", "Dom"]
NOMBRES_MES = ["Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio", "Julio", "Agosto", "Septiembre",
               "Octubre", "Noviembre", "Diciembre"]
PRIMER_MES = "2026-10"          # primer mes con información (formulario Oct–Nov)

COLS_PER = ["id", "codigo", "primer_nombre", "segundo_nombre", "primer_apellido", "segundo_apellido", "cedula",
            "cargo", "correo", "codigo_ddms", "certificacion", "especialidades", "certificacion_ev", "estado",
            "fecha_baja", "motivo_baja", "creado", "actualizado", "actualizado_por"]
COLS_DIAS = ["codigo", "mes", "persona_id", "completos", "medios", "actualizado", "actualizado_por"]
COLS_APERT = ["codigo", "mes", "estado", "por", "fecha"]
TALLER = "TALLER"

CSS_PERSONAL = """
<style>
[class*="st-key-cal_"] div[data-testid="stHorizontalBlock"] { flex-wrap: nowrap !important; gap: 4px !important; }
[class*="st-key-cal_"] div[data-testid="stHorizontalBlock"] > div[data-testid="stColumn"] {
    min-width: 0 !important; width: auto !important; flex: 1 1 0 !important; }
[class*="st-key-cal_"] .stButton button { padding: .25rem .2rem; min-height: 2.3rem; }
[class*="st-key-cal_"] .stButton button p { white-space: normal; line-height: 1.15; font-size: .85rem; }
.cal-head { text-align:center; font-weight:700; font-size:.82rem; color:#5b6270; }
.contador { background:#E8F1FC; border-left:5px solid #1F6FD1; border-radius:10px; padding:.55rem .9rem;
            margin-bottom:.7rem; font-size:1.05rem; color:#05141F; }
.contador b { color:#1F6FD1; font-size:1.25rem; }
.contador span { display:block; font-size:.85rem; color:#555; margin-top:.1rem; }
.per-head { background:#05141F; color:#fff; border-radius:16px; padding:16px 22px; margin-bottom:10px; }
.per-head h3 { margin:0; color:#fff; font-size:1.35rem; }
.per-head span { color:#9fb3c8; font-size:.92rem; }
.per-kpis { display:flex; gap:10px; flex-wrap:wrap; margin:4px 0 12px; }
.per-kpi { background:#F7F9FC; border:1px solid #E6E9EE; border-radius:14px; padding:10px 16px; min-width:150px; }
.per-kpi small { display:block; color:#6b7280; font-size:.8rem; }
.per-kpi b { color:#05141F; font-size:1.25rem; }
.estado-mes { display:inline-block; border-radius:20px; padding:5px 14px; font-weight:700; font-size:.9rem; }
.estado-mes.abierto { background:#E3F8F5; color:#0E9C90; }
.estado-mes.cerrado { background:#F2F4F7; color:#5b6270; }
@media (max-width: 640px) {
  [class*="st-key-cal_"] .stButton button p { font-size:.66rem; }
  .cal-head { font-size:.68rem; }
}
</style>
"""


# ---------- utilidades ----------
def cedula_valida(ced: str) -> bool:
    ced = str(ced or "")
    if len(ced) != 10 or not ced.isdigit():
        return False
    prov = int(ced[:2])
    if not (1 <= prov <= 24 or prov == 30) or int(ced[2]) >= 6:
        return False
    suma = 0
    for i, coef in enumerate([2, 1, 2, 1, 2, 1, 2, 1, 2]):
        p = int(ced[i]) * coef
        suma += p - 9 if p > 9 else p
    return (10 - suma % 10) % 10 == int(ced[9])


def nombre_de(p) -> str:
    return " ".join(str(p.get(k, "") or "").strip() for k in
                    ["primer_nombre", "segundo_nombre", "primer_apellido", "segundo_apellido"]
                    if str(p.get(k, "") or "").strip())


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", _sin_tildes(s)).strip("_")


def _n(x: float) -> str:
    return f"{x:g}".replace(".", ",")


def mes_actual() -> str:
    hoy = datetime.now(ZONA)
    return f"{hoy.year}-{hoy.month:02d}"


def mes_txt(m: str) -> str:
    a, mm = m.split("-")
    return f"{NOMBRES_MES[int(mm) - 1]} {a}"


def meses_disponibles() -> list:
    """Desde el primer mes con información hasta el mes en curso (más reciente primero)."""
    a, m = map(int, PRIMER_MES.split("-"))
    fin = mes_actual()
    out = []
    while f"{a}-{m:02d}" <= fin:
        out.append(f"{a}-{m:02d}")
        a, m = (a + 1, 1) if m == 12 else (a, m + 1)
    return out[::-1]


def _a_dias(completos: str, medios: str, mes: str) -> dict:
    a, m = map(int, mes.split("-"))
    out = {}
    for txt, v in [(completos, 1.0), (medios, 0.5)]:
        for x in str(txt or "").split(","):
            x = x.strip()
            if x.isdigit():
                try:
                    out[date(a, m, int(x))] = v
                except ValueError:
                    pass
    return dict(sorted(out.items()))


def _de_dias(dias: dict) -> tuple:
    return (",".join(str(d.day) for d, v in sorted(dias.items()) if v == 1.0),
            ",".join(str(d.day) for d, v in sorted(dias.items()) if v == 0.5))


@st.cache_data
def cargar_agencias() -> pd.DataFrame:
    return pd.read_csv(BASE / "agencias.csv", encoding="utf-8", dtype=str).fillna("")


def agencias_de_usuario(u: dict) -> list:
    """Códigos de agencia que puede ver el usuario (administrador: todas)."""
    ag = cargar_agencias()
    if u.get("rol") == "Administrador":
        return ag["codigo_form"].tolist()
    df = usuarios()
    fila = df[df["usuario"] == u.get("usuario")]
    texto = fila.iloc[0]["agencia"] if not fila.empty else u.get("agencia", "")
    pedidas = [x.strip() for x in re.split(r"[;\n]", str(texto or "")) if x.strip()]
    return [c for c in ag["codigo_form"] if c in pedidas]


# ---------- almacenamiento ----------
def upsert_tabla(hoja: str, claves: dict, df: pd.DataFrame, columnas: list):
    """Reemplaza solo las filas que cumplen `claves` (ej. una agencia y un mes) sin tocar el resto."""
    df = df.reindex(columns=columnas).fillna("").astype(str)
    if not usa_google():
        actual = leer_tabla(hoja)
        if not actual.empty:
            mask = pd.Series(True, index=actual.index)
            for k, v in claves.items():
                mask &= actual[k].astype(str) == str(v)
            actual = actual[~mask]
        pd.concat([actual, df], ignore_index=True).reindex(columns=columnas).to_csv(BASE / f"{hoja}.csv", index=False)
        return
    _google({"action": "upsert", "sheet": hoja, "keys": {k: str(v) for k, v in claves.items()},
             "header": columnas, "rows": df.values.tolist()})


@st.cache_data(ttl=60, show_spinner="Cargando personal…")
def per_datos() -> dict:
    d = leer_varias(["PER_Personas", "PER_Dias", "PER_Aperturas"])
    return {"personas": d["PER_Personas"].reindex(columns=COLS_PER).fillna("").astype(str),
            "dias": d["PER_Dias"].reindex(columns=COLS_DIAS).fillna("").astype(str),
            "aperturas": d["PER_Aperturas"].reindex(columns=COLS_APERT).fillna("").astype(str)}


def mes_editable(datos, codigo: str, mes: str) -> bool:
    if mes == mes_actual():
        return True
    ap = datos["aperturas"]
    return not ap[(ap["codigo"] == codigo) & (ap["mes"] == mes) & (ap["estado"] == "Abierto")].empty


def alertas_personal(personas: pd.DataFrame) -> pd.DataFrame:
    """Posibles errores de datos: cédulas inválidas o repetidas con otro nombre, personas duplicadas."""
    act = personas[personas["estado"] != "Baja"].copy()
    if act.empty:
        return pd.DataFrame(columns=["id", "codigo", "alerta"])
    act["nombre"] = [nombre_de(r) for _, r in act.iterrows()]
    out = []
    for _, p in act.iterrows():
        if not str(p["cedula"]).strip():
            out.append({"id": p["id"], "codigo": p["codigo"], "alerta": "Falta la cédula: complétela"})
        elif not cedula_valida(p["cedula"]):
            out.append({"id": p["id"], "codigo": p["codigo"], "alerta": f"Cédula no válida ({p['cedula']})"})
    for ced, g in act[act["cedula"].str.strip() != ""].groupby("cedula"):
        if g["nombre"].str.upper().nunique() > 1:
            for _, p in g.iterrows():
                otros = [f"{r['nombre']} ({r['codigo']})" for _, r in g.iterrows() if r["id"] != p["id"]]
                out.append({"id": p["id"], "codigo": p["codigo"],
                            "alerta": f"Misma cédula que {', '.join(otros)}"})
    for (cod, nom), g in act.groupby(["codigo", act["nombre"].str.upper()]):
        if len(g) > 1:
            for _, p in g.iterrows():
                out.append({"id": p["id"], "codigo": cod, "alerta": "Persona registrada dos veces en la agencia"})
    return pd.DataFrame(out, columns=["id", "codigo", "alerta"])


# ---------- calendarios ----------
def _alternar(clave: str, dia: date, tope: float):
    marcados = st.session_state[clave]
    actual = marcados.get(dia)
    if actual is None:
        marcados[dia] = tope
    elif actual == 1.0:
        marcados[dia] = 0.5
    else:
        marcados.pop(dia)


def _rellenar(clave: str, anio: int, mes: int, sabado: float):
    st.session_state[clave] = {d: (sabado if d.weekday() == 5 else 1.0)
                               for d in _cal.Calendar().itermonthdates(anio, mes)
                               if d.month == mes and d.weekday() < 6}


def _vaciar(clave: str):
    st.session_state[clave] = {}


def _contador(texto: str, dias: dict, extra: str = ""):
    comp = sum(1 for v in dias.values() if v == 1.0)
    med = sum(1 for v in dias.values() if v == 0.5)
    tot = sum(dias.values())
    st.markdown(f"<div class='contador'>{texto}: <b>{_n(tot)} días · {_n(tot * HORAS_DIA)} horas</b>"
                f"<span>{comp} {'día completo' if comp == 1 else 'días completos'} · "
                f"{med} {'medio día' if med == 1 else 'medios días'}{extra}</span></div>", unsafe_allow_html=True)


def _pintar_medios(prefijo: str, dias: dict):
    medios = [d for d, v in dias.items() if v == 0.5]
    if medios:
        sel = ", ".join(f"div.st-key-{prefijo}_{d:%Y%m%d} button" for d in medios)
        st.markdown(f"<style>{sel} {{ background-color:#F28C28 !important; border-color:#F28C28 !important; "
                    f"color:white !important; }}</style>", unsafe_allow_html=True)


def calendario_taller(prefijo: str, mes: str, bloqueado: bool) -> dict:
    anio, m = map(int, mes.split("-"))
    clave = f"{prefijo}_dias"
    dias = dict(sorted(st.session_state[clave].items()))
    _contador(f"Taller · {mes_txt(mes)}", dias)
    _pintar_medios(prefijo, dias)
    with st.container(key=f"cal_{prefijo}"):
        for col, nom in zip(st.columns(7), DIAS_SEM):
            col.markdown(f"<div class='cal-head'>{nom}</div>", unsafe_allow_html=True)
        for semana in _cal.Calendar(firstweekday=0).monthdatescalendar(anio, m):
            for col, dia in zip(st.columns(7), semana):
                if dia.month != m:
                    col.write("")
                    continue
                col.button(f"{dia:%d}", key=f"{prefijo}_{dia:%Y%m%d}", type="primary" if dia in dias else "secondary",
                           on_click=_alternar, args=(clave, dia, 1.0), disabled=bloqueado, use_container_width=True)
    if not bloqueado:
        a, b, c = st.columns([1.2, 1.5, .8])
        a.button("Lunes a sábado completo", key=f"{prefijo}_r1", on_click=_rellenar, args=(clave, anio, m, 1.0),
                 use_container_width=True)
        b.button("Lunes a viernes completo y sábado medio día", key=f"{prefijo}_r2", on_click=_rellenar,
                 args=(clave, anio, m, 0.5), use_container_width=True)
        c.button("Limpiar", key=f"{prefijo}_r3", on_click=_vaciar, args=(clave,), use_container_width=True)
    return dias


def _alternar_persona(clave: str, dia: date, tope: float):
    aj = st.session_state[clave]
    actual = min(tope, aj.get(dia, tope))
    if actual == 1.0:
        aj[dia] = 0.5
    elif actual == 0.5:
        aj[dia] = 0.0
    else:
        aj.pop(dia, None)


def _restablecer(clave: str):
    st.session_state[clave] = {}


def dias_de_persona(ajustes: dict, dias_taller: dict) -> dict:
    res = {}
    for d, tope in dias_taller.items():
        v = min(tope, ajustes.get(d, tope))
        if v > 0:
            res[d] = v
    return res


def calendario_persona(prefijo: str, mes: str, dias_taller: dict, bloqueado: bool) -> dict:
    anio, m = map(int, mes.split("-"))
    clave = f"{prefijo}_aj"
    dias = dias_de_persona(st.session_state[clave], dias_taller)
    no_trab = sum(dias_taller.values()) - sum(dias.values())
    _contador("Trabajó", dias, f" · No trabajó: {_n(no_trab)} {'día' if no_trab == 1 else 'días'}")
    _pintar_medios(prefijo, dias)
    with st.container(key=f"cal_{prefijo}"):
        for col, nom in zip(st.columns(7), DIAS_SEM):
            col.markdown(f"<div class='cal-head'>{nom}</div>", unsafe_allow_html=True)
        for semana in _cal.Calendar(firstweekday=0).monthdatescalendar(anio, m):
            for col, dia in zip(st.columns(7), semana):
                if dia.month != m:
                    col.write("")
                    continue
                tope = dias_taller.get(dia)
                col.button(f"{dia:%d}", key=f"{prefijo}_{dia:%Y%m%d}", type="primary" if dia in dias else "secondary",
                           on_click=_alternar_persona, args=(clave, dia, tope), disabled=bloqueado or not tope,
                           use_container_width=True)
    if not bloqueado:
        st.button("↺ Restablecer a los días del taller", key=f"{prefijo}_rst", on_click=_restablecer, args=(clave,))
    return dias


def _alternar_grupo(claves: list, dia: date, tope: float):
    """Aplica a todas las personas elegidas el siguiente estado (según la primera)."""
    actual = min(tope, st.session_state[claves[0]].get(dia, tope))
    nuevo = 0.5 if actual == 1.0 else (0.0 if actual == 0.5 else None)
    for c in claves:
        if nuevo is None:
            st.session_state[c].pop(dia, None)
        else:
            st.session_state[c][dia] = nuevo


def _restablecer_grupo(claves: list):
    for c in claves:
        st.session_state[c] = {}


def calendario_grupo(prefijo: str, claves: list, mes: str, dias_taller: dict, bloqueado: bool) -> dict:
    """Un solo calendario para una o varias personas."""
    anio, m = map(int, mes.split("-"))
    dias = dias_de_persona(st.session_state[claves[0]], dias_taller)
    no_trab = sum(dias_taller.values()) - sum(dias.values())
    _contador("Trabajó" if len(claves) == 1 else "Trabajó cada uno", dias,
              f" · No trabajó: {_n(no_trab)} {'día' if no_trab == 1 else 'días'}")
    _pintar_medios(prefijo, dias)
    with st.container(key=f"cal_{prefijo}"):
        for col, nom in zip(st.columns(7), DIAS_SEM):
            col.markdown(f"<div class='cal-head'>{nom}</div>", unsafe_allow_html=True)
        for semana in _cal.Calendar(firstweekday=0).monthdatescalendar(anio, m):
            for col, dia in zip(st.columns(7), semana):
                if dia.month != m:
                    col.write("")
                    continue
                tope = dias_taller.get(dia)
                col.button(f"{dia:%d}", key=f"{prefijo}_{dia:%Y%m%d}", type="primary" if dia in dias else "secondary",
                           on_click=_alternar_grupo, args=(claves, dia, tope), disabled=bloqueado or not tope,
                           use_container_width=True)
    if not bloqueado:
        st.button("↺ Restablecer a los días del taller", key=f"{prefijo}_rst", on_click=_restablecer_grupo,
                  args=(claves,))
    return dias


# ---------- formulario de persona ----------
def _form_persona(pref: str, p: dict, personas_agencia: pd.DataFrame, todas: pd.DataFrame | None = None):
    """Campos de una persona. Devuelve (datos, errores)."""
    a, b = st.columns(2)
    pn = a.text_input("Primer nombre *", value=p.get("primer_nombre", ""), key=pref + "pn").strip().title()
    sn = b.text_input("Segundo nombre", value=p.get("segundo_nombre", ""), key=pref + "sn").strip().title()
    a, b = st.columns(2)
    pa = a.text_input("Primer apellido *", value=p.get("primer_apellido", ""), key=pref + "pa").strip().title()
    sa = b.text_input("Segundo apellido *", value=p.get("segundo_apellido", ""), key=pref + "sa").strip().title()
    a, b = st.columns(2)
    ced = a.text_input("Cédula *", value=p.get("cedula", ""), max_chars=10, key=pref + "ced",
                       placeholder="10 dígitos").strip()
    cargo = b.selectbox("Cargo *", CARGOS, index=CARGOS.index(p["cargo"]) if p.get("cargo") in CARGOS else None,
                        placeholder="Seleccione…", key=pref + "cargo")
    correo = ""
    if cargo in CARGOS_CON_CORREO:
        correo = st.text_input("Correo corporativo *", value=p.get("correo", "") if "@" in p.get("correo", "") else "",
                               key=pref + "mail", placeholder="nombre@concesionario.com").strip().lower()
    ddms, cert, esp, ev = "No aplica", "No aplica", "", "No aplica"
    if cargo == "Técnico":
        sin = st.checkbox("No tiene código DDMS (técnico nuevo)", value=p.get("codigo_ddms") == SIN_DDMS,
                          key=pref + "sinddms")
        ddms = SIN_DDMS if sin else st.text_input(
            "Código técnico DDMS *", value="" if p.get("codigo_ddms") in ("", SIN_DDMS, "No aplica")
            else p.get("codigo_ddms", ""), key=pref + "ddms").strip().upper()
        nivel_actual = "Experto" if str(p.get("certificacion", "")).startswith("Experto") else p.get("certificacion")
        a, b = st.columns(2)
        nivel = a.selectbox("Certificación *", NIVELES_CERTIFICACION,
                            index=NIVELES_CERTIFICACION.index(nivel_actual) if nivel_actual in NIVELES_CERTIFICACION
                            else None, placeholder="Seleccione…", key=pref + "cert")
        ev_act = p.get("certificacion_ev") if p.get("certificacion_ev") in NIVELES_EV else None
        ev = b.selectbox("Certificación EV *", NIVELES_EV, index=NIVELES_EV.index(ev_act) if ev_act else None,
                         placeholder="Seleccione…", key=pref + "ev")
        cert = nivel
        if nivel == "Experto":
            previas = [e.strip() for e in str(p.get("especialidades", "")).split(",") if e.strip() in ESPECIALIDADES_EXPERTO]
            sel = st.multiselect("Especialidades Experto *", ESPECIALIDADES_EXPERTO, default=previas,
                                 key=pref + "esp", placeholder="Seleccione una o varias…")
            st.caption("Con las 3 especialidades se registra como Master.")
            sel = [e for e in ESPECIALIDADES_EXPERTO if e in sel]
            if len(sel) == 3:
                cert, esp = "Master", ", ".join(ESPECIALIDADES_EXPERTO)
            elif sel:
                cert, esp = f"Experto ({', '.join(sel)})", ", ".join(sel)
        elif nivel == "Master":
            esp = ", ".join(ESPECIALIDADES_EXPERTO)
    errores = []
    if not pn or not pa or not sa:
        errores.append("Complete primer nombre, primer apellido y segundo apellido.")
    if not ced:
        errores.append("Ingrese la cédula.")
    elif not cedula_valida(ced):
        errores.append("La cédula no es válida: revise que tenga 10 dígitos y esté bien escrita.")
    else:
        mismo = " ".join(x for x in [pn, sn, pa, sa] if x).upper()
        base = todas if todas is not None else personas_agencia
        otros = base[(base["cedula"] == ced) & (base["id"] != p.get("id", "")) & (base["estado"] != "Baja")]
        en_agencia = otros[otros["codigo"] == p.get("codigo", "")]
        ajenos = otros[otros.apply(nombre_de, axis=1).str.upper() != mismo] if not otros.empty else otros
        if not ajenos.empty:      # la cédula pertenece a otra persona
            r = ajenos.iloc[0]
            errores.append(f"La cédula {ced} ya pertenece a {nombre_de(r)} ({r['codigo']}). Una cédula no puede "
                           "repetirse entre personas distintas.")
        elif not en_agencia.empty:
            errores.append(f"{nombre_de(en_agencia.iloc[0])} ya está registrado en esta agencia.")
    if not cargo:
        errores.append("Seleccione el cargo.")
    if cargo in CARGOS_CON_CORREO and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", correo):
        errores.append("Ingrese un correo corporativo válido.")
    if cargo == "Técnico":
        if not ddms:
            errores.append("Ingrese el código técnico DDMS o marque que no tiene.")
        if not cert:
            errores.append("Seleccione la certificación.")
        elif cert == "Experto":
            errores.append("Seleccione las especialidades Experto.")
        if not ev:
            errores.append("Seleccione la certificación EV (NA si no tiene).")
    datos = {"primer_nombre": pn, "segundo_nombre": sn, "primer_apellido": pa, "segundo_apellido": sa,
             "cedula": ced, "cargo": cargo or "", "correo": correo if cargo in CARGOS_CON_CORREO else "No aplica",
             "codigo_ddms": ddms, "certificacion": cert or "", "especialidades": esp,
             "certificacion_ev": ev or ""}
    return datos, errores


def _guardar_personas_agencia(codigo: str, df: pd.DataFrame, accion: str):
    upsert_tabla("PER_Personas", {"codigo": codigo}, df, COLS_PER)
    registrar(f"[Personal {codigo}] {accion}")
    per_datos.clear()


# ---------- pestaña: personal de la agencia ----------
@st.fragment
def per_tab_personal(datos, codigo: str):
    todas = datos["personas"]
    pers = todas[todas["codigo"] == codigo].copy()
    activos = pers[pers["estado"] != "Baja"]
    alert = alertas_personal(todas)
    alert = alert[alert["codigo"] == codigo]
    usuario = st.session_state.user["usuario"]

    if st.session_state.get("per_aviso"):
        st.success(st.session_state.pop("per_aviso"))
    for a_ in alert["alerta"].unique():
        quienes = ", ".join(nombre_de(activos[activos["id"] == i].iloc[0]) for i in alert[alert["alerta"] == a_]["id"]
                            if not activos[activos["id"] == i].empty)
        st.warning(f"⚠️ {a_}: {quienes}")

    if activos.empty:
        st.info("Esta agencia todavía no tiene personal registrado.")
    else:
        vista = activos.assign(Nombre=activos.apply(nombre_de, axis=1))
        orden = {c: i for i, c in enumerate(CARGOS)}
        vista = vista.sort_values(by=["cargo", "Nombre"], key=lambda s: s.map(orden) if s.name == "cargo" else s)
        st.dataframe(vista[["Nombre", "cedula", "cargo", "correo", "codigo_ddms", "certificacion", "certificacion_ev"]]
                     .replace("No aplica", "—"), hide_index=True, use_container_width=True,
                     column_config={"cedula": "Cédula", "cargo": "Cargo", "correo": "Correo",
                                    "codigo_ddms": "Código DDMS", "certificacion": "Certificación",
                                    "certificacion_ev": "Certificación EV"})

    accion = st.segmented_control("Acción", ["➕ Agregar persona", "✏️ Editar o dar de baja"],
                                  default=None, key=f"per_acc_{codigo}", label_visibility="collapsed")
    if accion == "➕ Agregar persona":
        with st.container(key="pmf_per_nuevo"):
            _titulo("➕", "Agregar persona", "Registre a todo el personal de posventa de la agencia.")
            datos_p, errores = _form_persona(f"pern_{_slug(codigo)}_", {"codigo": codigo}, pers, todas)
            mostrar = st.session_state.get("per_intento")
            if mostrar:
                for e in errores:
                    st.error(e)
            if st.button("Agregar", type="primary", key=f"per_add_{codigo}"):
                if errores:
                    st.session_state.per_intento = True
                    st.rerun()
                nuevo = {**datos_p, "id": "P" + datetime.now(ZONA).strftime("%y%m%d%H%M%S") + pysecrets.token_hex(2),
                         "codigo": codigo, "estado": "Activo", "creado": ahora(), "actualizado": ahora(),
                         "actualizado_por": usuario}
                _guardar_personas_agencia(codigo, pd.concat([pers, pd.DataFrame([nuevo])], ignore_index=True),
                                          f"Agregó a {nombre_de(nuevo)} ({nuevo['cargo']})")
                _limpiar_estado(f"pern_{_slug(codigo)}_")
                st.session_state.pop("per_intento", None)
                st.session_state.pop(f"per_acc_{codigo}", None)
                st.session_state.per_aviso = f"✅ Se agregó a {nombre_de(nuevo)}. Marque sus días en «Días laborados»."
                st.rerun()

    elif accion == "✏️ Editar o dar de baja" and not activos.empty:
        etiquetas = {r["id"]: f"{nombre_de(r)} · {r['cargo']}" for _, r in activos.iterrows()}
        pid = st.selectbox("Persona", list(etiquetas), index=None, format_func=etiquetas.get,
                           placeholder="Escriba o elija el nombre…", key=f"per_sel_{codigo}")
        if pid:
            p = pers[pers["id"] == pid].iloc[0].to_dict()
            pref = f"pere_{pid}_"
            with st.container(key="pmf_per_editar"):
                _titulo("✏️", nombre_de(p), f"Registrada el {p['creado'][:10]} · última actualización "
                                            f"{p['actualizado']}")
                datos_p, errores = _form_persona(pref, p, pers, todas)
                for e in errores:
                    st.error(e)
                a, b, c = st.columns([1, 1, 1])
                if a.button("💾 Guardar cambios", type="primary", disabled=bool(errores), key=pref + "g") and not errores:
                    i = pers.index[pers["id"] == pid][0]
                    for k, v in {**datos_p, "actualizado": ahora(), "actualizado_por": usuario}.items():
                        pers.loc[i, k] = v
                    _guardar_personas_agencia(codigo, pers, f"Editó a {nombre_de(datos_p)}")
                    _limpiar_estado(pref)
                    st.session_state.per_aviso = f"✅ Datos de {nombre_de(datos_p)} actualizados."
                    st.rerun()
                if b.button("🚪 Dar de baja", key=pref + "b", use_container_width=True):
                    st.session_state[pref + "modo"] = "baja"
                if c.button("🗑️ Eliminar (registro erróneo)", key=pref + "e", use_container_width=True):
                    st.session_state[pref + "modo"] = "eliminar"
                modo = st.session_state.get(pref + "modo")
                if modo == "baja":
                    st.info("La persona deja de aparecer desde la fecha de salida, pero se conserva en los meses "
                            "que trabajó (no cambia el histórico de productividad).")
                    x, y = st.columns(2)
                    fecha = x.date_input("Fecha de salida", value=datetime.now(ZONA).date(), format="DD/MM/YYYY",
                                         key=pref + "fb")
                    motivo = y.selectbox("Motivo", MOTIVOS_BAJA, key=pref + "mb")
                    if st.button("Confirmar baja", type="primary", key=pref + "cb"):
                        i = pers.index[pers["id"] == pid][0]
                        pers.loc[i, ["estado", "fecha_baja", "motivo_baja", "actualizado", "actualizado_por"]] = \
                            ["Baja", fecha.isoformat(), motivo, ahora(), usuario]
                        _guardar_personas_agencia(codigo, pers, f"Dio de baja a {nombre_de(p)} ({motivo}, {fecha})")
                        _limpiar_estado(pref)
                        st.session_state.per_aviso = f"🚪 {nombre_de(p)} quedó dado de baja desde el {fecha:%d/%m/%Y}."
                        st.rerun()
                elif modo == "eliminar":
                    st.warning(f"Se borrará a {nombre_de(p)} y todos sus días registrados. Use esta opción solo si "
                               "la persona se registró por error (duplicada, cédula equivocada…).")
                    if st.button("Sí, eliminar definitivamente", type="primary", key=pref + "ce"):
                        _guardar_personas_agencia(codigo, pers[pers["id"] != pid], f"Eliminó a {nombre_de(p)} (registro erróneo)")
                        _limpiar_estado(pref)
                        st.session_state.per_aviso = f"🗑️ Se eliminó el registro de {nombre_de(p)}."
                        st.rerun()

    bajas = pers[pers["estado"] == "Baja"]
    if not bajas.empty:
        with st.expander(f"Personal dado de baja ({len(bajas)})"):
            for _, r in bajas.iterrows():
                x, y = st.columns([4, 1])
                x.markdown(f"**{nombre_de(r)}** · {r['cargo']} · salió el {r['fecha_baja']} ({r['motivo_baja']})")
                if y.button("Reactivar", key=f"react_{r['id']}"):
                    i = pers.index[pers["id"] == r["id"]][0]
                    pers.loc[i, ["estado", "fecha_baja", "motivo_baja", "actualizado", "actualizado_por"]] = \
                        ["Activo", "", "", ahora(), usuario]
                    _guardar_personas_agencia(codigo, pers, f"Reactivó a {nombre_de(r)}")
                    st.session_state.per_aviso = f"✅ {nombre_de(r)} está activo nuevamente."
                    st.rerun()


# ---------- pestaña: días laborados ----------
def personas_del_mes(pers: pd.DataFrame, mes: str) -> pd.DataFrame:
    """Personas que pudieron trabajar en el mes: activas, o dadas de baja después del inicio del mes."""
    inicio = f"{mes}-01"
    return pers[(pers["estado"] != "Baja") | (pers["fecha_baja"] >= inicio)]


@st.fragment
def per_tab_dias(datos, codigo: str):
    meses = meses_disponibles()
    es_admin = st.session_state.user["rol"] == "Administrador"
    mes = st.pills("Mes", meses, default=meses[0], format_func=mes_txt, key=f"per_mes_{codigo}") or meses[0]
    editable = es_admin or mes_editable(datos, codigo, mes)
    if mes == mes_actual():
        st.markdown('<span class="estado-mes abierto">🔓 Mes en curso · puede editar</span>', unsafe_allow_html=True)
    elif mes_editable(datos, codigo, mes):
        st.markdown('<span class="estado-mes abierto">🔓 Mes reabierto por un administrador</span>',
                    unsafe_allow_html=True)
    elif es_admin:
        st.markdown('<span class="estado-mes cerrado">🔒 Mes cerrado · como administrador puede corregirlo</span>',
                    unsafe_allow_html=True)
    else:
        st.markdown('<span class="estado-mes cerrado">🔒 Mes cerrado · solo lectura. Si necesita corregirlo, '
                    'pida a un administrador que lo reabra.</span>', unsafe_allow_html=True)

    pers = personas_del_mes(datos["personas"][datos["personas"]["codigo"] == codigo], mes)
    reg = datos["dias"][(datos["dias"]["codigo"] == codigo) & (datos["dias"]["mes"] == mes)]
    guardado = {r["persona_id"]: _a_dias(r["completos"], r["medios"], mes) for _, r in reg.iterrows()}
    if not editable:                       # en meses cerrados solo se muestra lo que se registró
        pers = pers[pers["id"].isin(guardado)]
    prefijo = f"d_{_slug(codigo)}_{mes.replace('-', '')}"
    if f"{prefijo}_cargado" not in st.session_state:          # carga lo guardado una sola vez
        st.session_state[f"{prefijo}_dias"] = dict(guardado.get(TALLER, {}))
        taller = guardado.get(TALLER, {})
        for _, p in pers.iterrows():
            pp = f"{prefijo}_{_slug(p['id'])}"
            if p["id"] in guardado:
                st.session_state[f"{pp}_aj"] = {d: guardado[p["id"]].get(d, 0.0) for d, v in taller.items()
                                                if guardado[p["id"]].get(d, 0.0) < v}
            else:
                st.session_state[f"{pp}_aj"] = {}
        st.session_state[f"{prefijo}_cargado"] = True
    if reg.empty:
        st.info(f"Aún no se han registrado los días de {mes_txt(mes)}.")
    else:
        ult = reg.sort_values("actualizado").iloc[-1]
        st.caption(f"Última actualización: {ult['actualizado']} por {ult['actualizado_por']}")

    st.markdown("#### 1 · Días que trabajó el taller")
    if editable:
        st.caption("Toque un día para marcarlo: 1 toque = día completo (azul), 2 toques = medio día (naranja), "
                   "3 toques = no trabajó. O use las opciones rápidas.")
    dias_taller = calendario_taller(prefijo, mes, not editable)

    st.markdown(f"#### 2 · Días trabajados por persona ({len(pers)})")
    if editable:
        st.caption("Todos vienen con los días del taller. Elija una o varias personas y toque los días que NO "
                   "trabajaron: 1 toque = medio día · 2 toques = no trabajó · 3 toques = vuelve a día completo.")
    if not dias_taller:
        st.info("Primero marque los días del taller.")
    resultado = {}
    orden = {c: i for i, c in enumerate(CARGOS)}
    pers = pers.assign(_o=pers["cargo"].map(orden).fillna(99)).sort_values(["_o", "primer_apellido"])
    filas_res, etiquetas = [], {}
    total_taller = sum(dias_taller.values())
    for _, p in pers.iterrows():
        pp = f"{prefijo}_{_slug(p['id'])}"
        st.session_state.setdefault(f"{pp}_aj", {})
        dias_p = dias_de_persona(st.session_state[f"{pp}_aj"], dias_taller)
        resultado[p["id"]] = dias_p
        no_trab = total_taller - sum(dias_p.values())
        baja = f" · 🚪 baja {p['fecha_baja']}" if p["estado"] == "Baja" else ""
        etiquetas[p["id"]] = f"{nombre_de(p)} · {p['cargo']}{baja}"
        filas_res.append({"Persona": nombre_de(p), "Cargo": p["cargo"], "Días": sum(dias_p.values()),
                          "Horas": sum(dias_p.values()) * HORAS_DIA, "No trabajó (días)": no_trab,
                          "Estado": "🚪 Baja " + p["fecha_baja"] if p["estado"] == "Baja" else ""})
    if filas_res:
        st.dataframe(pd.DataFrame(filas_res), hide_index=True, use_container_width=True,
                     column_config={"Días": st.column_config.NumberColumn(format="%g"),
                                    "No trabajó (días)": st.column_config.NumberColumn(format="%g")})
    if dias_taller and etiquetas:
        elegidos = st.multiselect("👤 Personas", list(etiquetas), format_func=etiquetas.get, key=f"{prefijo}_sel",
                                  placeholder=("Elija una o varias personas para marcar los días que no trabajaron…"
                                               if editable else "Elija una persona para ver su calendario…"))
        if elegidos:
            claves = [f"{prefijo}_{_slug(p)}_aj" for p in elegidos]
            if len(elegidos) > 1:
                distintos = len({tuple(sorted(st.session_state[c].items())) for c in claves}) > 1
                st.caption(f"Lo que marque se aplica a las {len(elegidos)} personas elegidas."
                           + (" Ojo: hoy tienen días distintos; el calendario muestra los de "
                              f"{etiquetas[elegidos[0]].split(' · ')[0]}." if distintos else ""))
            dias_g = calendario_grupo(f"{prefijo}_g", claves, mes, dias_taller, not editable)
            for p in elegidos:
                resultado[p] = dias_de_persona(st.session_state[f"{prefijo}_{_slug(p)}_aj"], dias_taller)

    if editable:
        faltan = not dias_taller
        if st.button(f"💾 Guardar días de {mes_txt(mes)}", type="primary", disabled=faltan, key=f"{prefijo}_guardar"):
            usuario = st.session_state.user["usuario"]
            filas = [{"codigo": codigo, "mes": mes, "persona_id": TALLER, "completos": _de_dias(dias_taller)[0],
                      "medios": _de_dias(dias_taller)[1], "actualizado": ahora(), "actualizado_por": usuario}]
            for pid, d in resultado.items():
                c_, m_ = _de_dias(d)
                filas.append({"codigo": codigo, "mes": mes, "persona_id": pid, "completos": c_, "medios": m_,
                              "actualizado": ahora(), "actualizado_por": usuario})
            with st.spinner("Guardando…"):
                upsert_tabla("PER_Dias", {"codigo": codigo, "mes": mes}, pd.DataFrame(filas), COLS_DIAS)
                registrar(f"[Personal {codigo}] Guardó días de {mes_txt(mes)} "
                          f"(taller {_n(sum(dias_taller.values()))} días, {len(resultado)} personas)")
                per_datos.clear()
            st.session_state.per_aviso_d = f"✅ Días de {mes_txt(mes)} guardados."
            st.rerun()
    if st.session_state.get("per_aviso_d"):
        st.success(st.session_state.pop("per_aviso_d"))


# ---------- administrador: resumen, aperturas e importación ----------
def per_resumen(datos):
    ag = cargar_agencias()
    pers, dias = datos["personas"], datos["dias"]
    mes = mes_actual()
    act = pers[pers["estado"] != "Baja"]
    filas = []
    for _, a in ag.iterrows():
        p = act[act["codigo"] == a["codigo_form"]]
        reg = dias[(dias["codigo"] == a["codigo_form"]) & (dias["mes"] == mes)]
        filas.append({"Código": a["codigo_form"], "Agencia": a["agencia"], "Área": a["area"], "Grupo": a["grupo"],
                      "Personal activo": len(p), "Técnicos": int((p["cargo"] == "Técnico").sum()),
                      "Jefe de taller": "✅" if (p["cargo"] == "Jefe de taller").any() else "❌",
                      f"Días {mes_txt(mes)}": "✅ Registrado" if not reg.empty else "⏳ Pendiente",
                      "Actualizado": reg["actualizado"].max() if not reg.empty else ""})
    tabla = pd.DataFrame(filas)
    pend = int((tabla[f"Días {mes_txt(mes)}"] != "✅ Registrado").sum())
    st.markdown(f'<div class="per-kpis"><div class="per-kpi"><small>Agencias</small><b>{len(tabla)}</b></div>'
                f'<div class="per-kpi"><small>Personal activo</small><b>{len(act)}</b></div>'
                f'<div class="per-kpi"><small>Técnicos</small><b>{int((act["cargo"] == "Técnico").sum())}</b></div>'
                f'<div class="per-kpi"><small>Pendientes de {mes_txt(mes)}</small><b>{pend}</b></div></div>',
                unsafe_allow_html=True)
    filtro = st.segmented_control("Área", ["Todas", "Mecánica", "Colisiones"], default="Todas", key="per_res_area")
    if filtro and filtro != "Todas":
        tabla = tabla[tabla["Área"] == filtro]
    st.dataframe(tabla, hide_index=True, use_container_width=True)

    al = alertas_personal(pers)
    if not al.empty:
        with st.expander(f"⚠️ Alertas de datos ({al['id'].nunique()} personas)"):
            nombres = {r["id"]: nombre_de(r) for _, r in pers.iterrows()}
            st.dataframe(al.assign(Persona=al["id"].map(nombres))[["codigo", "Persona", "alerta"]]
                         .rename(columns={"codigo": "Agencia", "alerta": "Alerta"}), hide_index=True,
                         use_container_width=True)

    st.markdown("#### 🔓 Reabrir un mes cerrado")
    st.caption("Los jefes de taller solo editan el mes en curso. Reabra un mes anterior para una agencia cuando "
               "necesite que lo corrijan; ciérrelo cuando terminen.")
    a, b, c = st.columns([2, 1.2, 1])
    cod = a.selectbox("Agencia", ag["codigo_form"].tolist(), index=None,
                      format_func=lambda x: ag.set_index("codigo_form").loc[x, "etiqueta"],
                      placeholder="Seleccione…", key="ap_cod")
    pasados = [m for m in meses_disponibles() if m != mes]
    m_sel = b.selectbox("Mes", pasados, index=0 if pasados else None, format_func=mes_txt, key="ap_mes")
    ap = datos["aperturas"]
    if cod and m_sel:
        abierto = mes_editable(datos, cod, m_sel)
        with c:
            st.write("")
            if st.button("🔒 Cerrar mes" if abierto else "🔓 Reabrir mes", type="primary", use_container_width=True):
                fila = pd.DataFrame([{"codigo": cod, "mes": m_sel, "estado": "Cerrado" if abierto else "Abierto",
                                      "por": st.session_state.user["usuario"], "fecha": ahora()}])
                upsert_tabla("PER_Aperturas", {"codigo": cod, "mes": m_sel}, fila, COLS_APERT)
                registrar(f"[Personal {cod}] {'Cerró' if abierto else 'Reabrió'} {mes_txt(m_sel)}")
                per_datos.clear()
                st.rerun()
    abiertos = ap[ap["estado"] == "Abierto"]
    if not abiertos.empty:
        st.markdown("**Meses reabiertos actualmente:** " + ", ".join(
            f"{r['codigo']} · {mes_txt(r['mes'])}" for _, r in abiertos.iterrows()))

    if st.button("⬇️ Preparar Excel de personal y días"):
        st.session_state.per_excel = excel_personal(datos)
    if st.session_state.get("per_excel"):
        st.download_button("📥 Descargar Excel", st.session_state.per_excel,
                           file_name=f"Personal_red_KIA_{datetime.now(ZONA):%Y%m%d}.xlsx", type="primary")


def excel_personal(datos) -> bytes:
    ag = cargar_agencias().set_index("codigo_form")
    pers = datos["personas"].copy()
    pers.insert(2, "agencia", pers["codigo"].map(ag["agencia"]))
    pers.insert(3, "nombre_completo", [nombre_de(r) for _, r in pers.iterrows()])
    nombres = dict(zip(pers["id"], pers["nombre_completo"]))
    d = datos["dias"].copy()
    det = []
    for _, r in d.iterrows():
        dd = _a_dias(r["completos"], r["medios"], r["mes"])
        det.append({"codigo": r["codigo"], "agencia": ag["agencia"].get(r["codigo"], ""), "mes": r["mes"],
                    "persona": "TALLER" if r["persona_id"] == TALLER else nombres.get(r["persona_id"], r["persona_id"]),
                    "dias": sum(dd.values()), "horas": sum(dd.values()) * HORAS_DIA,
                    "dias_completos": sum(1 for v in dd.values() if v == 1), "medios_dias":
                        sum(1 for v in dd.values() if v == .5), "fechas_completas": r["completos"],
                    "fechas_medio_dia": r["medios"], "actualizado": r["actualizado"]})
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as w:
        pers.drop(columns=["id"]).to_excel(w, sheet_name="Personal", index=False)
        pd.DataFrame(det).to_excel(w, sheet_name="Días por mes", index=False)
    return buf.getvalue()


def importar_formulario(archivo):
    """Convierte el Excel de respuestas del formulario en personas y días (último envío de cada agencia)."""
    resp = pd.read_excel(archivo, sheet_name="Respuestas taller", dtype=str).fillna("")
    per = pd.read_excel(archivo, sheet_name="Personal", dtype=str).fillna("")
    ult = resp.sort_values("fecha_envio").groupby("codigo").tail(1)
    per = per[per["envio_id"].isin(ult["envio_id"])].reset_index(drop=True)
    personas, dias = [], []

    def fechas(txt, mes):
        return ",".join(str(int(x.strip()[:2])) for x in str(txt).split(",") if x.strip()[:2].isdigit())

    meses = {"octubre": "2026-10", "noviembre": "2026-11"}
    for _, r in ult.iterrows():
        for nom, mes in meses.items():
            dias.append({"codigo": r["codigo"], "mes": mes, "persona_id": TALLER,
                         "completos": fechas(r.get(f"fechas_completas_{nom}", ""), mes),
                         "medios": fechas(r.get(f"fechas_medio_dia_{nom}", ""), mes),
                         "actualizado": str(r["fecha_envio"])[:16], "actualizado_por": "Formulario"})
    for i, r in per.iterrows():
        pid = f"F{i + 1:04d}"
        ddms = r.get("codigo_tecnico_ddms", "") or r.get("codigo_tecnico", "")
        cert = r.get("certificacion", "")
        personas.append({"id": pid, "codigo": r["codigo"], "primer_nombre": r["primer_nombre"],
                         "segundo_nombre": r["segundo_nombre"], "primer_apellido": r["primer_apellido"],
                         "segundo_apellido": r["segundo_apellido"], "cedula": r["cedula"].strip(), "cargo": r["cargo"],
                         "correo": r.get("correo_corporativo", "") or "No aplica",
                         "codigo_ddms": ddms if r["cargo"] == "Técnico" else "No aplica",
                         "certificacion": cert, "especialidades": r.get("especialidades_experto", ""),
                         "certificacion_ev": (r.get("certificacion_ev", "") or "NA") if r["cargo"] == "Técnico"
                         else "No aplica", "estado": "Activo", "fecha_baja": "", "motivo_baja": "",
                         "creado": str(r["fecha_envio"])[:16], "actualizado": str(r["fecha_envio"])[:16],
                         "actualizado_por": "Formulario"})
        for nom, mes in meses.items():
            dias.append({"codigo": r["codigo"], "mes": mes, "persona_id": pid,
                         "completos": fechas(r.get(f"fechas_completas_{nom}", ""), mes),
                         "medios": fechas(r.get(f"fechas_medio_dia_{nom}", ""), mes),
                         "actualizado": str(r["fecha_envio"])[:16], "actualizado_por": "Formulario"})
    personas = pd.DataFrame(personas, columns=COLS_PER)
    personas["cedula"] = resolver_cedulas(personas)
    dias = pd.DataFrame(dias, columns=COLS_DIAS)
    # nadie puede tener más días que el taller: se recorta a los días (y jornadas) del concesionario
    taller = {(r.codigo, r.mes): _a_dias(r.completos, r.medios, r.mes) for r in dias[dias["persona_id"] == TALLER].itertuples()}
    for i, r in dias[dias["persona_id"] != TALLER].iterrows():
        t = taller.get((r["codigo"], r["mes"]), {})
        p = {d: min(v, t[d]) for d, v in _a_dias(r["completos"], r["medios"], r["mes"]).items() if d in t}
        dias.loc[i, ["completos", "medios"]] = list(_de_dias(p))
    return personas, dias, ult


# Dueño confirmado de cédulas que aparecen con dos nombres en el formulario (por apellido)
DUENOS_CEDULA = {"1310956428": "MONTALVAN"}


def resolver_cedulas(personas: pd.DataFrame) -> pd.Series:
    """Deja vacía la cédula cuando no se sabe a quién pertenece, para que el jefe de taller la complete:
    - misma cédula con nombres distintos (salvo el dueño confirmado),
    - la misma persona registrada dos veces en la agencia con cédulas distintas."""
    ced = personas["cedula"].copy()
    nombre = personas.apply(nombre_de, axis=1).map(_sin_tildes)
    for c, idx in personas.groupby("cedula").groups.items():
        if c and nombre[idx].nunique() > 1:
            dueno = DUENOS_CEDULA.get(c)
            for i in idx:
                if not dueno or dueno not in nombre[i]:
                    ced[i] = ""
    for _, idx in personas.groupby([personas["codigo"], nombre]).groups.items():
        if len(idx) > 1 and personas.loc[idx, "cedula"].nunique() > 1:
            ced[list(idx)] = ""
    return ced


def per_importar(datos):
    st.caption("Carga el personal y los días de octubre y noviembre desde el Excel de respuestas del formulario "
               "(se toma el último envío de cada agencia). Reemplaza todo lo registrado en este módulo.")
    archivo = st.file_uploader("Excel del formulario (Registro_Metricas_….xlsx)", type=["xlsx"], key="per_imp")
    if not archivo:
        return
    try:
        personas, dias, ult = importar_formulario(archivo)
    except Exception as e:
        st.error(f"No se pudo leer el archivo: {e}")
        return
    ag = cargar_agencias()
    faltan = sorted(set(ag["codigo_form"]) - set(ult["codigo"]))
    a, b, c = st.columns(3)
    a.metric("Agencias", len(ult))
    b.metric("Personas", len(personas))
    c.metric("Técnicos", int((personas["cargo"] == "Técnico").sum()))
    if faltan:
        st.warning("Sin respuesta en el formulario: " + ", ".join(
            ag.set_index("codigo_form").loc[faltan, "etiqueta"]))
    al = alertas_personal(personas)
    if not al.empty:
        st.warning(f"⚠️ {al['id'].nunique()} personas con alertas de datos (se cargan igual y se marcan para "
                   "corregirlas en el sistema).")
    if not datos["personas"].empty:
        st.error(f"Ya hay {len(datos['personas'])} personas registradas en el módulo: se reemplazarán.")
    ok = st.checkbox("Confirmo que quiero cargar esta información", key="per_imp_ok")
    if st.button("📥 Importar", type="primary", disabled=not ok):
        with st.spinner("Importando…"):
            guardar_tabla("PER_Personas", personas)
            guardar_tabla("PER_Dias", dias)
            registrar(f"[Personal] Importó el formulario: {len(personas)} personas de {len(ult)} agencias")
            per_datos.clear()
        st.success("✅ Personal importado.")
        st.rerun()


# ---------- página ----------
def pagina_personal():
    encabezado("🧑‍🔧 Personal")
    st.markdown(CSS_FORM + CSS_PERSONAL, unsafe_allow_html=True)
    u = st.session_state.user
    es_admin = u["rol"] == "Administrador"
    datos = per_datos()
    ag = cargar_agencias().set_index("codigo_form")
    mias = agencias_de_usuario(u)

    if es_admin:
        vista = st.segmented_control("Vista", ["🏢 Por agencia", "📊 Resumen de la red", "📥 Importar del formulario"],
                                     default="🏢 Por agencia", key="per_vista", label_visibility="collapsed")
        if vista == "📊 Resumen de la red":
            per_resumen(datos)
            return
        if vista == "📥 Importar del formulario":
            per_importar(datos)
            return
    with st.container():
        if not mias:
            st.warning("Su usuario no tiene agencias asignadas. Pida a un administrador que se las asigne.")
            return
        if len(mias) == 1:
            codigo = mias[0]
        else:
            codigo = st.selectbox("Agencia", mias, format_func=lambda c: ag.loc[c, "etiqueta"],
                                  index=None if es_admin else 0, placeholder="Escriba el código, nombre o ciudad…",
                                  key="per_agencia")
        if not codigo:
            return
        a = ag.loc[codigo]
        pers = datos["personas"][(datos["personas"]["codigo"] == codigo) & (datos["personas"]["estado"] != "Baja")]
        reg = datos["dias"][(datos["dias"]["codigo"] == codigo) & (datos["dias"]["mes"] == mes_actual())]
        st.markdown(f'<div class="per-head"><h3>{a["agencia"]}</h3><span>{codigo} · {a["area"]} · {a["ciudad"]} · '
                    f'Grupo {a["grupo"]}</span></div>'
                    f'<div class="per-kpis"><div class="per-kpi"><small>Personal activo</small><b>{len(pers)}</b></div>'
                    f'<div class="per-kpi"><small>Técnicos</small><b>{int((pers["cargo"] == "Técnico").sum())}</b></div>'
                    f'<div class="per-kpi"><small>Días de {mes_txt(mes_actual())}</small>'
                    f'<b>{"✅ Registrados" if not reg.empty else "⏳ Pendientes"}</b></div></div>',
                    unsafe_allow_html=True)
        sec = st.segmented_control("Sección", ["👤 Personal", "📅 Días laborados"], default="👤 Personal",
                                   key="per_sec", label_visibility="collapsed")
        if sec == "📅 Días laborados":
            per_tab_dias(datos, codigo)
        else:
            per_tab_personal(datos, codigo)


MODULOS = [
    {"id": "productividad", "nombre": "Productividad", "icono": "📈", "funcion": pagina_productividad,
     "desc": "Indicadores de productividad de talleres y técnicos.", "roles": ["Administrador", "Jefe de taller"]},
    {"id": "planes", "nombre": "Planes de mantenimiento", "icono": "🔧", "funcion": pagina_planes,
     "desc": "Revisar planes por modelo, editar recetas y precios, descargar archivos para el ERP.",
     "roles": ["Administrador", "Jefe de taller"]},
    {"id": "personal", "nombre": "Personal", "icono": "🧑‍🔧", "funcion": pagina_personal,
     "desc": "Personal de cada agencia y días laborados por mes.", "roles": ["Administrador", "Jefe de taller"]},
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
