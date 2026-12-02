"""
TiendaSegura - versión corregida
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

Las correcciones cubren las fallas revisadas en app_vulnerable.py.
Ejecútala solo en tu equipo.
"""
import json
import logging
import os
import sqlite3

import bcrypt
from flask import Flask, g, make_response, redirect, render_template_string, request, session
from markupsafe import Markup, escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "clave-solo-desarrollo")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["DEBUG"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")
FACTURAS_PERMITIDAS = {"factura_1.txt", "factura_2.txt", "factura_3.txt"}

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin123")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(texto):
    return bcrypt.hashpw(texto.encode(), bcrypt.gensalt()).decode()


def verificar_password(texto, guardado):
    try:
        return bcrypt.checkpw(texto.encode(), guardado.encode())
    except ValueError:
        return False


def enmascarar(valor):
    texto = str(valor)
    if len(texto) <= 4:
        return "****"
    return "****" + texto[-4:]


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    usuarios = [
        (1, ADMIN_USER, hash_password(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "4111111111111111", "admin"),
        (2, "jperez", hash_password("123456"), "jperez@correo.cl", "12.345.678-9", "5500000000000004", "cliente"),
        (3, "mgonzalez", hash_password("password"), "mgonzalez@correo.cl", "9.876.543-2", "340000000000009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=Markup(html))


@app.route("/")
def inicio():
    usuario = escape(session.get("usuario", "visitante"))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            """<form method="post">
            Usuario: <input name="usuario"><br>
            Contraseña: <input name="password" type="password"><br>
            <button>Ingresar</button></form>"""
        )

    usuario = request.form.get("usuario", "")
    password = request.form.get("password", "")
    log.info("Intento de login usuario=%s", usuario)

    fila = get_db().execute(
        "SELECT * FROM usuarios WHERE usuario = ?",
        (usuario,),
    ).fetchone()

    if fila and verificar_password(password, fila["password"]):
        LOGIN_OK.inc()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie(
            "recordar_usuario",
            fila["usuario"],
            httponly=True,
            samesite="Lax",
        )
        return resp

    LOGIN_FAIL.inc()
    return pagina(f"<p>Usuario {escape(usuario)} o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    if "id" not in session:
        return pagina("<p>Debes iniciar sesión.</p>"), 401
    if session.get("id") != user_id and session.get("rol") != "admin":
        return pagina("<p>Acceso denegado.</p>"), 403
    fila = get_db().execute(
        "SELECT usuario, email, rut, tarjeta, rol FROM usuarios WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p>"
        f"<p>RUT: {escape(enmascarar(fila['rut']))}</p>"
        f"<p>Tarjeta: {escape(enmascarar(fila['tarjeta']))}</p>"
        f"<p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{int(user_id)}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        ("%" + q + "%",),
    ).fetchall()
    items = "".join(
        f"<li>{escape(f['nombre'])} - ${int(f['precio'])}</li>" for f in filas
    )
    return pagina(
        f"""<form><input name="q" value="{escape(q)}"><button>Buscar</button></form>
        <p>Resultados para: {escape(q)}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo")
        texto = request.form.get("texto", "")
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    lista = "".join(
        f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas
    )
    return pagina(
        f"""<form method="post">Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


@app.route("/diagnostico")
def diagnostico():
    return pagina("<p>El diagnóstico por comando fue deshabilitado.</p>")


@app.route("/factura")
def factura():
    archivo = request.args.get("archivo", "")
    if archivo not in FACTURAS_PERMITIDAS:
        return pagina("<p>Archivo no permitido.</p>"), 400
    ruta = os.path.join(FACTURAS_DIR, archivo)
    with open(ruta) as f:
        return pagina(f"<pre>{escape(f.read())}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        try:
            prefs = json.loads(datos)
        except json.JSONDecodeError:
            return pagina("<p>El formato de las preferencias no es válido.</p>"), 400
        if not isinstance(prefs, dict):
            return pagina("<p>Las preferencias deben ser un objeto.</p>"), 400
        return pagina(f"<p>Preferencias importadas: {escape(prefs)}</p>")
    ejemplo = json.dumps({"tema": "oscuro", "idioma": "es"})
    return pagina(
        f"""<form method="post">Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{escape(ejemplo)}</textarea><br>
        <button>Importar</button></form>"""
    )


@app.route("/vista-previa")
def vista_previa():
    return pagina("<p>La vista previa de direcciones externas fue deshabilitada.</p>")


@app.route("/admin/usuarios")
def admin_usuarios():
    if session.get("rol") != "admin":
        return pagina("<p>Acceso denegado</p>"), 403
    filas = get_db().execute(
        "SELECT id, usuario, email, rol FROM usuarios"
    ).fetchall()
    lista = "".join(f"<li>{escape(dict(f))}</li>" for f in filas)
    return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")


@app.route("/api/pagos/config")
def config_pagos():
    return {"ambiente": "produccion"}


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
