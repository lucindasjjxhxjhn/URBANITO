"""
Restablece la contraseña de un ADMINISTRADOR de URBANITO (olvidó la clave).

IMPORTANTE: cierre URBANITO por completo antes de ejecutar este script
(el programa mantiene la base en memoria y, si sigue abierto, pisaría el cambio).

Uso (desde la carpeta del proyecto):
    python herramientas/restablecer_admin.py                         # busca la base del programa instalado
    python herramientas/restablecer_admin.py "C:\\ruta\\urbanito.db"   # base indicada
    python herramientas/restablecer_admin.py "C:\\ruta\\urbanito.db" nombre_usuario

Qué hace:
  1. Hace una copia de seguridad de la base (junto al mismo archivo).
  2. Pone una contraseña temporal aleatoria al administrador, con el mismo
     cifrado que usa el programa (scrypt), y lo desbloquea.
  3. Marca que debe cambiarla al entrar.
  4. Deja constancia en la auditoría.
Solo usa la biblioteca estándar de Python.
"""
import hashlib
import os
import secrets
import shutil
import sqlite3
import sys
from datetime import datetime, timezone

# Mismos parámetros que electron/servicios/seguridad.js
N, R, P = 16384, 8, 1


def cifrar(clave: str):
    sal = secrets.token_hex(16)
    # Igual que Node: la sal se usa como texto (los 32 caracteres hexadecimales), no decodificada.
    h = hashlib.scrypt(clave.encode("utf-8"), salt=sal.encode("utf-8"), n=N, r=R, p=P,
                       dklen=64, maxmem=64 * 1024 * 1024)
    return h.hex(), sal


def clave_temporal():
    letras = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz"
    cifras = "23456789"
    s = [secrets.choice(letras) for _ in range(8)] + [secrets.choice(cifras) for _ in range(2)]
    secrets.SystemRandom().shuffle(s)
    return "".join(s)


def ruta_defecto():
    candidatas = []
    if os.environ.get("URBANITO_DATOS"):
        candidatas.append(os.path.join(os.environ["URBANITO_DATOS"], "urbanito.db"))
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidatas.append(os.path.join(appdata, "URBANITO", "datos", "urbanito.db"))
    for c in candidatas:
        if os.path.isfile(c):
            return c
    return None


def main():
    ruta = sys.argv[1] if len(sys.argv) > 1 else ruta_defecto()
    usuario = sys.argv[2].strip().lower() if len(sys.argv) > 2 else None
    if not ruta or not os.path.isfile(ruta):
        print("No encontré la base de datos. Indique la ruta:")
        print('   python herramientas/restablecer_admin.py "C:\\ruta\\a\\urbanito.db"')
        print("En el programa instalado suele estar en %APPDATA%\\URBANITO\\datos\\urbanito.db")
        sys.exit(1)

    con = sqlite3.connect(ruta)
    cur = con.cursor()
    try:
        admins = cur.execute(
            "SELECT id, usuario, nombre_completo, activo FROM usuarios WHERE rol = 'ADMINISTRADOR' ORDER BY id"
        ).fetchall()
    except sqlite3.Error as e:
        print("Esa base no parece ser de URBANITO:", e)
        sys.exit(1)
    if not admins:
        print("Esa base no tiene ningún administrador (nunca se hizo la configuración inicial).")
        print("Abra URBANITO con esa base: le pedirá crear el administrador.")
        sys.exit(1)

    print(f"Base: {ruta}")
    print("Administradores encontrados:")
    for a in admins:
        print(f"  - {a[1]}  ({a[2]})  {'activo' if a[3] else 'DESACTIVADO'}")

    if usuario:
        elegido = next((a for a in admins if a[1].lower() == usuario), None)
        if not elegido:
            print(f"No hay un administrador llamado «{usuario}».")
            sys.exit(1)
    elif len(admins) == 1:
        elegido = admins[0]
    else:
        print("Hay varios administradores: vuelva a ejecutar indicando el nombre de usuario al final.")
        sys.exit(1)

    copia = f"{ruta}.antes_restablecer_{datetime.now():%Y%m%d_%H%M%S}"
    shutil.copy2(ruta, copia)

    temporal = clave_temporal()
    h, sal = cifrar(temporal)
    cur.execute(
        "UPDATE usuarios SET hash = ?, sal = ?, debe_cambiar_clave = 1, intentos_fallidos = 0, "
        "bloqueado_hasta = NULL, activo = 1 WHERE id = ?", (h, sal, elegido[0]))
    cur.execute(
        "INSERT INTO auditoria(fecha_hora, usuario_id, usuario, accion, entidad, entidad_id, detalle) "
        "VALUES (?,?,?,?,?,?,?)",
        (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", elegido[0], elegido[1],
         "RESTABLECER_CLAVE", "usuarios", str(elegido[0]), "Restablecida con herramientas/restablecer_admin.py"))
    con.commit()
    con.close()

    print()
    print("Listo. Copia de seguridad:", copia)
    print(f"Usuario:               {elegido[1]}")
    print(f"Contraseña temporal:   {temporal}")
    print("Abra URBANITO, entre con esa contraseña y el programa le pedirá crear una nueva.")


if __name__ == "__main__":
    main()
