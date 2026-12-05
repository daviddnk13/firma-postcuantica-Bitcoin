#!/usr/bin/env python3
"""
Interfaz de línea de comandos de la firma post-cuántica.

Ejemplos:
  python3 cli.py generar-clave --salida mi.clave.json
  python3 cli.py firmar --clave mi.clave.json --mensaje "Hola" --salida firma.json
  python3 cli.py firmar --clave mi.clave.json --archivo contrato.pdf --salida firma.json
  python3 cli.py verificar --publica <hex> --firma firma.json --mensaje "Hola"
  python3 cli.py demo
"""

import argparse
import json
import sys

from firma import FirmaPostCuantica


def _leer_mensaje(args) -> bytes:
    if args.archivo:
        with open(args.archivo, "rb") as f:
            return f.read()
    return args.mensaje.encode("utf-8")


def cmd_generar_clave(args):
    claves = FirmaPostCuantica(altura=args.altura)
    claves.guardar(args.salida)
    print(f"Clave generada y guardada en {args.salida}")
    print(f"Capacidad: {claves._num_hojas} firmas (altura {args.altura})")
    print(f"Clave pública: {claves.clave_publica.hex()}")
    print("Guarda el archivo como un secreto: quien lo tenga, puede firmar.")


def cmd_firmar(args):
    claves = FirmaPostCuantica.cargar(args.clave)
    mensaje = _leer_mensaje(args)
    firma = claves.firmar(mensaje)
    claves.guardar(args.clave)  # el estado avanzó: hay que persistirlo
    with open(args.salida, "w", encoding="utf-8") as f:
        json.dump({
            "clave_publica": claves.clave_publica.hex(),
            "firma": FirmaPostCuantica.firma_a_dict(firma),
        }, f, indent=2)
    print(f"Firmado con la hoja #{firma['indice']}. "
          f"Firma en {args.salida} ({FirmaPostCuantica.tamano_firma(firma)} bytes).")
    print(f"Te quedan {claves.firmas_restantes} firmas con esta clave.")


def cmd_verificar(args):
    with open(args.firma, encoding="utf-8") as f:
        datos = json.load(f)
    publica = bytes.fromhex(args.publica or datos["clave_publica"])
    firma = FirmaPostCuantica.firma_desde_dict(datos["firma"])
    mensaje = _leer_mensaje(args)
    ok = FirmaPostCuantica.verificar(publica, mensaje, firma)
    print("Firma VÁLIDA" if ok else "Firma INVÁLIDA")
    sys.exit(0 if ok else 1)


def cmd_demo(args):
    claves = FirmaPostCuantica(altura=4)
    mensaje = b"Pagar 25 USDT a la direccion TNQA8mJAx1KfPLmJ6hFQqqojhMW88JpFhY"
    firma = claves.firmar(mensaje)
    print(f"Clave pública: {claves.clave_publica.hex()}")
    print(f"Mensaje: {mensaje.decode()}")
    print(f"Firma válida: {FirmaPostCuantica.verificar(claves.clave_publica, mensaje, firma)}")
    print(f"Si altero el mensaje: "
          f"{FirmaPostCuantica.verificar(claves.clave_publica, b'Pagar 2500 USDT', firma)}")


def main():
    parser = argparse.ArgumentParser(description="Firma digital post-cuántica (WOTS+ + Merkle)")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("generar-clave", help="Crea una clave nueva")
    p.add_argument("--salida", default="mi.clave.json")
    p.add_argument("--altura", type=int, default=10,
                   help="Altura del árbol: 2^altura firmas por clave (defecto: 10 = 1024)")
    p.set_defaults(func=cmd_generar_clave)

    p = sub.add_parser("firmar", help="Firma un mensaje o un archivo")
    p.add_argument("--clave", required=True)
    p.add_argument("--mensaje")
    p.add_argument("--archivo")
    p.add_argument("--salida", default="firma.json")
    p.set_defaults(func=cmd_firmar)

    p = sub.add_parser("verificar", help="Verifica una firma")
    p.add_argument("--firma", required=True)
    p.add_argument("--publica", help="Clave pública en hex (si no, se usa la del archivo de firma)")
    p.add_argument("--mensaje")
    p.add_argument("--archivo")
    p.set_defaults(func=cmd_verificar)

    p = sub.add_parser("demo", help="Demostración rápida")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args()
    if getattr(args, "mensaje", None) is None and getattr(args, "archivo", None) is None \
            and args.comando in ("firmar", "verificar"):
        parser.error(f"{args.comando}: indica --mensaje o --archivo")
    args.func(args)


if __name__ == "__main__":
    main()
