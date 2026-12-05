#!/usr/bin/env python3
"""
Comparativa en vivo: ECDSA (lo que usa Bitcoin hoy) contra la firma
post-cuántica de este proyecto (WOTS+ + Merkle, tipo XMSS).

Implementa ECDSA sobre secp256k1 en Python puro, firma el MISMO mensaje
con ambos esquemas y mide tamaños y tiempos reales en tu máquina.
"""

import hashlib
import secrets
import time

from firma import FirmaPostCuantica

# ------------------------------------------------------- ECDSA / secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _suma(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    m = ((3 * x1 * x1) * pow(2 * y1, -1, P)) % P if p1 == p2 else \
        ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (m * m - x1 - x2) % P
    return x3, (m * (x1 - x3) - y1) % P


def _mul(k, punto):
    r = None
    while k:
        if k & 1:
            r = _suma(r, punto)
        punto = _suma(punto, punto)
        k >>= 1
    return r


def ecdsa_generar():
    d = secrets.randbelow(N - 1) + 1
    return d, _mul(d, G)


def ecdsa_firmar(d, mensaje: bytes):
    z = int.from_bytes(hashlib.sha256(mensaje).digest(), "big")
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = _mul(k, G)[0] % N
        if r == 0:
            continue
        s = (pow(k, -1, N) * (z + r * d)) % N
        if s:
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verificar(q, mensaje: bytes, firma: bytes) -> bool:
    r = int.from_bytes(firma[:32], "big")
    s = int.from_bytes(firma[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(hashlib.sha256(mensaje).digest(), "big")
    w = pow(s, -1, N)
    punto = _suma(_mul((z * w) % N, G), _mul((r * w) % N, q))
    return punto is not None and punto[0] % N == r


def _ms(func, *args):
    t0 = time.perf_counter()
    salida = func(*args)
    return salida, (time.perf_counter() - t0) * 1000


# --------------------------------------------------------------------- main
if __name__ == "__main__":
    mensaje = b"Pagar 25 USDT a la direccion TNQA8mJAx1KfPLmJ6hFQqqojhMW88JpFhY"
    print("=" * 72)
    print("ECDSA (Bitcoin hoy)  vs  FIRMA POST-CUÁNTICA (este proyecto)")
    print("=" * 72)
    print(f"Mensaje para ambos: {mensaje.decode()}\n")

    # ECDSA
    (d, q), t_gen_e = _ms(ecdsa_generar)
    firma_e, t_fir_e = _ms(ecdsa_firmar, d, mensaje)
    ok_e, t_ver_e = _ms(ecdsa_verificar, q, mensaje, firma_e)

    # Post-cuántica (árbol de altura 10: 1024 firmas por clave)
    claves, t_gen_p = _ms(lambda: FirmaPostCuantica(altura=10))
    firma_p, t_fir_p = _ms(claves.firmar, mensaje)
    ok_p, t_ver_p = _ms(FirmaPostCuantica.verificar, claves.clave_publica, mensaje, firma_p)

    filas = [
        ("Clave pública", "33 bytes", f"{len(claves.clave_publica)} bytes"),
        ("Tamaño de firma", f"{len(firma_e)} bytes",
         f"{FirmaPostCuantica.tamano_firma(firma_p)} bytes"),
        ("Generar clave", f"{t_gen_e:.1f} ms", f"{t_gen_p:.0f} ms (1024 hojas)"),
        ("Firmar", f"{t_fir_e:.1f} ms", f"{t_fir_p:.2f} ms"),
        ("Verificar", f"{t_ver_e:.1f} ms", f"{t_ver_p:.2f} ms"),
        ("Verificación correcta", str(ok_e), str(ok_p)),
        ("¿Resiste a Shor (cuántico)?", "NO", "SÍ"),
        ("Firmas por clave", "ilimitadas", "1024 (con estado)"),
    ]
    print(f"{'':28} {'ECDSA':>20} {'POST-CUÁNTICA':>22}")
    print("-" * 72)
    for nombre, e, p in filas:
        print(f"{nombre:28} {e:>20} {p:>22}")
    print("-" * 72)
    print("\nLectura: la post-cuántica paga con tamaño (firmas ~35x más grandes)")
    print("y con gestión de estado; a cambio, sobrevive a un ordenador cuántico.")
    print("ECDSA es ligera y elegante... hasta que llegue Shor.")
