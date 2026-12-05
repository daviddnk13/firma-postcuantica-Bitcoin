#!/usr/bin/env python3
"""
Variante SIN ESTADO, estilo SPHINCS+ (simplificada con fines educativos).

El problema de XMSS: la clave lleva un contador y jamás puede repetir
hoja; si pierdes el estado (o lo copias mal), la seguridad se rompe.
SPHINCS+ (hoy estándar del NIST: SLH-DSA, FIPS 205) elimina el estado:

  1. Cada firma elige su "hoja" al azar, derivada del mensaje y de un
     valor aleatorio R incluido en la firma. Con millones de hojas,
     repetir una es estadísticamente despreciable.
  2. La hoja no es una clave de un solo uso, sino una clave FORS de
     "pocos usos": aunque se repitiera una hoja alguna vez, FORS solo
     filtra pedacitos y el sistema aguanta.
  3. Una clave WOTS+ firma la clave pública FORS, y un árbol de Merkle
     certifica esa WOTS+ contra la raíz pública.

Capas de esta implementación:
  FORS (8 árboles x 16 hojas) -> WOTS+ -> árbol de Merkle (64 claves)

El precio, como en SPHINCS+ real: firmas más grandes (~3,6 KB aquí;
SLH-DSA real firma entre 8 y 50 KB). A cambio: firmas ilimitadas y
cero estado que custodiar.
"""

import os
import struct

from firma import H, ClaveWOTS

K = 8              # árboles FORS
A = 4              # altura de cada árbol FORS (16 hojas por árbol)
ALTURA = 6         # árbol superior: 2^6 = 64 claves WOTS+
NUM_CLAVES = 1 << ALTURA


def _construir(hojas):
    niveles = [hojas]
    while len(niveles[-1]) > 1:
        nivel = niveles[-1]
        niveles.append([H(b"NODO" + nivel[i] + nivel[i + 1])
                        for i in range(0, len(nivel), 2)])
    return niveles[::-1]


def _ruta(arbol, indice):
    ruta = []
    idx = indice
    for nivel in arbol[1:][::-1]:
        ruta.append(nivel[idx ^ 1])
        idx //= 2
    return ruta


def _subir(hoja, idx, ruta):
    nodo = hoja
    for hermano in ruta:
        if idx % 2 == 0:
            nodo = H(b"NODO" + nodo + hermano)
        else:
            nodo = H(b"NODO" + hermano + nodo)
        idx //= 2
    return nodo


class FirmaSinEstado:
    """Firma basada en hash SIN contador: se puede firmar sin límite."""

    def __init__(self, semilla_maestra: bytes = None):
        self._semilla = semilla_maestra or os.urandom(32)
        self._claves = []
        hojas = []
        for i in range(NUM_CLAVES):
            semilla_hoja = H(b"HOJA" + self._semilla + struct.pack(">I", i))
            clave = ClaveWOTS(semilla_hoja)
            self._claves.append(clave)
            hojas.append(clave.pk)
        self._arbol = _construir(hojas)
        self.clave_publica = self._arbol[0][0]

    # ---------------------------------------------------------------- FORS
    def _fors_arboles(self, indice_hoja: int):
        """Deriva determinísticamente los K árboles FORS de una hoja."""
        maestro = H(b"FORS" + self._semilla + struct.pack(">I", indice_hoja))
        arboles = []
        for t in range(K):
            secretos = [H(b"FORS-SK" + maestro + struct.pack(">II", t, j))
                        for j in range(1 << A)]
            hojas = [H(b"FORS-HOJA" + s) for s in secretos]
            arboles.append((secretos, _construir(hojas)))
        return arboles

    @staticmethod
    def _indices_fors(digest: bytes):
        """K índices de A bits sacados del resumen del mensaje."""
        indices = []
        for t in range(K):
            byte = digest[8 + t // 2]
            indices.append((byte >> 4) if t % 2 == 0 else (byte & 0x0F))
        return indices

    @staticmethod
    def _resumen(r: bytes, clave_publica: bytes, mensaje: bytes) -> bytes:
        return H(b"MSG" + r + clave_publica + mensaje)

    # -------------------------------------------------------------- firmar
    def firmar(self, mensaje: bytes) -> dict:
        r = os.urandom(16)
        digest = self._resumen(r, self.clave_publica, mensaje)
        indice = int.from_bytes(digest[:8], "big") % NUM_CLAVES

        arboles = self._fors_arboles(indice)
        indices = self._indices_fors(digest)
        secretos, rutas, raices = [], [], []
        for t, (sks, arbol) in enumerate(arboles):
            j = indices[t]
            secretos.append(sks[j])
            rutas.append(_ruta(arbol, j))
            raices.append(arbol[0][0])
        pk_fors = H(b"FORS-PK" + b"".join(raices))

        return {
            "r": r,
            "indice": indice,
            "fors_secretos": secretos,
            "fors_rutas": rutas,
            "firma_wots": self._claves[indice].firmar(pk_fors),
            "ruta": _ruta(self._arbol, indice),
        }

    # ------------------------------------------------------------ verificar
    @staticmethod
    def verificar(clave_publica: bytes, mensaje: bytes, firma: dict) -> bool:
        digest = FirmaSinEstado._resumen(firma["r"], clave_publica, mensaje)
        if int.from_bytes(digest[:8], "big") % NUM_CLAVES != firma["indice"]:
            return False
        indices = FirmaSinEstado._indices_fors(digest)
        raices = []
        for t in range(K):
            hoja = H(b"FORS-HOJA" + firma["fors_secretos"][t])
            raices.append(_subir(hoja, indices[t], firma["fors_rutas"][t]))
        pk_fors = H(b"FORS-PK" + b"".join(raices))
        pk_hoja = ClaveWOTS.pk_desde_firma(firma["firma_wots"], pk_fors)
        return _subir(pk_hoja, firma["indice"], firma["ruta"]) == clave_publica

    @staticmethod
    def tamano_firma(firma: dict) -> int:
        total = len(firma["r"]) + 4
        total += sum(len(s) for s in firma["fors_secretos"])
        total += sum(len(n) for ruta in firma["fors_rutas"] for n in ruta)
        total += len(firma["firma_wots"]) * 32
        total += len(firma["ruta"]) * 32
        return total


if __name__ == "__main__":
    print("=" * 68)
    print("FIRMA SIN ESTADO (estilo SPHINCS+): FORS + WOTS+ + Merkle")
    print("=" * 68)
    claves = FirmaSinEstado()
    print(f"\nClave pública: {claves.clave_publica.hex()}")
    mensaje = b"Pagar 25 USDT a la direccion TNQA8mJAx1KfPLmJ6hFQqqojhMW88JpFhY"
    f1 = claves.firmar(mensaje)
    print(f"Firma #1: hoja #{f1['indice']}, {FirmaSinEstado.tamano_firma(f1)} bytes, "
          f"válida: {FirmaSinEstado.verificar(claves.clave_publica, mensaje, f1)}")
    f2 = claves.firmar(mensaje)
    print(f"Firma #2 del MISMO mensaje: hoja #{f2['indice']} (otra, al azar), "
          f"válida: {FirmaSinEstado.verificar(claves.clave_publica, mensaje, f2)}")
    print(f"Mensaje alterado: "
          f"{FirmaSinEstado.verificar(claves.clave_publica, b'Pagar 2500 USDT', f1)}")
    print("\nSin contador, sin estado: firmar 200 veces seguidas también funciona.")
