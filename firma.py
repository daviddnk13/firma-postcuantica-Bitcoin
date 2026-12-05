#!/usr/bin/env python3
"""
Firma digital post-cuántica basada SOLO en funciones hash (SHA-256).

Idea central: la seguridad no depende de factorizar ni de logaritmos
discretos (lo que un ordenador cuántico rompe con el algoritmo de Shor),
sino de la resistencia de SHA-256 a la preimagen. Contra un hash, lo mejor
que tiene un ordenador cuántico es el algoritmo de Grover, que solo reduce
la seguridad a la mitad: 256 bits -> 128 bits efectivos. Sigue siendo
inabordable.

Construcción (prototipo educativo, fiel a los estándares reales):
  1. WOTS+  : esquema de UN SOLO uso (Winternitz One-Time Signature),
              el mismo corazón que usa XMSS (RFC 8391).
  2. Árbol de Merkle sobre 2^H claves WOTS+ : convierte el esquema de un
              solo uso en uno de muchos usos, con una sola clave pública
              (la raíz del árbol). Esto es, en esencia, XMSS.
  3. La clave es CON ESTADO: cada hoja se usa UNA sola vez. Reutilizar una
              hoja destruye la seguridad. El índice se incrementa solo.

No usar en producción: es un prototipo para entender y demostrar el
concepto (el que se propone para una futura migración de Bitcoin).
Solo usa la librería estándar de Python (hashlib).
"""

import hashlib
import json
import os
import struct

# ---------------------------------------------------------------- parámetros
N = 32            # bytes de cada elemento (salida de SHA-256)
W = 16            # parámetro de Winternitz: dígitos en base 16
LOG_W = 4         # bits por dígito
LEN1 = 64         # 256 bits / 4 bits por dígito
# checksum: suma máxima = LEN1 * (W-1) = 960 -> 3 dígitos en base 16
LEN2 = 3
LEN = LEN1 + LEN2          # 67 cadenas
ALTURA = 4                 # árbol de Merkle: 2^4 = 16 firmas por clave
NUM_HOJAS = 1 << ALTURA


def H(datos: bytes) -> bytes:
    return hashlib.sha256(datos).digest()


def cadena(x: bytes, pasos: int) -> bytes:
    """Aplica SHA-256 'pasos' veces."""
    for _ in range(pasos):
        x = H(x)
    return x


def _digitos_base_w(digest: bytes):
    """Convierte el hash del mensaje en dígitos base-W + dígitos de checksum."""
    digitos = []
    for byte in digest:
        digitos.append(byte >> 4)    # nibble alto
        digitos.append(byte & 0x0F)  # nibble bajo
    digitos = digitos[:LEN1]
    checksum = sum((W - 1) - d for d in digitos)
    c = [(checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F, checksum & 0x0F]
    return digitos + c


# --------------------------------------------------------------------- WOTS+
class ClaveWOTS:
    """Par de claves de un solo uso."""

    def __init__(self, semilla: bytes):
        # Clave privada: LEN elementos derivados de la semilla (PRF simple).
        self.sk = [H(b"WOTS-SK" + semilla + struct.pack(">I", i)) for i in range(LEN)]
        # Clave pública: cada elemento hasheado (W-1) veces; se resume en un hash.
        self.pk_elementos = [cadena(s, W - 1) for s in self.sk]
        self.pk = H(b"WOTS-PK" + b"".join(self.pk_elementos))

    def firmar(self, mensaje: bytes) -> list:
        digitos = _digitos_base_w(H(mensaje))
        return [cadena(self.sk[i], digitos[i]) for i in range(LEN)]

    @staticmethod
    def pk_desde_firma(firma: list, mensaje: bytes) -> bytes:
        """Reconstruye la clave pública candidata a partir de una firma."""
        digitos = _digitos_base_w(H(mensaje))
        elementos = [cadena(firma[i], (W - 1) - digitos[i]) for i in range(LEN)]
        return H(b"WOTS-PK" + b"".join(elementos))


# ------------------------------------------------- XMSS-lite (árbol de Merkle)
class FirmaPostCuantica:
    """
    Clave pública única (raíz de Merkle) y hasta NUM_HOJAS firmas.
    CON ESTADO: nunca firma dos veces con la misma hoja.
    """

    def __init__(self, semilla_maestra: bytes = None, altura: int = ALTURA):
        self._semilla = semilla_maestra or os.urandom(32)
        self.altura = altura
        self._num_hojas = 1 << altura
        self._claves = []
        hojas = []
        for i in range(self._num_hojas):
            semilla_hoja = H(b"HOJA" + self._semilla + struct.pack(">I", i))
            clave = ClaveWOTS(semilla_hoja)
            self._claves.append(clave)
            hojas.append(clave.pk)
        self._arbol = self._construir(hojas)
        self.clave_publica = self._arbol[0][0]  # raíz del árbol
        self._indice = 0  # próximo índice a usar (el "estado")

    @staticmethod
    def _construir(hojas):
        niveles = [hojas]
        while len(niveles[-1]) > 1:
            nivel = niveles[-1]
            niveles.append([H(b"NODO" + nivel[i] + nivel[i + 1])
                            for i in range(0, len(nivel), 2)])
        return niveles[::-1]  # [raíz, ..., hojas]

    def _ruta_autenticacion(self, indice: int):
        ruta = []
        idx = indice
        for nivel in self._arbol[1:][::-1]:  # de hojas hacia arriba
            hermano = idx ^ 1
            ruta.append(nivel[hermano])
            idx //= 2
        return ruta

    @property
    def firmas_restantes(self) -> int:
        return self._num_hojas - self._indice

    def firmar(self, mensaje: bytes) -> dict:
        if self._indice >= self._num_hojas:
            raise RuntimeError("Clave agotada: ya se usaron todas las hojas. "
                               "Hay que generar una clave nueva (así funciona XMSS).")
        i = self._indice
        self._indice += 1  # el estado avanza SIEMPRE: una hoja, un uso
        return {
            "indice": i,
            "firma_wots": self._claves[i].firmar(mensaje),
            "ruta": self._ruta_autenticacion(i),
        }

    # ------------------------------------------------------- persistencia
    def guardar(self, ruta: str):
        """Guarda la clave (¡incluye el secreto!) y su estado en JSON.

        Ojo: quien tenga este archivo puede firmar. Es un prototipo:
        en producción la semilla iría cifrada y en hardware seguro.
        """
        datos = {
            "tipo": "firma-postcuantica-xmss-lite",
            "version": 1,
            "altura": self.altura,
            "semilla": self._semilla.hex(),
            "indice": self._indice,
            "clave_publica": self.clave_publica.hex(),
        }
        with open(ruta, "w", encoding="utf-8") as f:
            json.dump(datos, f, indent=2)

    @classmethod
    def cargar(cls, ruta: str) -> "FirmaPostCuantica":
        """Reconstruye la clave desde el archivo y retoma el estado."""
        with open(ruta, encoding="utf-8") as f:
            datos = json.load(f)
        obj = cls(bytes.fromhex(datos["semilla"]), altura=datos["altura"])
        if obj.clave_publica.hex() != datos["clave_publica"]:
            raise ValueError("El archivo está corrupto: la clave pública no coincide.")
        obj._indice = datos["indice"]  # retoma donde iba: jamás repite hoja
        return obj

    # ------------------------------------------- firmas como datos (JSON)
    @staticmethod
    def firma_a_dict(firma: dict) -> dict:
        return {
            "indice": firma["indice"],
            "firma_wots": [e.hex() for e in firma["firma_wots"]],
            "ruta": [e.hex() for e in firma["ruta"]],
        }

    @staticmethod
    def firma_desde_dict(datos: dict) -> dict:
        return {
            "indice": datos["indice"],
            "firma_wots": [bytes.fromhex(e) for e in datos["firma_wots"]],
            "ruta": [bytes.fromhex(e) for e in datos["ruta"]],
        }

    # --------------------------------------- formato binario compacto
    @staticmethod
    def firma_a_bytes(firma: dict) -> bytes:
        """Empaqueta la firma en bytes: índice (4) + WOTS (67×32) + ruta."""
        partes = [struct.pack(">I", firma["indice"])]
        partes += firma["firma_wots"]
        partes += firma["ruta"]
        return b"".join(partes)

    @staticmethod
    def firma_desde_bytes(datos: bytes, altura: int = ALTURA) -> dict:
        if len(datos) != 4 + (LEN + altura) * N:
            raise ValueError("Longitud inesperada para la altura indicada.")
        indice = struct.unpack(">I", datos[:4])[0]
        pos = 4
        wots = [datos[pos + i * N: pos + (i + 1) * N] for i in range(LEN)]
        pos += LEN * N
        ruta = [datos[pos + i * N: pos + (i + 1) * N] for i in range(altura)]
        return {"indice": indice, "firma_wots": wots, "ruta": ruta}

    @staticmethod
    def verificar(clave_publica: bytes, mensaje: bytes, firma: dict) -> bool:
        # 1) La firma WOTS reconstruye la clave pública de su hoja.
        pk_hoja = ClaveWOTS.pk_desde_firma(firma["firma_wots"], mensaje)
        # 2) La ruta de Merkle debe llevar de esa hoja a la raíz pública.
        nodo = pk_hoja
        idx = firma["indice"]
        for hermano in firma["ruta"]:
            if idx % 2 == 0:
                nodo = H(b"NODO" + nodo + hermano)
            else:
                nodo = H(b"NODO" + hermano + nodo)
            idx //= 2
        return nodo == clave_publica

    @staticmethod
    def tamano_firma(firma: dict) -> int:
        return (len(firma["firma_wots"]) * N
                + len(firma["ruta"]) * N
                + 4)  # índice


# ---------------------------------------------------------------------- demo
if __name__ == "__main__":
    print("=" * 68)
    print("PROTOTIPO DE FIRMA POST-CUÁNTICA (WOTS+ + árbol de Merkle, tipo XMSS)")
    print("=" * 68)

    claves = FirmaPostCuantica()
    print(f"\nClave pública (raíz de Merkle, {len(claves.clave_publica)} bytes):")
    print(" ", claves.clave_publica.hex())
    print(f"Capacidad: {claves._num_hojas} firmas por clave (una por hoja, sin repetir)")

    mensaje = b"Pagar 25 USDT a la direccion TNQA8mJAx1KfPLmJ6hFQqqojhMW88JpFhY"
    print(f"\nMensaje: {mensaje.decode()}")
    firma = claves.firmar(mensaje)
    print(f"Firma generada con la hoja #{firma['indice']}")
    print(f"Tamaño de la firma: {FirmaPostCuantica.tamano_firma(firma)} bytes "
          f"(una firma ECDSA de Bitcoin ocupa ~64 bytes: este es el precio "
          f"de la resistencia cuántica)")

    ok = FirmaPostCuantica.verificar(claves.clave_publica, mensaje, firma)
    print(f"\n¿Firma válida?          -> {ok}")

    mensaje_falso = b"Pagar 2500 USDT a la direccion TNQA8mJAx1KfPLmJ6hFQqqojhMW88JpFhY"
    ok_falso = FirmaPostCuantica.verificar(claves.clave_publica, mensaje_falso, firma)
    print(f"¿Firma válida si altero el mensaje? -> {ok_falso}")

    # Segunda firma: usa otra hoja automáticamente.
    firma2 = claves.firmar(mensaje)
    print(f"\nSegunda firma del mismo mensaje usa la hoja #{firma2['indice']} "
          f"(nunca se repite hoja) -> válida: "
          f"{FirmaPostCuantica.verificar(claves.clave_publica, mensaje, firma2)}")
    print("\nListo: firmar y verificar funciona, y alterar el mensaje invalida la firma.")
