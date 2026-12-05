#!/usr/bin/env python3
"""Pruebas del prototipo. Ejecutar: python3 -m unittest -v"""

import json
import os
import tempfile
import unittest

from firma import ClaveWOTS, FirmaPostCuantica

MENSAJE = b"Documento importante que hay que firmar"


class TestFirmaPostCuantica(unittest.TestCase):
    def setUp(self):
        self.claves = FirmaPostCuantica(altura=3)  # 8 hojas: rápido para pruebas

    def test_firma_valida(self):
        f = self.claves.firmar(MENSAJE)
        self.assertTrue(FirmaPostCuantica.verificar(self.claves.clave_publica, MENSAJE, f))

    def test_mensaje_alterado(self):
        f = self.claves.firmar(MENSAJE)
        self.assertFalse(FirmaPostCuantica.verificar(
            self.claves.clave_publica, MENSAJE + b" (alterado)", f))

    def test_otra_clave_publica(self):
        otra = FirmaPostCuantica(altura=3)
        f = self.claves.firmar(MENSAJE)
        self.assertFalse(FirmaPostCuantica.verificar(otra.clave_publica, MENSAJE, f))

    def test_firma_manipulada(self):
        f = self.claves.firmar(MENSAJE)
        f["firma_wots"][0] = bytes(32)  # se corrompe un elemento
        self.assertFalse(FirmaPostCuantica.verificar(self.claves.clave_publica, MENSAJE, f))

    def test_hojas_no_se_repiten(self):
        indices = [self.claves.firmar(MENSAJE)["indice"] for _ in range(3)]
        self.assertEqual(indices, [0, 1, 2])

    def test_agotamiento(self):
        for _ in range(8):
            self.claves.firmar(MENSAJE)
        self.assertEqual(self.claves.firmas_restantes, 0)
        with self.assertRaises(RuntimeError):
            self.claves.firmar(MENSAJE)

    def test_persistencia(self):
        self.claves.firmar(MENSAJE)
        with tempfile.TemporaryDirectory() as tmp:
            ruta = os.path.join(tmp, "clave.json")
            self.claves.guardar(ruta)
            cargada = FirmaPostCuantica.cargar(ruta)
        self.assertEqual(cargada.clave_publica, self.claves.clave_publica)
        self.assertEqual(cargada.firmas_restantes, 7)  # el estado se conserva
        f = cargada.firmar(MENSAJE)
        self.assertEqual(f["indice"], 1)  # no repite la hoja 0
        self.assertTrue(FirmaPostCuantica.verificar(cargada.clave_publica, MENSAJE, f))

    def test_serializacion_firma(self):
        f = self.claves.firmar(MENSAJE)
        datos = json.loads(json.dumps(FirmaPostCuantica.firma_a_dict(f)))
        f2 = FirmaPostCuantica.firma_desde_dict(datos)
        self.assertTrue(FirmaPostCuantica.verificar(self.claves.clave_publica, MENSAJE, f2))

    def test_formato_binario(self):
        f = self.claves.firmar(MENSAJE)
        datos = FirmaPostCuantica.firma_a_bytes(f)
        self.assertEqual(len(datos), FirmaPostCuantica.tamano_firma(f))
        f2 = FirmaPostCuantica.firma_desde_bytes(datos, altura=3)
        self.assertEqual(f2["indice"], f["indice"])
        self.assertTrue(FirmaPostCuantica.verificar(self.claves.clave_publica, MENSAJE, f2))

    def test_wots_pk_desde_firma(self):
        clave = ClaveWOTS(b"semilla-de-prueba")
        f = clave.firmar(MENSAJE)
        self.assertEqual(ClaveWOTS.pk_desde_firma(f, MENSAJE), clave.pk)


if __name__ == "__main__":
    unittest.main()
