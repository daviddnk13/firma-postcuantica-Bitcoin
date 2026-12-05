#!/usr/bin/env python3
"""Pruebas de la variante sin estado. Ejecutar: python3 -m unittest -v"""

import unittest

from sphincs_lite import FirmaSinEstado

MENSAJE = b"Orden de pago firmada sin estado"


class TestFirmaSinEstado(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.claves = FirmaSinEstado()

    def test_firma_valida(self):
        f = self.claves.firmar(MENSAJE)
        self.assertTrue(FirmaSinEstado.verificar(self.claves.clave_publica, MENSAJE, f))

    def test_mensaje_alterado(self):
        f = self.claves.firmar(MENSAJE)
        self.assertFalse(FirmaSinEstado.verificar(
            self.claves.clave_publica, MENSAJE + b"!", f))

    def test_otra_clave_publica(self):
        otra = FirmaSinEstado()
        f = self.claves.firmar(MENSAJE)
        self.assertFalse(FirmaSinEstado.verificar(otra.clave_publica, MENSAJE, f))

    def test_sin_estado_200_firmas(self):
        # La propiedad clave: no hay contador que se agote ni que custodiar.
        for _ in range(200):
            f = self.claves.firmar(MENSAJE)
            self.assertTrue(FirmaSinEstado.verificar(self.claves.clave_publica, MENSAJE, f))

    def test_r_manipulado(self):
        f = self.claves.firmar(MENSAJE)
        f["r"] = bytes(16)  # otro R => otra hoja => no verifica
        self.assertFalse(FirmaSinEstado.verificar(self.claves.clave_publica, MENSAJE, f))


if __name__ == "__main__":
    unittest.main()
