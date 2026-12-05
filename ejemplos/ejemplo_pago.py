#!/usr/bin/env python3
"""
Ejemplo narrado: una orden de pago firmada con criptografía post-cuántica.

María firma una orden. Un atacante intercepta el mensaje y cambia la
cantidad y el destino. La verificación lo descubre todo, porque la
firma está atada al contenido exacto y a la clave de María.

Ejecutar: python3 ejemplos/ejemplo_pago.py
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from firma import FirmaPostCuantica

print("1) María genera su clave post-cuántica.")
maria = FirmaPostCuantica(altura=6)
print(f"   Clave pública de María: {maria.clave_publica.hex()[:32]}…")

orden = b"ORDEN DE PAGO: 25 USDT a TNQA8mJAx1KfPLmJ6hFQqqojhMW88JpFhY. Firma: Maria."
firma = maria.firmar(orden)
print(f"\n2) María firma la orden (hoja #{firma['indice']}):")
print(f"   «{orden.decode()}»")

print("\n3) El banco verifica con la clave pública de María:")
print(f"   ¿Firma válida? -> {FirmaPostCuantica.verificar(maria.clave_publica, orden, firma)}")

orden_falsa = b"ORDEN DE PAGO: 2500 USDT a TAtacante123456789. Firma: Maria."
print("\n4) Un atacante cambia la cantidad y el destino, y reenvía la MISMA firma:")
print(f"   «{orden_falsa.decode()}»")
print(f"   ¿Firma válida? -> {FirmaPostCuantica.verificar(maria.clave_publica, orden_falsa, firma)}")

print("\n5) Tampoco sirve firmar con otra clave y decir que es María:")
mallory = FirmaPostCuantica(altura=6)
firma_falsa = mallory.firmar(orden_falsa)
print(f"   ¿Verifica contra la pública de María? -> "
      f"{FirmaPostCuantica.verificar(maria.clave_publica, orden_falsa, firma_falsa)}")

print("\nConclusión: sin la clave de María no hay firma que valga,")
print("y ni un ordenador cuántico cambia eso: solo hay hashes de por medio.")
