# Firma post-cuántica basada en hash (prototipo)

Un proyecto pequeño y funcional que implementa, desde cero y solo con la
librería estándar de Python, el tipo de firma digital que podría proteger a
Bitcoin (y a cualquier criptomoneda) de un ordenador cuántico.

## Por qué funciona contra un ordenador cuántico

Bitcoin firma hoy con **ECDSA**. Un ordenador cuántico grande, con el
algoritmo de **Shor**, puede derivar la clave privada desde la clave pública:
por eso hay pánico cuando se habla del "tema cuántico".

Este proyecto firma **solo con SHA-256**. Contra una función hash no existe
un Shor: lo mejor que tiene un ordenador cuántico es el algoritmo de
**Grover**, que solo parte la seguridad por la mitad (256 → 128 bits
efectivos). 128 bits sigue siendo inabordable. La seguridad del esquema no
depende de ningún problema matemático "nuevo": depende del mismo hash que
Bitcoin ya usa para minar.

## Cómo está construido (es el diseño de XMSS, RFC 8391)

1. **WOTS+** (Winternitz One-Time Signature): una clave que firma **una sola
   vez**. El mensaje se trocea en dígitos; cada dígito dice cuántas veces se
   hashea un elemento secreto. Quien verifica completa las cadenas y llega a
   la clave pública. Un checksum impide falsificar "hacia atrás".
2. **Árbol de Merkle**: se generan 2⁴ = 16 claves WOTS+ y sus claves públicas
   se combinan en un árbol. La **raíz** es la única clave pública del sistema.
   Cada firma incluye la ruta que conecta su hoja con la raíz, así cualquiera
   puede verificarla con solo conocer la raíz.
3. **Con estado**: cada hoja se usa una vez y el índice avanza solo.
   Reutilizar una hoja rompería la seguridad — es LA regla de oro de XMSS, y
   el motivo por el que integrarlo en billeteras reales exige cuidado
   (respaldos, sincronización entre dispositivos, etc.).

## Cómo se ejecuta

```bash
python3 firma.py
```

La demo genera una clave, firma el mensaje
*"Pagar 25 USDT a la direccion TNQA…"*, verifica la firma (válida), altera
el mensaje (la verificación falla) y firma otra vez usando automáticamente
la siguiente hoja.

## El precio de la resistencia cuántica

| | ECDSA (Bitcoin hoy) | Este prototipo (tipo XMSS) |
|---|---|---|
| Tamaño de firma | ~64 bytes | 2.276 bytes |
| Clave pública | 33 bytes | 32 bytes (raíz) |
| ¿Resiste a Shor? | No | Sí |
| ¿Con estado? | No | Sí (hojas de un uso) |

Firmas ~35 veces más grandes y gestión de estado: ese es, en la práctica,
el coste que una migración post-cuántica de Bitcoin tendría que asumir, y la
razón por la que se habla de hacerla con años de antelación y no a la carrera.

## Relación con las propuestas reales

- **XMSS** está estandarizado (RFC 8391) y su variante sin estado,
  **SPHINCS+ / SLH-DSA**, es estándar del NIST (FIPS 205) desde 2024.
- En Bitcoin existen borradores en esta dirección (p. ej. **BIP-360**,
  salidas "Pay to Quantum Resistant Hash"), que plantean añadir un tipo de
  dirección resistente y una migración voluntaria y larga.
- El problema que ningún esquema resuelve solo: las monedas **dormidas o
  perdidas** (incluidas las de Satoshi) no pueden migrarse a sí mismas. Qué
  hacer con ellas es una decisión de consenso, no de criptografía.

## Aviso

Prototipo educativo: parámetros reducidos (árbol de altura 4) y PRF simple.
No protege dinero real. Para producción están las implementaciones
auditadas de XMSS y SLH-DSA.
