<p align="center">
  <img src="assets/banner.svg" alt="Firma Post-Cuántica — firmas basadas solo en hash" width="100%" />
</p>

# 🔐 Firma Post-Cuántica basada en Hash (WOTS+ + Merkle, tipo XMSS)

![Pruebas](https://github.com/daviddnk13/firma-postcuantica-Bitcoin/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.x-blue)
![Solo hashlib](https://img.shields.io/badge/dependencias-0-brightgreen)
![Esquema](https://img.shields.io/badge/esquema-WOTS%2B%20%2B%20Merkle-purple)
![Resistente a Shor](https://img.shields.io/badge/cu%C3%A1ntico-resistente-success)
![Licencia MIT](https://img.shields.io/badge/licencia-MIT-yellow)

> **Bitcoin firma con ECDSA. Un ordenador cuántico grande lo rompe con el algoritmo de Shor.**
> Este proyecto implementa, desde cero y solo con `hashlib`, el tipo de firma que **sobrevive** a ese ordenador: su seguridad depende únicamente de SHA-256.

Prototipo educativo, funcional y con pruebas: genera claves, firma mensajes y archivos, verifica firmas — y se compara en vivo, cara a cara, con la ECDSA de verdad.

---

## ⚡ Demo en 10 segundos

```bash
python3 cli.py demo
python3 firma.py        # demo extendida
```

```
Clave pública: aa7dde0f078067cae4fa564ab6814a9f4983c2e951a15df8074fd2bb2b003035
Mensaje: Pagar 25 USDT a la direccion TNQA...
Firma válida: True
Si altero el mensaje: False
```

## 🆚 Cara a cara: ECDSA vs. post-cuántica

`python3 comparativa.py` implementa ECDSA/secp256k1 en Python puro, firma el mismo mensaje con ambos esquemas y mide tu máquina:

| | ECDSA (Bitcoin hoy) | Post-cuántica (este repo) |
|---|---|---|
| Clave pública | 33 bytes | 32 bytes |
| Tamaño de firma | 64 bytes | ~2.5 KB |
| Firmas por clave | ilimitadas | 1.024 (con estado) |
| ¿Resiste a Shor? | **NO** | **SÍ** |

Firmas ~35× más grandes y gestión de estado: ese es el precio real de la resistencia cuántica, y el motivo por el que una migración de Bitcoin tendría que hacerse con años de antelación.

## 🧠 Por qué funciona

Contra una función hash **no existe un Shor**: lo mejor que tiene un ordenador cuántico es el algoritmo de **Grover**, que solo parte la seguridad por la mitad (256 → 128 bits efectivos). 128 bits sigue siendo inabordable.

La construcción es el diseño de **XMSS (RFC 8391)**:

1. **WOTS+** — claves de **un solo uso**: el hash del mensaje, troceado en dígitos, dice cuántas veces se hashea cada elemento secreto; un checksum impide falsificar "hacia atrás".
2. **Árbol de Merkle** — 2^H claves WOTS+ cuyas claves públicas se combinan en un árbol; la **raíz** es la única clave pública del sistema, y cada firma lleva la ruta que la conecta con su hoja.
3. **Con estado** — cada hoja se usa una vez y el índice avanza solo (y se persiste al guardar la clave). Reutilizar una hoja destruye la seguridad: es LA regla de oro del esquema.

```
                raíz  =  CLAVE PÚBLICA
               /    \
           nodo      nodo
          /   \     /   \
       hoja0 hoja1 hoja2 hoja3   ← cada hoja: una clave WOTS+ de un uso
```

## 🛠️ Uso (CLI)

```bash
# 1. Generar una clave (árbol de altura 10 → 1024 firmas)
python3 cli.py generar-clave --salida mi.clave.json --altura 10

# 2. Firmar un mensaje o un archivo
python3 cli.py firmar --clave mi.clave.json --mensaje "Pagar 25 USDT" --salida firma.json
python3 cli.py firmar --clave mi.clave.json --archivo contrato.pdf --salida firma.json

# 3. Verificar (la clave pública viaja dentro del archivo de firma)
python3 cli.py verificar --firma firma.json --mensaje "Pagar 25 USDT"
# → Firma VÁLIDA   (y con el mensaje alterado → Firma INVÁLIDA)
```

⚠️ El archivo de clave **es** el secreto: quien lo tenga puede firmar. El `.gitignore` del repo ya bloquea subirlo por accidente.

## 🔓 La variante SIN ESTADO (estilo SPHINCS+)

XMSS tiene un talón de Aquiles: el contador. Si firmas dos veces con la misma hoja, la seguridad se desploma. `sphincs_lite.py` implementa la otra gran respuesta, la del estándar **SLH-DSA (FIPS 205)**:

- Cada firma elige su hoja **al azar** (derivada del mensaje + un valor aleatorio `R`): repetir hoja es estadísticamente despreciable.
- La hoja es una clave **FORS** de "pocos usos" (8 árboles × 16 hojas), firmada por una WOTS+ certificada por el árbol de Merkle.
- Resultado: **firmas ilimitadas, cero estado que custodiar** — a cambio de firmas de ~3,6 KB.

```bash
python3 sphincs_lite.py    # demo: dos firmas del mismo mensaje, hojas distintas, ambas válidas
```

## ✅ Pruebas

```bash
python3 -m unittest -v     # 15 pruebas: validez, alteración, agotamiento, persistencia,
                           # formato binario y 200 firmas seguidas sin estado…
```

## 📁 Estructura

| Archivo | Qué es |
|---|---|
| `firma.py` | La librería: WOTS+ + árbol de Merkle + persistencia con estado + formato binario |
| `cli.py` | Interfaz de comandos (generar / firmar / verificar / demo) |
| `comparativa.py` | ECDSA real en Python puro contra este esquema, con mediciones |
| `sphincs_lite.py` | La variante **sin estado**: FORS + WOTS+ + Merkle (estilo SPHINCS+) |
| `test_firma.py` / `test_sin_estado.py` | Suites de pruebas (15 en total) |
| `ejemplos/ejemplo_pago.py` | Historia completa: una orden de pago firmada y un atacante cazado |
| `.github/workflows/tests.yml` | CI: GitHub corre las 15 pruebas solo en cada subida |

## 🌍 Relación con el mundo real

- **XMSS** está estandarizado (RFC 8391); su prima sin estado, **SLH-DSA (SPHINCS+)**, es estándar del NIST (FIPS 205, 2024).
- En Bitcoin hay borradores en esta dirección (p. ej. **BIP-360**, salidas *Pay to Quantum Resistant Hash*): añadir un tipo de dirección resistente y migrar con calma.
- El problema que la criptografía sola no resuelve: las monedas **dormidas o perdidas** (incluidas las de Satoshi) no pueden migrarse a sí mismas. Qué hacer con ellas es decisión de consenso, no de matemáticas.

## 🗺️ Ruta posible

- [x] Núcleo WOTS+ + Merkle con estado y persistencia
- [x] CLI completa y comparativa contra ECDSA
- [x] Variante sin estado tipo SPHINCS+ (`sphincs_lite.py`, firmas de ~3,6 KB)
- [x] Formato binario compacto de firma
- [ ] Árboles grandes con generación de hojas bajo demanda (sin guardarlas todas)
- [ ] Hiperárbol de varias capas, como el SPHINCS+ completo

## ⚠️ Aviso

Prototipo **educativo**: parámetros reducidos y PRF sencilla. No protege dinero real; para producción existen las implementaciones auditadas de XMSS y SLH-DSA.

## 📄 Licencia

MIT — úsalo, estúdialo, mejóralo.
