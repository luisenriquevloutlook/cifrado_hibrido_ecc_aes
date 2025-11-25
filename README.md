# Sistema de Cifrado Híbrido ECC + AES

Programa en Python para cifrar archivos utilizando un algoritmo híbrido que combina **Curvas Elípticas (ECC)** y **AES-256**.

## Descripción

Este sistema implementa cifrado híbrido donde:
- **AES-256-CBC**: Se usa para cifrar el contenido del archivo de manera eficiente
- **ECC (SECP256R1)**: Se usa para cifrar la clave AES mediante ECDH (Elliptic Curve Diffie-Hellman) y HKDF
- El resultado es un archivo JSON que contiene tanto los metadatos como los datos cifrados

## Requisitos

- Python 3.7 o superior
- Biblioteca `cryptography`

## Instalación

1. Instala las dependencias:

```bash
pip install -r requirements.txt
```

## Uso

### Generar par de claves

Primero, genera un par de claves (pública y privada):

```bash
python cifrado_hibrido.py generar-claves --publica clave_publica.pem --privada clave_privada.pem
```

### Cifrar un archivo

#### Opción 1: Cifrado con generación automática de claves

El programa genera automáticamente un par de claves efímeras:

```bash
python cifrado_hibrido.py cifrar ruta/al/archivo.txt
```

Esto generará un archivo `archivo.txt.cifrado`.

#### Opción 2: Cifrado con clave pública del destinatario

Si quieres cifrar para un destinatario específico usando su clave pública:

```bash
python cifrado_hibrido.py cifrar archivo.txt --clave-publica clave_publica_destino.pem
```

#### Opción 3: Especificar archivo de salida

```bash
python cifrado_hibrido.py cifrar archivo.txt -o archivo_cifrado.enc
```

### Descifrar un archivo

Para descifrar un archivo, necesitas la clave privada correspondiente:

```bash
python cifrado_hibrido.py descifrar archivo.txt.cifrado --clave-privada clave_privada.pem
```

También puedes especificar el archivo de salida:

```bash
python cifrado_hibrido.py descifrar archivo.txt.cifrado --clave-privada clave_privada.pem -o archivo_descifrado.txt
```

## Ejemplos completos

### Escenario 1: Cifrado y descifrado básico

```bash
# 1. Generar claves
python cifrado_hibrido.py generar-claves --publica pub.pem --privada priv.pem

# 2. Cifrar archivo
python cifrado_hibrido.py cifrar documento.pdf --clave-publica pub.pem

# 3. Descifrar archivo
python cifrado_hibrido.py descifrar documento.pdf.cifrado --clave-privada priv.pem
```

### Escenario 2: Cifrado para envío seguro

```bash
# El remitente genera claves y comparte la pública
python cifrado_hibrido.py generar-claves --publica remitente_publica.pem --privada remitente_privada.pem

# El destinatario genera sus claves
python cifrado_hibrido.py generar-claves --publica destinatario_publica.pem --privada destinatario_privada.pem

# El remitente cifra usando la clave pública del destinatario
python cifrado_hibrido.py cifrar archivo_secreto.txt --clave-publica destinatario_publica.pem

# El destinatario descifra usando su clave privada
python cifrado_hibrido.py descifrar archivo_secreto.txt.cifrado --clave-privada destinatario_privada.pem
```

## Características de seguridad

- **Curva elíptica SECP256R1 (P-256)**: Estándar NIST recomendado
- **AES-256-CBC**: Cifrado simétrico robusto
- **ECDH + HKDF**: Intercambio seguro de claves
- **Claves efímeras**: Se genera un par de claves nuevo para cada operación de cifrado
- **IV aleatorio**: Se usa un vector de inicialización único para cada archivo

## Formato del archivo cifrado

El archivo cifrado se guarda en formato JSON con la siguiente estructura:

```json
{
  "metadatos": {
    "clave_aes_cifrada": "...",
    "iv_aes": "...",
    "info_ecc": {
      "clave_publica_efimera": "...",
      "iv": "..."
    },
    "nombre_archivo_original": "archivo.txt",
    "tamaño_original": 1234
  },
  "datos_cifrados": "..."
}
```

## Notas importantes

⚠️ **Seguridad de las claves privadas**: Nunca compartas tu clave privada. Manténla segura y nunca la subas a repositorios públicos.

⚠️ **Backup**: Asegúrate de hacer copias de seguridad de tus claves privadas. Si las pierdes, no podrás descifrar los archivos.

## Licencia

Este proyecto es de código abierto y está disponible para uso educativo y personal.

