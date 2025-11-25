"""
Programa de cifrado híbrido usando ECC (curvas elípticas) y AES.
Cifra archivos utilizando cifrado híbrido donde:
- Se genera una clave AES aleatoria para cifrar el archivo
- Se usa ECC para cifrar la clave AES
- El resultado incluye: clave AES cifrada + archivo cifrado
"""

import argparse
import os
import sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import secrets
import json
import base64


class CifradorHibrido:
    """Clase para manejar el cifrado híbrido ECC + AES."""
    
    # Curva elíptica recomendada (secp256r1, también conocida como P-256)
    CURVA_ELIPTICA = ec.SECP256R1()
    
    def __init__(self, ruta_clave_privada=None, ruta_clave_publica=None):
        """
        Inicializa el cifrador híbrido.
        
        Args:
            ruta_clave_privada: Ruta al archivo de clave privada (opcional)
            ruta_clave_publica: Ruta al archivo de clave pública (opcional)
        """
        self.clave_privada = None
        self.clave_publica = None
        
        if ruta_clave_privada and os.path.exists(ruta_clave_privada):
            self.cargar_clave_privada(ruta_clave_privada)
        else:
            self.generar_par_claves()
            
        if ruta_clave_publica and os.path.exists(ruta_clave_publica):
            self.cargar_clave_publica(ruta_clave_publica)
    
    def generar_par_claves(self):
        """Genera un nuevo par de claves ECC."""
        self.clave_privada = ec.generate_private_key(
            self.CURVA_ELIPTICA,
            default_backend()
        )
        self.clave_publica = self.clave_privada.public_key()
        print("[OK] Par de claves ECC generado correctamente")
    
    def guardar_clave_privada(self, ruta):
        """Guarda la clave privada en un archivo."""
        pem = self.clave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(ruta, 'wb') as f:
            f.write(pem)
        print(f"[OK] Clave privada guardada en: {ruta}")
    
    def guardar_clave_publica(self, ruta):
        """Guarda la clave pública en un archivo."""
        pem = self.clave_publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(ruta, 'wb') as f:
            f.write(pem)
        print(f"[OK] Clave publica guardada en: {ruta}")
    
    def cargar_clave_privada(self, ruta):
        """Carga la clave privada desde un archivo."""
        with open(ruta, 'rb') as f:
            self.clave_privada = serialization.load_pem_private_key(
                f.read(),
                password=None,
                backend=default_backend()
            )
            self.clave_publica = self.clave_privada.public_key()
        print(f"[OK] Clave privada cargada desde: {ruta}")
    
    def cargar_clave_publica(self, ruta):
        """Carga la clave pública desde un archivo."""
        with open(ruta, 'rb') as f:
            self.clave_publica = serialization.load_pem_public_key(
                f.read(),
                backend=default_backend()
            )
        print(f"[OK] Clave publica cargada desde: {ruta}")
    
    def cifrar_clave_aes(self, clave_aes, clave_publica_destino=None):
        """
        Cifra la clave AES usando ECC (ECDH + HKDF).
        
        Args:
            clave_aes: Clave AES a cifrar (bytes)
            clave_publica_destino: Clave pública del destinatario (opcional)
        
        Returns:
            Tupla con (clave_cifrada, información adicional)
        """
        # Usar la clave pública del destinatario o la propia
        if clave_publica_destino:
            pub_key = clave_publica_destino
        else:
            pub_key = self.clave_publica
        
        # Generar un par de claves efímero para ECDH
        clave_privada_efimera = ec.generate_private_key(
            self.CURVA_ELIPTICA,
            default_backend()
        )
        clave_publica_efimera = clave_privada_efimera.public_key()
        
        # Realizar ECDH para obtener secreto compartido
        secreto_compartido = clave_privada_efimera.exchange(
            ec.ECDH(),
            pub_key
        )
        
        # Derivar clave usando HKDF
        kdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'cifrado_hibrido',
            backend=default_backend()
        )
        clave_derivada = kdf.derive(secreto_compartido)
        
        # Cifrar la clave AES usando XOR (simplificado, en producción usar AES-GCM)
        iv = secrets.token_bytes(16)
        clave_cifrada = bytes(a ^ b for a, b in zip(clave_aes, clave_derivada[:len(clave_aes)]))
        
        # Serializar la clave pública efímera
        pub_key_serializada = clave_publica_efimera.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return clave_cifrada, {
            'clave_publica_efimera': base64.b64encode(pub_key_serializada).decode(),
            'iv': base64.b64encode(iv).decode()
        }
    
    def descifrar_clave_aes(self, clave_cifrada, info_adicional):
        """
        Descifra la clave AES usando ECC.
        
        Args:
            clave_cifrada: Clave AES cifrada (bytes)
            info_adicional: Diccionario con información adicional
        
        Returns:
            Clave AES descifrada (bytes)
        """
        # Deserializar la clave pública efímera
        pub_key_efimera_bytes = base64.b64decode(info_adicional['clave_publica_efimera'])
        pub_key_efimera = serialization.load_pem_public_key(
            pub_key_efimera_bytes,
            backend=default_backend()
        )
        
        # Realizar ECDH
        secreto_compartido = self.clave_privada.exchange(
            ec.ECDH(),
            pub_key_efimera
        )
        
        # Derivar la misma clave
        kdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'cifrado_hibrido',
            backend=default_backend()
        )
        clave_derivada = kdf.derive(secreto_compartido)
        
        # Descifrar usando XOR
        clave_aes = bytes(a ^ b for a, b in zip(clave_cifrada, clave_derivada[:len(clave_cifrada)]))
        
        return clave_aes
    
    def cifrar_archivo(self, ruta_archivo, ruta_salida=None, clave_publica_destino=None):
        """
        Cifra un archivo usando cifrado híbrido ECC + AES.
        
        Args:
            ruta_archivo: Ruta al archivo a cifrar
            ruta_salida: Ruta donde guardar el archivo cifrado (opcional)
            clave_publica_destino: Clave pública del destinatario (opcional)
        
        Returns:
            Ruta del archivo cifrado
        """
        if not os.path.exists(ruta_archivo):
            raise FileNotFoundError(f"El archivo no existe: {ruta_archivo}")
        
        # Generar clave AES aleatoria (256 bits)
        clave_aes = secrets.token_bytes(32)
        
        # Generar IV para AES
        iv = secrets.token_bytes(16)
        
        # Cifrar el archivo con AES-256-CBC
        print(f"Leyendo archivo: {ruta_archivo}")
        with open(ruta_archivo, 'rb') as f:
            datos_originales = f.read()
        
        # Añadir padding PKCS7
        padding_length = 16 - (len(datos_originales) % 16)
        datos_con_padding = datos_originales + bytes([padding_length] * padding_length)
        
        # Cifrar con AES
        cipher = Cipher(
            algorithms.AES(clave_aes),
            modes.CBC(iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        datos_cifrados = encryptor.update(datos_con_padding) + encryptor.finalize()
        
        print("[OK] Archivo cifrado con AES-256-CBC")
        
        # Cifrar la clave AES con ECC
        clave_aes_cifrada, info_ecc = self.cifrar_clave_aes(clave_aes, clave_publica_destino)
        print("[OK] Clave AES cifrada con ECC")
        
        # Preparar metadatos
        metadatos = {
            'clave_aes_cifrada': base64.b64encode(clave_aes_cifrada).decode(),
            'iv_aes': base64.b64encode(iv).decode(),
            'info_ecc': info_ecc,
            'nombre_archivo_original': os.path.basename(ruta_archivo),
            'tamaño_original': len(datos_originales)
        }
        
        # Determinar ruta de salida
        if ruta_salida is None:
            ruta_salida = ruta_archivo + '.cifrado'
        
        # Guardar archivo cifrado con formato JSON
        resultado = {
            'metadatos': metadatos,
            'datos_cifrados': base64.b64encode(datos_cifrados).decode()
        }
        
        with open(ruta_salida, 'w', encoding='utf-8') as f:
            json.dump(resultado, f, indent=2)
        
        print(f"[OK] Archivo cifrado guardado en: {ruta_salida}")
        return ruta_salida
    
    def descifrar_archivo(self, ruta_archivo_cifrado, ruta_salida=None):
        """
        Descifra un archivo cifrado con el método híbrido.
        
        Args:
            ruta_archivo_cifrado: Ruta al archivo cifrado
            ruta_salida: Ruta donde guardar el archivo descifrado (opcional)
        
        Returns:
            Ruta del archivo descifrado
        """
        if not os.path.exists(ruta_archivo_cifrado):
            raise FileNotFoundError(f"El archivo no existe: {ruta_archivo_cifrado}")
        
        if self.clave_privada is None:
            raise ValueError("Se requiere una clave privada para descifrar")
        
        # Cargar archivo cifrado
        with open(ruta_archivo_cifrado, 'r', encoding='utf-8') as f:
            datos = json.load(f)
        
        metadatos = datos['metadatos']
        datos_cifrados = base64.b64decode(datos['datos_cifrados'])
        
        # Descifrar la clave AES
        clave_aes_cifrada = base64.b64decode(metadatos['clave_aes_cifrada'])
        clave_aes = self.descifrar_clave_aes(clave_aes_cifrada, metadatos['info_ecc'])
        print("[OK] Clave AES descifrada con ECC")
        
        # Descifrar el archivo con AES
        iv = base64.b64decode(metadatos['iv_aes'])
        cipher = Cipher(
            algorithms.AES(clave_aes),
            modes.CBC(iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        datos_con_padding = decryptor.update(datos_cifrados) + decryptor.finalize()
        
        # Remover padding
        padding_length = datos_con_padding[-1]
        datos_originales = datos_con_padding[:-padding_length]
        
        print("[OK] Archivo descifrado con AES-256-CBC")
        
        # Determinar ruta de salida
        if ruta_salida is None:
            nombre_original = metadatos.get('nombre_archivo_original', 'descifrado')
            ruta_salida = nombre_original
        
        # Guardar archivo descifrado
        with open(ruta_salida, 'wb') as f:
            f.write(datos_originales)
        
        print(f"[OK] Archivo descifrado guardado en: {ruta_salida}")
        return ruta_salida


def main():
    """Función principal del programa."""
    parser = argparse.ArgumentParser(
        description='Cifrado híbrido de archivos usando ECC y AES',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  # Cifrar un archivo (genera claves automáticamente)
  python cifrado_hibrido.py cifrar archivo.txt
  
  # Cifrar especificando clave pública del destinatario
  python cifrado_hibrido.py cifrar archivo.txt --clave-publica publica.pem
  
  # Descifrar un archivo
  python cifrado_hibrido.py descifrar archivo.txt.cifrado --clave-privada privada.pem
  
  # Generar par de claves
  python cifrado_hibrido.py generar-claves --publica publica.pem --privada privada.pem
        """
    )
    
    subparsers = parser.add_subparsers(dest='comando', help='Comando a ejecutar')
    
    # Comando para cifrar
    parser_cifrar = subparsers.add_parser('cifrar', help='Cifrar un archivo')
    parser_cifrar.add_argument('archivo', help='Ruta del archivo a cifrar')
    parser_cifrar.add_argument('-o', '--salida', help='Ruta del archivo cifrado de salida')
    parser_cifrar.add_argument('--clave-publica', help='Ruta a la clave pública del destinatario')
    parser_cifrar.add_argument('--clave-privada', help='Ruta a la clave privada (para generar clave pública propia)')
    
    # Comando para descifrar
    parser_descifrar = subparsers.add_parser('descifrar', help='Descifrar un archivo')
    parser_descifrar.add_argument('archivo', help='Ruta del archivo cifrado')
    parser_descifrar.add_argument('-o', '--salida', help='Ruta del archivo descifrado de salida')
    parser_descifrar.add_argument('--clave-privada', required=True, help='Ruta a la clave privada para descifrar')
    
    # Comando para generar claves
    parser_claves = subparsers.add_parser('generar-claves', help='Generar par de claves ECC')
    parser_claves.add_argument('--publica', required=True, help='Ruta donde guardar la clave pública')
    parser_claves.add_argument('--privada', required=True, help='Ruta donde guardar la clave privada')
    
    args = parser.parse_args()
    
    if not args.comando:
        parser.print_help()
        sys.exit(1)
    
    try:
        if args.comando == 'generar-claves':
            cifrador = CifradorHibrido()
            cifrador.guardar_clave_publica(args.publica)
            cifrador.guardar_clave_privada(args.privada)
            print("\n[OK] Par de claves generado exitosamente")
            
        elif args.comando == 'cifrar':
            clave_publica_destino = None
            if args.clave_publica:
                cifrador_temp = CifradorHibrido()
                cifrador_temp.cargar_clave_publica(args.clave_publica)
                clave_publica_destino = cifrador_temp.clave_publica
            
            cifrador = CifradorHibrido(
                ruta_clave_privada=args.clave_privada
            )
            cifrador.cifrar_archivo(
                args.archivo,
                ruta_salida=args.salida,
                clave_publica_destino=clave_publica_destino
            )
            print("\n[OK] Cifrado completado exitosamente")
            
        elif args.comando == 'descifrar':
            cifrador = CifradorHibrido(ruta_clave_privada=args.clave_privada)
            cifrador.descifrar_archivo(args.archivo, ruta_salida=args.salida)
            print("\n[OK] Descifrado completado exitosamente")
            
    except Exception as e:
        print(f"\n[ERROR] Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()

