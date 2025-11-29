import hashlib
import ecdsa
from ecdsa import SigningKey, SECP256k1

def private_key_to_public_key_compressed(private_key_int: int) -> str:
    """Преобразование приватного ключа в сжатый публичный ключ"""
    # Преобразуем приватный ключ в байты (32 байта)
    private_key_bytes = private_key_int.to_bytes(32, byteorder='big')
    
    # Создаем объект подписи с помощью ecdsa
    sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
    vk = sk.verifying_key
    
    # Получаем сжатый публичный ключ
    x = vk.pubkey.point.x()
    y = vk.pubkey.point.y()
    
    # Определяем четность Y координаты
    compressed_prefix = b'\x03' if y % 2 == 1 else b'\x02'
    
    # Формируем сжатый публичный ключ (префикс + X координата)
    compressed_public_key = compressed_prefix + x.to_bytes(32, byteorder='big')
    
    return compressed_public_key.hex()

def hash160(pubkey: bytes) -> bytes:
    """Выполняет SHA-256 и RIPEMD-160 хеширование публичного ключа"""
    sha256_hash = hashlib.sha256(pubkey).digest()
    ripemd160_hash = hashlib.new('ripemd160', sha256_hash).digest()
    return ripemd160_hash

def base58_encode(raw_bytes: bytes) -> str:
    """Кодирует байты в Base58 с контрольной суммой"""
    # Вычисляем контрольную сумму (первые 4 байта двойного SHA256)
    sha256_hash = hashlib.sha256(raw_bytes).digest()
    sha256_hash2 = hashlib.sha256(sha256_hash).digest()
    checksum = sha256_hash2[:4]
    
    # Объединяем байты и контрольную сумму
    payload = raw_bytes + checksum
    
    # Base58 алфавит
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    
    # Преобразуем в число и затем в Base58 строку
    num = int.from_bytes(payload, byteorder='big')
    encoded = ""
    while num > 0:
        num, remainder = divmod(num, 58)
        encoded = alphabet[remainder] + encoded
    
    # Добавляем ведущие нули (0x00 байты)
    for byte in payload:
        if byte == 0:
            encoded = alphabet[0] + encoded
        else:
            break
    
    return encoded

def private_key_to_bitcoin_address(private_key_int: int) -> str:
    """Преобразование приватного ключа в биткоин адрес"""
    # Получаем сжатый публичный ключ
    compressed_public_key_hex = private_key_to_public_key_compressed(private_key_int)
    compressed_public_key_bytes = bytes.fromhex(compressed_public_key_hex)
    
    # Хешируем публичный ключ
    h160 = hash160(compressed_public_key_bytes)
    
    # Добавляем префикс сети (0x00 для основной сети)
    version_payload = b'\x00' + h160
    
    # Кодируем в Base58
    address = base58_encode(version_payload)
    
    return address

# Тестируем преобразование на известном приватном ключе для проверки корректности
# Используем тестовый приватный ключ, для которого мы можем знать адрес
test_private_key = 0x18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725
test_address = private_key_to_bitcoin_address(test_private_key)
print(f"Тестовый приватный ключ: {hex(test_private_key)}")
print(f"Соответствующий сжатый адрес: {test_address}")

# Проверим, что наша функция работает корректно, сравнив с известными значениями
# Приватный ключ: 5KJvsngHeMpm884wtkJNzQGaCErckhHJBGFsvd3VyK5qMZXj3hS
# который соответствует адресу 19SgGJKqzU5V9P2VrTzrrH5fhSK53cY7g6 (это для несжатого)
# А для сжатого публичного ключа будет другой адрес

# Проверим с другим известным значением
# Пример: приватный ключ 0x1
private_key_1 = 1
address_1 = private_key_to_bitcoin_address(private_key_1)
print(f"Приватный ключ 1: {hex(private_key_1)}")
print(f"Соответствующий адрес: {address_1}")

# Целевой адрес
TARGET_ADDRESS = "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU"
print(f"Целевой адрес: {TARGET_ADDRESS}")

# Проверим, что целевой адрес действительно является сжатым
# Для этого можно проверить его длину и структуру
print(f"Длина целевого адреса: {len(TARGET_ADDRESS)}")

# Также протестируем несколько случайных ключей
import secrets
n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

for i in range(3):
    random_key = secrets.randbelow(n - 1) + 1
    random_address = private_key_to_bitcoin_address(random_key)
    print(f"Случайный ключ {i+1}: {hex(random_key)} -> адрес: {random_address}")