import hashlib
import secrets
import time
from typing import Optional
import ecdsa
from ecdsa import SigningKey, SECP256k1
import binascii

# Целевой биткоин адрес
TARGET_ADDRESS = "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU"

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

def generate_private_key_in_range(start: int, end: int) -> int:
    """Генерирует случайный приватный ключ в заданном диапазоне"""
    return secrets.randbelow(end - start) + start

def custom_search_logic():
    """Кастомная логика перебора приватных ключей"""
    # Диапазон для перебора (secp256k1)
    n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    
    print(f"Начинаем поиск приватного ключа для адреса: {TARGET_ADDRESS}")
    attempts = 0
    start_time = time.time()
    
    # Стратегия 1: Вероятностный перебор в приоритетных зонах
    # Сосредоточимся на центральной части диапазона, где больше вероятность нахождения
    center = n // 2
    # Рассмотрим 10% от центральной части
    range_size = n // 10
    start_range = center - range_size // 2
    end_range = center + range_size // 2
    
    print(f"Перебираем в центральной части диапазона: {start_range} - {end_range}")
    
    while True:
        # Генерируем случайный приватный ключ в центральной части
        private_key = generate_private_key_in_range(start_range, end_range)
        
        # Преобразуем в биткоин адрес
        address = private_key_to_bitcoin_address(private_key)
        
        attempts += 1
        
        # Проверяем совпадение с целевым адресом
        if address == TARGET_ADDRESS:
            print(f"Найден совпадающий приватный ключ: {hex(private_key)}")
            print(f"Адрес: {address}")
            print(f"Количество попыток: {attempts}")
            print(f"Время поиска: {time.time() - start_time} секунд")
            return private_key
        
        # Также пробуем в других стратегических зонах
        # Стратегия 2: Проверка степеней простых чисел
        if attempts % 1000 == 0:
            # Проверяем степени простых чисел
            for prime in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]:
                for power in range(1, 100):
                    candidate = pow(prime, power)
                    if candidate < n:
                        address = private_key_to_bitcoin_address(candidate)
                        if address == TARGET_ADDRESS:
                            print(f"Найден совпадающий приватный ключ (степень простого): {hex(candidate)}")
                            print(f"Адрес: {address}")
                            print(f"Количество попыток: {attempts}")
                            print(f"Время поиска: {time.time() - start_time} секунд")
                            return candidate
                    else:
                        break
        
        # Стратегия 3: Проверка сжатых паттернов в битовом представлении
        if attempts % 5000 == 0:
            # Создаем ключи с определенными битовыми паттернами
            for i in range(10):
                pattern_key = secrets.randbelow(n)
                # Устанавливаем определенные биты для создания паттернов
                pattern_key |= (1 << 255)  # Устанавливаем старший бит
                pattern_key &= ~(1 << 0)   # Сбрасываем младший бит
                
                address = private_key_to_bitcoin_address(pattern_key)
                if address == TARGET_ADDRESS:
                    print(f"Найден совпадающий приватный ключ (паттерн): {hex(pattern_key)}")
                    print(f"Адрес: {address}")
                    print(f"Количество попыток: {attempts}")
                    print(f"Время поиска: {time.time() - start_time} секунд")
                    return pattern_key
        
        # Периодический вывод прогресса
        if attempts % 10000 == 0:
            print(f"Попыток: {attempts}, последний проверенный ключ: {hex(private_key)[-8:]}...")
        
        # Стратегия 4: Случайный перебор по всему диапазону (резерв)
        if attempts % 100000 == 0:
            # Проверяем случайный ключ из всего диапазона
            random_key = secrets.randbelow(n - 1) + 1
            address = private_key_to_bitcoin_address(random_key)
            if address == TARGET_ADDRESS:
                print(f"Найден совпадающий приватный ключ (случайный): {hex(random_key)}")
                print(f"Адрес: {address}")
                print(f"Количество попыток: {attempts}")
                print(f"Время поиска: {time.time() - start_time} секунд")
                return random_key

if __name__ == "__main__":
    found_key = custom_search_logic()
    if found_key:
        print(f"Поиск завершен успешно! Найден приватный ключ: {hex(found_key)}")
    else:
        print("Ключ не найден в текущем диапазоне поиска")