#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Скрипт для установки зависимостей для улучшенных версий инструментов поиска криптографических ключей
"""

import subprocess
import sys
import platform

def install_package(package):
    """Установка пакета с помощью pip"""
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package])
        print(f"✅ Установлен пакет: {package}")
        return True
    except subprocess.CalledProcessError:
        print(f"❌ Ошибка при установке пакета: {package}")
        return False

def main():
    print("Установка зависимостей для улучшенных версий инструментов поиска криптографических ключей")
    print("=" * 80)
    
    system = platform.system().lower()
    
    # Зависимости для улучшенных версий
    common_packages = [
        "numba",
        "numpy",
        "colorama"
    ]
    
    linux_packages = [
        "secp256k1"
    ]
    
    windows_packages = [
        "coincurve",
        "pywin32"
    ]
    
    # Установка общих пакетов
    print("\nУстановка общих пакетов...")
    for package in common_packages:
        install_package(package)
    
    # Установка специфичных пакетов в зависимости от ОС
    if system == "linux":
        print(f"\nУстановка пакетов для Linux...")
        for package in linux_packages:
            install_package(package)
    elif system == "windows":
        print(f"\nУстановка пакетов для Windows...")
        for package in windows_packages:
            install_package(package)
    else:
        print(f"\nНеизвестная ОС: {system}. Установка специфичных пакетов пропущена.")
    
    print("\n" + "=" * 80)
    print("Установка зависимостей завершена!")
    print("Теперь можно запускать улучшенные версии инструментов:")
    print("  python enhanced_search.py")

if __name__ == "__main__":
    main()