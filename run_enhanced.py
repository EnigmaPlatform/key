#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Скрипт для запуска улучшенных версий инструментов поиска криптографических ключей
"""

import platform
import subprocess
import sys

def main():
    system = platform.system().lower()
    
    print(f"Определена операционная система: {system}")
    print("Запуск улучшенной версии инструмента...")
    
    if system == "linux":
        print("Запуск Linux-версии с графическим интерфейсом...")
        import enhanced_search_linux
        enhanced_search_linux.main()
    elif system == "windows":
        print("Запуск Windows-версии с графическим интерфейсом...")
        import enhanced_search_windows
        enhanced_search_windows.main()
    else:
        print(f"Неподдерживаемая операционная система: {system}")
        print("Доступные опции:")
        print("  Linux: python enhanced_search_linux.py")
        print("  Windows: python enhanced_search_windows.py")
        sys.exit(1)

if __name__ == "__main__":
    main()