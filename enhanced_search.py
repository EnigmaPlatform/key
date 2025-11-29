#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import platform
import os

def main():
    system = platform.system().lower()
    
    if system == "linux":
        print("Запуск Linux-версии...")
        import enhanced_search_linux
        enhanced_search_linux.main()
    elif system == "windows":
        print("Запуск Windows-версии...")
        import enhanced_search_windows
        enhanced_search_windows.main()
    else:
        print(f"Неподдерживаемая операционная система: {system}")
        sys.exit(1)

if __name__ == "__main__":
    main()