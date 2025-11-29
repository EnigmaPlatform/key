#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bitcoin Puzzle Solver - Main Entry Point

Этот файл предоставляет унифицированный интерфейс для запуска различных версий
инструментов поиска приватных ключей для Bitcoin Puzzle.
"""

import sys
import platform
import argparse
import os

def show_welcome():
    """Показать приветственное сообщение и информацию о проекте"""
    print("=" * 70)
    print("₿ Bitcoin Puzzle Solver - Улучшенные инструменты поиска ключей ₿")
    print("=" * 70)
    print()
    print("Данный проект реализует улучшенные инструменты для поиска приватных")
    print("ключей, соответствующих определенным RIPEMD-160 хешам, как в знаменитых")
    print("Bitcoin Puzzle - серия задач с вознаграждением за нахождение приватных")
    print("ключей, соответствующих определенным публичным адресам.")
    print()
    print("Поддерживаемые версии:")
    print("  • Linux: Использует библиотеку secp256k1")
    print("  • Windows: Использует библиотеку coincurve")
    print("  • Универсальные: С графическим интерфейсом и улучшенной логикой")
    print()

def show_bitcoin_puzzle_info():
    """Показать информацию о Bitcoin Puzzle"""
    print("ℹ️  Информация о Bitcoin Puzzle:")
    print("   • Целевой хеш: f6f5431d25bbf7b12e8add9af5e3475c44a0a5b8")
    print("   • Адрес: 1CciesT234bFY7uS3RLZVcLBMKnaExyrwq")
    print("   • Диапазон поиска: 0x400000000000000000 - 0x7fffffffffffffffff")
    print("   • Длина ключа: 64 символа (256 бит)")
    print("   • Используется сжатый формат публичного ключа")
    print()

def main():
    parser = argparse.ArgumentParser(
        description="Bitcoin Puzzle Solver - инструмент для поиска приватных ключей",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  python main.py                      # Интерактивный выбор версии
  python main.py --version linux    # Запуск Linux-версии
  python main.py --gui               # Запуск с графическим интерфейсом
  python main.py --puzzle 64        # Запуск для конкретного номера пазла
  python main.py --address-search   # Запуск поиска по конкретному адресу
        """
    )
    
    parser.add_argument(
        '--version', 
        choices=['linux', 'windows', 'enhanced-linux', 'enhanced-windows', 'auto'],
        default='auto',
        help='Выбор конкретной версии инструмента (по умолчанию: автоопределение)'
    )
    
    parser.add_argument(
        '--gui',
        action='store_true',
        help='Запуск с графическим интерфейсом (если доступно)'
    )
    
    parser.add_argument(
        '--puzzle',
        type=int,
        choices=range(64, 114),
        metavar='[64-113]',
        help='Номер Bitcoin Puzzle (64-113), для которого искать ключ'
    )
    
    parser.add_argument(
        '--address-search',
        action='store_true',
        help='Запуск поиска приватного ключа для конкретного Bitcoin адреса'
    )
    
    parser.add_argument(
        '--target-address',
        type=str,
        default='1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU',
        help='Целевой Bitcoin адрес для поиска (по умолчанию: 1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU)'
    )
    
    parser.add_argument(
        '--info',
        action='store_true',
        help='Показать информацию о Bitcoin Puzzle и выйти'
    )
    
    args = parser.parse_args()
    
    if args.info:
        show_welcome()
        show_bitcoin_puzzle_info()
        return
    
    show_welcome()
    
    system = platform.system().lower()
    
    # Handle address search specifically
    if args.address_search:
        print(f"🔍 Запуск поиска приватного ключа для адреса: {args.target_address}")
        try:
            import enhanced_bitcoin_search
            # Override the target address
            enhanced_bitcoin_search.TARGET_ADDRESS = args.target_address
            
            # Run the search with default parameters (can be customized further)
            found, key = enhanced_bitcoin_search.search_for_address(
                target_address=args.target_address,
                start_range=0x1,
                end_range=0x10000,  # Small test range by default
                num_threads=2,
                batch_size=10000,
                test_mode=True  # Use test mode by default for safety
            )
        except ImportError:
            print("❌ Модуль поиска по адресу не найден")
            sys.exit(1)
        return
    
    # Определить, какую версию запускать
    target_version = args.version
    
    if target_version == 'auto':
        if system == 'linux':
            target_version = 'enhanced-linux' if args.gui else 'linux'
        elif system == 'windows':
            target_version = 'enhanced-windows' if args.gui else 'windows'
        else:
            print(f"⚠️  Неподдерживаемая операционная система: {system}")
            print("Доступные опции: linux, windows")
            sys.exit(1)
    
    # Показать информацию о Puzzle если не указана конкретная версия
    if not args.puzzle:
        show_bitcoin_puzzle_info()
    
    # Запуск выбранной версии
    print(f"🚀 Запуск {target_version.upper()} версии на {system.upper()}...")
    print()
    
    try:
        if target_version == 'linux':
            if system != 'linux':
                print(f"⚠️  Linux-версия оптимизирована для Linux и может не работать на {system}")
            import Numba_Linux
            Numba_Linux.main()
            
        elif target_version == 'windows':
            if system != 'windows':
                print(f"⚠️  Windows-версия оптимизирована для Windows и может не работать на {system}")
            import Numba_windows
            Numba_windows.main()
            
        elif target_version == 'enhanced-linux':
            import enhanced_search_linux
            enhanced_search_linux.main()
            
        elif target_version == 'enhanced-windows':
            import enhanced_search_windows
            enhanced_search_windows.main()
            
        else:
            print(f"❌ Неизвестная версия: {target_version}")
            sys.exit(1)
            
    except ImportError as e:
        print(f"❌ Ошибка импорта: {e}")
        print("Убедитесь, что все зависимости установлены:")
        print("  pip install -r requirements.txt")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\n⚠️  Поиск прерван пользователем")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Непредвиденная ошибка: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()