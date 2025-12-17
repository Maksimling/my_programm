#!/usr/bin/env python
# -*- coding: utf-8 -*-

import os
import sys
import time
from datetime import datetime

# Добавляем путь к модулям
sys.path.append(os.path.join(os.path.dirname(__file__), 'modules'))

from modules.wifi_monitor import WiFiMonitor

def main():
    """Основная точка входа в программу"""
    try:
        print("=" * 80)
        print("WI-FI МОНИТОР С АНАЛИЗОМ БЕЗОПАСНОСТИ И ВИЗУАЛИЗАЦИЕЙ")
        print("=" * 80)
        print("Версия: 2.0")
        print("Дата сборки: 2024")
        print("=" * 80)
        
        monitor = WiFiMonitor()
        
        # Проверяем права администратора
        if not monitor.check_admin():
            print("[ВНИМАНИЕ] Для полного доступа к Wi-Fi сканированию")
            print("          рекомендуется запустить программу от имени администратора")
            input("\nНажмите Enter для продолжения или Ctrl+C для выхода...")
        
        monitor.run()
        
    except KeyboardInterrupt:
        print("\n\n[ЗАВЕРШЕНИЕ] Программа завершена пользователем")
    except Exception as e:
        print(f"\n[ОШИБКА] Критическая ошибка: {e}")
        input("Нажмите Enter для выхода...")
    finally:
        print("\n[ИНФО] Программа завершена")

if __name__ == "__main__":
    main()