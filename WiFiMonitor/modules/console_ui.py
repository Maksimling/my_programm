"""Модуль консольного интерфейса"""

import os
import sys
import time
from datetime import datetime

class ConsoleUI:
    """Класс для управления консольным интерфейсом"""
    
    # Коды цветов ANSI
    COLORS = {
        'RESET': '\033[0m',
        'BLACK': '\033[30m',
        'RED': '\033[31m',
        'GREEN': '\033[32m',
        'YELLOW': '\033[33m',
        'BLUE': '\033[34m',
        'MAGENTA': '\033[35m',
        'CYAN': '\033[36m',
        'WHITE': '\033[37m',
        'BOLD': '\033[1m',
        'UNDERLINE': '\033[4m'
    }
    
    def __init__(self, clear_screen=True):
        self.clear_screen = clear_screen
        self.last_display_time = 0
        self.display_interval = 0.1  # Минимальный интервал между обновлениями
    
    def clear(self):
        """Очистка экрана с учетом настроек"""
        if self.clear_screen:
            os.system('cls' if os.name == 'nt' else 'clear')
        else:
            # Просто переводим строки
            print("\n" * 3)
    
    def print_header(self, title):
        """Печать заголовка"""
        print("=" * 80)
        print(f"{self.COLORS['BOLD']}{self.COLORS['CYAN']}{title}{self.COLORS['RESET']}")
        print("=" * 80)
    
    def print_section(self, title):
        """Печать раздела"""
        print(f"\n{self.COLORS['BOLD']}{self.COLORS['YELLOW']}=== {title} ==={self.COLORS['RESET']}")
    
    def print_info(self, message):
        """Печать информационного сообщения"""
        print(f"{self.COLORS['BLUE']}[INFO] {message}{self.COLORS['RESET']}")
    
    def print_success(self, message):
        """Печать успешного сообщения"""
        print(f"{self.COLORS['GREEN']}[SUCCESS] {message}{self.COLORS['RESET']}")
    
    def print_warning(self, message):
        """Печать предупреждения"""
        print(f"{self.COLORS['YELLOW']}[WARNING] {message}{self.COLORS['RESET']}")
    
    def print_error(self, message):
        """Печать ошибки"""
        print(f"{self.COLORS['RED']}[ERROR] {message}{self.COLORS['RESET']}")
    
    def print_table(self, headers, rows, max_width=80):
        """Печать таблицы"""
        # Вычисляем ширину колонок
        col_widths = [len(str(h)) for h in headers]
        
        for row in rows:
            for i, cell in enumerate(row):
                col_widths[i] = max(col_widths[i], len(str(cell)))
        
        # Ограничиваем общую ширину
        total_width = sum(col_widths) + (len(headers) - 1) * 3
        if total_width > max_width:
            scale = max_width / total_width
            col_widths = [int(w * scale) for w in col_widths]
        
        # Печатаем заголовок
        header_line = " | ".join(str(h).ljust(w) for h, w in zip(headers, col_widths))
        print(f"{self.COLORS['BOLD']}{header_line}{self.COLORS['RESET']}")
        print("-" * len(header_line))
        
        # Печатаем строки
        for row in rows:
            row_line = " | ".join(str(cell)[:w].ljust(w) for cell, w in zip(row, col_widths))
            print(row_line)
    
    def print_progress_bar(self, current, total, length=50):
        """Печать прогресс-бара"""
        percent = current / total
        filled = int(length * percent)
        bar = '█' * filled + '░' * (length - filled)
        
        print(f"\r[{bar}] {percent:.1%}", end='', flush=True)
        
        if current >= total:
            print()
    
    def print_network_list(self, networks, show_details=False):
        """Печать списка сетей"""
        if not networks:
            self.print_warning("Сети не обнаружены")
            return
        
        headers = ["№", "SSID", "MAC", "Сигнал", "Канал", "Безопасность"]
        rows = []
        
        for i, network in enumerate(networks, 1):
            ssid = network.get('ssid', '[СКРЫТАЯ]')
            if len(ssid) > 20:
                ssid = ssid[:17] + '...'
            
            # Получаем первый BSSID
            bssid = network.get('bssid_list', [{}])[0] if network.get('bssid_list') else {}
            
            mac = bssid.get('mac', 'Н/Д')[:17]
            signal = bssid.get('signal', '0')
            channel = bssid.get('channel', '0')
            
            # Определяем цвет безопасности
            auth = network.get('authentication', '').upper()
            if 'WPA3' in auth:
                security = f"{self.COLORS['GREEN']}WPA3{self.COLORS['RESET']}"
            elif 'WPA2' in auth:
                security = f"{self.COLORS['GREEN']}WPA2{self.COLORS['RESET']}"
            elif 'WPA' in auth:
                security = f"{self.COLORS['YELLOW']}WPA{self.COLORS['RESET']}"
            elif 'WEP' in auth or 'OPEN' in auth:
                security = f"{self.COLORS['RED']}{auth}{self.COLORS['RESET']}"
            else:
                security = f"{self.COLORS['WHITE']}{auth}{self.COLORS['RESET']}"
            
            rows.append([i, ssid, mac, f"{signal}%", channel, security])
        
        self.print_table(headers, rows)
    
    def print_security_report(self, security_data):
        """Печать отчета по безопасности"""
        if not security_data:
            return
        
        stats = security_data.get('statistics', {})
        
        self.print_section("АНАЛИЗ БЕЗОПАСНОСТИ")
        
        print(f"Всего сетей: {len(security_data.get('networks', []))}")
        print(f"Уязвимых сетей: {security_data.get('vulnerable_count', 0)}")
        print(f"Средний риск: {security_data.get('avg_risk_score', 0):.1f}/100")
        print()
        
        # Статистика по типам безопасности
        if stats:
            print("Распределение по типам безопасности:")
            for sec_type, count in stats.items():
                if count > 0:
                    print(f"  {sec_type}: {count}")
        
        # Сети с уязвимостями
        vulnerable = [n for n in security_data.get('networks', []) 
                     if n.get('vulnerabilities')]
        
        if vulnerable:
            print("\nСети с уязвимостями:")
            for i, network in enumerate(vulnerable[:5], 1):
                ssid = network.get('ssid', '')
                if len(ssid) > 30:
                    ssid = ssid[:27] + '...'
                
                print(f"  {i}. {ssid}")
                print(f"     Уязвимости: {', '.join(network.get('vulnerabilities', []))}")
                print(f"     Рекомендации: {', '.join(network.get('recommendations', []))}")
    
    def get_input(self, prompt, default="", validation=None):
        """Получение ввода от пользователя с валидацией"""
        while True:
            try:
                if default:
                    user_input = input(f"{prompt} [{default}]: ").strip()
                    if not user_input:
                        return default
                else:
                    user_input = input(f"{prompt}: ").strip()
                
                if validation:
                    if validation(user_input):
                        return user_input
                    else:
                        self.print_error("Некорректный ввод")
                else:
                    return user_input
                    
            except KeyboardInterrupt:
                raise
            except Exception as e:
                self.print_error(f"Ошибка ввода: {e}")
    
    def get_menu_choice(self, options, title="МЕНЮ"):
        """Получение выбора из меню"""
        self.clear()
        self.print_header(title)
        
        for i, option in enumerate(options, 1):
            print(f"  {i}. {option}")
        
        print(f"  0. Назад/Выход")
        print("=" * 80)
        
        while True:
            try:
                choice = input("\nВыберите действие: ").strip()
                
                if choice == '0':
                    return -1
                
                choice_num = int(choice)
                if 1 <= choice_num <= len(options):
                    return choice_num
                else:
                    self.print_error("Некорректный выбор")
                    
            except ValueError:
                self.print_error("Введите число")
            except KeyboardInterrupt:
                return -1
    
    def show_waiting_message(self, message, duration=2):
        """Показать сообщение ожидания"""
        print(f"\n{message}", end='', flush=True)
        
        for _ in range(3):
            time.sleep(duration / 3)
            print(".", end='', flush=True)
        
        print()
    
    def display_status(self, scan_data, networks, targets, scan_interval):
        """Отображение статуса мониторинга"""
        current_time = time.time()
        if current_time - self.last_display_time < self.display_interval:
            return
        
        self.last_display_time = current_time
        
        self.clear()
        
        # Заголовок
        timestamp = scan_data.get('timestamp', datetime.now().strftime("%H:%M:%S"))
        scan_id = scan_data.get('scan_id', 0)
        total_networks = len(networks)
        
        print(f"{self.COLORS['BOLD']}{self.COLORS['CYAN']}WI-FI МОНИТОР{self.COLORS['RESET']}")
        print(f"Время: {timestamp} | Сканирование: #{scan_id} | Сетей: {total_networks}")
        print("=" * 80)
        
        # Целевые сети
        if targets:
            print(f"\n{self.COLORS['BOLD']}ЦЕЛЕВЫЕ СЕТИ:{self.COLORS['RESET']}")
            
            for i, target in enumerate(targets, 1):
                # Ищем сеть по MAC
                found = False
                for network in networks:
                    for bssid in network.get('bssid_list', []):
                        if bssid.get('mac') == target:
                            signal = bssid.get('signal', '0')
                            ssid = network.get('ssid', '')
                            print(f"  {i}. {target} - {ssid} ({signal}%)")
                            found = True
                            break
                    if found:
                        break
                
                if not found:
                    print(f"  {i}. {target} - НЕ АКТИВЕН")
        
        # Быстрый обзор сетей
        print(f"\n{self.COLORS['BOLD']}ОБНАРУЖЕННЫЕ СЕТИ (первые 5):{self.COLORS['RESET']}")
        
        for i, network in enumerate(networks[:5], 1):
            ssid = network.get('ssid', '[СКРЫТАЯ]')
            if len(ssid) > 25:
                ssid = ssid[:22] + '...'
            
            bssid = network.get('bssid_list', [{}])[0] if network.get('bssid_list') else {}
            
            mac = bssid.get('mac', 'Н/Д')[:17]
            signal = bssid.get('signal', '0')
            channel = bssid.get('channel', '0')
            auth = network.get('authentication', 'Неизвестно')
            
            print(f"  {i}. {ssid}")
            print(f"     MAC: {mac} | Сигнал: {signal}% | Канал: {channel}")
            print(f"     Тип: {auth}")
        
        if len(networks) > 5:
            print(f"     ... и ещё {len(networks) - 5} сетей")
        
        # Статус
        print(f"\n{self.COLORS['BOLD']}СТАТУС:{self.COLORS['RESET']}")
        print(f"  Следующее сканирование через: {scan_interval} сек")
        print(f"  Управление: {self.COLORS['YELLOW']}M{self.COLORS['RESET']} - Меню | {self.COLORS['YELLOW']}P{self.COLORS['RESET']} - Пауза | {self.COLORS['YELLOW']}S{self.COLORS['RESET']} - Сканировать")
        print(f"  Выход: {self.COLORS['YELLOW']}Ctrl+C{self.COLORS['RESET']}")
        print("=" * 80)