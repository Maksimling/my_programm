"""Основной класс Wi-Fi монитора"""

import os
import sys
import time
import signal
import platform
import subprocess
from datetime import datetime

# Импортируем модули
from .scanner import WiFiScanner
from .security import SecurityAnalyzer
from .visualizer import WiFiVisualizer
from .file_manager import FileManager
from .console_ui import ConsoleUI
from .command_handler import CommandHandler
from .network_analyzer import NetworkAnalyzer

class WiFiMonitor:
    """Основной класс Wi-Fi монитора"""
    
    def __init__(self):
        # Инициализация компонентов
        self.scanner = WiFiScanner()
        self.security = SecurityAnalyzer()
        self.visualizer = WiFiVisualizer()
        self.files = FileManager()
        self.commands = CommandHandler()
        self.network_analyzer = NetworkAnalyzer()
        
        # Загрузка конфигурации
        self.config = self.files.load_config()
        self.targets = self.files.load_targets()
        
        # Настройки
        self.scan_interval = self.config.get('scan_interval', 2)
        self.clear_screen = self.config.get('clear_screen', True)
        self.save_viz = self.config.get('save_visualizations', True)
        
        # Состояние
        self.running = True
        self.paused = False
        self.scan_count = 0
        self.current_networks = []
        self.current_security = None
        self.network_devices = []
        self.current_network_info = {}
        
        # Интерфейс
        self.ui = ConsoleUI(self.clear_screen)
        
        # Обработка сигналов
        signal.signal(signal.SIGINT, self.signal_handler)
        
        print("[SYSTEM] Wi-Fi монитор инициализирован")
        print("[SYSTEM] Версия 2.5 - Добавлен анализ сети и безопасная блокировка")
    
    def signal_handler(self, signum, frame):
        """Обработчик сигналов"""
        print("\n[SYSTEM] Получен сигнал завершения")
        self.running = False
    
    def check_admin(self):
        """Проверка прав администратора"""
        try:
            if os.name == 'nt':  # Windows
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            else:  # Linux/Mac
                return os.geteuid() == 0
        except:
            return False
    
    def scan_networks(self):
        """Выполнение сканирования сетей"""
        self.ui.print_info("Сканирование Wi-Fi сетей...")
        
        networks = self.scanner.scan_networks_detailed()
        self.current_networks = networks
        self.scan_count += 1
        
        # Анализ безопасности
        self.current_security = self.security.analyze_all_networks(networks)
        
        # Получаем информацию о текущей сети
        self.current_network_info = self.network_analyzer.get_current_network_info()
        
        # Сохранение данных
        self.save_scan_data(networks)
        
        return networks
    
    def save_scan_data(self, networks):
        """Сохранение данных сканирования"""
        try:
            # Подготовка данных
            scan_data = {
                'timestamp': datetime.now().isoformat(),
                'scan_id': self.scan_count,
                'total_networks': len(networks),
                'target_networks': sum(1 for t in self.targets 
                                      if any(t in [b.get('mac', '') for b in n.get('bssid_list', [])] 
                                             for n in networks)),
                'hidden_networks': sum(1 for n in networks 
                                       if n.get('ssid') == '[СКРЫТАЯ]'),
                'avg_signal': 0,
                'security_stats': self.current_security.get('statistics', {}) 
                                 if self.current_security else {},
                'current_network': self.current_network_info
            }
            
            # Вычисление среднего сигнала
            signals = []
            for network in networks:
                for bssid in network.get('bssid_list', []):
                    if bssid.get('signal'):
                        try:
                            signals.append(int(bssid['signal']))
                        except:
                            pass
            
            if signals:
                scan_data['avg_signal'] = sum(signals) / len(signals)
            
            # Сохранение
            self.files.save_scan(scan_data)
            
            if self.current_security:
                self.files.save_security_data(self.current_security)
            
            self.ui.print_success(f"Сохранено сканирование #{self.scan_count}")
            
        except Exception as e:
            self.ui.print_error(f"Ошибка сохранения: {e}")
    
    def show_main_menu(self):
        """Отображение главного меню"""
        while True:
            choice = self.ui.get_menu_choice([
                "Сканирование всех Wi-Fi сетей",
                "Управление целевыми сетями",
                "Анализ безопасности",
                "Визуализация данных",
                "Настройки программы",
                "Экспорт отчетов",
                "Статистика и история",
                "Анализ текущей подключенной сети",
                "Обнаружение устройств в вашей сети",
                "Диагностика проблем Wi-Fi",
                "Управление белым списком устройств"
            ], "ГЛАВНОЕ МЕНЮ - ВЕРСИЯ 2.5")
            
            if choice == -1:
                break
            elif choice == 1:
                self.scan_networks()
                self.show_scan_results()
            elif choice == 2:
                self.manage_targets()
            elif choice == 3:
                self.show_security_analysis()
            elif choice == 4:
                self.create_visualizations()
            elif choice == 5:
                self.manage_settings()
            elif choice == 6:
                self.export_reports()
            elif choice == 7:
                self.show_statistics()
            elif choice == 8:
                self.analyze_current_network()
            elif choice == 9:
                self.discover_network_devices()
            elif choice == 10:
                self.diagnose_wifi_problems()
            elif choice == 11:
                self.manage_whitelist()
            
            input("\nНажмите Enter для продолжения...")
    
    def show_scan_results(self):
        """Отображение результатов сканирования"""
        if not self.current_networks:
            self.ui.print_warning("Нет данных сканирования")
            return
        
        self.ui.clear()
        self.ui.print_header("РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ")
        
        self.ui.print_info(f"Всего сетей: {len(self.current_networks)}")
        self.ui.print_info(f"Время: {datetime.now().strftime('%H:%M:%S')}")
        print()
        
        self.ui.print_network_list(self.current_networks)
        
        if self.current_security:
            self.ui.print_security_report(self.current_security)
        
        if self.current_network_info:
            self.ui.print_section("ВАША ТЕКУЩАЯ СЕТЬ")
            ssid = self.current_network_info.get('ssid', 'Не подключен')
            signal = self.current_network_info.get('signal', 0)
            if signal:
                signal_bar = self.visualizer.create_signal_bars(signal)
                self.ui.print_info(f"SSID: {ssid}")
                self.ui.print_info(f"Сигнал: {signal_bar}")
            else:
                self.ui.print_info(f"SSID: {ssid}")
    
    def manage_targets(self):
        """Управление целевыми сетями"""
        while True:
            choice = self.ui.get_menu_choice([
                "Показать текущие цели",
                "Добавить цель по MAC",
                "Добавить цель из списка",
                "Удалить цель",
                "Очистить все цели"
            ], "УПРАВЛЕНИЕ ЦЕЛЯМИ")
            
            if choice == -1:
                break
            elif choice == 1:
                self.show_targets()
            elif choice == 2:
                self.add_target_manual()
            elif choice == 3:
                self.add_target_from_list()
            elif choice == 4:
                self.remove_target()
            elif choice == 5:
                self.clear_targets()
    
    def show_targets(self):
        """Показать целевые сети"""
        self.ui.print_section("ЦЕЛЕВЫЕ СЕТИ")
        
        if not self.targets:
            self.ui.print_info("Целевые сети не заданы")
            return
        
        for i, target in enumerate(self.targets, 1):
            self.ui.print_info(f"{i}. {target}")
    
    def add_target_manual(self):
        """Добавить цель вручную"""
        mac = self.ui.get_input("Введите MAC-адрес (формат: aa:bb:cc:dd:ee:ff)")
        
        if mac:
            if len(mac) == 17 and mac.count(':') == 5:
                if mac not in self.targets:
                    self.targets.append(mac.lower())
                    self.files.save_targets(self.targets)
                    self.ui.print_success(f"Добавлена цель: {mac}")
                else:
                    self.ui.print_warning("Цель уже существует")
            else:
                self.ui.print_error("Неверный формат MAC-адреса")
    
    def add_target_from_list(self):
        """Добавить цель из списка сетей"""
        if not self.current_networks:
            self.ui.print_warning("Сначала выполните сканирование")
            return
        
        self.ui.print_section("ВЫБЕРИТЕ СЕТЬ ДЛЯ ДОБАВЛЕНИЯ")
        
        networks_to_show = self.current_networks[:10]
        for i, network in enumerate(networks_to_show, 1):
            ssid = network.get('ssid', '[СКРЫТАЯ]')
            bssid_list = network.get('bssid_list', [])
            
            if bssid_list:
                mac = bssid_list[0].get('mac', 'Н/Д')
                signal = bssid_list[0].get('signal', '0')
                
                self.ui.print_info(f"{i}. {ssid}")
                self.ui.print_info(f"   MAC: {mac} | Сигнал: {signal}%")
        
        try:
            choice = int(self.ui.get_input("Выберите номер сети (0 для отмены)"))
            
            if choice == 0:
                return
            
            if 1 <= choice <= len(networks_to_show):
                network = networks_to_show[choice - 1]
                bssid_list = network.get('bssid_list', [])
                
                if bssid_list:
                    mac = bssid_list[0].get('mac', '')
                    if mac and mac not in self.targets:
                        self.targets.append(mac)
                        self.files.save_targets(self.targets)
                        self.ui.print_success(f"Добавлена цель: {mac}")
                    else:
                        self.ui.print_warning("Не удалось получить MAC-адрес")
                else:
                    self.ui.print_warning("У сети нет MAC-адреса")
            else:
                self.ui.print_error("Неверный номер")
                
        except ValueError:
            self.ui.print_error("Введите число")
    
    def remove_target(self):
        """Удалить цель"""
        if not self.targets:
            self.ui.print_warning("Нет целевых сетей")
            return
        
        self.show_targets()
        
        try:
            choice = int(self.ui.get_input("Выберите номер цели для удаления (0 для отмены)"))
            
            if choice == 0:
                return
            
            if 1 <= choice <= len(self.targets):
                removed = self.targets.pop(choice - 1)
                self.files.save_targets(self.targets)
                self.ui.print_success(f"Удалена цель: {removed}")
            else:
                self.ui.print_error("Неверный номер")
                
        except ValueError:
            self.ui.print_error("Введите число")
    
    def clear_targets(self):
        """Очистить все цели"""
        if not self.targets:
            self.ui.print_warning("Нет целевых сетей")
            return
        
        confirm = self.ui.get_input("Вы уверены? (y/n)").lower()
        
        if confirm == 'y':
            self.targets.clear()
            self.files.save_targets(self.targets)
            self.ui.print_success("Все цели очищены")
    
    def show_security_analysis(self):
        """Показать анализ безопасности"""
        if not self.current_security:
            self.ui.print_warning("Сначала выполните сканирование")
            return
        
        self.ui.clear()
        self.ui.print_header("АНАЛИЗ БЕЗОПАСНОСТИ")
        
        self.ui.print_security_report(self.current_security)
        
        self.ui.print_section("ДЕТАЛЬНЫЙ СПИСОК СЕТЕЙ")
        
        networks = self.current_security.get('networks', [])
        for network in networks[:15]:
            ssid = network.get('ssid', '')
            if len(ssid) > 30:
                ssid = ssid[:27] + '...'
            
            security_icon = network.get('icon', '[?]')
            risk = network.get('risk_score', 0)
            vulns = network.get('vulnerabilities', [])
            
            print(f"  {security_icon} {ssid}")
            print(f"     Оценка риска: {risk:.1f}/100")
            
            if vulns:
                print(f"     Уязвимости: {', '.join(vulns)}")
                recs = network.get('recommendations', [])
                if recs:
                    print(f"     Рекомендации: {', '.join(recs)}")
            
            print()
    
    def create_visualizations(self):
        """Создание визуализаций"""
        if not self.current_networks:
            self.ui.print_warning("Сначала выполните сканирование")
            return
        
        self.ui.clear()
        self.ui.print_header("ВИЗУАЛИЗАЦИЯ ДАННЫХ")
        
        self.ui.show_waiting_message("Создание визуализаций", 3)
        
        try:
            heatmap_file = self.visualizer.create_heatmap(self.current_networks)
            if heatmap_file:
                self.ui.print_success(f"Тепловая карта создана: {heatmap_file}")
            
            channels_file = self.visualizer.create_channel_distribution(self.current_networks)
            if channels_file:
                self.ui.print_success(f"График каналов создан: {channels_file}")
            
            self.ui.print_success("Визуализации успешно созданы")
            
        except Exception as e:
            self.ui.print_error(f"Ошибка создания визуализаций: {e}")
    
    def manage_settings(self):
        """Управление настройками"""
        while True:
            self.ui.clear()
            self.ui.print_header("НАСТРОЙКИ ПРОГРАММЫ")
            
            print(f"1. Интервал сканирования: {self.scan_interval} сек")
            print(f"2. Очистка экрана: {'ВКЛ' if self.clear_screen else 'ВЫКЛ'}")
            print(f"3. Сохранение визуализаций: {'ВКЛ' if self.save_viz else 'ВЫКЛ'}")
            print(f"4. Авто-обнаружение устройств: {'ВКЛ' if self.config.get('auto_device_detection', True) else 'ВЫКЛ'}")
            print(f"5. Время блокировки устройств: {self.config.get('block_duration', 10)} сек")
            print(f"6. Показывать предупреждения: {'ВКЛ' if self.config.get('show_warnings', True) else 'ВЫКЛ'}")
            print("7. Сохранить настройки")
            print("0. Назад")
            print("=" * 80)
            
            choice = self.ui.get_input("Выберите настройку")
            
            if choice == '0':
                break
            elif choice == '1':
                new_interval = self.ui.get_input(
                    "Введите интервал сканирования (сек)",
                    str(self.scan_interval),
                    lambda x: x.isdigit() and 1 <= int(x) <= 60
                )
                if new_interval:
                    self.scan_interval = int(new_interval)
            elif choice == '2':
                self.clear_screen = not self.clear_screen
                self.ui.clear_screen = self.clear_screen
                self.ui.print_success(f"Очистка экрана: {'ВКЛ' if self.clear_screen else 'ВЫКЛ'}")
            elif choice == '3':
                self.save_viz = not self.save_viz
                self.ui.print_success(f"Сохранение визуализаций: {'ВКЛ' if self.save_viz else 'ВЫКЛ'}")
            elif choice == '4':
                auto_detect = not self.config.get('auto_device_detection', True)
                self.config['auto_device_detection'] = auto_detect
                self.ui.print_success(f"Авто-обнаружение устройств: {'ВКЛ' if auto_detect else 'ВЫКЛ'}")
            elif choice == '5':
                new_duration = self.ui.get_input(
                    "Время блокировки устройств (сек)",
                    str(self.config.get('block_duration', 10)),
                    lambda x: x.isdigit() and 5 <= int(x) <= 300
                )
                if new_duration:
                    self.config['block_duration'] = int(new_duration)
            elif choice == '6':
                show_warnings = not self.config.get('show_warnings', True)
                self.config['show_warnings'] = show_warnings
                self.ui.print_success(f"Показывать предупреждения: {'ВКЛ' if show_warnings else 'ВЫКЛ'}")
            elif choice == '7':
                self.save_settings()
                self.ui.print_success("Настройки сохранены")
    
    def save_settings(self):
        """Сохранение настроек"""
        self.config.update({
            'scan_interval': self.scan_interval,
            'clear_screen': self.clear_screen,
            'save_visualizations': self.save_viz,
            'auto_device_detection': self.config.get('auto_device_detection', True),
            'block_duration': self.config.get('block_duration', 10),
            'show_warnings': self.config.get('show_warnings', True)
        })
        self.files.save_config(self.config)
    
    def export_reports(self):
        """Экспорт отчетов"""
        if not self.current_networks:
            self.ui.print_warning("Сначала выполните сканирование")
            return
        
        self.ui.clear()
        self.ui.print_header("ЭКСПОРТ ОТЧЕТОВ")
        
        filename = self.ui.get_input(
            "Введите имя файла (без расширения)",
            f"wifi_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        )
        
        if filename:
            filepath = self.files.export_report(
                self.current_networks,
                self.current_security,
                f"{filename}.json"
            )
            
            if filepath:
                self.ui.print_success(f"Отчет сохранен: {filepath}")
            else:
                self.ui.print_error("Не удалось сохранить отчет")
    
    def show_statistics(self):
        """Показать статистику"""
        self.ui.clear()
        self.ui.print_header("СТАТИСТИКА И ИСТОРИЯ")
        
        history = self.files.load_history()
        
        if not history:
            self.ui.print_info("История сканирований пуста")
            return
        
        total_scans = len(history)
        avg_networks = sum(h.get('total_networks', 0) for h in history) / total_scans
        
        self.ui.print_info(f"Всего сканирований: {total_scans}")
        self.ui.print_info(f"Среднее количество сетей: {avg_networks:.1f}")
        
        self.ui.print_section("ПОСЛЕДНИЕ СКАНИРОВАНИЯ")
        
        for i, scan in enumerate(history[-5:], 1):
            timestamp = scan.get('timestamp', '')
            if len(timestamp) > 19:
                timestamp = timestamp[11:19]
            
            networks = scan.get('total_networks', 0)
            hidden = scan.get('hidden_networks', 0)
            
            print(f"  {i}. {timestamp} - {networks} сетей ({hidden} скрытых)")
    
    def analyze_current_network(self):
        """Анализ текущей подключенной сети"""
        self.ui.clear()
        self.ui.print_header("АНАЛИЗ ТЕКУЩЕЙ ПОДКЛЮЧЕННОЙ СЕТИ")
        
        self.ui.show_waiting_message("Получаю информацию о сети", 2)
        
        network_info = self.network_analyzer.get_current_network_info()
        
        if not network_info:
            self.ui.print_error("Не удалось получить информацию о сети")
            self.ui.print_info("Убедитесь, что вы подключены к Wi-Fi сети")
            return
        
        self.ui.print_section("ИНФОРМАЦИЯ О ПОДКЛЮЧЕНИИ")
        
        ssid = network_info.get('ssid', 'Неизвестно')
        bssid = network_info.get('bssid', 'Неизвестно')
        signal = network_info.get('signal', 0)
        channel = network_info.get('channel', 'Неизвестно')
        auth = network_info.get('authentication', 'Неизвестно')
        encryption = network_info.get('encryption', 'Неизвестно')
        
        print(f"Сеть: {ssid}")
        print(f"MAC роутера: {bssid}")
        
        if signal:
            signal_bar = self.visualizer.create_signal_bars(signal)
            print(f"Сигнал: {signal_bar}")
        else:
            print(f"Сигнал: {signal}%")
        
        print(f"Канал: {channel}")
        print(f"Аутентификация: {auth}")
        print(f"Шифрование: {encryption}")
        
        rx_rate = network_info.get('rx_rate', 0)
        tx_rate = network_info.get('tx_rate', 0)
        
        if rx_rate > 0 or tx_rate > 0:
            avg_speed = (rx_rate + tx_rate) / 2
            print(f"\nСкорость сети: {avg_speed:.0f} Мбит/с")
            print(f"   Отправка: {tx_rate} Мбит/с")
            print(f"   Прием: {rx_rate} Мбит/с")
        
        self.ui.print_section("ВАШЕ ПОДКЛЮЧЕНИЕ")
        try:
            import socket
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            print(f"Имя компьютера: {hostname}")
            print(f"Локальный IP: {local_ip}")
        except:
            print("Не удалось определить локальный IP")
        
        self.ui.print_section("ОЦЕНКА КАЧЕСТВА СЕТИ")
        
        if signal >= 80:
            self.ui.print_success("Отличный сигнал")
        elif signal >= 60:
            self.ui.print_warning("Хороший сигнал")
        elif signal >= 40:
            self.ui.print_warning("Средний сигнал")
        elif signal >= 20:
            self.ui.print_error("Слабый сигнал")
        else:
            self.ui.print_error("Очень слабый сигнал")
        
        self.ui.print_section("РЕКОМЕНДАЦИИ ПО УЛУЧШЕНИЮ")
        
        if signal < 50:
            print("Для улучшения сигнала:")
            print("   • Приблизьтесь к роутеру")
            print("   • Уберите препятствия (стены, мебель)")
            print("   • Проверьте антенны роутера")
            print("   • Избегайте помех от микроволновок, телефонов")
        
        if auth and ('WEP' in auth.upper() or 'OPEN' in auth.upper()):
            print("\nДля улучшения безопасности:")
            print("   • Смените тип безопасности на WPA2/WPA3")
            print("   • Установите сложный пароль 12+ символов")
            print("   • Отключите WPS в настройках роутера")
        
        if channel in ['1', '6', '11']:
            print("\nДля уменьшения помех:")
            print("   • Попробуйте переключиться на канал 3, 8 или 13")
            print("   • Используйте приложение для анализа Wi-Fi каналов")
    
    def discover_network_devices(self):
        """Обнаружение устройств в текущей сети"""
        self.ui.clear()
        self.ui.print_header("ОБНАРУЖЕНИЕ УСТРОЙСТВ В ВАШЕЙ СЕТИ")
        
        self.ui.show_waiting_message("Сканирую сеть на наличие устройств", 3)
        
        devices = self.network_analyzer.discover_devices()
        self.network_devices = devices
        
        if not devices:
            self.ui.print_error("Не удалось обнаружить устройства")
            self.ui.print_info("Возможные причины:")
            self.ui.print_info("  • Вы не подключены к сети")
            self.ui.print_info("  • Требуются права администратора")
            self.ui.print_info("  • Брандмауэр блокирует сканирование")
            return
        
        total_devices = len(devices)
        active_devices = sum(1 for d in devices if d.get('active'))
        
        self.ui.print_section(f"ОБНАРУЖЕНО УСТРОЙСТВ: {total_devices}")
        self.ui.print_info(f"Активных: {active_devices}")
        self.ui.print_info(f"Неактивных: {total_devices - active_devices}")
        
        # Проверяем белый список
        whitelist = self.config.get('whitelist', [])
        whitelist_macs = {device.get('mac', '').lower() for device in whitelist}
        
        # Помечаем устройства из белого списка
        for device in devices:
            if device.get('mac', '').lower() in whitelist_macs:
                device['whitelisted'] = True
                # Находим информацию из белого списка
                for whitelist_device in whitelist:
                    if whitelist_device.get('mac', '').lower() == device.get('mac', '').lower():
                        device['friendly_name'] = whitelist_device.get('friendly_name', device['hostname'])
                        device['owner'] = whitelist_device.get('owner', '')
                        device['type'] = whitelist_device.get('type', device['type'])
                        break
        
        # Группируем по типу для удобства
        device_groups = {}
        for device in devices:
            if device.get('whitelisted'):
                dev_type = "ИЗВЕСТНЫЕ УСТРОЙСТВА"
            elif device.get('vendor') == 'Неизвестный производитель':
                dev_type = "НЕИЗВЕСТНЫЕ УСТРОЙСТВА"
            else:
                dev_type = device.get('type', 'Другие устройства')
            
            if dev_type not in device_groups:
                device_groups[dev_type] = []
            device_groups[dev_type].append(device)
        
        # Выводим сначала известные, потом неизвестные
        for dev_type in ["ИЗВЕСТНЫЕ УСТРОЙСТВА", "НЕИЗВЕСТНЫЕ УСТРОЙСТВА", "Другие устройства"]:
            if dev_type in device_groups:
                print(f"\n{dev_type} ({len(device_groups[dev_type])}):")
                for device in device_groups[dev_type]:
                    if dev_type == "ИЗВЕСТНЫЕ УСТРОЙСТВА":
                        display_name = device.get('friendly_name', device.get('hostname', 'Устройство'))
                        owner = device.get('owner', '')
                        print(f"  [ИЗВЕСТНО] {display_name}")
                        if owner:
                            print(f"     Владелец: {owner}")
                    else:
                        ip = device.get('ip', 'Н/Д')
                        mac = device.get('mac', 'Н/Д')
                        hostname = device.get('hostname', 'Без имени')
                        vendor = device.get('vendor', 'Неизвестно')
                        active = "[АКТИВНО]" if device.get('active') else "[НЕАКТИВНО]"
                        
                        print(f"  {active} {hostname}")
                        print(f"     IP: {ip}")
                        print(f"     MAC: {mac}")
                        print(f"     Производитель: {vendor}")
        
        # Поиск "халявщиков"
        unknown_devices = [d for d in devices if d.get('vendor') == 'Неизвестный производитель' and not d.get('whitelisted')]
        if unknown_devices:
            self.ui.print_section("ПОДОЗРИТЕЛЬНЫЕ УСТРОЙСТВА")
            self.ui.print_warning(f"Найдено {len(unknown_devices)} устройств с неизвестным производителем")
            for device in unknown_devices[:3]:
                self.ui.print_info(f"   • {device.get('ip')} - {device.get('mac')}")
        
        # Меню действий
        self.ui.print_section("ДЕЙСТВИЯ")
        
        print("1. Измерить потребление трафика (10 сек)")
        print("2. Проверить конкретное устройство")
        print("3. Блокировать подозрительное устройство")
        print("4. Добавить устройство в белый список")
        print("5. Повторить сканирование")
        print("0. Назад")
        
        choice = self.ui.get_input("\nВыберите действие")
        
        if choice == '1':
            self.measure_network_traffic()
        elif choice == '2':
            self.check_specific_device(devices)
        elif choice == '3':
            self.block_suspicious_device(devices)
        elif choice == '4':
            self.add_to_whitelist_from_list(devices)
        elif choice == '5':
            self.discover_network_devices()
    
    def measure_network_traffic(self):
        """Измерение потребления трафика в сети"""
        self.ui.clear()
        self.ui.print_header("ИЗМЕРЕНИЕ ПОТРЕБЛЕНИЯ ТРАФИКА")
        
        self.ui.print_info("Измеряю трафик в течение 10 секунд...")
        self.ui.print_info("Продолжайте использовать сеть как обычно")
        
        for i in range(10):
            time.sleep(1)
            print(f"[{'#' * (i+1)}{' ' * (9-i)}] {i+1}/10 сек", end='\r')
        print()
        
        traffic_stats = self.network_analyzer.measure_traffic(10)
        
        if not traffic_stats:
            self.ui.print_error("Не удалось измерить трафик")
            return
        
        self.ui.print_section("РЕЗУЛЬТАТЫ ИЗМЕРЕНИЯ ТРАФИКА")
        
        total_traffic = 0
        max_traffic = 0
        max_interface = ""
        
        for interface, stats in traffic_stats.items():
            kb_total = stats.get('total_kb_per_sec', 0)
            total_traffic += kb_total
            
            if kb_total > max_traffic:
                max_traffic = kb_total
                max_interface = interface
            
            if kb_total > 1:
                print(f"\nИнтерфейс: {interface}")
                print(f"   Отправка: {stats.get('kb_sent_per_sec', 0):.1f} КБ/с")
                print(f"   Прием: {stats.get('kb_recv_per_sec', 0):.1f} КБ/с")
                print(f"   Всего: {kb_total:.1f} КБ/с")
                
                if kb_total > 500:
                    self.ui.print_warning("     ВЫСОКАЯ НАГРУЗКА")
                elif kb_total > 100:
                    self.ui.print_info("     Средняя нагрузка")
                else:
                    self.ui.print_success("     Низкая нагрузка")
        
        if max_traffic > 0:
            print(f"\nСамый активный интерфейс: {max_interface}")
            print(f"   Максимальная скорость: {max_traffic:.1f} КБ/с")
        
        self.ui.print_section("ОБЩАЯ ОЦЕНКА")
        
        if total_traffic > 1000:
            self.ui.print_error("КРИТИЧЕСКАЯ НАГРУЗКА НА СЕТЬ")
            print("   Возможные причины:")
            print("   • Кто-то скачивает большие файлы")
            print("   • Работают торренты")
            print("   • Облачная синхронизация")
            print("   • Видеотрансляция или стриминг")
        elif total_traffic > 300:
            self.ui.print_warning("ВЫСОКАЯ НАГРУЗКА")
            print("   Рекомендации:")
            print("   • Проверьте фоновые приложения")
            print("   • Отключите автоматические обновления")
            print("   • Ограничьте видеопотоки")
        elif total_traffic > 50:
            self.ui.print_info("СРЕДНЯЯ НАГРУЗКА")
            print("   Сеть работает нормально")
        else:
            self.ui.print_success("НИЗКАЯ НАГРУЗКА")
            print("   Сеть работает отлично")
    
    def block_suspicious_device(self, devices):
        """Блокировка подозрительного устройства с многоуровневым подтверждением"""
        self.ui.clear()
        self.ui.print_header("БЛОКИРОВКА УСТРОЙСТВА")
        
        if not devices:
            self.ui.print_error("Нет данных об устройствах")
            return
        
        # Фильтруем неизвестные устройства
        unknown_devices = [d for d in devices if d.get('vendor') == 'Неизвестный производитель' and not d.get('whitelisted')]
        if not unknown_devices:
            self.ui.print_warning("Нет подозрительных устройств для блокировки")
            self.ui.print_info("Все устройства имеют известных производителей или находятся в белом списке")
            time.sleep(2)
            return
        
        # Шаг 1: Показываем только подозрительные устройства
        print("Список ПОДОЗРИТЕЛЬНЫХ устройств в вашей сети:\n")
        
        for i, device in enumerate(unknown_devices, 1):
            ip = device.get('ip', 'Н/Д')
            mac = device.get('mac', 'Н/Д')
            hostname = device.get('hostname', 'Устройство без имени')
            active = "[АКТИВНО]" if device.get('active') else "[НЕАКТИВНО]"
            distance = device.get('distance', 'Неизвестно')
            
            print(f"{i}. {active} {hostname}")
            print(f"   IP: {ip}")
            print(f"   MAC: {mac}")
            print(f"   Производитель: Неизвестный")
            print(f"   Расстояние: {distance}")
            print()
        
        # Шаг 2: Выбор устройства с проверкой
        try:
            while True:
                choice = self.ui.get_input(f"\nВыберите номер устройства для проверки (1-{len(unknown_devices)}) или 0 для отмены")
                
                if choice == '0':
                    return
                
                try:
                    choice_num = int(choice)
                    if 1 <= choice_num <= len(unknown_devices):
                        selected_device = unknown_devices[choice_num - 1]
                        break
                    else:
                        self.ui.print_error(f"Пожалуйста, введите число от 1 до {len(unknown_devices)}")
                except ValueError:
                    self.ui.print_error("Пожалуйста, введите число")
        except KeyboardInterrupt:
            return
        
        # Шаг 3: Детальная информация об устройстве
        self.ui.clear()
        self.ui.print_header("ПРОВЕРКА ВЫБРАННОГО УСТРОЙСТВА")
        
        ip = selected_device.get('ip', 'Н/Д')
        mac = selected_device.get('mac', 'Н/Д')
        hostname = selected_device.get('hostname', 'Устройство без имени')
        dev_type = selected_device.get('type', 'Неизвестно')
        active = "Активно" if selected_device.get('active') else "Неактивно"
        distance = selected_device.get('distance', 'Неизвестно')
        
        print(f"\nИНФОРМАЦИЯ ОБ УСТРОЙСТВЕ:")
        print(f"   1. Имя: {hostname}")
        print(f"   2. IP: {ip}")
        print(f"   3. MAC: {mac}")
        print(f"   4. Производитель: Неизвестный")
        print(f"   5. Тип: {dev_type}")
        print(f"   6. Расстояние: {distance}")
        print(f"   7. Статус: {active}")
        
        # Анализ безопасности
        self.ui.print_section("АНАЛИЗ БЕЗОПАСНОСТИ")
        
        self.ui.print_error("ВЫСОКИЙ РИСК!")
        print("   • Производитель неизвестен")
        print("   • Возможно, это чужое устройство")
        print("   • Или устройство с измененным MAC-адресом")
        
        # Шаг 4: Многоуровневое подтверждение
        self.ui.print_section("ПОДТВЕРЖДЕНИЕ БЛОКИРОВКИ")
        
        print("\nВНИМАНИЕ! Блокировка устройства может привести к:")
        print("   • Отключению интернета у вашего устройства")
        print("   • Проблемам с работой устройства")
        print("   • Необходимости переподключения")
        
        print("\nПЕРЕД БЛОКИРОВКОЙ УБЕДИТЕСЬ, ЧТО:")
        print("   1. Проверили все ВАШИ устройства (телефоны, ноутбуки, ТВ)")
        print("   2. Записали MAC-адрес этого устройства")
        print("   3. Готовы проверить в течение 10 секунд")
        
        # Выбор времени блокировки
        default_duration = self.config.get('block_duration', 10)
        
        while True:
            try:
                duration_input = self.ui.get_input(
                    f"\nВведите время блокировки в секундах (10-60, по умолчанию {default_duration}): ",
                    str(default_duration)
                )
                
                duration = int(duration_input) if duration_input else default_duration
                
                if 5 <= duration <= 300:
                    break
                else:
                    self.ui.print_error("Время блокировки должно быть от 5 до 300 секунд")
            except ValueError:
                self.ui.print_error("Пожалуйста, введите число")
            except KeyboardInterrupt:
                return
        
        # Уровень 1: Базовое подтверждение
        self.ui.print_warning(f"\nВЫ ТОЧНО ХОТИТЕ ЗАБЛОКИРОВАТЬ УСТРОЙСТВО '{hostname}'?")
        print(f"   Устройство будет отключено от сети на {duration} секунд")
        
        confirm1 = self.ui.get_input("   Введите 'ДА' для продолжения или 'НЕТ' для отмены: ")
        
        if confirm1.upper() != 'ДА':
            self.ui.print_info("Блокировка отменена")
            return
        
        # Уровень 2: Подтверждение с деталями
        self.ui.print_warning(f"\nПОДТВЕРДИТЕ ДЕТАЛИ БЛОКИРОВКИ:")
        print(f"   Устройство: {hostname}")
        print(f"   MAC-адрес: {mac}")
        print(f"   IP-адрес: {ip}")
        print(f"   Время блокировки: {duration} секунд")
        
        confirm2 = self.ui.get_input(f"\nДЛЯ ПОДТВЕРЖДЕНИЯ ВВЕДИТЕ 'ПОДТВЕРЖДАЮ': ")
        
        if confirm2.upper() != 'ПОДТВЕРЖДАЮ':
            self.ui.print_info("Блокировка отменена")
            return
        
        # Уровень 3: Финальное предупреждение
        self.ui.print_error("\nПОСЛЕДНЕЕ ПРЕДУПРЕЖДЕНИЕ")
        print("   После нажатия Enter:")
        print("   • Устройство будет отключено от сети")
        print("   • Интернет на устройстве перестанет работать")
        print(f"   • Блокировка продлится {duration} секунд")
        print("   • После разблокировки устройство сможет переподключиться")
        
        final_confirm = self.ui.get_input(f"\nНАЖМИТЕ ENTER ДЛЯ НАЧАЛА БЛОКИРОВКИ ИЛИ 'n' ДЛЯ ОТМЕНЫ: ")
        
        if final_confirm.lower() == 'n':
            self.ui.print_info("Блокировка отменена")
            return
        
        # Выполняем блокировку
        self.ui.print_warning(f"\nНАЧИНАЮ БЛОКИРОВКУ УСТРОЙСТВА...")
        
        for i in range(3):
            time.sleep(0.5)
            print(f"[{'#' * (i+1)}{' ' * (2-i)}] Подготовка...", end='\r')
        print()
        
        # Блокируем устройство
        success = self.network_analyzer.block_device_temp(mac, duration)
        
        if success:
            self.ui.print_success(f"Устройство '{hostname}' заблокировано!")
            
            self.ui.print_section("ИНФОРМАЦИЯ О БЛОКИРОВКЕ")
            
            print(f"Устройство: {hostname}")
            print(f"MAC: {mac}")
            print(f"Время блокировки: {duration} секунд")
            print(f"Автоматическая разблокировка через: {duration} секунд")
            
            # Что делать пользователю
            self.ui.print_section("ЧТО ДЕЛАТЬ ТЕПЕРЬ:")
            
            print("1. Немедленно проверьте все ваши устройства:")
            print("   • Смартфоны и планшеты")
            print("   • Ноутбуки и компьютеры")
            print("   • Умные телевизоры")
            print("   • Игровые приставки")
            print("   • Умные устройства (лампы, колонки)")
            
            print("\n2. Если у вас отключился интернет на каком-то устройстве:")
            print("   • Это ВАШЕ устройство!")
            print("   • Запишите его MAC-адрес")
            print("   • Разблокировка произойдет автоматически")
            
            print("\n3. Если интернет работает на всех устройствах:")
            print("   • Это НЕ ваше устройство")
            print("   • Оставьте его заблокированным")
            
            # Таймер обратного отсчета
            if duration <= 30:
                self.ui.print_section("ОБРАТНЫЙ ОТСЧЕТ")
                print(f"Блокировка будет снята через {duration} секунд...")
                
                for i in range(duration, 0, -1):
                    minutes = i // 60
                    seconds = i % 60
                    print(f"[{i:3d}] Осталось: {minutes:02d}:{seconds:02d}", end='\r')
                    time.sleep(1)
                
                print(f"\nУстройство '{hostname}' разблокировано!")
                
                # После разблокировки
                self.ui.print_section("ЧТО ДЕЛАТЬ ПОСЛЕ РАЗБЛОКИРОВКИ")
                
                print("1. Проверьте, восстановилось ли соединение на ваших устройствах")
                print("2. Если устройство было вашим, оно переподключится автоматически")
                print("3. Запомните это устройство, чтобы не блокировать его снова")
                
                # Спросим пользователя о результате
                time.sleep(2)
                result = self.ui.get_input("\nОтключился ли интернет на каком-либо из ваших устройств? (y/n): ").lower()
                
                if result == 'y':
                    self.ui.print_success("Вы нашли свое устройство!")
                    print("Запишите его MAC-адрес:", mac)
                    
                    # Предложим добавить в белый список
                    add_whitelist = self.ui.get_input("Добавить это устройство в белый список? (y/n): ").lower()
                    if add_whitelist == 'y':
                        self.add_to_whitelist(selected_device)
                else:
                    self.ui.print_warning("Устройство, скорее всего, чужое")
                    print("Рекомендуется заблокировать его в настройках роутера")
            else:
                print(f"\nУстройство будет заблокировано на {duration} секунд")
                print("Разблокировка произойдет автоматически")
                print("Проверьте свои устройства в течение этого времени")
        else:
            self.ui.print_error("НЕ УДАЛОСЬ ЗАБЛОКИРОВАТЬ УСТРОЙСТВО")
            self.ui.print_info("Возможные причины:")
            self.ui.print_info("   • Требуются права администратора")
            self.ui.print_info("   • Роутер не поддерживает блокировку по MAC")
            self.ui.print_info("   • Ошибка в конфигурации сети")
    
    def check_specific_device(self, devices):
        """Проверка конкретного устройства"""
        self.ui.clear()
        self.ui.print_header("ПРОВЕРКА КОНКРЕТНОГО УСТРОЙСТВА")
        
        if not devices:
            self.ui.print_error("Нет данных об устройствах")
            return
        
        print("Выберите устройство для проверки:\n")
        for i, device in enumerate(devices[:10], 1):
            hostname = device.get('hostname', 'Устройство')
            ip = device.get('ip', 'Н/Д')
            vendor = device.get('vendor', 'Неизвестно')
            active = "[АКТИВНО]" if device.get('active') else "[НЕАКТИВНО]"
            
            print(f"{i}. {active} {hostname} ({ip}) - {vendor}")
        
        try:
            choice = int(self.ui.get_input("\nВыберите номер устройства (0 для отмены)"))
            
            if choice == 0:
                return
            
            if 1 <= choice <= len(devices[:10]):
                device = devices[choice - 1]
                
                self.ui.print_section("ДЕТАЛЬНАЯ ИНФОРМАЦИЯ ОБ УСТРОЙСТВЕ")
                
                print(f"Имя устройства: {device.get('hostname', 'Н/Д')}")
                print(f"IP-адрес: {device.get('ip', 'Н/Д')}")
                print(f"MAC-адрес: {device.get('mac', 'Н/Д')}")
                print(f"Производитель: {device.get('vendor', 'Неизвестно')}")
                print(f"Тип устройства: {device.get('type', 'Неизвестно')}")
                print(f"Примерное расстояние: {device.get('distance', 'Неизвестно')}")
                print(f"Активность: {'Активно' if device.get('active') else 'Неактивно'}")
                
                # Проверка безопасности
                mac = device.get('mac', '')
                vendor = device.get('vendor', '')
                
                self.ui.print_section("ПРОВЕРКА БЕЗОПАСНОСТИ")
                
                if vendor == 'Неизвестный производитель':
                    self.ui.print_error("НЕИЗВЕСТНЫЙ ПРОИЗВОДИТЕЛЬ")
                    print("   Это может быть:")
                    print("   • Чужое устройство")
                    print("   • Специализированное оборудование")
                    print("   • Устройство с измененным MAC")
                else:
                    self.ui.print_success("Известный производитель")
                
                # Рекомендации
                self.ui.print_section("РЕКОМЕНДАЦИИ")
                
                if vendor == 'Неизвестный производитель':
                    print("1. Заблокировать устройство на 10 секунд")
                    print("2. Проверить, не ваше ли это устройство")
                    print("3. Сравнить MAC с вашими устройствами")
                else:
                    print("1. Устройство скорее всего безопасное")
                    print("2. Проверить в списке ваших устройств")
                    print("3. Обновить прошивку устройства")
                
                action = self.ui.get_input("\nВыберите действие (0 - назад)")
                
                if action == '1' and vendor == 'Неизвестный производитель':
                    self.block_suspicious_device([device])
                
            else:
                self.ui.print_error("Неверный номер")
                
        except ValueError:
            self.ui.print_error("Введите число")
    
    def diagnose_wifi_problems(self):
        """Диагностика проблем с Wi-Fi"""
        self.ui.clear()
        self.ui.print_header("ДИАГНОСТИКА ПРОБЛЕМ С WI-FI")
        
        self.ui.print_info("Запускаю комплексную диагностику...")
        time.sleep(1)
        
        # Шаг 1: Проверка подключения
        self.ui.print_section("ШАГ 1: ПРОВЕРКА ПОДКЛЮЧЕНИЯ")
        network_info = self.network_analyzer.get_current_network_info()
        
        if not network_info or 'ssid' not in network_info:
            self.ui.print_error("НЕ ПОДКЛЮЧЕН К WI-FI")
            print("   Рекомендации:")
            print("   • Проверьте, включен ли Wi-Fi")
            print("   • Подключитесь к сети")
            print("   • Перезагрузите роутер")
            return
        
        ssid = network_info.get('ssid', 'Неизвестно')
        signal = network_info.get('signal', 0)
        
        self.ui.print_info(f"Подключены к: {ssid}")
        self.ui.print_info(f"Сигнал: {signal}%")
        
        if signal >= 70:
            self.ui.print_success("Отличный сигнал")
        elif signal >= 50:
            self.ui.print_warning("Средний сигнал")
        elif signal >= 30:
            self.ui.print_warning("Слабый сигнал")
        else:
            self.ui.print_error("Очень слабый сигнал")
        
        # Шаг 2: Проверка устройств в сети
        self.ui.print_section("ШАГ 2: ПРОВЕРКА УСТРОЙСТВ В СЕТИ")
        devices = self.network_analyzer.discover_devices()
        
        if devices:
            total_devices = len(devices)
            active_devices = sum(1 for d in devices if d.get('active'))
            
            self.ui.print_info(f"Всего устройств: {total_devices}")
            self.ui.print_info(f"Активных: {active_devices}")
            
            if total_devices > 15:
                self.ui.print_error("СЛИШКОМ МНОГО УСТРОЙСТВ")
                print("   Это может замедлять сеть")
            elif total_devices > 8:
                self.ui.print_warning("Много устройств")
                print("   Сеть может работать медленнее")
            else:
                self.ui.print_success("Нормальное количество устройств")
            
            # Поиск "халявщиков"
            unknown_devices = [d for d in devices if d.get('vendor') == 'Неизвестный производитель']
            if unknown_devices:
                self.ui.print_error(f"ОБНАРУЖЕНЫ НЕИЗВЕСТНЫЕ УСТРОЙСТВА: {len(unknown_devices)}")
                for device in unknown_devices[:3]:
                    print(f"   • {device.get('ip')} - {device.get('mac')}")
            else:
                self.ui.print_success("Неизвестных устройств не обнаружено")
        else:
            self.ui.print_warning("Не удалось обнаружить устройства")
        
        # Шаг 3: Проверка трафика
        self.ui.print_section("ШАГ 3: ПРОВЕРКА НАГРУЗКИ СЕТИ")
        
        self.ui.print_info("Измеряю нагрузку сети (5 секунд)...")
        traffic_stats = self.network_analyzer.measure_traffic(5)
        
        if traffic_stats:
            total_traffic = sum(stats.get('total_kb_per_sec', 0) for stats in traffic_stats.values())
            
            if total_traffic > 500:
                self.ui.print_error("ВЫСОКАЯ НАГРУЗКА НА СЕТЬ")
                print("   Возможно:")
                print("   • Кто-то скачивает файлы")
                print("   • Идет видеотрансляция")
                print("   • Работают торренты")
            elif total_traffic > 100:
                self.ui.print_warning("СРЕДНЯЯ НАГРУЗКА")
                print("   Сеть работает нормально")
            else:
                self.ui.print_success("НИЗКАЯ НАГРУЗКА")
                print("   Сеть работает отлично")
        else:
            self.ui.print_warning("Не удалось измерить нагрузку")
        
        # Шаг 4: Общие проблемы
        self.ui.print_section("ШАГ 4: ОБЩИЕ ПРОБЛЕМЫ")
        
        problems_found = []
        
        if signal < 40:
            problems_found.append("Слабый сигнал Wi-Fi")
        
        if devices and len(devices) > 12:
            problems_found.append("Много устройств в сети")
        
        if unknown_devices:
            problems_found.append("Неизвестные устройства в сети")
        
        if traffic_stats and total_traffic > 400:
            problems_found.append("Высокая нагрузка на сеть")
        
        # Проверка безопасности
        auth = network_info.get('authentication', '').upper()
        if 'WEP' in auth or 'OPEN' in auth:
            problems_found.append("Небезопасный тип аутентификации")
        
        if problems_found:
            self.ui.print_error(f"ОБНАРУЖЕНО ПРОБЛЕМ: {len(problems_found)}")
            for problem in problems_found:
                print(f"   • {problem}")
        else:
            self.ui.print_success("КРИТИЧЕСКИХ ПРОБЛЕМ НЕ ОБНАРУЖЕНО")
        
        # Шаг 5: Рекомендации
        self.ui.print_section("ШАГ 5: РЕКОМЕНДАЦИИ ПО УСТРАНЕНИЮ")
        
        print("ОБЩИЕ РЕКОМЕНДАЦИИ:")
        
        if signal < 50:
            print("1. УЛУЧШИТЕ СИГНАЛ:")
            print("   • Переместите роутер в центр помещения")
            print("   • Поднимите роутер выше")
            print("   • Уберите металлические предметы рядом")
            print("   • Используйте Wi-Fi репитер")
        
        if devices and len(devices) > 10:
            print("\n2. СОКРАТИТЕ КОЛИЧЕСТВО УСТРОЙСТВ:")
            print("   • Отключите неиспользуемые устройства")
            print("   • Настройте гостевую сеть")
            print("   • Используйте кабель для стационарных ПК")
        
        if unknown_devices:
            print("\n3. УДАЛИТЕ НЕИЗВЕСТНЫЕ УСТРОЙСТВА:")
            print("   • Заблокируйте подозрительные устройства")
            print("   • Смените пароль Wi-Fi")
            print("   • Включите фильтрацию по MAC-адресам")
        
        if traffic_stats and total_traffic > 300:
            print("\n4. ОПТИМИЗИРУЙТЕ ТРАФИК:")
            print("   • Настройте QoS в роутере")
            print("   • Ограничьте скорость для некоторых устройств")
            print("   • Отключите автоматические обновления")
        
        # Быстрые решения
        self.ui.print_section("БЫСТРЫЕ РЕШЕНИЯ")
        
        print("1. Перезагрузить роутер и устройство")
        print("2. Сменить канал Wi-Fi (в настройках роутера)")
        print("3. Сменить пароль Wi-Fi")
        print("4. Заблокировать неизвестные устройства")
        print("5. Проверить потребление трафика")
        print("0. Назад")
        
        choice = self.ui.get_input("\nВыберите действие")
        
        if choice == '1':
            self.ui.print_info("Рекомендация:")
            print("   • Выключите роутер на 30 секунд")
            print("   • Выключите и включите Wi-Fi на устройстве")
            print("   • Подключитесь к сети заново")
        elif choice == '2':
            self.ui.print_info("Рекомендация:")
            print("   • Войдите в настройки роутера (192.168.0.1 или 192.168.1.1)")
            print("   • Найдите настройки Wi-Fi канала")
            print("   • Выберите канал 1, 6, 11 для 2.4 ГГц")
            print("   • Для 5 ГГц выберите канал 36, 40, 44, 48")
        elif choice == '3':
            self.ui.print_info("Рекомендация:")
            print("   • Придумайте сложный пароль 12+ символов")
            print("   • Используйте буквы, цифры, специальные символы")
            print("   • Сохраните пароль в надежном месте")
        elif choice == '4':
            if devices:
                self.block_suspicious_device(devices)
        elif choice == '5':
            self.measure_network_traffic()
    
    def manage_whitelist(self):
        """Управление белым списком устройств"""
        self.ui.clear()
        self.ui.print_header("УПРАВЛЕНИЕ БЕЛЫМ СПИСКОМ УСТРОЙСТВ")
        
        whitelist = self.config.get('whitelist', [])
        
        print("БЕЛЫЙ СПИСОК - это список ваших доверенных устройств.")
        print("   Устройства в белом списке:")
        print("   • Не отображаются как подозрительные")
        print("   • Не предлагаются для блокировки")
        print("   • Легко идентифицируются по имени")
        
        if not whitelist:
            self.ui.print_info("\nБелый список пуст")
            print("Добавьте свои устройства для удобства")
        else:
            self.ui.print_section(f"УСТРОЙСТВ В БЕЛОМ СПИСКЕ: {len(whitelist)}")
            
            for i, device in enumerate(whitelist, 1):
                friendly_name = device.get('friendly_name', 'Устройство')
                mac = device.get('mac', 'Н/Д')
                owner = device.get('owner', 'Не указано')
                dev_type = device.get('type', 'Устройство')
                added_date = device.get('added_date', 'Неизвестно')
                
                print(f"\n{i}. {dev_type} {friendly_name}")
                print(f"   MAC: {mac}")
                print(f"   Владелец: {owner}")
                print(f"   Добавлено: {added_date[:10] if len(added_date) > 10 else added_date}")
        
        print("\n1. Добавить новое устройство")
        print("2. Редактировать устройство")
        print("3. Удалить устройство")
        print("4. Импортировать из текущего сканирования")
        print("5. Очистить белый список")
        print("0. Назад")
        
        choice = self.ui.get_input("\nВыберите действие: ")
        
        if choice == '1':
            self.add_to_whitelist_manual()
        elif choice == '2':
            self.edit_whitelist_device(whitelist)
        elif choice == '3':
            self.remove_from_whitelist(whitelist)
        elif choice == '4':
            self.add_to_whitelist_from_list(self.network_devices)
        elif choice == '5':
            self.clear_whitelist()
    
    def add_to_whitelist_manual(self):
        """Добавление устройства в белый список вручную"""
        self.ui.clear()
        self.ui.print_header("ДОБАВЛЕНИЕ УСТРОЙСТВА В БЕЛЫЙ СПИСОК")
        
        print("Введите информацию об устройстве:")
        
        friendly_name = self.ui.get_input("Понятное имя устройства (например: 'Мой iPhone'): ")
        if not friendly_name:
            self.ui.print_error("Имя устройства обязательно")
            return
        
        mac = self.ui.get_input("MAC-адрес (формат: aa:bb:cc:dd:ee:ff): ")
        if not mac or len(mac) != 17 or mac.count(':') != 5:
            self.ui.print_error("Неверный формат MAC-адреса")
            return
        
        # Проверяем, нет ли уже такого MAC
        whitelist = self.config.get('whitelist', [])
        for device in whitelist:
            if device.get('mac', '').lower() == mac.lower():
                self.ui.print_error("Устройство с таким MAC уже есть в белом списке")
                return
        
        print("\nВыберите тип устройства:")
        print("   1. Смартфон/Планшет")
        print("   2. Ноутбук/Компьютер")
        print("   3. Телевизор/Медиаплеер")
        print("   4. Игровая приставка")
        print("   5. Умное устройство")
        print("   6. Принтер")
        print("   7. Сетевое оборудование")
        print("   8. Другое")
        
        type_choice = self.ui.get_input("Выберите номер типа: ")
        
        device_types = {
            '1': 'Смартфон/Планшет',
            '2': 'Ноутбук/Компьютер',
            '3': 'Телевизор/Медиаплеер',
            '4': 'Игровая приставка',
            '5': 'Умное устройство',
            '6': 'Принтер',
            '7': 'Сетевое оборудование',
            '8': 'Другое'
        }
        
        device_type = device_types.get(type_choice, 'Другое')
        
        owner = self.ui.get_input("Владелец (например: 'Я', 'Жена', 'Ребенок'): ", "Я")
        
        # Добавляем в белый список
        whitelist.append({
            'mac': mac.lower(),
            'friendly_name': friendly_name,
            'type': device_type,
            'owner': owner,
            'vendor': 'Ручное добавление',
            'added_date': datetime.now().isoformat(),
            'last_seen': datetime.now().isoformat()
        })
        
        self.config['whitelist'] = whitelist
        self.files.save_config(self.config)
        
        self.ui.print_success(f"Устройство '{friendly_name}' добавлено в белый список!")
        print(f"Тип: {device_type}")
        print(f"Владелец: {owner}")
        print(f"MAC: {mac}")
        print(f"Добавлено: {datetime.now().strftime('%d.%m.%Y %H:%M')}")
    
    def add_to_whitelist(self, device):
        """Добавление существующего устройства в белый список"""
        self.ui.clear()
        self.ui.print_header("ДОБАВЛЕНИЕ В БЕЛЫЙ СПИСОК")
        
        mac = device.get('mac', '')
        hostname = device.get('hostname', 'Устройство')
        
        if not mac:
            self.ui.print_error("У устройства нет MAC-адреса")
            return
        
        print(f"Вы добавляете устройство в белый список:")
        print(f"   Устройство: {hostname}")
        print(f"   MAC: {mac}")
        print(f"   Производитель: {device.get('vendor', 'Неизвестно')}")
        
        print("\nУстройства в белом списке:")
        print("   • Не будут отображаться как подозрительные")
        print("   • Не будут предлагаться для блокировки")
        print("   • Будут помечены как безопасные")
        
        # Проверяем, нет ли уже такого MAC
        whitelist = self.config.get('whitelist', [])
        for whitelist_device in whitelist:
            if whitelist_device.get('mac', '').lower() == mac.lower():
                self.ui.print_warning("Это устройство уже в белом списке")
                return
        
        # Запрос имени для устройства
        friendly_name = self.ui.get_input(f"\nВведите понятное имя для устройства (по умолчанию '{hostname}'): ", hostname)
        
        # Запрос типа устройства
        print("\nВыберите тип устройства:")
        print("   1. Смартфон/Планшет")
        print("   2. Ноутбук/Компьютер")
        print("   3. Телевизор/Медиаплеер")
        print("   4. Игровая приставка")
        print("   5. Умное устройство")
        print("   6. Принтер")
        print("   7. Сетевое оборудование")
        print("   8. Другое")
        
        type_choice = self.ui.get_input("Выберите номер типа: ")
        
        device_types = {
            '1': 'Смартфон/Планшет',
            '2': 'Ноутбук/Компьютер',
            '3': 'Телевизор/Медиаплеер',
            '4': 'Игровая приставка',
            '5': 'Умное устройство',
            '6': 'Принтер',
            '7': 'Сетевое оборудование',
            '8': 'Другое'
        }
        
        device_type = device_types.get(type_choice, 'Другое')
        
        # Запрос владельца
        owner = self.ui.get_input("Введите имя владельца (например: 'Мой телефон', 'Телевизор в гостиной'): ", "Я")
        
        # Добавляем в белый список
        whitelist.append({
            'mac': mac.lower(),
            'friendly_name': friendly_name,
            'original_hostname': hostname,
            'type': device_type,
            'owner': owner,
            'vendor': device.get('vendor', ''),
            'added_date': datetime.now().isoformat(),
            'last_seen': datetime.now().isoformat()
        })
        
        self.config['whitelist'] = whitelist
        self.files.save_config(self.config)
        
        self.ui.print_success(f"Устройство '{friendly_name}' добавлено в белый список!")
        print(f"Тип: {device_type}")
        print(f"Владелец: {owner}")
        print(f"Добавлено: {datetime.now().strftime('%d.%m.%Y %H:%M')}")
    
    def add_to_whitelist_from_list(self, devices):
        """Добавление устройства в белый список из списка"""
        self.ui.clear()
        self.ui.print_header("ДОБАВЛЕНИЕ УСТРОЙСТВА ИЗ СПИСКА")
        
        if not devices:
            self.ui.print_error("Нет данных об устройствах")
            return
        
        # Показываем список устройств
        print("Выберите устройство для добавления в белый список:\n")
        
        whitelist = self.config.get('whitelist', [])
        whitelist_macs = {device.get('mac', '').lower() for device in whitelist}
        
        available_devices = []
        for i, device in enumerate(devices, 1):
            mac = device.get('mac', '')
            if mac and mac.lower() not in whitelist_macs:
                hostname = device.get('hostname', 'Устройство')
                vendor = device.get('vendor', 'Неизвестно')
                active = "[АКТИВНО]" if device.get('active') else "[НЕАКТИВНО]"
                
                print(f"{i}. {active} {hostname}")
                print(f"   MAC: {mac}")
                print(f"   Производитель: {vendor}")
                print()
                
                available_devices.append((i, device))
        
        if not available_devices:
            self.ui.print_warning("Все устройства уже в белом списке")
            time.sleep(2)
            return
        
        try:
            choice = int(self.ui.get_input(f"\nВыберите номер устройства (1-{len(available_devices)}) или 0 для отмены: "))
            
            if choice == 0:
                return
            
            # Находим выбранное устройство
            selected_device = None
            for idx, device in available_devices:
                if idx == choice:
                    selected_device = device
                    break
            
            if selected_device:
                self.add_to_whitelist(selected_device)
            else:
                self.ui.print_error("Неверный номер устройства")
                
        except ValueError:
            self.ui.print_error("Введите число")
    
    def edit_whitelist_device(self, whitelist):
        """Редактирование устройства в белом списке"""
        if not whitelist:
            self.ui.print_warning("Белый список пуст")
            return
        
        self.ui.clear()
        self.ui.print_header("РЕДАКТИРОВАНИЕ УСТРОЙСТВА")
        
        print("Выберите устройство для редактирования:\n")
        for i, device in enumerate(whitelist, 1):
            friendly_name = device.get('friendly_name', 'Устройство')
            mac = device.get('mac', 'Н/Д')[:17]
            
            print(f"{i}. {friendly_name}")
            print(f"   MAC: {mac}")
            print()
        
        try:
            choice = int(self.ui.get_input(f"Выберите номер устройства (1-{len(whitelist)}) или 0 для отмены: "))
            
            if choice == 0:
                return
            
            if 1 <= choice <= len(whitelist):
                device = whitelist[choice - 1]
                old_name = device.get('friendly_name', 'Устройство')
                
                print(f"\nРедактирование: {old_name}")
                
                # Новое имя
                new_name = self.ui.get_input(f"Новое имя устройства (по умолчанию '{old_name}'): ", old_name)
                device['friendly_name'] = new_name
                
                # Новый владелец
                old_owner = device.get('owner', 'Я')
                new_owner = self.ui.get_input(f"Новый владелец (по умолчанию '{old_owner}'): ", old_owner)
                device['owner'] = new_owner
                
                # Сохраняем изменения
                self.config['whitelist'] = whitelist
                self.files.save_config(self.config)
                
                self.ui.print_success(f"Устройство '{new_name}' обновлено!")
                
            else:
                self.ui.print_error("Неверный номер")
                
        except ValueError:
            self.ui.print_error("Введите число")
    
    def remove_from_whitelist(self, whitelist):
        """Удаление устройства из белого списка"""
        if not whitelist:
            self.ui.print_warning("Белый список пуст")
            return
        
        self.ui.clear()
        self.ui.print_header("УДАЛЕНИЕ УСТРОЙСТВА ИЗ БЕЛОГО СПИСКА")
        
        print("Выберите устройство для удаления:\n")
        for i, device in enumerate(whitelist, 1):
            friendly_name = device.get('friendly_name', 'Устройство')
            mac = device.get('mac', 'Н/Д')[:17]
            owner = device.get('owner', 'Не указано')
            
            print(f"{i}. {friendly_name}")
            print(f"   MAC: {mac}")
            print(f"   Владелец: {owner}")
            print()
        
        try:
            choice = int(self.ui.get_input(f"Выберите номер устройства (1-{len(whitelist)}) или 0 для отмены: "))
            
            if choice == 0:
                return
            
            if 1 <= choice <= len(whitelist):
                device = whitelist[choice - 1]
                device_name = device.get('friendly_name', 'Устройство')
                
                confirm = self.ui.get_input(f"Вы уверены, что хотите удалить '{device_name}'? (y/n): ").lower()
                
                if confirm == 'y':
                    removed_device = whitelist.pop(choice - 1)
                    self.config['whitelist'] = whitelist
                    self.files.save_config(self.config)
                    
                    self.ui.print_success(f"Устройство '{device_name}' удалено из белого списка!")
                else:
                    self.ui.print_info("Удаление отменено")
            else:
                self.ui.print_error("Неверный номер")
                
        except ValueError:
            self.ui.print_error("Введите число")
    
    def clear_whitelist(self):
        """Очистка белого списка"""
        whitelist = self.config.get('whitelist', [])
        
        if not whitelist:
            self.ui.print_warning("Белый список уже пуст")
            return
        
        self.ui.clear()
        self.ui.print_header("ОЧИСТКА БЕЛОГО СПИСКА")
        
        print(f"ВЫ СОБИРАЕТЕСЬ УДАЛИТЬ ВСЕ {len(whitelist)} УСТРОЙСТВ ИЗ БЕЛОГО СПИСКА!")
        print("\nПосле очистки:")
        print("   • Все устройства будут снова проверяться")
        print("   • Ваши устройства могут быть помечены как подозрительные")
        print("   • Вам нужно будет снова добавить свои устройства")
        
        confirm = self.ui.get_input("\nДЛЯ ПОДТВЕРЖДЕНИЯ ВВЕДИТЕ 'УДАЛИТЬ ВСЕ': ")
        
        if confirm != 'УДАЛИТЬ ВСЕ':
            self.ui.print_info("Очистка отменена")
            return
        
        # Сохраняем резервную копию
        backup = {
            'whitelist_backup': whitelist,
            'backup_date': datetime.now().isoformat(),
            'backup_size': len(whitelist)
        }
        
        self.config['whitelist_backup'] = backup
        
        # Очищаем белый список
        self.config['whitelist'] = []
        self.files.save_config(self.config)
        
        self.ui.print_success(f"Белый список очищен! Удалено {len(whitelist)} устройств")
        print("Создана резервная копия в настройках программы")
    
    def run_monitoring_loop(self):
        """Запуск цикла мониторинга"""
        self.ui.print_success("Запуск мониторинга...")
        
        last_scan_time = 0
        
        while self.running:
            current_time = time.time()
            
            # Обработка клавиш
            key_action = self.commands.process_single_key()
            
            if key_action == 'menu':
                self.show_main_menu()
                continue
            elif key_action == 'pause':
                self.paused = not self.paused
                status = "приостановлен" if self.paused else "возобновлен"
                self.ui.print_info(f"Мониторинг {status}")
            elif key_action == 'scan':
                self.scan_networks()
                last_scan_time = current_time
            elif key_action == 'exit':
                self.running = False
                break
            
            # Проверка паузы
            if self.paused:
                time.sleep(0.1)
                continue
            
            # Автоматическое сканирование
            if current_time - last_scan_time >= self.scan_interval:
                networks = self.scan_networks()
                
                # Отображение статуса
                scan_data = {
                    'timestamp': datetime.now().strftime('%H:%M:%S'),
                    'scan_id': self.scan_count
                }
                self.ui.display_status(
                    scan_data, 
                    networks, 
                    self.targets, 
                    self.scan_interval
                )
                
                last_scan_time = current_time
            
            time.sleep(0.1)
    
    def run(self):
        """Запуск программы"""
        try:
            # Начальное сканирование
            self.ui.print_info("Выполняю начальное сканирование...")
            self.scan_networks()
            
            # Главный цикл
            self.run_monitoring_loop()
            
        except KeyboardInterrupt:
            self.ui.print_warning("Мониторинг прерван")
        except Exception as e:
            self.ui.print_error(f"Ошибка в главном цикле: {e}")
        finally:
            # Сохранение данных перед выходом
            self.save_settings()
            self.ui.print_success("Данные сохранены")
            self.ui.print_info("Программа завершена")