"""Модуль для анализа текущей сети и обнаружения устройств"""
import os
import re
import subprocess
import platform
import psutil
import time
from datetime import datetime
from collections import defaultdict
import socket
import threading

class NetworkAnalyzer:
    """Анализатор текущей сети и подключенных устройств"""
    
    def __init__(self):
        self.system = platform.system()
        self.encoding = 'cp866' if self.system == 'Windows' else 'utf-8'
        self.device_cache = {}
        self.traffic_history = defaultdict(list)
        self.max_history = 60  # Храним статистику за последние 60 секунд
        
    def get_current_network_info(self):
        """Получение информации о текущей подключенной сети"""
        if self.system == "Windows":
            return self._get_windows_network_info()
        else:
            return self._get_linux_network_info()
    
    def _get_windows_network_info(self):
        """Информация о сети для Windows"""
        try:
            # Получаем информацию о текущем подключении
            result = subprocess.run(
                ['netsh', 'wlan', 'show', 'interfaces'],
                capture_output=True,
                text=True,
                encoding=self.encoding,
                timeout=5
            )
            output = result.stdout
            
            info = {}
            lines = output.split('\n')
            for line in lines:
                if ':' in line:
                    key, value = line.split(':', 1)
                    key = key.strip()
                    value = value.strip()
                    if key == 'Имя профиля' or key == 'Profile name':
                        info['profile'] = value
                    elif key == 'SSID':
                        info['ssid'] = value
                    elif key == 'BSSID':
                        info['bssid'] = value
                    elif key == 'Сигнал' or key == 'Signal':
                        # Извлекаем процент
                        match = re.search(r'(\d+)%', value)
                        if match:
                            info['signal'] = int(match.group(1))
                    elif key == 'Канал' or key == 'Channel':
                        info['channel'] = value
                    elif key == 'Скорость передачи' or key == 'Receive rate':
                        # Извлекаем число
                        match = re.search(r'(\d+)', value)
                        if match:
                            info['rx_rate'] = int(match.group(1))
                    elif key == 'Скорость приема' or key == 'Transmit rate':
                        match = re.search(r'(\d+)', value)
                        if match:
                            info['tx_rate'] = int(match.group(1))
                    elif key == 'Аутентификация' or key == 'Authentication':
                        info['authentication'] = value
                    elif key == 'Шифрование' or key == 'Encryption':
                        info['encryption'] = value
            return info
        except Exception as e:
            print(f"[ОШИБКА] Не удалось получить информацию о сети: {e}")
            return {}
    
    def _get_linux_network_info(self):
        """Информация о сети для Linux"""
        info = {}
        try:
            # Получаем SSID
            result = subprocess.run(
                ['iwgetid', '-r'],
                capture_output=True,
                text=True,
                encoding=self.encoding,
                timeout=5
            )
            info['ssid'] = result.stdout.strip()
            
            # Получаем BSSID и сигнал
            result = subprocess.run(
                ['iwconfig'],
                capture_output=True,
                text=True,
                encoding=self.encoding,
                timeout=5
            )
            output = result.stdout
            
            for line in output.split('\n'):
                if 'Access Point:' in line:
                    match = re.search(r'Access Point: ([0-9A-Fa-f:]+)', line)
                    if match:
                        info['bssid'] = match.group(1)
                elif 'Signal level=' in line:
                    match = re.search(r'Signal level=(-?\d+)', line)
                    if match:
                        # Преобразуем dBm в проценты
                        dbm = int(match.group(1))
                        info['signal'] = self._dbm_to_percent(dbm)
                elif 'Frequency:' in line:
                    match = re.search(r'Frequency:(\d+\.\d+)', line)
                    if match:
                        freq = float(match.group(1))
                        info['channel'] = self._frequency_to_channel(freq)
            
            return info
        except Exception as e:
            print(f"[ОШИБКА] Не удалось получить информацию о сети: {e}")
            return {}
    
    def _dbm_to_percent(self, dbm):
        """Преобразование dBm в проценты"""
        if dbm >= -50:
            return 100
        elif dbm <= -100:
            return 0
        else:
            return 2 * (dbm + 100)
    
    def _frequency_to_channel(self, freq):
        """Преобразование частоты в канал"""
        if 2.4 <= freq <= 2.5:
            return int((freq - 2.4) * 1000 / 5) + 1
        elif 5.0 <= freq <= 5.9:
            return int((freq - 5.0) * 1000 / 5) + 36
        else:
            return 0
    
    def discover_devices(self):
        """Обнаружение всех устройств в сети"""
        devices = []
        
        # Получаем IP-адрес сети
        gateway_ip = self._get_gateway_ip()
        if not gateway_ip:
            return devices
        
        # Определяем подсеть
        subnet = self._get_subnet(gateway_ip)
        
        if self.system == "Windows":
            devices = self._arp_scan_windows(subnet)
        else:
            devices = self._arp_scan_linux(subnet)
        
        # Добавляем информацию о производителе по OUI
        for device in devices:
            device['vendor'] = self._get_vendor_by_mac(device.get('mac', ''))
            device['distance'] = self._estimate_distance(device.get('signal', 0))
            
            # Определяем тип устройства
            device['type'] = self._guess_device_type(device['vendor'], device.get('hostname', ''))
        
        return devices
    
    def _get_gateway_ip(self):
        """Получение IP-адреса шлюза"""
        try:
            # Для Windows
            if self.system == "Windows":
                result = subprocess.run(
                    ['ipconfig'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=5
                )
                output = result.stdout
                
                for line in output.split('\n'):
                    if 'Основной шлюз' in line or 'Default Gateway' in line:
                        match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                        if match:
                            return match.group(1)
            else:
                # Для Linux
                result = subprocess.run(
                    ['ip', 'route', 'show', 'default'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=5
                )
                output = result.stdout
                match = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', output)
                if match:
                    return match.group(1)
        except:
            pass
        return None
    
    def _get_subnet(self, gateway_ip):
        """Получение подсети"""
        # Упрощенный метод - берем первые три октета
        parts = gateway_ip.split('.')
        if len(parts) >= 3:
            return f"{parts[0]}.{parts[1]}.{parts[2]}."
        return gateway_ip
    
    def _arp_scan_windows(self, subnet):
        """ARP-сканирование для Windows"""
        devices = []
        
        try:
            # Выполняем ARP-сканирование
            for i in range(1, 255):
                ip = f"{subnet}{i}"
                
                # Пинг устройства
                result = subprocess.run(
                    ['ping', '-n', '1', '-w', '100', ip],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=1,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                
                # После пинга проверяем ARP-таблицу
                if result.returncode == 0 or "Ответ" in result.stdout:
                    time.sleep(0.01)  # Небольшая задержка
            
            # Читаем ARP-таблицу
            result = subprocess.run(
                ['arp', '-a'],
                capture_output=True,
                text=True,
                encoding=self.encoding,
                timeout=5
            )
            output = result.stdout
            
            # Парсим ARP-таблицу
            for line in output.split('\n'):
                if line.strip() and ':' in line and '-' in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        ip = parts[0]
                        mac = parts[1].replace('-', ':').lower()
                        
                        # Пропускаем широковещательные адреса
                        if mac != 'ff:ff:ff:ff:ff:ff':
                            # Получаем имя хоста
                            hostname = self._get_hostname(ip)
                            
                            # Определяем активность
                            is_active = self._check_device_active(ip)
                            
                            devices.append({
                                'ip': ip,
                                'mac': mac,
                                'hostname': hostname,
                                'active': is_active,
                                'last_seen': datetime.now(),
                                'signal': 0  # Будет определено позже
                            })
        except Exception as e:
            print(f"[ОШИБКА] Ошибка ARP-сканирования: {e}")
        
        return devices
    
    def _arp_scan_linux(self, subnet):
        """ARP-сканирование для Linux"""
        devices = []
        
        try:
            # Используем arp-scan если установлен
            result = subprocess.run(
                ['which', 'arp-scan'],
                capture_output=True,
                text=True,
                encoding=self.encoding,
                timeout=5
            )
            
            if result.returncode == 0:
                # Используем arp-scan
                result = subprocess.run(
                    ['sudo', 'arp-scan', '--localnet'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=10
                )
                output = result.stdout
                
                for line in output.split('\n'):
                    if re.match(r'\d+\.\d+\.\d+\.\d+\s+', line):
                        parts = line.split()
                        if len(parts) >= 2:
                            ip = parts[0]
                            mac = parts[1].lower()
                            
                            hostname = self._get_hostname(ip)
                            is_active = self._check_device_active(ip)
                            
                            devices.append({
                                'ip': ip,
                                'mac': mac,
                                'hostname': hostname,
                                'active': is_active,
                                'last_seen': datetime.now(),
                                'signal': 0
                            })
            else:
                # Используем nmap если установлен
                result = subprocess.run(
                    ['which', 'nmap'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=5
                )
                
                if result.returncode == 0:
                    result = subprocess.run(
                        ['sudo', 'nmap', '-sn', f'{subnet}0/24'],
                        capture_output=True,
                        text=True,
                        encoding=self.encoding,
                        timeout=30
                    )
                    output = result.stdout
                    
                    # Парсим вывод nmap
                    current_ip = None
                    for line in output.split('\n'):
                        if 'Nmap scan report for' in line:
                            match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                            if match:
                                current_ip = match.group(1)
                        elif 'MAC Address:' in line and current_ip:
                            match = re.search(r'MAC Address: ([0-9A-F:]+)', line, re.IGNORECASE)
                            if match:
                                mac = match.group(1).lower()
                                hostname = self._get_hostname(current_ip)
                                is_active = True
                                
                                devices.append({
                                    'ip': current_ip,
                                    'mac': mac,
                                    'hostname': hostname,
                                    'active': is_active,
                                    'last_seen': datetime.now(),
                                    'signal': 0
                                })
                                current_ip = None
        except Exception as e:
            print(f"[ОШИБКА] Ошибка ARP-сканирования: {e}")
        
        return devices
    
    def _get_hostname(self, ip):
        """Получение имени хоста по IP"""
        try:
            result = subprocess.run(
                ['nslookup', ip],
                capture_output=True,
                text=True,
                encoding=self.encoding,
                timeout=2
            )
            output = result.stdout
            
            for line in output.split('\n'):
                if 'name =' in line.lower():
                    match = re.search(r'name = (.+)\.?$', line)
                    if match:
                        return match.group(1)
            
            # Пробуем через socket
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                return hostname
            except:
                return ip
        except:
            return ip
    
    def _check_device_active(self, ip):
        """Проверка активности устройства"""
        try:
            if self.system == "Windows":
                result = subprocess.run(
                    ['ping', '-n', '1', '-w', '100', ip],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=1,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                return result.returncode == 0 or "Ответ" in result.stdout
            else:
                result = subprocess.run(
                    ['ping', '-c', '1', '-W', '1', ip],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=1
                )
                return result.returncode == 0
        except:
            return False
    
    def _get_vendor_by_mac(self, mac):
        """Определение производителя по MAC-адресу"""
        # База OUI (первые 6 символов MAC)
        oui_database = {
            '00:0c:29': 'VMware',
            '00:15:5d': 'Microsoft Hyper-V',
            '00:50:56': 'VMware',
            '00:1a:11': 'Google',
            '00:1e:65': 'LG Electronics',
            '00:23:7d': 'Nokia',
            '00:24:d7': 'Samsung',
            '00:26:bb': 'Apple',
            '00:1d:4f': 'Roku',
            '00:13:e8': 'Nintendo',
            '00:22:5f': 'D-Link',
            '00:1b:21': 'Huawei',
            '00:1c:c0': 'TP-Link',
            '00:19:e3': 'NETGEAR',
            '00:1f:1f': 'Linksys',
            '00:21:29': 'Intel',
            '00:25:00': 'Dell',
            '00:26:55': 'ASUS',
            '00:24:8c': 'Acer',
            '00:1d:72': 'HP',
            '00:17:31': 'Sony',
            '00:0d:4b': 'Roku',
            '00:1a:11': 'Google',
            '00:1c:b3': 'Belkin',
            'b4:2e:99': 'Google',
            '28:f0:76': 'TP-Link',
            '80:3f:5d': 'Wistron',
            'd4:38:9c': 'Samsung',
            'ac:bc:32': 'Apple',
            'f0:18:98': 'Apple',
            'dc:a6:32': 'Apple',
            '10:9a:dd': 'Apple',
            'c8:85:50': 'Apple',
            'c0:cc:f8': 'Apple',
            '94:b8:6d': 'Xiaomi',
            '00:9e:c8': 'Xiaomi',
            '28:6c:07': 'Xiaomi',
            '14:f6:5a': 'Huawei',
            '8c:85:80': 'Huawei',
            'c4:0b:cb': 'Huawei',
            '34:29:8f': 'LG',
            'e0:50:8b': 'LG',
            '58:48:22': 'LG',
        }
        
        if mac:
            oui = mac[:8].upper()  # Первые 8 символов
            for prefix, vendor in oui_database.items():
                if oui.startswith(prefix):
                    return vendor
        
        return "Неизвестный производитель"
    
    def _estimate_distance(self, signal_strength):
        """Оценка расстояния до устройства по уровню сигнала"""
        if not signal_strength:
            return "Неизвестно"
        
        # Очень приблизительная оценка (в метрах)
        if signal_strength >= 80:
            return "0-5 метров"
        elif signal_strength >= 70:
            return "5-10 метров"
        elif signal_strength >= 60:
            return "10-15 метров"
        elif signal_strength >= 50:
            return "15-20 метров"
        elif signal_strength >= 40:
            return "20-25 метров"
        elif signal_strength >= 30:
            return "25-30 метров"
        elif signal_strength >= 20:
            return "30-40 метров"
        elif signal_strength >= 10:
            return "40-50 метров"
        else:
            return "Более 50 метров"
    
    def _guess_device_type(self, vendor, hostname):
        """Определение типа устройства"""
        hostname_lower = hostname.lower()
        vendor_lower = vendor.lower()
        
        # Телефоны и планшеты
        phone_keywords = ['iphone', 'android', 'mobile', 'phone', 'samsung galaxy', 'xiaomi', 'huawei', 'oppo', 'vivo', 'realme']
        for keyword in phone_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "📱 Смартфон/Планшет"
        
        # Ноутбуки и компьютеры
        pc_keywords = ['pc', 'laptop', 'notebook', 'computer', 'desktop', 'macbook', 'lenovo', 'dell', 'hp', 'asus', 'acer', 'msi', 'toshiba']
        for keyword in pc_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "💻 Ноутбук/ПК"
        
        # Телевизоры и медиаплееры
        tv_keywords = ['tv', 'television', 'smarttv', 'roku', 'chromecast', 'firetv', 'appletv', 'androidtv']
        for keyword in tv_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "📺 Телевизор/Медиаплеер"
        
        # Игровые консоли
        game_keywords = ['playstation', 'xbox', 'nintendo', 'switch', 'ps4', 'ps5', 'xboxone']
        for keyword in game_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "🎮 Игровая консоль"
        
        # Умные устройства
        iot_keywords = ['iot', 'smart', 'home', 'alexa', 'google home', 'nest', 'ring', 'philips hue', 'yeelight']
        for keyword in iot_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "🏠 Умное устройство"
        
        # Принтеры
        printer_keywords = ['printer', 'epson', 'canon', 'hp printer', 'brother']
        for keyword in printer_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "🖨️ Принтер"
        
        # Роутеры и точки доступа
        router_keywords = ['router', 'ap', 'accesspoint', 'tplink', 'dlink', 'netgear', 'asus router']
        for keyword in router_keywords:
            if keyword in hostname_lower or keyword in vendor_lower:
                return "📡 Роутер/Точка доступа"
        
        return "🔌 Сетевое устройство"
    
    def measure_traffic(self, interval=10):
        """Измерение трафика за указанный интервал"""
        try:
            # Получаем статистику по всем интерфейсам
            old_stats = psutil.net_io_counters(pernic=True)
            
            # Ждем указанный интервал
            time.sleep(interval)
            
            # Получаем новую статистику
            new_stats = psutil.net_io_counters(pernic=True)
            
            traffic_info = {}
            
            # Сравниваем статистику
            for interface in old_stats:
                if interface in new_stats:
                    old = old_stats[interface]
                    new = new_stats[interface]
                    
                    bytes_sent = new.bytes_sent - old.bytes_sent
                    bytes_recv = new.bytes_recv - old.bytes_recv
                    packets_sent = new.packets_sent - old.packets_sent
                    packets_recv = new.packets_recv - old.packets_recv
                    
                    # Переводим в КБ/с
                    kb_sent = bytes_sent / 1024 / interval
                    kb_recv = bytes_recv / 1024 / interval
                    
                    traffic_info[interface] = {
                        'bytes_sent': bytes_sent,
                        'bytes_recv': bytes_recv,
                        'packets_sent': packets_sent,
                        'packets_recv': packets_recv,
                        'kb_sent_per_sec': kb_sent,
                        'kb_recv_per_sec': kb_recv,
                        'total_kb_per_sec': kb_sent + kb_recv
                    }
            
            return traffic_info
        except Exception as e:
            print(f"[ОШИБКА] Не удалось измерить трафик: {e}")
            return {}
    
    def block_device_temp(self, mac_address, seconds=10):
        """Временная блокировка устройства по MAC-адресу"""
        try:
            print(f"[БЛОКИРОВКА] Блокируем устройство {mac_address} на {seconds} секунд...")
            
            if self.system == "Windows":
                # Для Windows используем netsh или PowerShell
                result = subprocess.run(
                    ['powershell', '-Command', 
                     f'New-NetFirewallRule -DisplayName "Block_{mac_address}" '
                     f'-Direction Inbound -Action Block -RemoteAddress {mac_address}'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=5,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                
                if result.returncode == 0:
                    print(f"[УСПЕХ] Устройство заблокировано на {seconds} секунд")
                    
                    # Таймер для разблокировки
                    def unblock():
                        time.sleep(seconds)
                        subprocess.run(
                            ['powershell', '-Command', 
                             f'Remove-NetFirewallRule -DisplayName "Block_{mac_address}"'],
                            capture_output=True,
                            text=True,
                            encoding=self.encoding,
                            timeout=5,
                            creationflags=subprocess.CREATE_NO_WINDOW
                        )
                        print(f"[РАЗБЛОКИРОВКА] Устройство {mac_address} разблокировано")
                    
                    threading.Thread(target=unblock, daemon=True).start()
                    return True
                else:
                    print("[ОШИБКА] Не удалось заблокировать устройство")
                    return False
            
            else:
                # Для Linux используем iptables
                # Блокируем
                subprocess.run(
                    ['sudo', 'iptables', '-A', 'INPUT', '-m', 'mac', 
                     '--mac-source', mac_address, '-j', 'DROP'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=5
                )
                
                subprocess.run(
                    ['sudo', 'iptables', '-A', 'FORWARD', '-m', 'mac',
                     '--mac-source', mac_address, '-j', 'DROP'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=5
                )
                
                print(f"[УСПЕХ] Устройство заблокировано на {seconds} секунд")
                
                # Таймер для разблокировки
                def unblock():
                    time.sleep(seconds)
                    subprocess.run(
                        ['sudo', 'iptables', '-D', 'INPUT', '-m', 'mac',
                         '--mac-source', mac_address, '-j', 'DROP'],
                        capture_output=True,
                        text=True,
                        encoding=self.encoding,
                        timeout=5
                    )
                    
                    subprocess.run(
                        ['sudo', 'iptables', '-D', 'FORWARD', '-m', 'mac',
                         '--mac-source', mac_address, '-j', 'DROP'],
                        capture_output=True,
                        text=True,
                        encoding=self.encoding,
                        timeout=5
                    )
                    
                    print(f"[РАЗБЛОКИРОВКА] Устройство {mac_address} разблокировано")
                
                threading.Thread(target=unblock, daemon=True).start()
                return True
                
        except Exception as e:
            print(f"[ОШИБКА] Не удалось заблокировать устройство: {e}")
            return False
    
    def analyze_network_health(self):
        """Анализ здоровья сети"""
        health_report = {
            'issues': [],
            'recommendations': [],
            'score': 100  # Начальный балл
        }
        
        # Получаем информацию о текущей сети
        network_info = self.get_current_network_info()
        
        if not network_info:
            health_report['issues'].append("Не удалось определить сеть")
            health_report['score'] -= 30
            return health_report
        
        # Проверка силы сигнала
        signal = network_info.get('signal', 0)
        if signal < 30:
            health_report['issues'].append(f"Слабый сигнал: {signal}%")
            health_report['recommendations'].append("Приблизьтесь к роутеру или переместите роутер")
            health_report['score'] -= 20
        
        if signal < 50:
            health_report['issues'].append("Средний уровень сигнала")
            health_report['recommendations'].append("Проверьте, нет ли помех от других устройств")
            health_report['score'] -= 10
        
        # Проверка скорости
        rx_rate = network_info.get('rx_rate', 0)
        tx_rate = network_info.get('tx_rate', 0)
        
        if rx_rate < 10 or tx_rate < 10:
            health_report['issues'].append("Низкая скорость соединения")
            health_report['recommendations'].append("Перезагрузите роутер")
            health_report['score'] -= 15
        
        # Проверка безопасности
        auth = network_info.get('authentication', '').lower()
        if 'wep' in auth or 'open' in auth:
            health_report['issues'].append("Небезопасное соединение")
            health_report['recommendations'].append("Измените тип безопасности на WPA2/WPA3")
            health_report['score'] -= 25
        
        # Проверка перегрузки канала
        if 'channel' in network_info:
            channel = network_info['channel']
            # Популярные каналы могут быть перегружены
            if channel in ['1', '6', '11']:
                health_report['issues'].append(f"Канал {channel} может быть перегружен")
                health_report['recommendations'].append("Попробуйте переключиться на другой канал")
                health_report['score'] -= 5
        
        # Если нет проблем
        if health_report['score'] >= 90:
            health_report['recommendations'].append("✅ Сеть в хорошем состоянии")
        
        return health_report