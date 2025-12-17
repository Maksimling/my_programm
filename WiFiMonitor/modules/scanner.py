"""Модуль сканирования Wi-Fi сетей"""

import subprocess
import re
from datetime import datetime
import platform

class WiFiScanner:
    """Класс для сканирования Wi-Fi сетей"""
    
    def __init__(self, encoding='cp866'):
        self.encoding = encoding
        self.system = platform.system()
        
    def scan_networks_detailed(self):
        """
        Сканирование сетей с детальной информацией
        Возвращает список сетей с полной информацией
        """
        try:
            if self.system == "Windows":
                result = subprocess.run(
                    ['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                    capture_output=True,
                    text=True,
                    encoding=self.encoding,
                    timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                return self._parse_netsh_output(result.stdout)
            else:
                # Для Linux/Mac
                result = subprocess.run(
                    ['iwlist', 'scan'],
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    timeout=10
                )
                return self._parse_iwlist_output(result.stdout)
            
        except subprocess.TimeoutExpired:
            print("[ОШИБКА] Таймаут сканирования")
            return []
        except Exception as e:
            print(f"[ОШИБКА] Ошибка сканирования: {e}")
            return []
    
    def _parse_netsh_output(self, output):
        """Парсинг вывода netsh для русской версии Windows"""
        networks = []
        current_network = None
        current_bssid = None
        
        lines = output.split('\n')
        
        for i, line in enumerate(lines):
            line = line.strip()
            
            # Начало новой сети (SSID X: Название)
            if line.startswith('SSID') and ':' in line:
                if current_network:
                    # Добавляем последний BSSID если есть
                    if current_bssid:
                        current_network['bssid_list'].append(current_bssid)
                        current_bssid = None
                    networks.append(current_network)
                
                # Извлекаем SSID
                parts = line.split(':', 1)
                ssid = parts[1].strip() if len(parts) > 1 else ''
                
                current_network = {
                    'ssid': ssid,
                    'bssid_list': [],
                    'signal': 0,
                    'channel': 0,
                    'radio_type': 'Неизвестно',
                    'authentication': 'Неизвестно',
                    'encryption': 'Неизвестно',
                    'network_type': 'Инфраструктура'  # по умолчанию
                }
            
            # Тип сети
            elif current_network and 'Тип сети:' in line:
                parts = line.split(':', 1)
                if len(parts) > 1:
                    current_network['network_type'] = parts[1].strip()
            
            # Проверка подлинности (аутентификация)
            elif current_network and 'Проверка подлинности:' in line:
                parts = line.split(':', 1)
                if len(parts) > 1:
                    auth = parts[1].strip()
                    current_network['authentication'] = self._normalize_auth(auth)
            
            # Шифрование
            elif current_network and 'Шифрование:' in line:
                parts = line.split(':', 1)
                if len(parts) > 1:
                    current_network['encryption'] = parts[1].strip()
            
            # BSSID
            elif current_network and line.startswith('BSSID'):
                # Если уже есть BSSID, добавляем его
                if current_bssid:
                    current_network['bssid_list'].append(current_bssid)
                
                # Извлекаем MAC-адрес
                parts = line.split(':', 1)
                if len(parts) > 1:
                    mac = parts[1].strip()
                    # Проверяем формат MAC-адреса
                    mac_match = re.match(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', mac)
                    if mac_match:
                        current_bssid = {
                            'mac': mac.lower(),
                            'signal': 0,
                            'channel': 0,
                            'radio_type': 'Неизвестно'
                        }
            
            # Сигнал внутри BSSID
            elif current_bssid and 'Сигнал:' in line:
                parts = line.split(':', 1)
                if len(parts) > 1:
                    signal_str = parts[1].strip()
                    # Извлекаем число процентов
                    signal_match = re.search(r'(\d+)%', signal_str)
                    if signal_match:
                        signal = int(signal_match.group(1))
                        current_bssid['signal'] = signal
                        # Обновляем максимальный сигнал сети
                        if signal > current_network['signal']:
                            current_network['signal'] = signal
            
            # Тип радио внутри BSSID
            elif current_bssid and 'Тип радио:' in line:
                parts = line.split(':', 1)
                if len(parts) > 1:
                    current_bssid['radio_type'] = parts[1].strip()
            
            # Канал внутри BSSID
            elif current_bssid and 'Канал:' in line:
                parts = line.split(':', 1)
                if len(parts) > 1:
                    channel_str = parts[1].strip()
                    # Извлекаем число
                    channel_match = re.search(r'(\d+)', channel_str)
                    if channel_match:
                        channel = int(channel_match.group(1))
                        current_bssid['channel'] = channel
                        current_network['channel'] = channel
        
        # Добавляем последнюю сеть
        if current_network:
            if current_bssid:
                current_network['bssid_list'].append(current_bssid)
            networks.append(current_network)
        
        return networks
    
    def _normalize_auth(self, auth):
        """Нормализация строки аутентификации"""
        auth_lower = auth.lower()
        
        # Русские варианты
        if 'wpa2-personal' in auth_lower or 'wpa2-персональная' in auth_lower:
            return 'WPA2-Personal'
        elif 'wpa2-enterprise' in auth_lower or 'wpa2-предприятие' in auth_lower:
            return 'WPA2-Enterprise'
        elif 'wpa-personal' in auth_lower or 'wpa-персональная' in auth_lower:
            return 'WPA-Personal'
        elif 'wpa3' in auth_lower:
            return 'WPA3'
        elif 'wpa2' in auth_lower:
            return 'WPA2'
        elif 'wpa' in auth_lower:
            return 'WPA'
        elif 'wep' in auth_lower:
            return 'WEP'
        elif any(keyword in auth_lower for keyword in ['open', 'открытая', 'открытый', 'нет']):
            return 'OPEN'
        else:
            return auth
    
    def _parse_iwlist_output(self, output):
        """Парсинг вывода iwlist для Linux"""
        networks = []
        # Упрощенная реализация для Linux
        lines = output.split('\n')
        current_network = None
        
        for line in lines:
            line = line.strip()
            
            if 'Cell' in line and 'Address' in line:
                if current_network:
                    networks.append(current_network)
                
                current_network = {
                    'ssid': '',
                    'bssid_list': [],
                    'signal': 0,
                    'channel': 0,
                    'authentication': 'Неизвестно',
                    'encryption': 'Неизвестно'
                }
        
        if current_network:
            networks.append(current_network)
        
        return networks