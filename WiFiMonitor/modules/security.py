"""Модуль анализа безопасности Wi-Fi сетей"""

import re
from collections import defaultdict

class SecurityAnalyzer:
    """Класс для анализа безопасности сетей"""
    
    # Улучшенные уровни безопасности
    SECURITY_LEVELS = {
        'WPA3': 5,
        'WPA2-Enterprise': 5,
        'WPA2/AES': 4,
        'WPA2/TKIP': 3,
        'WPA2': 4,
        'WPA/AES': 3,
        'WPA/TKIP': 2,
        'WPA': 3,
        'WEP': 1,
        'OPEN': 0,
        'Нет': 0,
        'Неизвестно': 0
    }
    
    # Иконки для уровней безопасности
    SECURITY_ICONS = {
        5: '[🔒 SAFE]',
        4: '[✅ SECURE]',
        3: '[⚠️ WARN]',
        2: '[⚠️ RISKY]',
        1: '[❌ DANGER]',
        0: '[❌ CRITICAL]'
    }
    
    # Расширенные уязвимости
    VULNERABILITIES = {
        'WEP': {
            'level': 'CRITICAL',
            'issues': ['Устаревшее шифрование RC4', 'Легко взламывается за 1-5 минут', 'Используется IV'],
            'recommendation': 'Немедленно перейти на WPA2/WPA3',
            'risk_score': 90
        },
        'WPA/TKIP': {
            'level': 'HIGH',
            'issues': ['Уязвимость TKIP', 'Слабое шифрование', 'Возможность деаутентификации'],
            'recommendation': 'Перейти на WPA2/AES или WPA3',
            'risk_score': 80
        },
        'OPEN': {
            'level': 'CRITICAL',
            'issues': ['Нет шифрования', 'Перехват трафика', 'Атака MITM', 'Перехват паролей'],
            'recommendation': 'Всегда использовать VPN. Включить WPA2/WPA3',
            'risk_score': 100
        },
        'TKIP': {
            'level': 'MEDIUM',
            'issues': ['Устаревший протокол TKIP', 'Уязвимость к атакам'],
            'recommendation': 'Использовать AES шифрование',
            'risk_score': 60
        },
        'HIDDEN': {
            'level': 'LOW',
            'issues': ['Скрытый SSID не защищает', 'Может быть обнаружен пассивным сканированием'],
            'recommendation': 'Не полагаться на скрытие SSID как на защиту',
            'risk_score': 20
        },
        'WEAK_PASSWORD': {
            'level': 'HIGH',
            'issues': ['Слабый пароль', 'Возможность брутфорса'],
            'recommendation': 'Использовать сложный пароль 12+ символов',
            'risk_score': 70
        },
        'DEFAULT_SSID': {
            'level': 'MEDIUM',
            'issues': ['SSID по умолчанию', 'Может указывать на слабые настройки'],
            'recommendation': 'Сменить SSID с заводского',
            'risk_score': 40
        }
    }
    
    def __init__(self):
        self.security_cache = {}
        self.common_vendor_prefixes = [
            'TP-LINK', 'D-Link', 'Asus', 'Tenda', 'Huawei', 'Xiaomi', 
            'Mercusys', 'Zyxel', 'Netgear', 'Linksys', 'TOTOLINK'
        ]
    
    def analyze_network_security(self, network):
        """Анализ безопасности сети"""
        auth = network.get('authentication', 'Неизвестно').upper()
        encryption = network.get('encryption', 'Неизвестно').upper()
        ssid = network.get('ssid', '')
        signal = network.get('signal', 0)
        
        # Определяем тип безопасности
        security_type = self._determine_security_type(auth, encryption)
        
        # Уровень безопасности
        security_level = self.SECURITY_LEVELS.get(security_type, 0)
        
        # Иконка
        security_icon = self.SECURITY_ICONS.get(security_level, '[?]')
        
        # Уязвимости
        vulnerabilities = self._check_vulnerabilities(security_type, encryption, ssid, auth)
        
        # Рекомендации
        recommendations = self._get_recommendations(vulnerabilities)
        
        # Оценка риска
        risk_score = self._calculate_risk_score(vulnerabilities, security_level, signal)
        
        # Дополнительная информация
        details = {
            'authentication': auth,
            'encryption': encryption,
            'signal_strength': signal,
            'security_recommendations': recommendations,
            'risk_level': self._get_risk_level(risk_score)
        }
        
        return {
            'type': security_type,
            'level': security_level,
            'icon': security_icon,
            'vulnerabilities': vulnerabilities,
            'recommendations': recommendations,
            'risk_score': risk_score,
            'details': details
        }
    
    def _determine_security_type(self, auth, encryption):
        """Определение типа безопасности с улучшенной логикой"""
        auth_lower = auth.lower()
        enc_lower = encryption.lower()
        
        # Комбинированный анализ
        if 'wpa3' in auth_lower:
            return 'WPA3'
        elif 'wpa2' in auth_lower and 'enterprise' in auth_lower:
            return 'WPA2-Enterprise'
        elif 'wpa2' in auth_lower:
            if 'aes' in enc_lower:
                return 'WPA2/AES'
            elif 'tkip' in enc_lower:
                return 'WPA2/TKIP'
            else:
                return 'WPA2'
        elif 'wpa' in auth_lower:
            if 'aes' in enc_lower:
                return 'WPA/AES'
            elif 'tkip' in enc_lower:
                return 'WPA/TKIP'
            else:
                return 'WPA'
        elif 'wep' in auth_lower:
            return 'WEP'
        elif 'open' in auth_lower or 'нет' in auth_lower or 'n/a' in auth_lower:
            return 'OPEN'
        elif 'ccmp' in enc_lower:
            return 'WPA2/AES'  # CCMP это AES
        elif 'tkip' in enc_lower:
            return 'WPA/TKIP'
        else:
            # Пытаемся определить по косвенным признакам
            if 'psk' in auth_lower:
                return 'WPA2'  # Обычно PSK это WPA2-Personal
            return 'Неизвестно'
    
    def _check_vulnerabilities(self, security_type, encryption, ssid, auth):
        """Проверка уязвимостей с улучшенной логикой"""
        vulnerabilities = []
        
        # Проверка типа безопасности
        if security_type in ['WEP', 'OPEN']:
            vulnerabilities.append(security_type)
        
        # Проверка шифрования TKIP
        if encryption and ('TKIP' in encryption.upper() or 'tkip' in encryption.lower()):
            vulnerabilities.append('TKIP')
        
        # Проверка скрытой сети
        if ssid == '[СКРЫТАЯ]' or ssid == '':
            vulnerabilities.append('HIDDEN')
        
        # Проверка SSID по умолчанию
        for vendor in self.common_vendor_prefixes:
            if ssid.upper().startswith(vendor.upper()):
                vulnerabilities.append('DEFAULT_SSID')
                break
        
        # Проверка WPA с TKIP
        if security_type == 'WPA/TKIP':
            vulnerabilities.append('WPA/TKIP')
        
        return list(set(vulnerabilities))  # Убираем дубликаты
    
    def _get_recommendations(self, vulnerabilities):
        """Получение рекомендаций по уязвимостям"""
        recommendations = []
        
        if not vulnerabilities:
            recommendations.append("✅ Сеть относительно безопасна")
            recommendations.append("✔️ Рекомендуется использовать WPA3 если доступно")
            return recommendations
        
        for vuln in vulnerabilities:
            if vuln in self.VULNERABILITIES:
                recommendations.append(self.VULNERABILITIES[vuln]['recommendation'])
        
        # Общие рекомендации
        recommendations.append("🔒 Регулярно обновляйте прошивку роутера")
        recommendations.append("📡 Используйте сложный пароль 12+ символов")
        recommendations.append("⚙️ Отключите WPS если не используется")
        
        return list(set(recommendations))
    
    def _calculate_risk_score(self, vulnerabilities, security_level, signal):
        """Расчет оценки риска (0-100)"""
        base_score = 100 - (security_level * 15)
        
        # Добавляем штрафы за уязвимости
        for vuln in vulnerabilities:
            if vuln in self.VULNERABILITIES:
                base_score += self.VULNERABILITIES[vuln]['risk_score'] / 10
        
        # Учитываем силу сигнала (слабый сигнал = меньше риск)
        if signal > 0:
            base_score = base_score * (signal / 100)
        
        return min(100, max(0, int(base_score)))
    
    def _get_risk_level(self, risk_score):
        """Определение уровня риска"""
        if risk_score >= 80:
            return "КРИТИЧЕСКИЙ"
        elif risk_score >= 60:
            return "ВЫСОКИЙ"
        elif risk_score >= 40:
            return "СРЕДНИЙ"
        elif risk_score >= 20:
            return "НИЗКИЙ"
        else:
            return "МИНИМАЛЬНЫЙ"
    
    def analyze_all_networks(self, networks):
        """Анализ безопасности всех сетей"""
        results = {
            'networks': [],
            'statistics': defaultdict(int),
            'vulnerable_count': 0,
            'avg_risk_score': 0,
            'summary': {
                'total': len(networks),
                'secure': 0,
                'risky': 0,
                'critical': 0
            }
        }
        
        total_risk = 0
        
        for network in networks:
            security = self.analyze_network_security(network)
            
            # Добавляем MAC-адрес если есть
            if network.get('bssid_list'):
                security['mac'] = network['bssid_list'][0].get('mac', '')
            else:
                security['mac'] = ''
            
            security['ssid'] = network.get('ssid', '')
            security['signal'] = network.get('signal', 0)
            
            results['networks'].append(security)
            results['statistics'][security['type']] += 1
            
            if security['vulnerabilities']:
                results['vulnerable_count'] += 1
            
            # Обновляем статистику
            if security['risk_score'] >= 80:
                results['summary']['critical'] += 1
            elif security['risk_score'] >= 60:
                results['summary']['risky'] += 1
            else:
                results['summary']['secure'] += 1
            
            total_risk += security['risk_score']
        
        # Средний риск
        if results['networks']:
            results['avg_risk_score'] = total_risk / len(results['networks'])
        
        return results