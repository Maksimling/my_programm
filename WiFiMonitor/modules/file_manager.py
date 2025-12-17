"""Модуль управления файлами и логами"""
import time
import os
import json
import csv
import pickle
from datetime import datetime
from collections import defaultdict

class FileManager:
    """Класс для работы с файлами"""
    
    def __init__(self, base_folder="logs"):
        self.base_folder = base_folder
        self.data_folder = os.path.join(base_folder, "data")
        self.visualizations_folder = os.path.join(base_folder, "visualizations")
        
        # Создаем структуру папок
        folders = [base_folder, self.data_folder, self.visualizations_folder]
        for folder in folders:
            os.makedirs(folder, exist_ok=True)
        
        # Файлы
        self.config_file = os.path.join(self.data_folder, "config.json")
        self.targets_file = os.path.join(self.data_folder, "targets.json")
        self.history_file = os.path.join(self.data_folder, "history.pkl")
        self.log_file = os.path.join(base_folder, "wifi_log.csv")
        self.security_log = os.path.join(base_folder, "security_audit.csv")
        
        # Инициализация файлов
        self._init_files()
    
    def _init_files(self):
        """Инициализация файлов с заголовками"""
        
        # CSV лог
        if not os.path.exists(self.log_file):
            with open(self.log_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, delimiter=';')
                writer.writerow([
                    'timestamp', 'scan_id', 'total_networks', 
                    'target_networks', 'hidden_networks',
                    'avg_signal', 'security_stats'
                ])
        
        # Лог безопасности
        if not os.path.exists(self.security_log):
            with open(self.security_log, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, delimiter=';')
                writer.writerow([
                    'timestamp', 'mac_address', 'ssid', 
                    'security_type', 'security_level', 'risk_score',
                    'vulnerabilities', 'recommendations'
                ])
        
        # Конфиг по умолчанию
        if not os.path.exists(self.config_file):
            default_config = {
                'version': '2.0',
                'scan_interval': 2,
                'clear_screen': True,
                'save_visualizations': True,
                'max_log_size': 1000,
                'notifications': True,
                'auto_save': True
            }
            self.save_config(default_config)
        
        # Целевые сети по умолчанию
        if not os.path.exists(self.targets_file):
            self.save_targets([])
    
    def save_config(self, config):
        """Сохранение конфигурации"""
        try:
            with open(self.config_file, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"[ОШИБКА] Не удалось сохранить конфиг: {e}")
            return False
    
    def load_config(self):
        """Загрузка конфигурации"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
        except:
            pass
        return {}
    
    def save_targets(self, targets):
        """Сохранение целевых сетей"""
        try:
            data = {
                'targets': targets,
                'updated': datetime.now().isoformat()
            }
            with open(self.targets_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"[ОШИБКА] Не удалось сохранить цели: {e}")
            return False
    
    def load_targets(self):
        """Загрузка целевых сетей"""
        try:
            if os.path.exists(self.targets_file):
                with open(self.targets_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    return data.get('targets', [])
        except:
            pass
        return []
    
    def save_scan(self, scan_data):
        """Сохранение данных сканирования"""
        try:
            # Сохраняем в CSV
            with open(self.log_file, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, delimiter=';')
                writer.writerow([
                    scan_data.get('timestamp', ''),
                    scan_data.get('scan_id', 0),
                    scan_data.get('total_networks', 0),
                    scan_data.get('target_networks', 0),
                    scan_data.get('hidden_networks', 0),
                    scan_data.get('avg_signal', 0),
                    json.dumps(scan_data.get('security_stats', {}), ensure_ascii=False)
                ])
            
            # Сохраняем в историю
            self._update_history(scan_data)
            
            return True
        except Exception as e:
            print(f"[ОШИБКА] Не удалось сохранить сканирование: {e}")
            return False
    
    def save_security_data(self, security_data):
        """Сохранение данных безопасности"""
        try:
            with open(self.security_log, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, delimiter=';')
                
                for network in security_data.get('networks', []):
                    writer.writerow([
                        datetime.now().isoformat(),
                        network.get('mac', ''),
                        network.get('ssid', ''),
                        network.get('type', ''),
                        network.get('level', 0),
                        network.get('risk_score', 0),
                        ';'.join(network.get('vulnerabilities', [])),
                        ';'.join(network.get('recommendations', []))
                    ])
            
            return True
        except Exception as e:
            print(f"[ОШИБКА] Не удалось сохранить безопасность: {e}")
            return False
    
    def _update_history(self, scan_data):
        """Обновление истории сканирований"""
        history = self.load_history()
        
        # Ограничиваем размер истории
        if len(history) > 1000:
            history = history[-1000:]
        
        history.append(scan_data)
        
        try:
            with open(self.history_file, 'wb') as f:
                pickle.dump(history, f)
        except:
            pass
    
    def load_history(self):
        """Загрузка истории сканирований"""
        try:
            if os.path.exists(self.history_file):
                with open(self.history_file, 'rb') as f:
                    return pickle.load(f)
        except:
            pass
        return []
    
    def export_report(self, networks, security_data, filename=None):
        """Экспорт отчета в JSON"""
        try:
            if not filename:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"wifi_report_{timestamp}.json"
            
            filepath = os.path.join(self.base_folder, filename)
            
            report = {
                'timestamp': datetime.now().isoformat(),
                'total_networks': len(networks),
                'networks': [],
                'security_analysis': security_data,
                'statistics': {
                    'by_security': security_data.get('statistics', {}),
                    'vulnerable': security_data.get('vulnerable_count', 0),
                    'avg_risk': security_data.get('avg_risk_score', 0)
                }
            }
            
            # Добавляем информацию о сетях
            for network in networks:
                net_info = {
                    'ssid': network.get('ssid', ''),
                    'bssid_count': len(network.get('bssid_list', [])),
                    'authentication': network.get('authentication', ''),
                    'encryption': network.get('encryption', '')
                }
                
                # Добавляем BSSID если есть
                if network.get('bssid_list'):
                    bssid = network['bssid_list'][0]
                    net_info.update({
                        'mac': bssid.get('mac', ''),
                        'signal': bssid.get('signal', '0'),
                        'channel': bssid.get('channel', '0')
                    })
                
                report['networks'].append(net_info)
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False, default=str)
            
            return filepath
            
        except Exception as e:
            print(f"[ОШИБКА] Не удалось экспортировать отчет: {e}")
            return None
    
    def get_file_size(self, filename):
        """Получение размера файла"""
        try:
            return os.path.getsize(filename)
        except:
            return 0
    
    def cleanup_old_files(self, max_age_days=30):
        """Очистка старых файлов"""
        try:
            for filename in os.listdir(self.base_folder):
                if filename.endswith('.json') or filename.endswith('.csv'):
                    filepath = os.path.join(self.base_folder, filename)
                    file_time = os.path.getmtime(filepath)
                    file_age = (time.time() - file_time) / (24 * 3600)
                    
                    if file_age > max_age_days:
                        os.remove(filepath)
                        print(f"[ОЧИСТКА] Удален старый файл: {filename}")
        except:
            pass