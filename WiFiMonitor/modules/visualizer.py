"""Модуль визуализации данных"""

import os
import matplotlib.pyplot as plt
import numpy as np
from datetime import datetime
import warnings
warnings.filterwarnings("ignore")

class WiFiVisualizer:
    """Класс для создания визуализаций"""
    
    def __init__(self, output_folder="logs/visualizations"):
        self.output_folder = output_folder
        os.makedirs(output_folder, exist_ok=True)
        
        # Цветовые схемы
        self.colors = {
            'good': '#2ecc71',     # Зеленый
            'medium': '#f39c12',   # Оранжевый
            'bad': '#e74c3c',      # Красный
            'signal': '#3498db',   # Синий
            'background': '#2c3e50' # Темно-синий
        }
    
    def create_signal_bars(self, signal_percent, width=20):
        """Создание текстового графика сигнала"""
        if signal_percent is None or signal_percent == 0:
            return "[NO SIGNAL]"
        
        signal = int(signal_percent)
        filled = int(signal * width / 100)
        empty = width - filled
        
        # ASCII градации с эмодзи
        if signal >= 80:
            bar_char = '█'
            color = '🟢'
        elif signal >= 60:
            bar_char = '▓'
            color = '🟡'
        elif signal >= 40:
            bar_char = '▒'
            color = '🟠'
        elif signal >= 20:
            bar_char = '░'
            color = '🔴'
        else:
            bar_char = '⣀'
            color = '⚫'
        
        return f"{color} [{bar_char * filled}{' ' * empty}] {signal}%"
    
    def create_heatmap(self, networks, filename=None):
        """Создание тепловой карты сигналов"""
        if not networks:
            print("[ВИЗУАЛИЗАЦИЯ] Нет данных для тепловой карты")
            return None
        
        # Собираем данные
        channels = []
        signals = []
        ssids = []
        security_levels = []
        
        for network in networks:
            for bssid in network.get('bssid_list', []):
                channel = bssid.get('channel')
                signal = bssid.get('signal')
                
                if channel is not None and signal is not None:
                    try:
                        channels.append(int(channel))
                        signals.append(int(signal))
                        
                        ssid = network['ssid'][:15] if network['ssid'] != '[СКРЫТАЯ]' else 'Hidden'
                        ssids.append(ssid)
                        
                        # Определяем цвет по типу безопасности
                        auth = network.get('authentication', '').lower()
                        if 'wpa3' in auth:
                            security_levels.append(5)  # Зеленый
                        elif 'wpa2' in auth:
                            security_levels.append(4)  # Светло-зеленый
                        elif 'wpa' in auth:
                            security_levels.append(3)  # Желтый
                        elif 'wep' in auth or 'open' in auth:
                            security_levels.append(2)  # Красный
                        else:
                            security_levels.append(1)  # Серый
                    except:
                        continue
        
        if not channels:
            print("[ВИЗУАЛИЗАЦИЯ] Нет данных о каналах и сигналах")
            return None
        
        # Создаем график
        plt.figure(figsize=(14, 8))
        
        # Цвета по уровню безопасности
        colors = []
        for level in security_levels:
            if level == 5:
                colors.append('#27ae60')  # Зеленый
            elif level == 4:
                colors.append('#2ecc71')  # Светло-зеленый
            elif level == 3:
                colors.append('#f1c40f')  # Желтый
            elif level == 2:
                colors.append('#e74c3c')  # Красный
            else:
                colors.append('#95a5a6')  # Серый
        
        # Размер точек зависит от силы сигнала
        sizes = [s * 2 for s in signals]
        
        # Диаграмма рассеяния
        scatter = plt.scatter(channels, signals, c=colors, s=sizes, 
                             alpha=0.7, edgecolors='black', linewidth=0.5)
        
        # Добавляем подписи для точек с хорошим сигналом
        for i, (ch, sig, ssid) in enumerate(zip(channels, signals, ssids)):
            if sig > 60:  # Показываем только сильные сигналы
                plt.annotate(ssid, (ch, sig), 
                           xytext=(5, 5), textcoords='offset points',
                           fontsize=8, alpha=0.8,
                           bbox=dict(boxstyle="round,pad=0.3", 
                                    facecolor="white", alpha=0.7))
        
        plt.xlabel('Канал (Channel)', fontsize=12, fontweight='bold')
        plt.ylabel('Сигнал (Signal %)', fontsize=12, fontweight='bold')
        plt.title('Тепловая карта Wi-Fi сигналов', fontsize=16, fontweight='bold', pad=20)
        
        # Сетка
        plt.grid(True, alpha=0.2, linestyle='--')
        
        # Легенда
        from matplotlib.patches import Patch
        legend_elements = [
            Patch(facecolor='#27ae60', alpha=0.7, label='WPA3 (Безопасно)'),
            Patch(facecolor='#2ecc71', alpha=0.7, label='WPA2 (Хорошо)'),
            Patch(facecolor='#f1c40f', alpha=0.7, label='WPA (Средне)'),
            Patch(facecolor='#e74c3c', alpha=0.7, label='WEP/OPEN (Опасно)'),
            Patch(facecolor='#95a5a6', alpha=0.7, label='Неизвестно')
        ]
        
        plt.legend(handles=legend_elements, loc='upper right', fontsize=10)
        
        # Настройка осей
        plt.xticks(range(min(channels) - 1, max(channels) + 2))
        plt.ylim(0, 105)
        
        # Добавляем линии для популярных каналов (1, 6, 11 - для 2.4 ГГц)
        for channel in [1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165]:
            if min(channels) <= channel <= max(channels):
                plt.axvline(x=channel, color='gray', linestyle=':', alpha=0.3)
                plt.text(channel, 102, str(channel), 
                        ha='center', va='bottom', fontsize=8, alpha=0.5)
        
        # Сохраняем
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"heatmap_{timestamp}.png"
        
        filepath = os.path.join(self.output_folder, filename)
        plt.tight_layout()
        plt.savefig(filepath, dpi=150, bbox_inches='tight', facecolor='white')
        plt.close()
        
        print(f"[ВИЗУАЛИЗАЦИЯ] Тепловая карта сохранена: {filepath}")
        return filepath
    
    def create_channel_distribution(self, networks, filename=None):
        """Создание графика распределения по каналам"""
        if not networks:
            return None
        
        # Собираем данные по каналам
        channel_counts = {}
        channel_signals = {}
        channel_security = {}
        
        for network in networks:
            for bssid in network.get('bssid_list', []):
                if bssid.get('channel'):
                    channel = bssid['channel']
                    signal = int(bssid.get('signal', 0))
                    
                    channel_counts[channel] = channel_counts.get(channel, 0) + 1
                    if channel not in channel_signals:
                        channel_signals[channel] = []
                    channel_signals[channel].append(signal)
                    
                    # Оценка безопасности канала
                    auth = network.get('authentication', '').lower()
                    if channel not in channel_security:
                        channel_security[channel] = []
                    if 'wpa3' in auth:
                        channel_security[channel].append(5)
                    elif 'wpa2' in auth:
                        channel_security[channel].append(4)
                    elif 'wpa' in auth:
                        channel_security[channel].append(3)
                    elif 'wep' in auth or 'open' in auth:
                        channel_security[channel].append(2)
                    else:
                        channel_security[channel].append(1)
        
        if not channel_counts:
            return None
        
        # Средний сигнал по каналам
        avg_signals = {ch: np.mean(sigs) if sigs else 0 
                      for ch, sigs in channel_signals.items()}
        
        # Средняя безопасность по каналам
        avg_security = {ch: np.mean(sec) if sec else 1 
                       for ch, sec in channel_security.items()}
        
        # Сортируем каналы
        sorted_channels = sorted(channel_counts.keys(), key=lambda x: int(x))
        
        # Создаем график
        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(14, 10), 
                                       gridspec_kw={'height_ratios': [2, 1]})
        
        # Столбчатая диаграмма (количество сетей)
        colors = []
        for ch in sorted_channels:
            sec = avg_security.get(ch, 1)
            if sec >= 4:
                colors.append('#27ae60')
            elif sec >= 3:
                colors.append('#f1c40f')
            else:
                colors.append('#e74c3c')
        
        bars = ax1.bar(sorted_channels, 
                      [channel_counts[ch] for ch in sorted_channels],
                      color=colors, alpha=0.8, edgecolor='black')
        
        ax1.set_xlabel('Канал', fontsize=12)
        ax1.set_ylabel('Количество сетей', fontsize=12)
        ax1.set_title('Распределение сетей по каналам', fontsize=14, fontweight='bold')
        ax1.grid(True, alpha=0.3, axis='y')
        
        # Добавляем значения над столбцами
        for bar in bars:
            height = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{int(height)}', ha='center', va='bottom', fontsize=9)
        
        # График среднего сигнала
        ax2.plot(sorted_channels, 
                [avg_signals.get(ch, 0) for ch in sorted_channels],
                color='#3498db', marker='o', linewidth=2, markersize=8)
        
        ax2.fill_between(sorted_channels, 
                         [avg_signals.get(ch, 0) for ch in sorted_channels],
                         alpha=0.3, color='#3498db')
        
        ax2.set_xlabel('Канал', fontsize=12)
        ax2.set_ylabel('Средний сигнал (%)', fontsize=12)
        ax2.set_ylim(0, 105)
        ax2.grid(True, alpha=0.3)
        
        # Добавляем рекомендации по каналам
        ax2.text(0.02, 0.95, '📶 Рекомендуемые каналы 2.4 ГГц: 1, 6, 11',
                transform=ax2.transAxes, fontsize=10,
                bbox=dict(boxstyle="round,pad=0.3", facecolor="lightblue", alpha=0.7))
        
        # Сохраняем
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"channels_{timestamp}.png"
        
        filepath = os.path.join(self.output_folder, filename)
        plt.tight_layout()
        plt.savefig(filepath, dpi=150, bbox_inches='tight')
        plt.close()
        
        return filepath