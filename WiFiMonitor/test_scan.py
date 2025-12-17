# test_scan.py
from modules.scanner import WiFiScanner
from modules.security import SecurityAnalyzer
from modules.visualizer import WiFiVisualizer

def test_scan():
    """Тестовая функция для проверки сканирования"""
    print("=" * 80)
    print("ТЕСТ СКАНИРОВАНИЯ WI-FI СЕТЕЙ")
    print("=" * 80)
    
    scanner = WiFiScanner()
    security = SecurityAnalyzer()
    visualizer = WiFiVisualizer()
    
    # Сканирование
    print("🔄 Сканирование сетей...")
    networks = scanner.scan_networks_detailed()
    
    print(f"\n📡 Найдено сетей: {len(networks)}")
    
    # Вывод информации о сетях
    for i, network in enumerate(networks, 1):
        print(f"\n{i}. {network.get('ssid', '[СКРЫТАЯ]')}")
        print(f"   Аутентификация: {network.get('authentication', 'Неизвестно')}")
        print(f"   Шифрование: {network.get('encryption', 'Неизвестно')}")
        
        if network.get('bssid_list'):
            for j, bssid in enumerate(network['bssid_list'], 1):
                print(f"   BSSID {j}: {bssid.get('mac', 'Н/Д')}")
                print(f"     Сигнал: {bssid.get('signal', 0)}%")
                print(f"     Канал: {bssid.get('channel', 'Н/Д')}")
        else:
            print("   Нет информации о BSSID")
    
    # Анализ безопасности
    if networks:
        print("\n" + "=" * 80)
        print("АНАЛИЗ БЕЗОПАСНОСТИ")
        print("=" * 80)
        
        security_data = security.analyze_all_networks(networks)
        
        print(f"\n📊 Статистика безопасности:")
        for sec_type, count in security_data['statistics'].items():
            print(f"   {sec_type}: {count} сетей")
        
        print(f"\n⚠️  Уязвимых сетей: {security_data['vulnerable_count']}")
        print(f"📉 Средний риск: {security_data['avg_risk_score']:.1f}/100")
        
        # Визуализация
        print("\n" + "=" * 80)
        print("СОЗДАНИЕ ВИЗУАЛИЗАЦИЙ")
        print("=" * 80)
        
        visualizer.create_heatmap(networks)
        visualizer.create_channel_distribution(networks)
        
        print("\n✅ Тест завершен успешно!")

if __name__ == "__main__":
    test_scan()