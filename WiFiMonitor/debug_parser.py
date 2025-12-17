# debug_parser.py
import subprocess

def get_raw_netsh_output():
    """Получение сырого вывода netsh для отладки"""
    
    print("=" * 80)
    print("ПОЛУЧЕНИЕ СЫРОГО ВЫВОДА NETSH")
    print("=" * 80)
    
    # Команда 1: Базовая информация
    print("\n1. netsh wlan show networks:")
    print("-" * 40)
    
    try:
        result1 = subprocess.run(
            ['netsh', 'wlan', 'show', 'networks'],
            capture_output=True,
            text=True,
            encoding='cp866',
            timeout=10
        )
        print(result1.stdout)
    except Exception as e:
        print(f"Ошибка: {e}")
    
    # Команда 2: Детальная информация
    print("\n2. netsh wlan show networks mode=bssid:")
    print("-" * 40)
    
    try:
        result2 = subprocess.run(
            ['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
            capture_output=True,
            text=True,
            encoding='cp866',
            timeout=15
        )
        print(result2.stdout)
    except Exception as e:
        print(f"Ошибка: {e}")
    
    # Сохраняем в файл для анализа
    with open('netsh_raw_output.txt', 'w', encoding='utf-8') as f:
        f.write("=" * 80 + "\n")
        f.write("netsh wlan show networks:\n")
        f.write("=" * 80 + "\n")
        f.write(result1.stdout if 'result1' in locals() else "Нет данных\n")
        
        f.write("\n" + "=" * 80 + "\n")
        f.write("netsh wlan show networks mode=bssid:\n")
        f.write("=" * 80 + "\n")
        f.write(result2.stdout if 'result2' in locals() else "Нет данных\n")
    
    print(f"\nСохранено в файл: netsh_raw_output.txt")

if __name__ == "__main__":
    get_raw_netsh_output()