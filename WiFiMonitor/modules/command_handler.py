"""Модуль обработки команд"""

import sys
import time
import threading
from collections import OrderedDict

class CommandHandler:
    """Класс для обработки команд пользователя"""
    
    def __init__(self):
        self.commands = OrderedDict()
        self.running = True
        self.paused = False
        self.last_command = None
        self.command_history = []
        self.max_history = 100
        
        # Регистрируем базовые команды
        self.register_default_commands()
    
    def register_default_commands(self):
        """Регистрация команд по умолчанию"""
        self.register_command('help', self.cmd_help, "Показать список команд")
        self.register_command('scan', self.cmd_scan, "Запустить сканирование")
        self.register_command('pause', self.cmd_pause, "Приостановить мониторинг")
        self.register_command('resume', self.cmd_resume, "Возобновить мониторинг")
        self.register_command('targets', self.cmd_targets, "Управление целевыми сетями")
        self.register_command('settings', self.cmd_settings, "Настройки программы")
        self.register_command('security', self.cmd_security, "Анализ безопасности")
        self.register_command('visualize', self.cmd_visualize, "Создать визуализации")
        self.register_command('export', self.cmd_export, "Экспорт данных")
        self.register_command('clear', self.cmd_clear, "Очистить экран")
        self.register_command('exit', self.cmd_exit, "Выход из программы")
    
    def register_command(self, name, handler, description=""):
        """Регистрация новой команды"""
        self.commands[name.lower()] = {
            'handler': handler,
            'description': description
        }
    
    def handle_input(self, user_input):
        """Обработка ввода пользователя"""
        if not user_input:
            return
        
        # Добавляем в историю
        self.command_history.append(user_input)
        if len(self.command_history) > self.max_history:
            self.command_history.pop(0)
        
        # Разбираем команду
        parts = user_input.strip().split()
        if not parts:
            return
        
        command = parts[0].lower()
        args = parts[1:]
        
        # Сохраняем последнюю команду
        self.last_command = {'command': command, 'args': args}
        
        # Ищем команду
        if command in self.commands:
            try:
                return self.commands[command]['handler'](args)
            except Exception as e:
                return f"[ERROR] Ошибка выполнения команды: {e}"
        else:
            # Пытаемся найти похожую команду
            suggestions = self._suggest_command(command)
            if suggestions:
                return f"[ERROR] Команда не найдена. Возможно вы имели в виду: {', '.join(suggestions)}"
            else:
                return f"[ERROR] Неизвестная команда: {command}. Введите 'help' для списка команд"
    
    def _suggest_command(self, command):
        """Предложение похожих команд"""
        suggestions = []
        for cmd in self.commands.keys():
            if command in cmd or cmd in command:
                suggestions.append(cmd)
        return suggestions[:3]
    
    def cmd_help(self, args):
        """Команда помощи"""
        if args:
            # Помощь по конкретной команде
            cmd = args[0].lower()
            if cmd in self.commands:
                info = self.commands[cmd]
                return f"[HELP] {cmd}: {info['description']}"
            else:
                return f"[ERROR] Команда '{cmd}' не найдена"
        else:
            # Общая помощь
            help_text = "[HELP] Доступные команды:\n"
            for cmd, info in self.commands.items():
                help_text += f"  {cmd:<15} - {info['description']}\n"
            help_text += "\n[HELP] Используйте 'help <команда>' для получения подробной информации"
            return help_text
    
    def cmd_scan(self, args):
        """Команда сканирования"""
        return "[SCAN] Запуск сканирования..."
    
    def cmd_pause(self, args):
        """Команда паузы"""
        self.paused = True
        return "[PAUSE] Мониторинг приостановлен"
    
    def cmd_resume(self, args):
        """Команда возобновления"""
        self.paused = False
        return "[RESUME] Мониторинг возобновлен"
    
    def cmd_targets(self, args):
        """Команда управления целями"""
        if not args:
            return "[TARGETS] Управление целевыми сетями\n" \
                   "  targets list - список целей\n" \
                   "  targets add <mac> - добавить цель\n" \
                   "  targets remove <mac> - удалить цель\n" \
                   "  targets clear - очистить все цели"
        
        subcmd = args[0].lower()
        
        if subcmd == 'list':
            return "[TARGETS] Список целевых сетей (заглушка)"
        elif subcmd == 'add' and len(args) > 1:
            return f"[TARGETS] Добавлена цель: {args[1]}"
        elif subcmd == 'remove' and len(args) > 1:
            return f"[TARGETS] Удалена цель: {args[1]}"
        elif subcmd == 'clear':
            return "[TARGETS] Все цели очищены"
        else:
            return "[ERROR] Неверный синтаксис команды targets"
    
    def cmd_settings(self, args):
        """Команда настроек"""
        if not args:
            return "[SETTINGS] Управление настройками\n" \
                   "  settings show - показать текущие настройки\n" \
                   "  settings set <параметр> <значение> - изменить настройку"
        
        subcmd = args[0].lower()
        
        if subcmd == 'show':
            return "[SETTINGS] Текущие настройки (заглушка)"
        elif subcmd == 'set' and len(args) > 2:
            return f"[SETTINGS] Параметр '{args[1]}' установлен в '{args[2]}'"
        else:
            return "[ERROR] Неверный синтаксис команды settings"
    
    def cmd_security(self, args):
        """Команда анализа безопасности"""
        return "[SECURITY] Запуск анализа безопасности..."
    
    def cmd_visualize(self, args):
        """Команда визуализации"""
        return "[VISUALIZE] Создание визуализаций..."
    
    def cmd_export(self, args):
        """Команда экспорта"""
        return "[EXPORT] Экспорт данных..."
    
    def cmd_clear(self, args):
        """Команда очистки экрана"""
        return "[CLEAR]"
    
    def cmd_exit(self, args):
        """Команда выхода"""
        self.running = False
        return "[EXIT] Выход из программы..."
    
    def get_history(self, count=10):
        """Получение истории команд"""
        return self.command_history[-count:] if self.command_history else []
    
    def start_input_thread(self, callback):
        """Запуск потока для чтения ввода"""
        def input_thread():
            while self.running:
                try:
                    # Неблокирующий ввод
                    if sys.platform == 'win32':
                        import msvcrt
                        if msvcrt.kbhit():
                            char = msvcrt.getch()
                            if char == b'\r':
                                print()  # Новая строка после Enter
                            elif char == b'\x08':  # Backspace
                                sys.stdout.write('\b \b')
                                sys.stdout.flush()
                            elif char == b'\x03':  # Ctrl+C
                                raise KeyboardInterrupt
                            else:
                                try:
                                    print(char.decode(), end='', flush=True)
                                except:
                                    pass
                    else:
                        # Для Linux/Mac
                        import termios
                        import tty
                        
                        fd = sys.stdin.fileno()
                        old_settings = termios.tcgetattr(fd)
                        
                        try:
                            tty.setraw(fd)
                            char = sys.stdin.read(1)
                            
                            if char == '\r':
                                print()
                            elif char == '\x03':  # Ctrl+C
                                raise KeyboardInterrupt
                            elif char == '\x04':  # Ctrl+D
                                self.running = False
                            else:
                                print(char, end='', flush=True)
                        finally:
                            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
                            
                except KeyboardInterrupt:
                    self.running = False
                    break
                except Exception as e:
                    print(f"\n[ERROR] Ошибка ввода: {e}")
                    time.sleep(0.1)
        
        thread = threading.Thread(target=input_thread, daemon=True)
        thread.start()
        return thread
    
    def process_single_key(self):
        """Обработка одиночного нажатия клавиши"""
        try:
            if sys.platform == 'win32':
                import msvcrt
                if msvcrt.kbhit():
                    key = msvcrt.getch()
                    if key == b'm' or key == b'M':
                        return 'menu'
                    elif key == b'p' or key == b'P':
                        return 'pause'
                    elif key == b's' or key == b'S':
                        return 'scan'
                    elif key == b'\x03':  # Ctrl+C
                        return 'exit'
            else:
                import select
                import tty
                import termios
                
                fd = sys.stdin.fileno()
                old_settings = termios.tcgetattr(fd)
                
                try:
                    tty.setcbreak(fd)
                    if select.select([sys.stdin], [], [], 0)[0]:
                        key = sys.stdin.read(1)
                        if key == 'm' or key == 'M':
                            return 'menu'
                        elif key == 'p' or key == 'P':
                            return 'pause'
                        elif key == 's' or key == 'S':
                            return 'scan'
                        elif key == '\x03':  # Ctrl+C
                            return 'exit'
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
                    
        except Exception:
            pass
        
        return None