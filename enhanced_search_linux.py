#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import multiprocessing
import time
import random
import hashlib
import secp256k1
import sys
import numpy as np
from numba import njit
from threading import Lock
from ctypes import c_uint64
from multiprocessing.sharedctypes import Value
import os
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import queue
import json
from datetime import datetime

# ========== КОНФИГУРАЦИЯ ==========
TARGET_HASH = b"\xf6\xf5\x43\x1d\x25\xbb\xf7\xb1\x2e\x8a\xdd\x9a\xf5\xe3\x47\x5c\x44\xa0\xa5\xb8"
TARGET_PREFIX = TARGET_HASH[:3]
START_RANGE = 0x400000000000000000
END_RANGE = 0x7fffffffffffffffff
NUM_THREADS = min(multiprocessing.cpu_count(), 8)
KEYS_TO_CHECK = 150_000_000
BATCH_SIZE = 100_000
UPDATE_INTERVAL = 0.1  # сек

# ========== ОПТИМИЗАЦИИ СИСТЕМЫ ==========
if sys.platform == 'linux':
    os.nice(-20)  # Максимальный приоритет процесса
    try:
        import ctypes
        libc = ctypes.CDLL('libc.so.6')
        libc.malloc_trim(0)  # Освобождаем память для Linux
    except:
        pass

# ========== ПРЕДВАРИТЕЛЬНАЯ КОМПИЛЯЦИЯ ==========
TARGET_PREFIX_NP = np.frombuffer(TARGET_PREFIX, dtype=np.uint8)
TARGET_HASH_NP = np.frombuffer(TARGET_HASH, dtype=np.uint8)

@njit(nogil=True, cache=True, fastmath=True, boundscheck=False)
def numba_check_match(digest):
    """Оптимизированная проверка хешей с использованием SIMD-операций"""
    # Быстрая проверка первых 3 байт
    if (digest[0] ^ TARGET_PREFIX_NP[0]) | \
       (digest[1] ^ TARGET_PREFIX_NP[1]) | \
       (digest[2] ^ TARGET_PREFIX_NP[2]):
        return False
    
    # Векторизованная проверка остальных байт
    for i in range(3, len(TARGET_HASH_NP)):
        if digest[i] != TARGET_HASH_NP[i]:
            return False
    return True

# ========== КЛАССЫ ДЛЯ УПРАВЛЕНИЯ ==========
class SpeedTracker:
    __slots__ = ['total_keys', 'counter', 'last_time', 'speed', 'lock', 'samples', 'idx']
    
    def __init__(self, total_keys):
        self.total_keys = total_keys
        self.counter = Value(c_uint64, 0)
        self.last_time = Value('d', time.time())
        self.speed = Value('d', 0.0)
        self.lock = Lock()
        self.samples = multiprocessing.Array('d', [0.0]*5)
        self.idx = 0

    def update(self, count):
        with self.lock:
            if self.counter.value >= self.total_keys:
                return
                
            self.counter.value += count
            now = time.time()
            time_diff = now - self.last_time.value
            
            if time_diff > 0:
                current_speed = count / time_diff
                self.samples[self.idx % 5] = current_speed
                self.idx += 1
                self.speed.value = sum(self.samples) / min(5, self.idx)
                self.last_time.value = now

    def get_stats(self):
        with self.lock:
            return self.counter.value, self.speed.value

    def should_stop(self):
        with self.lock:
            return self.counter.value >= self.total_keys

class WorkBalancer:
    __slots__ = ['position', 'end', 'lock']
    
    def __init__(self, start, end):
        self.position = Value(c_uint64, start)
        self.end = end
        self.lock = Lock()

    def get_next_batch(self):
        with self.lock:
            current = self.position.value
            if current >= self.end:
                return None, 0
            
            batch_size = min(BATCH_SIZE, self.end - current)
            self.position.value += batch_size
            return current, batch_size

class KeySearchGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Enhanced Cryptocurrency Key Search")
        self.root.geometry("800x600")
        
        # Переменные управления
        self.search_process = None
        self.is_searching = False
        self.stop_event = threading.Event()
        
        # Очередь для обновления GUI из других потоков
        self.gui_queue = queue.Queue()
        
        self.setup_gui()
        
    def setup_gui(self):
        # Основной фрейм
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Заголовок
        title_label = ttk.Label(main_frame, text="Enhanced Cryptocurrency Key Search", font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 10))
        
        # Фрейм управления
        control_frame = ttk.LabelFrame(main_frame, text="Управление", padding="10")
        control_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        # Кнопки управления
        self.start_button = ttk.Button(control_frame, text="Запустить поиск", command=self.start_search)
        self.start_button.grid(row=0, column=0, padx=(0, 5))
        
        self.stop_button = ttk.Button(control_frame, text="Остановить", command=self.stop_search, state="disabled")
        self.stop_button.grid(row=0, column=1, padx=(5, 0))
        
        # Прогресс бар
        progress_frame = ttk.Frame(main_frame)
        progress_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(progress_frame, text="Прогресс:").grid(row=0, column=0, sticky=tk.W)
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(10, 0))
        progress_frame.columnconfigure(1, weight=1)
        
        # Статистика
        stats_frame = ttk.LabelFrame(main_frame, text="Статистика", padding="10")
        stats_frame.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.stats_text = tk.Text(stats_frame, height=4, width=50)
        self.stats_text.grid(row=0, column=0, sticky=(tk.W, tk.E))
        stats_frame.columnconfigure(0, weight=1)
        
        # Лог
        log_frame = ttk.LabelFrame(main_frame, text="Лог", padding="10")
        log_frame.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=15, width=70)
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Настройки
        settings_frame = ttk.LabelFrame(main_frame, text="Настройки", padding="10")
        settings_frame.grid(row=5, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(settings_frame, text="Количество потоков:").grid(row=0, column=0, sticky=tk.W)
        self.threads_var = tk.StringVar(value=str(NUM_THREADS))
        threads_spinbox = ttk.Spinbox(settings_frame, from_=1, to=32, textvariable=self.threads_var, width=10)
        threads_spinbox.grid(row=0, column=1, padx=(10, 0))
        
        ttk.Label(settings_frame, text="Ключей для проверки (млн):").grid(row=0, column=2, sticky=tk.W, padx=(20, 0))
        self.keys_var = tk.StringVar(value=str(KEYS_TO_CHECK // 1000000))
        keys_spinbox = ttk.Spinbox(settings_frame, from_=1, to=1000, textvariable=self.keys_var, width=10)
        keys_spinbox.grid(row=0, column=3, padx=(10, 0))
        
        # Настройка весов для растягивания
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(4, weight=1)
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        
        # Таймер для обновления GUI
        self.update_gui()
    
    def start_search(self):
        if self.is_searching:
            return
            
        self.is_searching = True
        self.stop_event.clear()
        self.start_button.config(state="disabled")
        self.stop_button.config(state="normal")
        
        # Обновляем настройки
        global NUM_THREADS, KEYS_TO_CHECK
        try:
            NUM_THREADS = int(self.threads_var.get())
            KEYS_TO_CHECK = int(float(self.keys_var.get()) * 1000000)
        except ValueError:
            messagebox.showerror("Ошибка", "Неверные настройки")
            self.is_searching = False
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")
            return
        
        # Запускаем поиск в отдельном потоке
        search_thread = threading.Thread(target=self.run_search, daemon=True)
        search_thread.start()
    
    def stop_search(self):
        if not self.is_searching:
            return
            
        self.is_searching = False
        self.stop_event.set()
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
        
        if self.search_process:
            self.search_process.terminate()
    
    def run_search(self):
        # Инициализация
        self.log_message("🔍 Запуск поиска...")
        self.log_message(f"🎯 Целевой хеш: {TARGET_HASH.hex()}")
        self.log_message(f"💻 Используется ядер: {NUM_THREADS}")
        self.log_message(f"🧮 Всего ключей для проверки: {KEYS_TO_CHECK:,}")
        
        # Компиляция Numba
        self.log_message("⚙ Компиляция Numba-функций...")
        _ = numba_check_match(np.zeros(20, dtype=np.uint8))
        self.log_message("Готово!")
        
        # Тестирование
        if not self.test_hashing():
            self.log_message("❌ Тест хеширования не пройден")
            self.after_search_cleanup()
            return
        
        # Инициализация поиска
        random_start = random.randint(START_RANGE, END_RANGE - KEYS_TO_CHECK)
        self.log_message(f"🎲 Случайная начальная точка: 0x{random_start:064x}")
        
        progress = SpeedTracker(KEYS_TO_CHECK)
        found_flag = Value('b', False)
        found_key = Value(c_uint64, 0)
        balancer = WorkBalancer(random_start, random_start + KEYS_TO_CHECK)

        # Запуск процессов
        processes = []
        for _ in range(NUM_THREADS):
            p = multiprocessing.Process(
                target=worker,
                args=(balancer, progress, found_flag, found_key),
                daemon=True
            )
            processes.append(p)
            p.start()
        
        self.search_process = processes[0]  # Для остановки

        # Запуск отображения прогресса
        display_thread = threading.Thread(
            target=self.display_progress,
            args=(progress, found_flag),
            daemon=True
        )
        display_thread.start()

        # Ожидание завершения
        try:
            while not found_flag.value and not progress.should_stop() and not self.stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.log_message("🛑 Остановлено пользователем")
            found_flag.value = True

        # Завершение процессов
        for p in processes:
            p.terminate()
        
        # Вывод результатов
        completed = progress.counter.value
        elapsed = time.time() - start_time
        
        self.log_message("="*50)
        self.log_message("🏁 Результаты поиска:")
        if found_flag.value:
            self.log_message(f"🔑 Найден ключ: 0x{found_key.value:064x}")
        else:
            self.log_message("🔍 Ключ не найден")
        self.log_message(f"⏱ Затраченное время: {elapsed:.1f} сек")
        if elapsed > 0:
            self.log_message(f"⚡ Средняя скорость: {completed/elapsed/1000:.1f}K keys/s")
        self.log_message(f"✅ Проверено ключей: {completed:,}")
        self.log_message("="*50)
        
        self.after_search_cleanup()
    
    def after_search_cleanup(self):
        self.is_searching = False
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
    
    def display_progress(self, progress, found_flag):
        start_time = time.time()
        last_speeds = []
        
        while not found_flag.value and not progress.should_stop() and not self.stop_event.is_set():
            completed, speed = progress.get_stats()
            elapsed = max(0.1, time.time() - start_time)
            percent = min(100.0, completed / KEYS_TO_CHECK * 100)
            
            # Экспоненциальное скользящее среднее для скорости
            if not last_speeds:
                last_speeds.append(speed)
            else:
                last_speeds.append(0.8 * last_speeds[-1] + 0.2 * speed)
            
            if len(last_speeds) > 5:
                last_speeds.pop(0)
            avg_speed = last_speeds[-1]
            
            # Отправляем обновления в GUI очередь
            self.gui_queue.put({
                'type': 'progress',
                'percent': percent,
                'stats': f"Время: {elapsed:.1f}s | Скорость: {avg_speed/1000:.1f}K keys/s | Ключей: {completed:,}"
            })
            
            time.sleep(UPDATE_INTERVAL)
    
    def test_hashing(self):
        """Оптимизированное тестирование работы хеширования"""
        self.log_message("🔍 Тестирование хеширования...")
        test_key = 1
        expected_hash = "751e76e8199196d454941c45d1b3a323f1433bd6"
        
        ctx = secp256k1.lib.secp256k1_context_create(
            secp256k1.lib.SECP256K1_CONTEXT_SIGN | 
            secp256k1.lib.SECP256K1_CONTEXT_VERIFY)
        
        try:
            private_key = test_key.to_bytes(32, 'big')
            private_key_c = secp256k1.ffi.new("unsigned char [32]", private_key)
            
            pubkey = secp256k1.ffi.new('secp256k1_pubkey *')
            if not secp256k1.lib.secp256k1_ec_pubkey_create(ctx, pubkey, private_key_c):
                self.log_message("❌ Ошибка генерации публичного ключа")
                return False
            
            out = secp256k1.ffi.new('unsigned char [33]')
            out_len = secp256k1.ffi.new('size_t *', 33)
            
            secp256k1.lib.secp256k1_ec_pubkey_serialize(
                ctx, out, out_len, pubkey, secp256k1.lib.SECP256K1_EC_COMPRESSED)
            
            pubkey_bytes = bytes(secp256k1.ffi.buffer(out, 33))
            actual_hash = double_hash(pubkey_bytes).hex()
            
            if actual_hash == expected_hash:
                self.log_message("✅ Хеширование работает корректно")
                return True
            else:
                self.log_message(f"❌ Ошибка: ожидалось {expected_hash}, получено {actual_hash}")
                return False
        finally:
            secp256k1.lib.secp256k1_context_destroy(ctx)

    def log_message(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}\n"
        self.gui_queue.put({
            'type': 'log',
            'message': formatted_message
        })
    
    def update_gui(self):
        # Обрабатываем очередь обновлений из других потоков
        try:
            while True:
                item = self.gui_queue.get_nowait()
                if item['type'] == 'progress':
                    self.progress_var.set(item['percent'])
                    self.stats_text.delete(1.0, tk.END)
                    self.stats_text.insert(tk.END, item['stats'])
                elif item['type'] == 'log':
                    self.log_text.insert(tk.END, item['message'])
                    self.log_text.see(tk.END)
        except queue.Empty:
            pass
        
        # Повторяем обновление
        self.root.after(100, self.update_gui)
    
    def run(self):
        self.root.mainloop()

def double_hash(data):
    """Оптимизированное хеширование с предварительным выделением памяти"""
    sha = hashlib.sha256(data).digest()
    rmd = hashlib.new('ripemd160', sha).digest()
    return rmd

def worker(balancer, progress, found_flag, found_key):
    """Рабочая функция с оптимизированным циклом"""
    ctx = secp256k1.lib.secp256k1_context_create(
        secp256k1.lib.SECP256K1_CONTEXT_SIGN | 
        secp256k1.lib.SECP256K1_CONTEXT_VERIFY)
    
    # Предварительное выделение памяти
    digest_buffer = np.empty(20, dtype=np.uint8)
    
    try:
        while not found_flag.value and not progress.should_stop():
            batch = balancer.get_next_batch()
            if not batch or not batch[1]:
                break
                
            current, batch_size = batch
            count = 0
            
            for i in range(current, current + batch_size):
                if found_flag.value or progress.should_stop():
                    break
                    
                # Исправленный код: прямое преобразование в bytes
                private_key = i.to_bytes(32, 'big')
                private_key_c = secp256k1.ffi.new("unsigned char [32]", private_key)
                
                pubkey = secp256k1.ffi.new('secp256k1_pubkey *')
                if not secp256k1.lib.secp256k1_ec_pubkey_create(ctx, pubkey, private_key_c):
                    continue
                
                out = secp256k1.ffi.new('unsigned char [33]')
                out_len = secp256k1.ffi.new('size_t *', 33)
                
                secp256k1.lib.secp256k1_ec_pubkey_serialize(
                    ctx, out, out_len, pubkey, secp256k1.lib.SECP256K1_EC_COMPRESSED)
                
                pubkey_bytes = bytes(secp256k1.ffi.buffer(out, 33))
                
                if pubkey_bytes:
                    ripemd160 = double_hash(pubkey_bytes)
                    digest_buffer[:] = np.frombuffer(ripemd160, dtype=np.uint8)
                    
                    if numba_check_match(digest_buffer):
                        with found_key.get_lock():
                            found_key.value = i
                        found_flag.value = True
                        break
                
                count += 1
            
            if count > 0:
                progress.update(count)
    finally:
        secp256k1.lib.secp256k1_context_destroy(ctx)

def main():
    app = KeySearchGUI()
    app.run()

if __name__ == "__main__":
    start_time = time.time()
    main()