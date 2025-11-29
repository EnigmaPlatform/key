#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Optimized Bitcoin Address Search Tool
Searches for a private key that generates a specific Bitcoin address within a given range
"""

import hashlib
import sys
import time
import threading
from multiprocessing import Process, Value, Lock, Queue
from ctypes import c_uint64
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import queue
from datetime import datetime
import random

# Target Bitcoin address
TARGET_ADDRESS = "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU"

def base58_encode(payload):
    """Encode raw bytes to Base58 string"""
    # Count leading zeros
    leading_zeros = 0
    for byte in payload:
        if byte == 0:
            leading_zeros += 1
        else:
            break
    
    # Convert to integer
    n = int.from_bytes(payload, 'big')
    
    # Encode to base58
    result = ''
    while n > 0:
        n, r = divmod(n, 58)
        result = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'[r] + result
    
    # Add leading zeros back
    return '1' * leading_zeros + result

def hash160(pubkey):
    """RIPEMD160(SHA256(pubkey))"""
    sha = hashlib.sha256(pubkey).digest()
    ripemd = hashlib.new('ripemd160', sha).digest()
    return ripemd

def pubkey_to_address(pubkey):
    """Convert compressed public key to Bitcoin address"""
    # Get the hash160 of the public key
    h160 = hash160(pubkey)
    
    # Add version byte (0x00 for mainnet)
    version_payload = b'\x00' + h160
    
    # Double SHA256 for checksum
    checksum = hashlib.sha256(hashlib.sha256(version_payload).digest()).digest()[:4]
    
    # Combine and encode
    full_payload = version_payload + checksum
    address = base58_encode(full_payload)
    
    return address

def private_key_to_public_key(private_key_int):
    """Convert private key integer to compressed public key using secp256k1"""
    try:
        import secp256k1
        # Convert integer to bytes
        private_key_bytes = private_key_int.to_bytes(32, 'big')
        
        # Create context
        ctx = secp256k1.lib.secp256k1_context_create(
            secp256k1.lib.SECP256K1_CONTEXT_SIGN | 
            secp256k1.lib.SECP256K1_CONTEXT_VERIFY)
        
        try:
            # Create private key object
            private_key_c = secp256k1.ffi.new("unsigned char [32]", private_key_bytes)
            
            # Create public key object
            pubkey = secp256k1.ffi.new('secp256k1_pubkey *')
            
            # Generate public key
            if not secp256k1.lib.secp256k1_ec_pubkey_create(ctx, pubkey, private_key_c):
                return None
            
            # Serialize public key (compressed format)
            out = secp256k1.ffi.new('unsigned char [33]')
            out_len = secp256k1.ffi.new('size_t *', 33)
            
            secp256k1.lib.secp256k1_ec_pubkey_serialize(
                ctx, out, out_len, pubkey, secp256k1.lib.SECP256K1_EC_COMPRESSED)
            
            # Get the public key bytes
            pubkey_bytes = bytes(secp256k1.ffi.buffer(out, 33))
            
            return pubkey_bytes
        finally:
            secp256k1.lib.secp256k1_context_destroy(ctx)
    except ImportError:
        # Fallback using coincurve for Windows
        try:
            import coincurve
            private_key_bytes = private_key_int.to_bytes(32, 'big')
            public_key = coincurve.PublicKey.from_secret(private_key_bytes)
            return public_key.format(compressed=True)
        except ImportError:
            raise ImportError("Either secp256k1 or coincurve library is required")

def is_valid_private_key(private_key_int):
    """Check if private key is within valid range for secp256k1 curve"""
    # Private key must be between 1 and n-1 where n is the order of the curve
    # For secp256k1: n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    return 1 <= private_key_int <= n - 1

def generate_optimized_start_key(start_range, end_range):
    """Generate a valid start key within the range, skipping invalid keys"""
    n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    while True:
        # Generate random key within range
        key = random.randint(start_range, min(end_range, n-1))
        if is_valid_private_key(key):
            return key

def worker(balancer, progress, found_flag, found_key, target_address, result_queue):
    """Worker function to search for the target address in a range"""
    while not found_flag.value and not progress.should_stop():
        batch = balancer.get_next_batch()
        if not batch or not batch[1]:
            break
            
        current, batch_size = batch
        count = 0
        
        for i in range(current, current + batch_size):
            if found_flag.value or progress.should_stop():
                break
            
            # Skip invalid keys
            if not is_valid_private_key(i):
                continue
            
            try:
                # Generate public key from private key
                pubkey = private_key_to_public_key(i)
                if pubkey is None:
                    continue
                
                # Generate Bitcoin address from public key
                address = pubkey_to_address(pubkey)
                
                # Check if address matches target
                if address == target_address:
                    with found_key.get_lock():
                        found_key.value = i
                    found_flag.value = True
                    result_queue.put(f"Found key: {i:064x}")
                    break
                
                count += 1
            except Exception:
                # Skip if there's an error in processing this key
                count += 1
                continue
        
        if count > 0:
            progress.update(count)

class SpeedTracker:
    __slots__ = ['total_keys', 'counter', 'last_time', 'speed', 'lock', 'samples', 'idx']
    
    def __init__(self, total_keys):
        self.total_keys = total_keys
        self.counter = Value(c_uint64, 0)
        self.last_time = Value('d', time.time())
        self.speed = Value('d', 0.0)
        self.lock = Lock()
        self.samples = []  # Use regular list for simplicity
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
                if len(self.samples) < 5:
                    self.samples.append(current_speed)
                else:
                    self.samples[self.idx % 5] = current_speed
                    self.idx += 1
                self.speed.value = sum(self.samples) / len(self.samples)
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
            
            # Determine batch size
            batch_size = min(100000, self.end - current)  # 100k keys per batch
            self.position.value += batch_size
            return current, batch_size

class BitcoinAddressSearchGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Bitcoin Address Search Tool")
        self.root.geometry("900x700")
        
        # Configuration
        self.start_range = 0x1
        self.end_range = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140
        self.num_threads = min(8, (self.end_range - self.start_range) // 100000)
        
        # Variables
        self.search_process = None
        self.is_searching = False
        self.stop_event = threading.Event()
        self.found_key = None
        
        # Queues
        self.gui_queue = queue.Queue()
        self.result_queue = Queue()
        
        self.setup_gui()
        
    def setup_gui(self):
        # Main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Title
        title_label = ttk.Label(main_frame, text="Bitcoin Address Search Tool", font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 10))
        
        # Target address info
        target_frame = ttk.LabelFrame(main_frame, text="Target Information", padding="10")
        target_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(target_frame, text="Target Address:").grid(row=0, column=0, sticky=tk.W)
        ttk.Label(target_frame, text=TARGET_ADDRESS, font=("Consolas", 10, "bold")).grid(row=0, column=1, sticky=tk.W, padx=(10, 0))
        
        # Controls
        control_frame = ttk.LabelFrame(main_frame, text="Controls", padding="10")
        control_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.start_button = ttk.Button(control_frame, text="Start Search", command=self.start_search)
        self.start_button.grid(row=0, column=0, padx=(0, 5))
        
        self.stop_button = ttk.Button(control_frame, text="Stop Search", command=self.stop_search, state="disabled")
        self.stop_button.grid(row=0, column=1, padx=(5, 0))
        
        # Range settings
        range_frame = ttk.LabelFrame(main_frame, text="Range Settings", padding="10")
        range_frame.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(range_frame, text="Start Range (hex):").grid(row=0, column=0, sticky=tk.W)
        self.start_range_var = tk.StringVar(value=f"{self.start_range:016x}")
        start_entry = ttk.Entry(range_frame, textvariable=self.start_range_var, width=30)
        start_entry.grid(row=0, column=1, padx=(10, 0))
        
        ttk.Label(range_frame, text="End Range (hex):").grid(row=1, column=0, sticky=tk.W, pady=(5, 0))
        self.end_range_var = tk.StringVar(value=f"{self.end_range:016x}")
        end_entry = ttk.Entry(range_frame, textvariable=self.end_range_var, width=30)
        end_entry.grid(row=1, column=1, padx=(10, 0), pady=(5, 0))
        
        # Progress bar
        progress_frame = ttk.Frame(main_frame)
        progress_frame.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(progress_frame, text="Progress:").grid(row=0, column=0, sticky=tk.W)
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(10, 0))
        progress_frame.columnconfigure(1, weight=1)
        
        # Statistics
        stats_frame = ttk.LabelFrame(main_frame, text="Statistics", padding="10")
        stats_frame.grid(row=5, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.stats_text = tk.Text(stats_frame, height=4, width=50)
        self.stats_text.grid(row=0, column=0, sticky=(tk.W, tk.E))
        stats_frame.columnconfigure(0, weight=1)
        
        # Log
        log_frame = ttk.LabelFrame(main_frame, text="Log", padding="10")
        log_frame.grid(row=6, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=15, width=70)
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Settings
        settings_frame = ttk.LabelFrame(main_frame, text="Settings", padding="10")
        settings_frame.grid(row=7, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(settings_frame, text="Number of Threads:").grid(row=0, column=0, sticky=tk.W)
        self.threads_var = tk.StringVar(value=str(self.num_threads))
        threads_spinbox = ttk.Spinbox(settings_frame, from_=1, to=32, textvariable=self.threads_var, width=10)
        threads_spinbox.grid(row=0, column=1, padx=(10, 0))
        
        # Configure weights
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(6, weight=1)
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        
        # Start GUI update timer
        self.update_gui()
    
    def start_search(self):
        if self.is_searching:
            return
            
        self.is_searching = True
        self.stop_event.clear()
        self.start_button.config(state="disabled")
        self.stop_button.config(state="normal")
        
        # Update settings
        try:
            self.start_range = int(self.start_range_var.get(), 16)
            self.end_range = int(self.end_range_var.get(), 16)
            self.num_threads = int(self.threads_var.get())
        except ValueError:
            messagebox.showerror("Error", "Invalid range or thread count values")
            self.is_searching = False
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")
            return
        
        # Start search in a separate thread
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
        self.log_message("🔍 Starting search...")
        self.log_message(f"🎯 Target address: {TARGET_ADDRESS}")
        self.log_message(f"💻 Using {self.num_threads} threads")
        self.log_message(f"🔢 Range: 0x{self.start_range:064x} to 0x{self.end_range:064x}")
        
        # Generate optimized start key
        start_key = generate_optimized_start_key(self.start_range, self.end_range)
        self.log_message(f"🎲 Starting from key: 0x{start_key:064x}")
        
        # Initialize components
        total_keys = min(1000000000, self.end_range - start_key)  # Limit to 1 billion keys
        progress = SpeedTracker(total_keys)
        found_flag = Value('b', False)
        found_key = Value(c_uint64, 0)
        balancer = WorkBalancer(start_key, start_key + total_keys)
        
        # Start worker processes
        processes = []
        for i in range(self.num_threads):
            p = Process(
                target=worker,
                args=(balancer, progress, found_flag, found_key, TARGET_ADDRESS, self.result_queue),
                daemon=True
            )
            processes.append(p)
            p.start()
        
        self.search_process = processes[0]
        
        # Start progress display
        display_thread = threading.Thread(
            target=self.display_progress,
            args=(progress, found_flag),
            daemon=True
        )
        display_thread.start()
        
        # Wait for completion
        try:
            while not found_flag.value and not progress.should_stop() and not self.stop_event.is_set():
                time.sleep(0.5)
                
                # Check for results
                try:
                    result = self.result_queue.get_nowait()
                    self.log_message(f"🎉 {result}")
                except:
                    pass
        except KeyboardInterrupt:
            self.log_message("🛑 Stopped by user")
            found_flag.value = True
        
        # Terminate processes
        for p in processes:
            p.terminate()
            p.join(timeout=1)
        
        # Display results
        completed, _ = progress.get_stats()
        self.log_message("="*50)
        self.log_message("🏁 Search Results:")
        if found_flag.value:
            self.log_message(f"🔑 Found private key: 0x{found_key.value:064x}")
        else:
            self.log_message("🔍 Private key not found in this range")
        self.log_message(f"✅ Checked keys: {completed:,}")
        self.log_message("="*50)
        
        self.after_search_cleanup()
    
    def display_progress(self, progress, found_flag):
        start_time = time.time()
        last_speeds = []
        
        while not found_flag.value and not progress.should_stop() and not self.stop_event.is_set():
            completed, speed = progress.get_stats()
            elapsed = max(0.1, time.time() - start_time)
            
            # Calculate percentage
            total_keys = progress.total_keys
            percent = min(100.0, completed / total_keys * 100) if total_keys > 0 else 0.0
            
            # Update GUI queue
            self.gui_queue.put({
                'type': 'progress',
                'percent': percent,
                'stats': f"Time: {elapsed:.1f}s | Speed: {speed/1000:.1f}K keys/s | Keys: {completed:,}"
            })
            
            time.sleep(0.5)  # Update every 0.5 seconds
    
    def log_message(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}\n"
        self.gui_queue.put({
            'type': 'log',
            'message': formatted_message
        })
    
    def update_gui(self):
        # Process GUI updates from other threads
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
        
        # Schedule next update
        self.root.after(100, self.update_gui)
    
    def after_search_cleanup(self):
        self.is_searching = False
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")

def main():
    app = BitcoinAddressSearchGUI()
    app.run()

if __name__ == "__main__":
    main()