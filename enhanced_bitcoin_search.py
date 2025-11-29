#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Enhanced Bitcoin Private Key Search Tool
Searches for a private key that generates a specific Bitcoin address within a given range
"""

import hashlib
import sys
import time
import threading
from multiprocessing import Process, Value, Lock, Queue
from ctypes import c_uint64
import argparse
from datetime import datetime
import random
from math import ceil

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

def generate_optimized_key(start_range, end_range):
    """Generate a valid key within the range using optimized approach"""
    n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    valid_range_start = max(start_range, 1)
    valid_range_end = min(end_range, n - 1)
    
    if valid_range_start > valid_range_end:
        return None
    
    # Generate random key in valid range
    return random.randint(valid_range_start, valid_range_end)

def worker_optimized(balancer, progress, found_flag, found_key, target_address, worker_id, result_queue):
    """Optimized worker function with better key skipping"""
    while not found_flag.value:
        batch_info = balancer.get_next_batch()
        if not batch_info:
            break
            
        start_key, end_key = batch_info
        current = start_key
        checked_count = 0
        
        while current <= end_key and not found_flag.value:
            # Validate key efficiently
            if not is_valid_private_key(current):
                current += 1
                continue
            
            try:
                # Generate public key from private key
                pubkey = private_key_to_public_key(current)
                if pubkey is None:
                    current += 1
                    continue
                
                # Generate Bitcoin address from public key
                address = pubkey_to_address(pubkey)
                
                # Check if address matches target
                if address == target_address:
                    with found_key.get_lock():
                        found_key.value = current
                    found_flag.value = True
                    result_queue.put(f"Found key: 0x{current:064x} in worker {worker_id}")
                    break
                
                checked_count += 1
                current += 1
                
            except Exception:
                # Skip if there's an error in processing this key
                current += 1
                continue
        
        # Update progress counter
        progress.update(checked_count)

class OptimizedSpeedTracker:
    """Optimized speed tracker with better performance"""
    __slots__ = ['total_keys', 'counter', 'last_time', 'speed', 'lock', 'samples']
    
    def __init__(self, total_keys):
        self.total_keys = total_keys
        self.counter = Value(c_uint64, 0)
        self.last_time = Value('d', time.time())
        self.speed = Value('d', 0.0)
        self.lock = Lock()
        self.samples = []  # Store last 10 speed samples for averaging

    def update(self, count):
        with self.lock:
            if count <= 0:
                return
                
            self.counter.value += count
            now = time.time()
            time_diff = now - self.last_time.value
            
            if time_diff > 0.1:  # Only update speed every 0.1 seconds to reduce overhead
                current_speed = count / time_diff
                self.samples.append(current_speed)
                
                # Keep only last 10 samples
                if len(self.samples) > 10:
                    self.samples.pop(0)
                
                # Calculate average speed
                if self.samples:
                    avg_speed = sum(self.samples) / len(self.samples)
                    self.speed.value = avg_speed
                
                self.last_time.value = now

    def get_stats(self):
        with self.lock:
            return self.counter.value, self.speed.value

    def get_progress_percentage(self):
        with self.lock:
            if self.total_keys <= 0:
                return 0.0
            return min(100.0, (self.counter.value / self.total_keys) * 100)

class WorkBalancer:
    """Thread-safe work balancer with dynamic batch allocation"""
    __slots__ = ['position', 'end', 'lock', 'batch_size']
    
    def __init__(self, start, end, batch_size=100000):
        self.position = Value(c_uint64, start)
        self.end = end
        self.lock = Lock()
        self.batch_size = batch_size

    def get_next_batch(self):
        with self.lock:
            current = self.position.value
            if current >= self.end:
                return None
            
            # Determine batch size
            remaining = self.end - current
            actual_batch_size = min(self.batch_size, remaining)
            batch_end = current + actual_batch_size
            
            # Update position
            self.position.value = batch_end
            
            return current, batch_end

def search_for_address(target_address, start_range=0x1, end_range=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140, num_threads=4, batch_size=100000, test_mode=False):
    """
    Direct function to search for a Bitcoin address without command line arguments
    """
    if test_mode:
        print("🔍 Running test mode...")
        start_range = 0x1
        end_range = 0x10000  # Small range for testing
        num_threads = min(num_threads, 2)  # Use fewer threads for test
    
    print(f"🎯 Target address: {target_address}")
    print(f"🔢 Range: 0x{start_range:064x} to 0x{end_range:064x}")
    print(f"💻 Using {num_threads} threads")
    print(f"📦 Batch size: {batch_size:,} keys per batch")
    print("-" * 80)
    
    start_time = time.time()
    
    # Calculate total keys to check
    total_keys = end_range - start_range
    
    # Shared variables
    found_flag = Value('b', False)
    found_key = Value(c_uint64, 0)
    progress = OptimizedSpeedTracker(total_keys)
    
    # Result queue for communication between processes
    result_queue = Queue()
    
    # Create work balancer
    balancer = WorkBalancer(start_range, end_range, batch_size)
    
    # Create and start processes
    processes = []
    for i in range(num_threads):
        p = Process(
            target=worker_optimized,
            args=(balancer, progress, found_flag, found_key, target_address, i, result_queue),
            daemon=True
        )
        processes.append(p)
        p.start()
    
    # Monitor progress with better UI
    print(f"🚀 Starting search with {num_threads} workers...")
    last_checked = 0
    last_time = time.time()
    last_percentage = 0.0
    
    try:
        while any(p.is_alive() for p in processes) and not found_flag.value:
            time.sleep(1)
            
            current_checked, current_speed = progress.get_stats()
            current_percentage = progress.get_progress_percentage()
            
            # Calculate ETA
            if current_speed > 0:
                remaining_keys = total_keys - current_checked
                eta_seconds = remaining_keys / current_speed if remaining_keys > 0 else 0
                eta_str = f"ETA: {eta_seconds/3600:.1f}h" if eta_seconds > 3600 else f"ETA: {eta_seconds/60:.1f}m" if eta_seconds > 60 else f"ETA: {eta_seconds:.0f}s"
            else:
                eta_str = "ETA: Calculating..."
            
            # Only print if there's significant progress
            if current_checked > last_checked or abs(current_percentage - last_percentage) >= 0.1:
                print(f"📊 Progress: {current_percentage:.3f}% | "
                      f"Keys: {current_checked:,}/{total_keys:,} | "
                      f"Speed: {current_speed:,.0f} keys/sec | {eta_str}")
                
                last_checked = current_checked
                last_percentage = current_percentage
                last_time = time.time()
            
            # Check for results
            try:
                result = result_queue.get_nowait()
                print(f"\n🎉 {result}")
            except:
                pass
    
    except KeyboardInterrupt:
        print("\n🛑 Stopping search (this may take a few seconds)...")
        found_flag.value = True  # Signal all workers to stop
    
    # Wait for all processes to finish gracefully
    for p in processes:
        p.join(timeout=3)  # Wait up to 3 seconds for each process
        if p.is_alive():
            p.terminate()  # Force terminate if still running
    
    # Get final results
    final_checked, final_speed = progress.get_stats()
    final_percentage = progress.get_progress_percentage()
    elapsed = time.time() - start_time
    
    print("\n" + "="*80)
    print("🏁 FINAL RESULTS:")
    print("-" * 80)
    
    if found_flag.value and found_key.value != 0:
        print(f"🔑 PRIVATE KEY FOUND: 0x{found_key.value:064x}")
        print(f"🎯 Target address: {target_address}")
    else:
        print(f"❌ Private key NOT FOUND in specified range")
        print(f"📍 Range: 0x{start_range:064x} to 0x{end_range:064x}")
    
    print(f"⏱  Total time: {elapsed//3600:.0f}h {(elapsed%3600)//60:.0f}m {elapsed%60:.1f}s")
    print(f"✅ Keys checked: {final_checked:,}")
    print(f"📈 Progress: {final_percentage:.3f}%")
    if final_speed > 0:
        print(f"⚡ Average speed: {final_speed:,.0f} keys/sec")
    print("="*80)
    
    return found_flag.value, found_key.value if found_flag.value else None

def main():
    parser = argparse.ArgumentParser(
        description='Enhanced Bitcoin Private Key Search - Find private key for specific address',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python enhanced_bitcoin_search.py --start 0x1 --end 0x10000 --threads 4 --test
  python enhanced_bitcoin_search.py --start 0x10000000000000000 --end 0x20000000000000000 --threads 8
        """
    )
    parser.add_argument('--start', type=lambda x: int(x, 0), default=0x1,
                        help='Start of range (hex format, e.g., 0x1)')
    parser.add_argument('--end', type=lambda x: int(x, 0), 
                        default=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140,
                        help='End of range (hex format)')
    parser.add_argument('--threads', type=int, default=4, help='Number of threads to use')
    parser.add_argument('--test', action='store_true', help='Run a small test range')
    parser.add_argument('--batch-size', type=int, default=100000, help='Batch size for each worker')
    
    args = parser.parse_args()
    
    search_for_address(
        TARGET_ADDRESS,
        start_range=args.start,
        end_range=args.end,
        num_threads=args.threads,
        batch_size=args.batch_size,
        test_mode=args.test
    )

if __name__ == "__main__":
    main()