#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bitcoin Private Key Search Tool
Searches for a private key that generates a specific Bitcoin address within a given range
"""

import hashlib
import sys
import time
import threading
from multiprocessing import Process, Value, Lock
from ctypes import c_uint64
import argparse
from datetime import datetime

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

def worker(start_range, end_range, progress_counter, found_flag, found_key, thread_id):
    """Worker function to search for the target address in a range"""
    current = start_range
    checked = 0
    
    while current <= end_range and not found_flag.value:
        # Skip invalid keys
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
            if address == TARGET_ADDRESS:
                found_key.value = current
                found_flag.value = True
                print(f"\n🎉 Found private key: 0x{current:064x}")
                print(f"🎯 Matches address: {TARGET_ADDRESS}")
                break
            
            checked += 1
            if checked % 10000 == 0:  # Update progress every 10k keys
                progress_counter.value += 10000
                if current % 500000 == 0:  # Print progress every 500k keys
                    print(f"Thread {thread_id}: Checked up to 0x{current:064x}...")
            
            current += 1
        except KeyboardInterrupt:
            print(f"Thread {thread_id} interrupted")
            break
        except Exception:
            # Skip if there's an error in processing this key
            current += 1
            continue
    
    # Update final progress count
    progress_counter.value += checked % 10000

def main():
    parser = argparse.ArgumentParser(description='Search for a Bitcoin private key that generates a specific address')
    parser.add_argument('--start', type=lambda x: int(x, 0), default=0x1,
                        help='Start of range (hex format, e.g., 0x1)')
    parser.add_argument('--end', type=lambda x: int(x, 0), 
                        default=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140,
                        help='End of range (hex format, e.g., 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140)')
    parser.add_argument('--threads', type=int, default=4, help='Number of threads to use')
    parser.add_argument('--test', action='store_true', help='Run a small test range')
    
    args = parser.parse_args()
    
    if args.test:
        print("Running test mode...")
        args.start = 0x1
        args.end = 0x10000  # Small range for testing
    
    print(f"🔍 Starting search for address: {TARGET_ADDRESS}")
    print(f"🔢 Range: 0x{args.start:064x} to 0x{args.end:064x}")
    print(f"💻 Using {args.threads} threads")
    print("-" * 60)
    
    start_time = time.time()
    
    # Calculate range per thread
    total_range = args.end - args.start
    range_per_thread = total_range // args.threads
    
    # Shared variables
    found_flag = Value('b', False)
    found_key = Value(c_uint64, 0)
    progress_counter = Value(c_uint64, 0)
    
    # Create and start processes
    processes = []
    for i in range(args.threads):
        start = args.start + i * range_per_thread
        end = start + range_per_thread - 1 if i < args.threads - 1 else args.end
        
        p = Process(target=worker, args=(start, end, progress_counter, found_flag, found_key, i))
        processes.append(p)
        p.start()
    
    # Monitor progress
    last_checked = 0
    last_time = time.time()
    
    try:
        while any(p.is_alive() for p in processes) and not found_flag.value:
            time.sleep(1)
            
            with progress_counter.get_lock():
                current_checked = progress_counter.value
            
            if current_checked > last_checked:
                elapsed = time.time() - last_time
                if elapsed > 0:
                    speed = (current_checked - last_checked) / elapsed
                    print(f"Progress: {current_checked:,} keys checked | Speed: {speed:,.0f} keys/sec | ETA: Calculating...")
                
                last_checked = current_checked
                last_time = time.time()
    
    except KeyboardInterrupt:
        print("\n🛑 Stopping search...")
        for p in processes:
            p.terminate()
    
    # Wait for all processes to finish
    for p in processes:
        p.join(timeout=5)  # Wait up to 5 seconds for each process
    
    # Print final results
    elapsed = time.time() - start_time
    with progress_counter.get_lock():
        total_checked = progress_counter.value
    
    print("-" * 60)
    print("🏁 Search Results:")
    if found_flag.value:
        print(f"🔑 Found private key: 0x{found_key.value:064x}")
        print(f"🎯 Target address: {TARGET_ADDRESS}")
    else:
        print("🔍 Private key not found in the specified range")
    
    print(f"⏱ Total time: {elapsed:.2f} seconds")
    print(f"✅ Total keys checked: {total_checked:,}")
    if elapsed > 0:
        print(f"⚡ Average speed: {total_checked/elapsed:,.0f} keys/sec")

if __name__ == "__main__":
    main()