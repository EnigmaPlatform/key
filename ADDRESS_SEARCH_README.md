# Enhanced Bitcoin Address Search Tool

This tool allows you to search for a private key that generates a specific Bitcoin address within a given range. It has been optimized to search directly for Bitcoin addresses instead of RIPEMD-160 hashes.

## Features

- **Direct Address Search**: Search for a specific Bitcoin address (e.g., 1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU)
- **Optimized Performance**: Uses secp256k1 library for Linux and coincurve for Windows for fast public key generation
- **Multi-threading**: Supports multiple threads for parallel key checking
- **Progress Tracking**: Real-time progress monitoring with speed calculation and ETA
- **Smart Key Validation**: Automatically skips invalid private keys that are outside the secp256k1 curve range
- **Batch Processing**: Processes keys in batches for better memory management

## Usage

### Command Line Interface

```bash
# Search for the specific target address in a test range
python enhanced_bitcoin_search.py --test --threads 4

# Search in a custom range
python enhanced_bitcoin_search.py --start 0x10000000000000000 --end 0x20000000000000000 --threads 8

# Use a custom batch size
python enhanced_bitcoin_search.py --start 0x1 --end 0x1000000 --threads 4 --batch-size 50000
```

### Integration with Main Tool

```bash
# Use the main entry point with address search functionality
python main.py --address-search --target-address 1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU
```

## Key Improvements

1. **Optimized Algorithm**:
   - Direct address matching instead of hash comparison
   - Efficient private key validation before processing
   - Batch-based work distribution

2. **Performance Monitoring**:
   - Real-time progress percentage
   - Keys per second calculation
   - Estimated time to completion
   - Detailed statistics

3. **Memory Efficiency**:
   - Shared memory for progress tracking
   - Queue-based result communication
   - Optimized data structures

## Technical Details

- **Private Key Range**: Valid secp256k1 range (1 to n-1 where n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141)
- **Address Format**: Supports compressed public key addresses (starting with '1')
- **Hash Function**: SHA256 followed by RIPEMD160
- **Base58 Encoding**: Custom implementation for address generation

## Dependencies

- `secp256k1` (for Linux) or `coincurve` (for Windows) - for elliptic curve operations
- `multiprocessing` - for parallel processing
- `argparse` - for command line parsing
- `hashlib` - for cryptographic hashing

## Performance Notes

The search for Bitcoin address 1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU in the full range (2^160 possibilities) is computationally infeasible with current technology. The tool is designed for:

- Educational purposes
- Testing with small ranges
- Puzzle-solving in limited ranges
- Demonstrating the search algorithm

For practical usage, limit your search to small, specific ranges where you have reason to believe the key might exist.