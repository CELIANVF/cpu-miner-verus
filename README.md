# CPU-Only Verus Miner

A simplified CPU-only miner for Verus (VerusHash 2.2) extracted from ccminer.

## Features

- CPU-only mining (no CUDA/GPU dependencies)
- VerusHash 2.2 algorithm support
- Multi-threaded CPU mining
- Stratum protocol support
- Simplified codebase (removed all GPU/CUDA code)

## Building

```bash
make
```

## Usage

```bash
./cpu-miner -a verus -o stratum+tcp://pool.verus.io:9999 -u YOUR_WALLET_ADDRESS.name -p x -t 8
```

## Requirements

- GCC with C++11 support
- OpenSSL development libraries
- libcurl development libraries
- pthreads
