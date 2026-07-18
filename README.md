# Hash Analyzer Tool

Identify hash types and validate common hash formats for digital forensics and security analysis.

## Features

- Detect MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt, and more
- Validate hash format and length
- Compare a hash against a wordlist (educational / authorized use)
- Batch mode for multiple hashes

## Installation

```bash
git clone https://github.com/ashifsiddiui0x01/hash-analyzer-tool.git
cd hash-analyzer-tool
pip install -r requirements.txt
```

## Usage

```bash
python hash_analyzer.py d41d8cd98f00b204e9800998ecf8427e
python hash_analyzer.py --file hashes.txt
python hash_analyzer.py 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist rockyou-sample.txt
```

## Author

**Ashif Siddiqui** — [@ashifsiddiui0x01](https://github.com/ashifsiddiui0x01)

## License

MIT
