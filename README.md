# 🔒 Security Scanner

Mini Security Scanner - A comprehensive cybersecurity toolkit featuring port scanning, URL vulnerability checking, and password strength analysis.

[![Node.js](https://img.shields.io/badge/Node.js-18+-green.svg)](https://nodejs.org/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Features

### 🌐 Port Scanner
- TCP connection-based port scanning
- Common ports (top 22) or custom range support
- Parallel scanning for fast results
- Service detection and banner grabbing
- Configurable timeout and concurrency

### 🔐 URL Vulnerability Checker
- HTTP Security Headers analysis (HSTS, CSP, X-Frame-Options, etc.)
- SSL/TLS certificate validation and detailed analysis
- Redirect chain analysis and downgrade detection
- Sensitive path/file scanning (.git, .env, etc.)
- Overall security score calculation

### 🔑 Password Strength Checker
- Local check against a list of about 600 common passwords
- **Have I Been Pwned API** integration (checks if password appeared in data breaches)
- Advanced pattern detection (keyboard patterns, sequences, dates, l33t speak)
- Entropy calculation with unique character analysis
- Estimated crack time (GPU and online scenarios)
- Detailed improvement recommendations
- Strong random password generator
- Memorable passphrase generator

## Installation

```bash
# Clone the repository
git clone https://github.com/badsoulstudio/Security-Scanner.git
cd Security-Scanner

# Install dependencies
npm install

# Global CLI installation (optional)
npm link
```

## Usage

### CLI

```bash
# Port scan - quick (common ports)
security-scanner port-scan example.com --quick

# Port scan - specific range
security-scanner port-scan 192.168.1.1 -p 1-1000

# Port scan - specific ports
security-scanner port-scan example.com -p 80,443,8080,3306

# URL security check
security-scanner url-check https://example.com

# URL check - including sensitive path scanning
security-scanner url-check example.com --paths

# Password security analysis (includes HIBP check)
security-scanner password-check "MyP@ssw0rd123"

# Password check without HIBP API
security-scanner password-check "MyP@ssw0rd123" --no-hibp

# Generate strong password
security-scanner password-check --generate 20

# Generate memorable passphrase
security-scanner password-check --passphrase 5

# JSON output
security-scanner port-scan example.com --quick --json
```

### Web Interface

```bash
# Start the server
npm start

# Open in browser
# http://localhost:3000
```

The server listens on `127.0.0.1` only, and the web API refuses private and reserved addresses. The CLI has no such restriction.

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | Port to listen on |
| `HOST` | `127.0.0.1` | Address to listen on. The API has no authentication, so use another address only behind an authenticating proxy |
| `ALLOW_PRIVATE_TARGETS` | `false` | Set to `true` to scan your own private network from the web interface |

### API

#### Port Scanner

```bash
# POST /api/port-scan
curl -X POST http://localhost:3000/api/port-scan \
  -H "Content-Type: application/json" \
  -d '{"host": "example.com", "quick": true}'

# Custom port range
curl -X POST http://localhost:3000/api/port-scan \
  -H "Content-Type: application/json" \
  -d '{"host": "example.com", "startPort": 1, "endPort": 100}'
```

#### URL Checker

```bash
# POST /api/url-check
curl -X POST http://localhost:3000/api/url-check \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'

# Headers only
curl -X POST http://localhost:3000/api/url-check/headers \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'

# SSL only
curl -X POST http://localhost:3000/api/url-check/ssl \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

#### Password Checker

```bash
# POST /api/password-check (includes HIBP check)
curl -X POST http://localhost:3000/api/password-check \
  -H "Content-Type: application/json" \
  -d '{"password": "MyP@ssw0rd123"}'

# Without HIBP check
curl -X POST http://localhost:3000/api/password-check \
  -H "Content-Type: application/json" \
  -d '{"password": "MyP@ssw0rd123", "checkHIBP": false}'

# Generate strong password
curl "http://localhost:3000/api/password-check/generate?length=20"

# Generate passphrase
curl "http://localhost:3000/api/password-check/generate?type=passphrase&words=4"

# Get password checker stats
curl http://localhost:3000/api/password-check/stats
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | GET | Health check |
| `/api/port-scan` | POST | Port scanning |
| `/api/port-scan/common-ports` | GET | List of common ports |
| `/api/url-check` | POST | Full URL security check |
| `/api/url-check/headers` | POST | Headers check only |
| `/api/url-check/ssl` | POST | SSL check only |
| `/api/password-check` | POST | Password security analysis (with HIBP) |
| `/api/password-check/generate` | GET | Generate strong password or passphrase |
| `/api/password-check/stats` | GET | Password checker statistics |

## Project Structure

```
security-scanner/
├── package.json
├── README.md
├── bin/
│   └── security-scanner.js    # CLI entry point
├── src/
│   ├── core/                   # Core security modules
│   │   ├── target-guard.js     # Blocks private and reserved targets
│   │   ├── port-scanner.js     # TCP port scanning
│   │   ├── url-checker.js      # URL security checking
│   │   └── password-checker.js # Password strength analysis
│   ├── cli/
│   │   └── index.js            # CLI interface
│   └── web/
│       ├── server.js           # Express API
│       ├── validation.js       # Request validation
│       └── public/
│           └── index.html      # Web UI
```

## Tests

```bash
npm test
```

## Security Notice

⚠️ **Important:** This tool should only be used for legal and ethical purposes.

- Only scan systems you own or have permission to scan
- Port scanning may be illegal on some networks
- Sensitive path scanning can be aggressive, use with caution

## Technologies

- **Runtime:** Node.js 18+
- **CLI:** Commander.js, Chalk, Ora
- **Web Backend:** Express.js
- **Web Frontend:** Vanilla JS, Tailwind CSS
- **Password Analysis:** zxcvbn

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Contributing

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

Made with ❤️ for the cybersecurity community
