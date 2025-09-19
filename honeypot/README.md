# Simple Honeypot

A basic web application honeypot designed to detect and log potential attackers.

## Features

- Logs all HTTP requests with detailed information
- Captures IP addresses, user agents, request methods, paths, and headers
- Simulates a basic web server
- Easy to deploy and configure

## Prerequisites

- Python 3.6+
- pip (Python package manager)

## Installation

1. Clone this repository
2. Install the required packages:
   ```
   pip install -r requirements.txt
   ```

## Usage

1. Start the honeypot:
   ```
   python app.py
   ```

2. The honeypot will start on `http://0.0.0.0:5000` by default.

3. Access logs are stored in `logs/access.log` in JSON format.

## Security Warning

⚠️ **WARNING**: This is a honeypot designed to attract malicious traffic. 
- Do not expose this to the public internet without proper security measures.
- Run this in a controlled environment or behind a firewall.
- The honeypot simulates a vulnerable system and should not be used with real data.

## Log Analysis

Logs are stored in JSON format, one entry per line. You can analyze them using tools like `jq` or import them into a log analysis system.

Example log entry:
```json
{
  "timestamp": "2023-04-01 12:00:00",
  "ip": "192.168.1.100",
  "port": 5000,
  "method": "GET",
  "path": "/admin",
  "user_agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
  "browser": "Other",
  "os": "Other",
  "device": "Other",
  "headers": {
    "Host": "example.com",
    "User-Agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
    "Accept": "*/*"
  },
  "data": {}
}
```

## License

This project is for educational purposes only. Use responsibly.
