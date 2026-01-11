# Network Honeypot

A production-grade, multi-threaded network honeypot for detecting port scans, malware probes, and unauthorized access attempts. Built with clean code principles and comprehensive logging.

![Security](https://img.shields.io/badge/security-honeypot-red)
![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![Threading](https://img.shields.io/badge/concurrency-multi--threaded-green)

## 🎯 Purpose

This honeypot is a **passive security monitoring tool** designed to:
- Detect unauthorized port scanning activity
- Log malware probe attempts
- Identify reconnaissance activities
- Provide early warning of potential attacks
- Generate threat intelligence data

## 🔥 Features

### Core Capabilities
- **Multi-threaded Architecture**: Concurrent monitoring of 7 common service ports
- **Thread-safe Logging**: Append-only logging with proper synchronization
- **Real-time Alerts**: Color-coded terminal output for immediate visibility
- **Deception Banners**: Sends fake service banners to trick automated scanners
- **Graceful Shutdown**: Clean SIGINT/SIGTERM handling
- **Clean Code**: Class-based design with Google-style docstrings

### Monitored Ports

| Port | Service | Banner Deception |
|------|---------|------------------|
| 21 | FTP | `220 FTP Server ready` |
| 22 | SSH | `SSH-2.0-OpenSSH_7.4` |
| 23 | TELNET | `Welcome to Telnet Service` |
| 80 | HTTP | `HTTP/1.1 200 OK` |
| 443 | HTTPS | (SSL - no banner) |
| 3306 | MySQL | `5.7.0-mysql_server` |
| 8080 | HTTP-ALT | `HTTP/1.1 200 OK` |

### Logging Format
```
[2026-01-11 10:45:26] | 192.168.1.100:54321 | Port 22 | Event: SSH Connection Attempt
[2026-01-11 10:45:30] | 10.0.0.50:12345 | Port 80 | Event: HTTP Connection Attempt
```

## 📦 Installation

### Prerequisites
- Python 3.8 or higher
- Root/Administrator privileges (for binding to ports < 1024)

### Setup

```bash
git clone https://github.com/Ziyan909/Network-Honeypot-.git
cd Network-Honeypot-
chmod +x honeypot.py
```

**Note**: No external dependencies required - uses only Python standard library!

## 🚀 Usage

### Basic Usage (Requires root for ports < 1024)
```bash
sudo python3 honeypot.py
```

### Running in Background
```bash
# Using nohup
sudo nohup python3 honeypot.py > /dev/null 2>&1 &

# Using screen
sudo screen -dmS honeypot python3 honeypot.py

# Using systemd (see Deployment section)
```

### Stopping the Honeypot
```bash
# Graceful shutdown
Ctrl+C

# Kill process (if running in background)
sudo pkill -f honeypot.py
```

## 📊 Output Examples

### Terminal Output (Real-time)
```
╔═══════════════════════════════════════════════════════════════════╗
║                    NETWORK HONEYPOT v1.0                          ║
║                  Multi-Threaded Security Monitor                  ║
║                                                                   ║
║          "Observe silently, detect proactively"                   ║
╚═══════════════════════════════════════════════════════════════════╝

[*] Starting Network Honeypot...
[*] Logging to: network_log.txt
[*] Banner deception: ENABLED

[+] Honeypot listening on port 21 (FTP)
[+] Honeypot listening on port 22 (SSH)
[+] Honeypot listening on port 23 (TELNET)
[+] Honeypot listening on port 80 (HTTP)
[+] Honeypot listening on port 443 (HTTPS)
[+] Honeypot listening on port 3306 (MySQL)
[+] Honeypot listening on port 8080 (HTTP-ALT)

[✓] Honeypot is active and monitoring...
[!] Press Ctrl+C to stop

[2026-01-11 10:45:26] | 192.168.1.50:54321 | Port 22 | Event: SSH Connection Attempt
[2026-01-11 10:45:30] | 10.213.252.236:12345 | Port 80 | Event: HTTP Connection Attempt
```

### Log File (network_log.txt)
```
[2026-01-11 10:45:26] | 192.168.1.50:54321 | Port 22 | Event: SSH Connection Attempt
[2026-01-11 10:45:30] | 10.213.252.236:12345 | Port 80 | Event: HTTP Connection Attempt
[2026-01-11 10:45:35] | 172.16.0.100:23456 | Port 3306 | Event: MySQL Connection Attempt
[2026-01-11 10:46:00] | 192.168.1.50:54322 | Port 23 | Event: TELNET Connection Attempt
```

## 🛡️ Security Considerations

### What This Honeypot Does
✅ Logs connection attempts with source IP and port  
✅ Sends deception banners to waste attacker time  
✅ Provides early warning of scanning activity  
✅ Generates threat intelligence data  
✅ Operates passively (no actual services running)  

### What This Honeypot Does NOT Do
❌ Block or prevent attacks  
❌ Provide actual services (all connections immediately closed)  
❌ Perform active responses or "hack back"  
❌ Replace a firewall or IDS/IPS  

### Deployment Best Practices

**Network Segmentation**
- Deploy in isolated VLAN/network segment
- No access to production systems
- Dedicated monitoring interface

**Log Management**
- Rotate logs regularly: `logrotate`
- Monitor log size: `watch -n 60 du -h network_log.txt`
- Backup logs to secure location
- Parse logs for threat intelligence

**Legal Considerations**
- Only deploy on networks you own/control
- Ensure compliance with local laws
- Document deployment and purpose
- Consider privacy implications of logging IPs

## 📈 Log Analysis

### View Recent Connections
```bash
tail -f network_log.txt
```

### Count Connections by Port
```bash
awk -F'|' '{print $3}' network_log.txt | sort | uniq -c | sort -rn
```

### Find Top Attackers
```bash
awk -F'|' '{print $2}' network_log.txt | awk -F':' '{print $1}' | sort | uniq -c | sort -rn | head -10
```

### Filter by Time Range
```bash
grep "2026-01-11 10:" network_log.txt
```

### Detect Port Scans (multiple ports from same IP)
```bash
awk -F'|' '{print $2}' network_log.txt | awk -F':' '{print $1}' | sort | uniq -c | awk '$1 > 5'
```

## 🔧 Configuration

### Customizing Ports
Edit `HONEYPOT_PORTS` dictionary in `honeypot.py`:
```python
HONEYPOT_PORTS = {
    21: "220 FTP Server ready\r\n",
    8888: "Custom Service Banner\r\n",
    # Add more ports...
}
```

### Disabling Banner Deception
```python
honeypot = Honeypot(HONEYPOT_PORTS, send_banners=False)
```

### Changing Log File
```python
LOG_FILE = "/var/log/honeypot/network_log.txt"
```

## 🚀 Deployment

### Systemd Service (Linux)
Create `/etc/systemd/system/honeypot.service`:
```ini
[Unit]
Description=Network Honeypot
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/honeypot
ExecStart=/usr/bin/python3 /opt/honeypot/honeypot.py
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable honeypot
sudo systemctl start honeypot
sudo systemctl status honeypot
```

### Docker Deployment
```dockerfile
FROM python:3.10-slim
WORKDIR /app
COPY honeypot.py .
CMD ["python3", "honeypot.py"]
```

Build and run:
```bash
docker build -t network-honeypot .
docker run -d --name honeypot -p 21:21 -p 22:22 -p 23:23 -p 80:80 -p 443:443 -p 3306:3306 -p 8080:8080 network-honeypot
```

## 🔍 Troubleshooting

### "Permission denied" Error
Ports below 1024 require root privileges:
```bash
sudo python3 honeypot.py
```

### "Address already in use" Error
Another service is using the port. Check:
```bash
sudo netstat -tulpn | grep -E ':(21|22|23|80|443|3306|8080)'
sudo lsof -i :22  # Check specific port
```

### No Connections Being Logged
- Check firewall rules: `sudo iptables -L`
- Verify honeypot is running: `ps aux | grep honeypot`
- Test connection: `telnet localhost 22`

### Log File Not Created
- Check write permissions in directory
- Verify disk space: `df -h`

## 📚 Code Architecture

### Class Structure
```
Honeypot
├── __init__()           # Initialize honeypot
├── _setup_logging()     # Configure logging
├── _signal_handler()    # Handle SIGINT/SIGTERM
├── _log_connection()    # Thread-safe logging
├── _get_service_name()  # Port to service mapping
├── _handle_client()     # Handle individual connection
├── _listen_on_port()    # Listen on specific port
├── start()              # Start honeypot
├── stop()               # Stop honeypot
└── _print_banner()      # Display ASCII banner
```

### Thread Safety
- Global `log_lock` for synchronized file writes
- Thread-per-connection model for scalability
- Daemon threads for automatic cleanup

## 📊 Performance

### Resource Usage
- **Memory**: ~10-20 MB (minimal footprint)
- **CPU**: < 1% (idle), spikes on connections
- **Threads**: 7 listener threads + connection handlers

### Scalability
- Handles 100+ simultaneous connections
- Non-blocking socket accept with timeout
- Efficient thread-per-connection model

## 🔮 Future Improvements

- [ ] Webhook notifications (Slack, Discord)
- [ ] GeoIP location tracking
- [ ] Advanced banner customization
- [ ] Integration with SIEM systems
- [ ] Machine learning anomaly detection
- [ ] Distributed honeypot network
- [ ] Web dashboard for visualization
- [ ] Automatic IP blocking (fail2ban integration)

## 📜 License

MIT License - See LICENSE file for details

## ⚖️ Legal Disclaimer

This honeypot is provided for **educational and authorized security research only**.

- Deploy only on networks you own or have explicit permission to monitor
- Logging IP addresses may have privacy/legal implications in your jurisdiction
- Unauthorized deployment may violate computer fraud laws
- Author assumes no liability for misuse or legal consequences

## 👨‍💻 Author

**Ziyan909** - Cybersecurity Software Engineer

## 🙏 Acknowledgments

- Python socket and threading standard libraries
- ANSI color terminal output
- Honeypot research community

---

**Note**: This is a **low-interaction honeypot** (no actual service emulation). For high-interaction honeypots, consider tools like Cowrie, Dionaea, or HoneyD.
