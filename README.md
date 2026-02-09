# 🛡️ ZeroGate: Zero Trust VPN Access Controller

## 📖 Overview
ZeroGate is a FastAPI-powered controller for WireGuard VPN.  
It automates peer registration, revocation, and monitoring through secure REST APIs — replacing manual config edits with professional, role-based workflows.

---

## 🎯 Purpose
- Automate VPN setup and management
- Enforce Zero Trust principles (token-based access)
- Monitor VPN health via API
- Showcase professional polish for interviews and GitHub

---

## 🖼️ Architecture Overview
ZeroGate sits between admins and WireGuard.  
Admins use FastAPI endpoints to register, revoke, and monitor clients. WireGuard handles secure VPN tunnels, while the API ensures automation and Zero Trust principles.

![ZeroGate Architecture](docs/architecture.png)

---

## ⚙️ Features
| Feature            | Description                                                                 |
|--------------------|-----------------------------------------------------------------------------|
| `/login`           | Issues JWT tokens for authenticated access                                 |
| `/register-client` | Adds a new WireGuard peer and generates config                             |
| `/revoke-client`   | Removes a peer and reloads WireGuard                                        |
| `/wg-status`       | Returns live VPN status: interfaces, peers, handshakes, transfer stats     |
| `zerogate.log`     | Logs all actions for audit and debugging                                    |

---

## 🚀 Retest Guide

### 1. Start API
```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### 2. Bring Up WireGuard Server
```bash
sudo wg-quick up wg0
sudo wg show
```

### 3. Login
```bash
curl "http://localhost:8000/login?username=NetSec404"
curl "http://localhost:8000/login?username=CyberWolf"
```

### 4. Register Clients
```bash
curl "http://localhost:8000/register-client?token=<TOKEN>&peer=NetSec404&server_ip=127.0.0.1&server_port=51820"
curl "http://localhost:8000/register-client?token=<TOKEN>&peer=CyberWolf&server_ip=127.0.0.1&server_port=51820"
```

### 5. Apply Configs
```bash
sudo cp ~/ZeroGate/10.0.0.2_24_client.conf /etc/wireguard/netsec404.conf
sudo cp ~/ZeroGate/10.0.0.3_24_client.conf /etc/wireguard/cyberwolf.conf
sudo wg-quick up netsec404
sudo wg-quick up cyberwolf
```

### 6. Test Connectivity
```bash
ping 10.0.0.1   # server
ping 10.0.0.2   # NetSec404
ping 10.0.0.3   # CyberWolf
```

### 7. Monitor VPN Health
```bash
curl "http://localhost:8000/wg-status"
```

---

## 🔒 Security Notes
- JWT-based access control
- Admin-only actions enforced via token claims
- Firewall restricts access to required ports
- Keys stored securely with `chmod 600`

---

## 📦 Docker Support
```bash
docker build -t zerogate .
docker run -p 8000:8000 --cap-add=NET_ADMIN zerogate
```

---

## 🖥️ Cross-Platform Testing
- Linux: `wg-quick up client.conf`
- Windows/macOS: Import config into WireGuard GUI

---

## 📝 Logs
All actions are logged to:
```
zerogate.log
```

---

## 🌟 Why ZeroGate is Useful
- Eliminates manual config editing with an API-driven workflow  
- Enforces Zero Trust security (token-based access, instant revocation)  
- Provides monitoring data for dashboards and troubleshooting  
- Demonstrates end-to-end engineering: networking, backend, security, automation  

---

## 🔹 How ZeroGate is Unique
- Most WireGuard setups are manual — ZeroGate exposes management through a REST API  
- Combines **Zero Trust principles** with **automation**  
- Beginner-friendly yet professional-grade (Docker, JWT, logs)  
- Portfolio-ready: shows architecture, documentation, and monitoring  

---

## 👥 Who Needs This
- **System administrators**: manage VPN users easily  
- **Security engineers**: enforce Zero Trust access  
- **DevOps teams**: integrate VPN health into dashboards  
- **Learners/interviewers**: showcase ability to build secure, automated systems  

---

