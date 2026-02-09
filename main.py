from fastapi import FastAPI, HTTPException
import jwt
from datetime import datetime, timezone, timedelta


import subprocess
import os

app = FastAPI()

# =========================
# JWT CONFIGURATION
# =========================
SECRET_KEY = "supersecretkey"
ALGORITHM = "HS256"

def create_token(username: str):
    expire = datetime.utcnow() + timedelta(hours=1)
    payload = {"sub": username, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload["sub"]
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

# =========================
# AUDIT LOGGING
# =========================
def log_event(event: str):
    timestamp = datetime.utcnow().isoformat()
    with open("zerogate.log", "a") as f:
        f.write(f"[{timestamp}] {event}\n")

# =========================
# WIREGUARD KEY GENERATION
# =========================
def generate_wg_keys(name: str):
    private_key = subprocess.check_output("wg genkey", shell=True).decode().strip()
    public_key = subprocess.check_output(f"echo {private_key} | wg pubkey", shell=True).decode().strip()
    with open(f"{name}_private.key", "w") as f:
        f.write(private_key)
    with open(f"{name}_public.key", "w") as f:
        f.write(public_key)
    return {"private_key": private_key, "public_key": public_key}

# =========================
# CONFIG GENERATORS
# =========================
def init_server_config(server_private_key: str, server_port: int):
    config = f"""
[Interface]
PrivateKey = {server_private_key}
Address = 10.0.0.1/24
ListenPort = {server_port}
    """
    filename = "wg0.conf"
    with open(filename, "w") as f:
        f.write(config)
    log_event("Server config initialized")
    return filename

def append_peer_to_server(client_public_key: str, client_ip: str, username: str):
    peer_entry = f"""
[Peer]
PublicKey = {client_public_key}
AllowedIPs = {client_ip}
    """
    with open("wg0.conf", "a") as f:
        f.write(peer_entry)
    log_event(f"Peer {username} with IP {client_ip} appended to server config")

def generate_client_config(private_key: str, server_public_key: str, server_ip: str, server_port: int, client_ip: str, username: str):
    config = f"""
[Interface]
PrivateKey = {private_key}
Address = {client_ip}
DNS = 1.1.1.1

[Peer]
PublicKey = {server_public_key}
Endpoint = {server_ip}:{server_port}
AllowedIPs = 0.0.0.0/0
    """
    filename = f"{client_ip.replace('/', '_')}_client.conf"
    with open(filename, "w") as f:
        f.write(config)
    log_event(f"Client config generated for {username} at {filename}")
    return {"config_file": filename, "content": config}

# =========================
# CLIENT REGISTRY
# =========================
client_registry = {}
base_ip = "10.0.0."
next_ip = 2

def allocate_ip(username: str):
    global next_ip
    ip = f"{base_ip}{next_ip}/24"
    client_registry[username] = ip
    next_ip += 1
    return ip

# =========================
# REVOCATION SUPPORT
# =========================
def revoke_client_from_server(username: str):
    if username not in client_registry:
        raise HTTPException(status_code=404, detail="Client not found")

    client_ip = client_registry[username]
    with open("wg0.conf", "r") as f:
        lines = f.readlines()

    new_lines = []
    skip_block = False
    peer_block = []
    for line in lines:
        if line.strip().startswith("[Peer]"):
            skip_block = True
            peer_block = [line]
            continue
        if skip_block:
            peer_block.append(line)
            if line.strip().startswith("AllowedIPs") and client_ip in line:
                skip_block = False
                peer_block = []
                log_event(f"Peer {username} with IP {client_ip} removed from server config")
                continue
            if line.strip() == "":
                if peer_block:
                    new_lines.extend(peer_block)
                skip_block = False
                peer_block = []
        else:
            new_lines.append(line)

    with open("wg0.conf", "w") as f:
        f.writelines(new_lines)

    del client_registry[username]

    try:
        subprocess.run(["sudo", "wg-quick", "down", "wg0"], check=True)
        subprocess.run(["sudo", "wg-quick", "up", "wg0"], check=True)
        log_event(f"wg0 reloaded after revocation of {username}")
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail=f"Failed to reload wg0: {e}")

    return {"message": f"Client {username} revoked, removed from wg0.conf, and wg0 reloaded"}

# =========================
# API ENDPOINTS
# =========================
@app.get("/login")
def login(username: str):
    token = create_token(username)
    log_event(f"User {username} logged in and received token")
    return {"access_token": token}

@app.get("/secure-data")
def secure_data(token: str):
    user = verify_token(token)
    log_event(f"User {user} accessed secure data")
    return {"message": f"Hello {user}, you have ZeroGate access!"}

@app.get("/register-client")
def register_client(token: str, peer: str, server_ip: str = "127.0.0.1", server_port: int = 51820):
    user = verify_token(token)
    ip = allocate_ip(user)

    if not os.path.exists("server_private.key"):
        server_keys = generate_wg_keys("server")
        init_server_config(server_keys["private_key"], server_port)
    else:
        with open("server_private.key") as f:
            server_private_key = f.read().strip()
        with open("server_public.key") as f:
            server_public_key = f.read().strip()
        server_keys = {"private_key": server_private_key, "public_key": server_public_key}

    client_keys = generate_wg_keys(peer)
    append_peer_to_server(client_keys["public_key"], ip, user)
    client_config = generate_client_config(client_keys["private_key"], server_keys["public_key"], server_ip, server_port, ip, user)

    try:
        subprocess.run(["sudo", "wg-quick", "down", "wg0"], check=True)
        subprocess.run(["sudo", "wg-quick", "up", "wg0"], check=True)
        log_event(f"wg0 reloaded after registering {user}")
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail=f"Failed to reload wg0: {e}")

    return {
        "user": user,
        "assigned_ip": ip,
        "client_config": client_config["content"]
    }

@app.get("/list-clients")
def list_clients(token: str):
    user = verify_token(token)
    log_event(f"User {user} listed clients")
    return {"user": user, "clients": client_registry}

@app.get("/revoke-client")
def revoke_client(token: str, username: str):
    user = verify_token(token)
    result = revoke_client_from_server(username)
    log_event(f"Admin {user} revoked client {username}")
    return {"admin": user, "result": result}

# =========================
# MONITORING & STATUS
# =========================

@app.get("/wg-status")
def wg_status():
    try:
        output = subprocess.check_output(["sudo", "wg", "show", "all", "dump"], text=True)
        interfaces = {}

        for line in output.splitlines():
            parts = line.split("\t")
            iface = parts[0]

            if iface not in interfaces:
                interfaces[iface] = {"peers": []}

            if len(parts) == 5:  # interface line
                interfaces[iface]["public_key"] = parts[1]
                interfaces[iface]["private_key"] = parts[2]
                interfaces[iface]["listening_port"] = parts[3]
                interfaces[iface]["fwmark"] = parts[4]
            else:  # peer line
                handshake_epoch = int(parts[5])
                if handshake_epoch == 0:
                    handshake_str = "never"
                    handshake_relative = "no handshake yet"
                else:
                    handshake_dt = datetime.fromtimestamp(handshake_epoch, tz=timezone.utc)
                    handshake_str = handshake_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                    delta = datetime.now(timezone.utc) - handshake_dt
                    minutes = int(delta.total_seconds() // 60)
                    handshake_relative = f"{minutes} minutes ago"

                peer = {
                    "public_key": parts[1],
                    "preshared_key": parts[2],
                    "endpoint": parts[3],
                    "allowed_ips": parts[4],
                    "last_handshake": handshake_str,
                    "handshake_age": handshake_relative,
                    "transfer_rx": parts[6],
                    "transfer_tx": parts[7],
                    "persistent_keepalive": parts[8],
                }
                interfaces[iface]["peers"].append(peer)

        return interfaces

    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail=f"Failed to run wg show all dump: {e}")
