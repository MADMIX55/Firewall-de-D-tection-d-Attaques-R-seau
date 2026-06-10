"""
Firewall - Serveur API Flask + WebSocket
Relie le moteur de détection Python au dashboard React
LANCER AVEC: sudo python server.py
"""

from flask import Flask, jsonify
from flask_socketio import SocketIO
from flask_cors import CORS
import scapy
import scapy.all as scapygit 
import json
import logging
import time
import socket
import threading
from collections import defaultdict
from datetime import datetime

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# ─────────────────────────────────────────────
# Configuration logs
# ─────────────────────────────────────────────
logging.basicConfig(
    filename='logs/attacks.log',
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

attack_history = []  # Historique des attaques en mémoire

# ─────────────────────────────────────────────
# Utilitaires
# ─────────────────────────────────────────────
def get_my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def load_rules():
    try:
        with open('../rules/rules.json', 'r') as f:
            return json.load(f)
    except:
        return {
            "dos_threshold": 100,
            "port_scan_threshold": 20,
            "brute_force_threshold": 10,
            "blocked_ips": [],
            "allowed_ips": ["127.0.0.1"]
        }

# ─────────────────────────────────────────────
# Envoyer alerte au dashboard React en temps réel
# ─────────────────────────────────────────────
def send_alert(attack_type, ip, details, severity):
    """Envoie une alerte au dashboard via WebSocket"""
    alert = {
        "id": int(time.time() * 1000),
        "type": attack_type,
        "ip": ip,
        "details": details,
        "severity": severity,
        "time": datetime.now().strftime("%H:%M:%S")
    }

    # Sauvegarder dans l'historique
    attack_history.insert(0, alert)
    if len(attack_history) > 100:
        attack_history.pop()

    # Envoyer en temps réel au dashboard
    socketio.emit('new_attack', alert)

    # Logger dans le fichier
    logging.warning(f"[{attack_type}] IP: {ip} — {details}")
    print(f"🚨 {attack_type} | {ip} | {details}")

# ─────────────────────────────────────────────
# Détections
# ─────────────────────────────────────────────
arp_table        = {}
packet_count     = defaultdict(list)
port_scan_tracker = defaultdict(set)
port_scan_time   = defaultdict(float)

def detect_arp_spoofing(packet):
    if packet.haslayer(scapy.ARP) and packet[scapy.ARP].op == 2:
        ip  = packet[scapy.ARP].psrc
        mac = packet[scapy.ARP].hwsrc
        if ip in arp_table:
            if arp_table[ip] != mac:
                send_alert(
                    "MITM - ARP SPOOFING", ip,
                    f"MAC changé : {arp_table[ip]} → {mac}",
                    "critical"
                )
        else:
            arp_table[ip] = mac

def detect_dos(packet, rules):
    threshold = rules.get("dos_threshold", 100)
    if packet.haslayer(scapy.IP):
        src_ip = packet[scapy.IP].src
        now = time.time()
        packet_count[src_ip] = [t for t in packet_count[src_ip] if now - t < 1.0]
        packet_count[src_ip].append(now)
        if len(packet_count[src_ip]) > threshold:
            send_alert(
                "DoS DÉTECTÉ", src_ip,
                f"{len(packet_count[src_ip])} paquets/sec (seuil: {threshold})",
                "critical"
            )

def detect_port_scan(packet, rules):
    threshold = rules.get("port_scan_threshold", 20)
    if packet.haslayer(scapy.TCP) and packet.haslayer(scapy.IP):
        src_ip   = packet[scapy.IP].src
        dst_port = packet[scapy.TCP].dport
        now = time.time()
        if now - port_scan_time[src_ip] > 10:
            port_scan_tracker[src_ip] = set()
            port_scan_time[src_ip] = now
        port_scan_tracker[src_ip].add(dst_port)
        if len(port_scan_tracker[src_ip]) > threshold:
            send_alert(
                "SCAN DE PORTS", src_ip,
                f"{len(port_scan_tracker[src_ip])} ports différents scannés",
                "high"
            )
            port_scan_tracker[src_ip] = set()

def detect_blocked_ip(packet, rules):
    blocked = rules.get("blocked_ips", [])
    if packet.haslayer(scapy.IP):
        src_ip = packet[scapy.IP].src
        if src_ip in blocked:
            send_alert(
                "IP BLOQUÉE", src_ip,
                "Tentative de connexion depuis IP bloquée",
                "high"
            )

def analyze_packet(packet, rules):
    detect_arp_spoofing(packet)
    detect_dos(packet, rules)
    detect_port_scan(packet, rules)
    detect_blocked_ip(packet, rules)

# ─────────────────────────────────────────────
# Thread de capture réseau
# ─────────────────────────────────────────────
def start_capture():
    """Lance la capture réseau dans un thread séparé"""
    rules = load_rules()
    print("📡 Capture réseau démarrée...")
    scapy.sniff(
        prn=lambda pkt: analyze_packet(pkt, rules),
        store=False,
        filter="ip or arp"
    )

# ─────────────────────────────────────────────
# Routes API REST
# ─────────────────────────────────────────────
@app.route('/api/status')
def status():
    """Statut du firewall"""
    return jsonify({
        "status": "running",
        "my_ip": get_my_ip(),
        "total_attacks": len(attack_history)
    })

@app.route('/api/logs')
def get_logs():
    """Retourne l'historique des attaques"""
    return jsonify(attack_history)

@app.route('/api/rules')
def get_rules():
    """Retourne les règles actives"""
    return jsonify(load_rules())

# ─────────────────────────────────────────────
# WebSocket Events
# ─────────────────────────────────────────────
@socketio.on('connect')
def on_connect():
    print(" Dashboard React connecté !")
    socketio.emit('history', attack_history)

@socketio.on('disconnect')
def on_disconnect():
    print(" Dashboard React déconnecté.")

# ─────────────────────────────────────────────
# Démarrage
# ─────────────────────────────────────────────
if __name__ == "__main__":
    my_ip = get_my_ip()
    print("=" * 55)
    print(" FIREWALL - Serveur API + WebSocket")
    print("=" * 55)
    print(f"  Ton IP locale : {my_ip}")
    print(f"  Dashboard    : http://localhost:3000")
    print(f"  API REST     : http://localhost:5000/api/status")
    print("=" * 55)

    # Lancer la capture réseau dans un thread séparé
    capture_thread = threading.Thread(target=start_capture, daemon=True)
    capture_thread.start()

    # Lancer le serveur Flask
    socketio.run(app, host="0.0.0.0", port=5000, debug=False, use_reloader=False)