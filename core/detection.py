"""
Firewall - Moteur de Detection REEL
Auteur: [Ton Nom]
Description: Capture et analyse les vrais paquets réseau sur ta machine
IMPORTANT: Lancer avec sudo (Linux/Mac) ou en Administrateur (Windows)
USAGE: Environnement personnel uniquement - sur ton propre réseau
"""

import scapy.all as scapy
import json
import logging
import time
import socket
from collections import defaultdict
from datetime import datetime

# ─────────────────────────────────────────────
# Configuration des logs
# ─────────────────────────────────────────────
logging.basicConfig(
    filename='../logs/attacks.log',
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

def get_my_ip():
    """Récupère l'IP locale de ta machine"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "...."

def log_attack(attack_type, details):
    """Enregistre et affiche une attaque détectée"""
    message = f"[{attack_type}] {details}"
    logging.warning(message)
    print(f" ATTAQUE DÉTECTÉE : {message}")

def load_rules():
    """Charge les règles depuis rules.json"""
    try:
        with open('../rules/rules.json', 'r') as f:
            return json.load(f)
    except:
        # Règles par défaut si le fichier n'existe pas
        return {
            "dos_threshold": 100,
            "port_scan_threshold": 20,
            "brute_force_threshold": 10,
            "blocked_ips": [],
            "allowed_ips": ["...."]
        }

# ─────────────────────────────────────────────
# Détection ARP Spoofing (MITM)
# ─────────────────────────────────────────────
arp_table = {}

def detect_arp_spoofing(packet):
    """
    Détecte le ARP Spoofing sur ton réseau local
    Surveille si une IP change de MAC address de façon suspecte
    """
    if packet.haslayer(scapy.ARP) and packet[scapy.ARP].op == 2:
        ip  = packet[scapy.ARP].psrc
        mac = packet[scapy.ARP].hwsrc

        if ip in arp_table:
            if arp_table[ip] != mac:
                log_attack(
                    "MITM - ARP SPOOFING",
                    f"IP {ip} a changé de MAC : {arp_table[ip]} → {mac}"
                )
        else:
            arp_table[ip] = mac

# ─────────────────────────────────────────────
# Détection DoS
# ─────────────────────────────────────────────
packet_count = defaultdict(list)

def detect_dos(packet, rules):
    """Détecte les attaques DoS en comptant les paquets par IP"""
    threshold = rules.get("dos_threshold", 100)

    if packet.haslayer(scapy.IP):
        src_ip = packet[scapy.IP].src
        now = time.time()

        # Garder seulement les paquets de la dernière seconde
        packet_count[src_ip] = [t for t in packet_count[src_ip] if now - t < 1.0]
        packet_count[src_ip].append(now)

        if len(packet_count[src_ip]) > threshold:
            log_attack(
                "DoS DÉTECTÉ",
                f"IP {src_ip} envoie {len(packet_count[src_ip])} paquets/sec (seuil: {threshold})"
            )

# ─────────────────────────────────────────────
# Détection Scan de Ports
# ─────────────────────────────────────────────
port_scan_tracker = defaultdict(set)
port_scan_time    = defaultdict(float)

def detect_port_scan(packet, rules):
    """Détecte les scans de ports (comme Nmap) sur ta machine"""
    threshold = rules.get("port_scan_threshold", 20)

    if packet.haslayer(scapy.TCP) and packet.haslayer(scapy.IP):
        src_ip   = packet[scapy.IP].src
        dst_port = packet[scapy.TCP].dport
        now      = time.time()

        # Réinitialiser le compteur après 10 secondes
        if now - port_scan_time[src_ip] > 10:
            port_scan_tracker[src_ip] = set()
            port_scan_time[src_ip] = now

        port_scan_tracker[src_ip].add(dst_port)

        if len(port_scan_tracker[src_ip]) > threshold:
            log_attack(
                "SCAN DE PORTS",
                f"IP {src_ip} a scanné {len(port_scan_tracker[src_ip])} ports différents"
            )
            port_scan_tracker[src_ip] = set()  # Reset pour éviter spam

# ─────────────────────────────────────────────
# Détection IP bloquée
# ─────────────────────────────────────────────
def detect_blocked_ip(packet, rules):
    """Alerte si une IP bloquée essaie de communiquer"""
    blocked = rules.get("blocked_ips", [])

    if packet.haslayer(scapy.IP):
        src_ip = packet[scapy.IP].src
        if src_ip in blocked:
            log_attack(
                "IP BLOQUÉE",
                f"Tentative de connexion depuis IP bloquée : {src_ip}"
            )

# ─────────────────────────────────────────────
# Moteur principal
# ─────────────────────────────────────────────
def analyze_packet(packet, rules):
    """Analyse chaque paquet capturé sur le réseau"""
    detect_arp_spoofing(packet)
    detect_dos(packet, rules)
    detect_port_scan(packet, rules)
    detect_blocked_ip(packet, rules)

def start_firewall():
    """Démarre la capture réelle des paquets réseau"""
    my_ip = get_my_ip()
    rules = load_rules()

    print("=" * 55)
    print("  FIREWALL - Moteur de Détection Réel")
    print("=" * 55)
    print(f"  Ton IP locale    : {my_ip}")
    print(f"  Seuil DoS        : {rules.get('dos_threshold', 100)} paquets/sec")
    print(f"  Seuil Scan ports : {rules.get('port_scan_threshold', 20)} ports")
    print(f"  Seuil Brute force: {rules.get('brute_force_threshold', 10)} tentatives")
    print(f"  IPs bloquées     : {rules.get('blocked_ips', [])}")
    print(f"  Logs             : ../logs/attacks.log")
    print("=" * 55)
    print("  Capture des paquets en cours... (Ctrl+C pour arrêter)")
    print()

    # Capture TOUS les paquets sur le réseau local en temps réel
    scapy.sniff(
        prn=lambda pkt: analyze_packet(pkt, rules),
        store=False,
        filter="ip or arp"  # Filtrer uniquement IP et ARP
    )

# ─────────────────────────────────────────────
# Point d'entrée
# ─────────────────────────────────────────────
if __name__ == "__main__":
    start_firewall()