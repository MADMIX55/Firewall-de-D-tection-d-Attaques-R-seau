#  Firewall — Détection et Prévention d'Attaques Réseau

> Projet personnel réalisé dans un **environnement de test isolé** dans le cadre d'un apprentissage en cybersécurité.

---

##  Description

Ce projet est un **firewall éducatif** capable de détecter et journaliser les principales attaques réseau en temps réel. Il combine un moteur de détection en Python avec un dashboard interactif en React.js.

---

##  Attaques détectées

| Attaque | Méthode de détection |
|---|---|
| **MITM / ARP Spoofing** | Surveillance des changements de MAC address |
| **DoS / DDoS** | Comptage de paquets par IP par seconde |
| **Scan de ports (Nmap)** | Détection de ports multiples depuis une même IP |
| **Brute Force** | Comptage des tentatives de connexion échouées |

---

##  Structure du projet

```
mon-firewall/
├── core/
│   └── detection.py       → Moteur de détection Python (Scapy)
├── rules/
│   └── rules.json         → Règles de filtrage configurables
├── dashboard/
│   └── src/App.jsx        → Interface React temps réel
├── logs/
│   └── attacks.log        → Journal des attaques détectées
└── README.md
```

---

##  Technologies utilisées

- **Python 3** + **Scapy** — Capture et analyse des paquets réseau
- **React.js** — Dashboard de visualisation en temps réel
- **JSON** — Configuration des règles de filtrage
- **Logging** — Journalisation des attaques

---

##  Installation et utilisation

### Prérequis
```bash
pip install scapy
```

### Lancer le moteur de détection
```bash
cd core
python detection.py
```

### Lancer le dashboard React
```bash
cd dashboard
npm install
npm start
```

---

##  Fonctionnalités du Dashboard

-  **Statistiques en temps réel** : total alertes, critiques, MITM, DoS
-  **Filtrage par type** d'attaque
-  **Journal live** des attaques avec horodatage
- ⏸ **Pause / Reprise** de la surveillance
-  **Code couleur** par niveau de sévérité (critique / élevé / moyen / bas)

---

##  Avertissement

Ce projet a été développé et testé **uniquement sur ma propre machine dans un environnement isolé**. Il est destiné à des fins **éducatives et de recherche en cybersécurité défensive**. Toute utilisation sur des systèmes tiers sans autorisation explicite est illégale.

---

##  Auteur

**[MADMAX001]**  
Étudiant en Licence SINFO — Faculté des Sciences Semlalia, Marrakech  
GitHub : https://github.com/MADMIX55
---

##  Ce que j'ai appris

- Fonctionnement du protocole ARP et vulnérabilités associées
- Mécanismes d'attaques DoS et techniques de détection
- Capture et analyse de paquets réseau avec Scapy
- Conception d'une interface de monitoring en React.js
- Importance de la **cybersécurité défensive** face aux vecteurs d'attaque courants