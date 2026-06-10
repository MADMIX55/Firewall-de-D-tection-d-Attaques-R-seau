import { useState, useEffect } from "react";
import { io } from "socket.io-client";

// Connexion au vrai serveur Python
const socket = io("http://localhost:5000");

const COLORS = {
  critical: { bg: "bg-red-100", badge: "bg-red-500", dot: "bg-red-500" },
  high:     { bg: "bg-orange-100", badge: "bg-orange-500", dot: "bg-orange-500" },
  medium:   { bg: "bg-yellow-100", badge: "bg-yellow-500", dot: "bg-yellow-500" },
  low:      { bg: "bg-blue-100", badge: "bg-blue-500", dot: "bg-blue-500" },
};

const ICONS = {
  "MITM - ARP SPOOFING": "",
  "SCAN DE PORTS": "",
  "DoS DÉTECTÉ": "",
  "BRUTE FORCE": "",
  "IP BLOQUÉE": "",
};

function StatCard({ icon, label, value, color }) {
  return (
    <div className={`rounded-xl p-4 ${color} flex items-center gap-3 shadow-sm`}>
      <div className="text-2xl">{icon}</div>
      <div>
        <div className="text-xl font-bold text-gray-800">{value}</div>
        <div className="text-xs text-gray-600">{label}</div>
      </div>
    </div>
  );
}

function LogRow({ log }) {
  const c = COLORS[log.severity] || COLORS.low;
  return (
    <div className={`flex items-start gap-3 p-3 rounded-lg mb-2 ${c.bg} animate-pulse-once`}>
      <div className="text-lg mt-0.5">{ICONS[log.type] || "⚠️"}</div>
      <div className="flex-1">
        <div className="flex items-center gap-2 flex-wrap">
          <span className={`text-xs font-bold px-2 py-0.5 rounded-full text-white ${c.badge}`}>
            {log.type}
          </span>
          <span className="text-xs text-gray-500">{log.time}</span>
        </div>
        <div className="text-sm text-gray-700 mt-1">
          <span className="font-mono font-semibold">{log.ip}</span> — {log.details}
        </div>
      </div>
      <div className={`w-2.5 h-2.5 rounded-full mt-1.5 flex-shrink-0 ${c.dot}`}></div>
    </div>
  );
}

export default function FirewallDashboard() {
  const [logs, setLogs]           = useState([]);
  const [filter, setFilter]       = useState("ALL");
  const [connected, setConnected] = useState(false);
  const [myIp, setMyIp]           = useState("...");
  const [time, setTime]           = useState(new Date().toLocaleTimeString());

  // Horloge
  useEffect(() => {
    const i = setInterval(() => setTime(new Date().toLocaleTimeString()), 1000);
    return () => clearInterval(i);
  }, []);

  // Connexion WebSocket au serveur Python
  useEffect(() => {
    // Connexion établie
    socket.on("connect", () => {
      setConnected(true);
      console.log("✅ Connecté au serveur firewall");
    });

    // Déconnexion
    socket.on("disconnect", () => {
      setConnected(false);
      console.log("❌ Déconnecté du serveur");
    });

    // Historique des attaques au démarrage
    socket.on("history", (data) => {
      setLogs(data);
    });

    // Nouvelle attaque en temps réel
    socket.on("new_attack", (alert) => {
      setLogs(prev => [alert, ...prev].slice(0, 100));
    });

    // Récupérer l'IP de la machine
    fetch("http://localhost:5000/api/status")
      .then(r => r.json())
      .then(data => setMyIp(data.my_ip))
      .catch(() => setMyIp("Non disponible"));

    return () => {
      socket.off("connect");
      socket.off("disconnect");
      socket.off("history");
      socket.off("new_attack");
    };
  }, []);

  const stats = {
    total:    logs.length,
    critical: logs.filter(l => l.severity === "critical").length,
    mitm:     logs.filter(l => l.type === "MITM - ARP SPOOFING").length,
    dos:      logs.filter(l => l.type === "DoS DÉTECTÉ").length,
  };

  const filters      = ["ALL", "MITM - ARP SPOOFING", "SCAN DE PORTS", "DoS DÉTECTÉ", "BRUTE FORCE", "IP BLOQUÉE"];
  const filteredLogs = filter === "ALL" ? logs : logs.filter(l => l.type === filter);

  return (
    <div className="min-h-screen bg-gray-950 text-white p-4">

      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold"> Firewall Dashboard</h1>
          <p className="text-gray-400 text-sm">
             IP protégée : <span className="font-mono text-green-400">{myIp}</span>
          </p>
        </div>
        <div className="text-right">
          <div className="text-gray-300 font-mono">{time}</div>
          <div className={`text-xs px-3 py-1 rounded-full font-semibold mt-1 inline-block ${connected ? "bg-green-500" : "bg-red-500"}`}>
            {connected ? " Serveur connecté" : "🔴 Serveur déconnecté"}
          </div>
        </div>
      </div>

      {/* Alerte si serveur déconnecté */}
      {!connected && (
        <div className="bg-red-900 border border-red-500 rounded-xl p-4 mb-6 text-sm">
           <strong>Serveur Python non détecté.</strong> Lance d'abord :
          <code className="ml-2 bg-red-800 px-2 py-0.5 rounded font-mono">sudo python server.py</code>
        </div>
      )}

      {/* Statistiques */}
      <div className="grid grid-cols-2 gap-3 mb-6 md:grid-cols-4">
        <StatCard icon="" label="Total alertes"  value={stats.total}    color="bg-gray-100" />
        <StatCard icon="" label="Critiques"       value={stats.critical} color="bg-red-50"    />
        <StatCard icon="" label="MITM détectés"   value={stats.mitm}     color="bg-purple-50" />
        <StatCard icon="" label="DoS détectés"    value={stats.dos}      color="bg-orange-50" />
      </div>

      {/* Filtres */}
      <div className="flex gap-2 flex-wrap mb-4">
        {filters.map(f => (
          <button key={f} onClick={() => setFilter(f)}
            className={`text-xs px-3 py-1.5 rounded-full font-medium ${filter === f ? "bg-blue-500 text-white" : "bg-gray-800 text-gray-300"}`}>
            {f === "ALL" ? "🔎 Tous" : f}
          </button>
        ))}
      </div>

      {/* Journal des attaques */}
      <div className="bg-gray-900 rounded-xl p-4 max-h-96 overflow-y-auto">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-gray-300">
            📋 Journal des attaques ({filteredLogs.length})
          </h2>
          {connected && <span className="text-xs text-green-400 animate-pulse">● Live</span>}
        </div>

        {filteredLogs.length === 0 ? (
          <div className="text-center text-gray-500 py-8">
            {connected ? " Aucune attaque détectée — Réseau sécurisé !" : " En attente de connexion au serveur..."}
          </div>
        ) : (
          filteredLogs.map(log => <LogRow key={log.id} log={log} />)
        )}
      </div>

      {/* Footer */}
      <div className="text-center text-gray-600 text-xs mt-4">
                          Firewall MIXMAD
      </div>
    </div>
  );
}