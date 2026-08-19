import logging
from scapy.all import sniff, IP, TCP
from collections import defaultdict

# Configuración de Feature 2: Archivo de Log (Evidencia)
logging.basicConfig(filename="evidencia_red.log", level=logging.INFO, format="%(asctime)s - %(message)s")

# Configuración de Feature 3: Puertos Críticos a vigilar
puertos_criticos = [21, 22, 23, 80, 443, 445, 3389]

# Diccionario para Feature 1: Rastreo de escaneos
rastreo_ips = defaultdict(set)
UMBRAL_PUERTOS = 5  # Si una IP toca 5 puertos distintos, es un atacante
ips_bloqueadas = set() 

def analizar_paquete(paquete):
    # Verificamos si es tráfico de red y protocolo TCP
    if IP in paquete and TCP in paquete:
        # Filtramos solo los paquetes con la bandera 'S' (SYN - Intentos de nueva conexión)
        if paquete[TCP].flags == 'S':
            ip_origen = paquete[IP].src
            puerto_destino = paquete[TCP].dport

	# Ignorar el tráfico legítimo de nuestra propia máquina
            if ip_origen == "192.168.100.185":
                return

            # Si ya identificamos esta IP como hostil, la ignoramos para no saturar la pantalla
            if ip_origen in ips_bloqueadas:
                return

            # Registramos el puerto al que está intentando conectarse
            rastreo_ips[ip_origen].add(puerto_destino)

            # Feature 1: Detección de Escaneo (Si supera el umbral)
            if len(rastreo_ips[ip_origen]) >= UMBRAL_PUERTOS:
                alerta = f"[ALERTA CRÍTICA] Escaneo detectado desde {ip_origen}. Aislando IP..."
                print('\033[91m' + alerta + '\033[0m')  # Se imprime en color Rojo
                logging.warning(alerta)
                ips_bloqueadas.add(ip_origen) # Marcamos la IP
                
                # A FUTURO: Aquí se agregaría la línea de código para ejecutar iptables y bloquearlo de la red
                return

            # Feature 3: Filtro de Puertos Críticos
            if puerto_destino in puertos_criticos:
                mensaje = f"[ADVERTENCIA] Conexión a puerto crítico ({puerto_destino}) desde {ip_origen}"
                print('\033[93m' + mensaje + '\033[0m') # Se imprime en color Amarillo
                logging.info(mensaje)

print("[*] Net-Triage-Analyzer v2.0 Iniciado...")
print("[*] Guardando evidencia forense en 'evidencia_red.log'")
print("[*] Monitoreando intentos de conexión... (Ctrl+C para detener)")

# store=False evita saturar la RAM de tu servidor
sniff(prn=analizar_paquete, store=False)
