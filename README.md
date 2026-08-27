# NetSentinel

Motor de detección de intrusiones (IDS) basado en Python, orientado a monitoreo de tráfico de red en tiempo real y generación de evidencia forense.

## Descripción

NetSentinel captura tráfico TCP en vivo utilizando **Scapy** y aplica dos técnicas de detección:

1. **Detección de escaneo de puertos**: rastrea cuántos puertos distintos intenta contactar cada IP de origen. Si una IP supera un umbral configurable (por defecto, 5 puertos distintos), se genera una alerta crítica y la IP queda marcada para evitar alertas duplicadas.
2. **Monitoreo de puertos críticos**: vigila conexiones dirigidas a puertos sensibles (21-FTP, 22-SSH, 23-Telnet, 80-HTTP, 443-HTTPS, 445-SMB, 3389-RDP) y genera una advertencia por cada intento.

Todos los eventos se registran en un archivo de log (`evidencia_red.log`) con timestamp, para trazabilidad y análisis forense posterior.

## Requisitos

- Python 3.8+
- [Scapy](https://scapy.net/)
- Permisos de administrador/root (necesarios para captura de paquetes en crudo)

```bash
pip install scapy
```

## Uso

```bash
sudo python3 analyzer.py
```

El script comienza a monitorear el tráfico TCP de la interfaz de red activa y muestra en consola:

- 🔴 **[ALERTA CRÍTICA]** cuando detecta un posible escaneo de puertos.
- 🟡 **[ADVERTENCIA]** cuando detecta una conexión a un puerto crítico.

Toda la evidencia queda además almacenada en `evidencia_red.log` para revisión posterior.

## Configuración

Los parámetros se ajustan directamente en `analyzer.py`:

| Variable | Descripción | Valor por defecto |
|---|---|---|
| `UMBRAL_PUERTOS` | Nº de puertos distintos que activa la alerta de escaneo | `5` |
| `puertos_criticos` | Lista de puertos monitoreados como sensibles | `[21, 22, 23, 80, 443, 445, 3389]` |

## Roadmap

- [ ] Bloqueo automático de IPs marcadas como hostiles (vía `iptables`)
- [ ] Exportación de alertas a formato JSON/SIEM
- [ ] Dashboard de visualización en tiempo real

## Motivación

Proyecto desarrollado como práctica personal de detección de intrusiones y análisis de tráfico de red, en el marco de mi formación en Tecnología Superior en Ciberseguridad.

## Autor

**Cristopher Alvarado Morales**
[LinkedIn](https://linkedin.com/in/alvaradomoralescristopher) · [TryHackMe](https://tryhackme.com/p/cpalvarado2)
