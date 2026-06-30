## ⚠️ Aviso de uso responsable

Este script es educativo. Úsalo solo en tus propios equipos, redes personales o laboratorios autorizados.

El autor no se hace responsable por el uso indebido de esta herramienta.

# Port Analyzer V2

Port Analyzer V2 es un script en Bash para analizar puertos usando Nmap.

## Características

- Analiza IPs o dominios.
- Detecta TTL para estimar el sistema operativo.
- Permite confirmar el target antes de escanear.
- Permite elegir el tipo de escaneo.
- Permite elegir dónde guardar los resultados.
- Guarda resultados con `-oA` en formatos `.nmap`, `.gnmap` y `.xml`.
- Crea una copia `.txt`.
- Muestra el comando ejecutado.
- Incluye ejemplo de uso con `grep`.

## Requisitos

- Bash
- Nmap
- Ping

Instalar Nmap en Kali/Debian/Ubuntu:

```bash
sudo apt install nmap
