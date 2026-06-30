#!/usr/bin/env bash

# Port Analyzer v2.0
# Script educativo para analizar puertos en equipos propios o laboratorios autorizados.
# By Alex / SrPerrys

CYAN="\033[1;36m"
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
RED="\033[1;31m"
WHITE="\033[1;37m"
BLUE="\033[1;34m"
RESET="\033[0m"

TARGET=""
TTL_VALUE=""
OS_GUESS=""

banner() {
    clear
    echo -e "${CYAN}"
    cat << "EOF"
┌────────────────────────────────────────────────────────────┐
│                                                            │
│ ██████╗  ██████╗ ██████╗ ████████╗███████╗                 │
│ ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝                 │
│ ██████╔╝██║   ██║██████╔╝   ██║   ███████╗                 │
│ ██╔═══╝ ██║   ██║██╔══██╗   ██║   ╚════██║                 │
│ ██║     ╚██████╔╝██║  ██║   ██║   ███████║                 │
│ ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝                 │
│                                                            │
│              Port Analyzer v2.0 - By Alex                  │
└────────────────────────────────────────────────────────────┘
EOF
    echo -e "${RESET}"
}

exit_script() {
    echo
    echo -e "${GREEN}Saliendo de Port Analyzer...${RESET}"
    sleep 1
    clear
    exit 0
}

pause_menu() {
    echo
    read -rp "Presiona ENTER para volver al menú..."
}

post_scan_menu() {
    local choice

    echo
    echo -e "${WHITE}¿Qué deseas hacer ahora?${RESET}"
    echo
    echo "[1] Analizar otro target"
    echo "[2] Salir"
    echo

    while true; do
        read -rp "> " choice

        case "$choice" in
            1) return ;;
            2|salir|SALIR|exit|EXIT|q|Q) exit_script ;;
            *) echo -e "${RED}Opción inválida. Elige 1 o 2.${RESET}" ;;
        esac
    done
}

check_tools() {
    command -v nmap >/dev/null 2>&1 || {
        echo -e "${RED}Error: nmap no está instalado.${RESET}"
        echo "Instálalo con: sudo apt install nmap"
        exit 1
    }

    command -v ping >/dev/null 2>&1 || {
        echo -e "${RED}Error: ping no está disponible.${RESET}"
        exit 1
    }
}

valid_ip_or_host() {
    local target="$1"

    if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        IFS='.' read -r o1 o2 o3 o4 <<< "$target"
        for octet in "$o1" "$o2" "$o3" "$o4"; do
            if (( octet < 0 || octet > 255 )); then
                return 1
            fi
        done
        return 0
    fi

    if [[ "$target" =~ ^[a-zA-Z0-9.-]+$ ]]; then
        return 0
    fi

    return 1
}

sanitize_name() {
    local raw="$1"
    echo "$raw" | tr -c 'a-zA-Z0-9._-' '_' | sed 's/_\+/_/g' | sed 's/^_//;s/_$//'
}

detect_os_by_ttl() {
    local target="$1"
    local ttl

    ttl=$(ping -c 1 -W 2 "$target" 2>/dev/null | grep -oP 'ttl=\K[0-9]+' | head -n 1)

    if [[ -z "$ttl" ]]; then
        echo -e "${YELLOW}No se pudo obtener TTL. El host puede bloquear ICMP/ping.${RESET}"
        OS_GUESS="Desconocido"
        TTL_VALUE="N/A"
        return
    fi

    TTL_VALUE="$ttl"

    if (( ttl <= 64 )); then
        OS_GUESS="Linux/Unix probable"
    elif (( ttl <= 128 )); then
        OS_GUESS="Windows probable"
    elif (( ttl <= 255 )); then
        OS_GUESS="Cisco/Network device probable"
    else
        OS_GUESS="Desconocido"
    fi
}

confirm_target() {
    local choice

    echo
    echo -e "${CYAN}──────────────── TARGET SELECCIONADO ────────────────${RESET}"
    echo -e "${WHITE}Target:${RESET} $TARGET"
    echo -e "${WHITE}TTL:${RESET} $TTL_VALUE"
    echo -e "${WHITE}Sistema probable:${RESET} $OS_GUESS"
    echo
    echo -e "${WHITE}¿El target está correcto?${RESET}"
    echo
    echo "[1] Sí, continuar"
    echo "[2] No, cambiar IP/dominio"
    echo "[3] Salir"
    echo

    while true; do
        read -rp "> " choice

        case "$choice" in
            1|s|S|si|SI|sí|SÍ|yes|YES)
                return 0
                ;;
            2|n|N|no|NO|volver|VOLVER|back|BACK)
                return 1
                ;;
            3|salir|SALIR|exit|EXIT|q|Q)
                exit_script
                ;;
            *)
                echo -e "${RED}Opción inválida. Elige 1, 2 o 3.${RESET}"
                ;;
        esac
    done
}

show_port_hint() {
    local port="$1"

    case "$port" in
        20|21) echo "FTP - transferencia de archivos" ;;
        22) echo "SSH - administración remota segura" ;;
        23) echo "Telnet - administración remota insegura" ;;
        25) echo "SMTP - correo saliente" ;;
        53) echo "DNS - resolución de nombres" ;;
        67|68) echo "DHCP - asignación automática de IP" ;;
        80) echo "HTTP - web sin cifrado" ;;
        110) echo "POP3 - correo entrante" ;;
        123) echo "NTP - sincronización de hora" ;;
        135|139|445) echo "SMB/NetBIOS - archivos compartidos Windows" ;;
        143) echo "IMAP - correo entrante" ;;
        443) echo "HTTPS - web cifrada" ;;
        3306) echo "MySQL/MariaDB - base de datos" ;;
        3389) echo "RDP - escritorio remoto Windows" ;;
        5432) echo "PostgreSQL - base de datos" ;;
        5900) echo "VNC - escritorio remoto" ;;
        6379) echo "Redis - base de datos en memoria" ;;
        8080|8443) echo "Web alternativo / panel web" ;;
        *) echo "Servicio no clasificado en tabla local" ;;
    esac
}

choose_scan_type() {
    local option

    echo
    echo -e "${WHITE}Seleccione el tipo de escaneo:${RESET}"
    echo
    echo "[1] Escaneo rápido"
    echo "[2] Escaneo completo TCP"
    echo "[3] Escaneo de servicios comunes"
    echo "[4] Cambiar IP/dominio"
    echo "[5] Salir"
    echo

    while true; do
        read -rp "> " option

        case "$option" in
            1)
                NMAP_ARGS="-v -F -sV --open"
                SCAN_NAME="rapido"
                SCAN_DESCRIPTION="Escaneo rápido con detección de servicios"
                return 0
                ;;
            2)
                NMAP_ARGS="-v -p- --open"
                SCAN_NAME="completo_tcp"
                SCAN_DESCRIPTION="Escaneo completo de puertos TCP"
                return 0
                ;;
            3)
                NMAP_ARGS="-v -sV -sC --top-ports 1000 --open"
                SCAN_NAME="servicios_comunes"
                SCAN_DESCRIPTION="Escaneo de servicios comunes con scripts básicos"
                return 0
                ;;
            4|volver|VOLVER|back|BACK)
                return 1
                ;;
            5|salir|SALIR|exit|EXIT|q|Q)
                exit_script
                ;;
            *)
                echo -e "${RED}Opción inválida. Elige 1, 2, 3, 4 o 5.${RESET}"
                ;;
        esac
    done
}

choose_output_location() {
    local option
    local custom_dir
    local custom_name
    local default_name
    local safe_target

    safe_target=$(sanitize_name "$TARGET")
    default_name="nmap_${safe_target}_${SCAN_NAME}_$(date +%Y%m%d_%H%M%S)"

    echo
    echo -e "${WHITE}¿Dónde quieres guardar los resultados?${RESET}"
    echo
    echo "[1] Carpeta actual"
    echo "[2] Carpeta ./scans dentro de este proyecto"
    echo "[3] Ruta personalizada"
    echo "[4] Volver a elegir tipo de escaneo"
    echo "[5] Salir"
    echo

    while true; do
        read -rp "> " option

        case "$option" in
            1)
                OUTPUT_DIR="$(pwd)"
                break
                ;;
            2)
                OUTPUT_DIR="$(pwd)/scans"
                break
                ;;
            3)
                read -rp "Escribe la ruta donde quieres guardar los resultados: " custom_dir

                if [[ "${custom_dir,,}" == "salir" || "${custom_dir,,}" == "exit" || "${custom_dir,,}" == "q" ]]; then
                    exit_script
                fi

                if [[ "${custom_dir,,}" == "volver" || "${custom_dir,,}" == "back" ]]; then
                    return 1
                fi

                if [[ -z "$custom_dir" ]]; then
                    echo -e "${RED}Ruta vacía. Intenta otra vez.${RESET}"
                    continue
                fi

                OUTPUT_DIR="${custom_dir/#\~/$HOME}"
                break
                ;;
            4|volver|VOLVER|back|BACK)
                return 1
                ;;
            5|salir|SALIR|exit|EXIT|q|Q)
                exit_script
                ;;
            *)
                echo -e "${RED}Opción inválida. Elige 1, 2, 3, 4 o 5.${RESET}"
                ;;
        esac
    done

    mkdir -p "$OUTPUT_DIR" || {
        echo -e "${RED}No se pudo crear o acceder a la ruta: $OUTPUT_DIR${RESET}"
        pause_menu
        return 1
    }

    echo
    echo -e "${WHITE}Nombre del reporte:${RESET}"
    echo "Presiona ENTER para usar el nombre automático:"
    echo -e "${YELLOW}$default_name${RESET}"
    echo
    echo "También puedes escribir volver para regresar."
    echo
    read -rp "Nombre personalizado: " custom_name

    if [[ "${custom_name,,}" == "salir" || "${custom_name,,}" == "exit" || "${custom_name,,}" == "q" ]]; then
        exit_script
    fi

    if [[ "${custom_name,,}" == "volver" || "${custom_name,,}" == "back" ]]; then
        return 1
    fi

    if [[ -z "$custom_name" ]]; then
        OUTPUT_NAME="$default_name"
    else
        OUTPUT_NAME=$(sanitize_name "$custom_name")
    fi

    OUTPUT_BASE="$OUTPUT_DIR/$OUTPUT_NAME"

    # Evita sobreescribir reportes anteriores.
    if [[ -e "$OUTPUT_BASE.nmap" || -e "$OUTPUT_BASE.gnmap" || -e "$OUTPUT_BASE.xml" || -e "$OUTPUT_BASE.txt" ]]; then
        OUTPUT_BASE="${OUTPUT_BASE}_$(date +%H%M%S)"
    fi

    return 0
}

show_command_box() {
    local cmd="$1"

    echo
    echo -e "${BLUE}┌──────────────── COMANDO A EJECUTAR ────────────────┐${RESET}"
    echo -e "${WHITE}$cmd${RESET}"
    echo -e "${BLUE}└─────────────────────────────────────────────────────┘${RESET}"
    echo
}

show_output_files() {
    echo -e "${WHITE}Archivos generados:${RESET}"
    echo -e "${GREEN}✔${RESET} $OUTPUT_BASE.nmap   Formato normal de Nmap"
    echo -e "${GREEN}✔${RESET} $OUTPUT_BASE.gnmap  Formato grepable"
    echo -e "${GREEN}✔${RESET} $OUTPUT_BASE.xml    Formato XML"
    echo -e "${GREEN}✔${RESET} $OUTPUT_BASE.txt    Copia legible en texto"
}

extract_open_ports() {
    local gnmap_file="$1"

    grep -oP '\d+/open/tcp' "$gnmap_file" 2>/dev/null | awk -F'/' '{print $1}' | paste -sd, -
}

show_final_summary() {
    local duration="$1"
    local ports_comma
    local found=0

    ports_comma=$(extract_open_ports "$OUTPUT_BASE.gnmap")

    echo
    echo -e "${CYAN}──────────────── RESUMEN FINAL ────────────────${RESET}"
    echo -e "${WHITE}Target:${RESET} $TARGET"
    echo -e "${WHITE}TTL:${RESET} $TTL_VALUE"
    echo -e "${WHITE}Sistema probable:${RESET} $OS_GUESS"
    echo -e "${WHITE}Tipo de escaneo:${RESET} $SCAN_DESCRIPTION"
    echo -e "${WHITE}Comando ejecutado:${RESET} nmap $NMAP_ARGS \"$TARGET\" -oA \"$OUTPUT_BASE\""
    echo -e "${WHITE}Tiempo:${RESET} ${duration}s"
    echo

    show_output_files
    echo

    if [[ -n "$ports_comma" ]]; then
        echo -e "${GREEN}Puertos abiertos:${RESET} $ports_comma"
        echo
    fi

    while read -r line; do
        port=$(echo "$line" | awk -F'/' '{print $1}')
        service=$(echo "$line" | awk '{print $3}')
        version=$(echo "$line" | cut -d' ' -f4-)

        [[ -z "$port" ]] && continue

        found=1
        echo -e "${GREEN}Puerto abierto:${RESET} $port/tcp"
        echo -e "Servicio: ${YELLOW}${service:-desconocido}${RESET}"
        echo -e "Info: $(show_port_hint "$port")"

        if [[ -n "$version" && "$version" != "$service" ]]; then
            echo "Versión detectada: $version"
        fi

        echo "--------------------------------------------"
    done < <(grep -E '^[0-9]+/tcp[[:space:]]+open' "$OUTPUT_BASE.nmap")

    if [[ "$found" -eq 0 ]]; then
        echo -e "${YELLOW}No se encontraron puertos TCP abiertos con este tipo de escaneo.${RESET}"
    fi

    echo
    echo -e "${WHITE}Ejemplo para filtrar puertos abiertos con grep:${RESET}"
    echo "grep -oP '\\d+/open/tcp' \"$OUTPUT_BASE.gnmap\""
}

run_scan() {
    local confirm
    local start_time
    local end_time
    local duration
    local cmd

    choose_scan_type || return 1
    choose_output_location || return 1

    cmd="nmap $NMAP_ARGS \"$TARGET\" -oA \"$OUTPUT_BASE\""
    show_command_box "$cmd"

    echo -e "${YELLOW}Nmap generará 3 formatos con -oA:${RESET}"
    echo "- .nmap  salida normal"
    echo "- .gnmap salida grepable"
    echo "- .xml   salida XML"
    echo
    echo "También se creará una copia .txt desde el .nmap."
    echo

    read -rp "Presiona ENTER para ejecutar, escribe volver para regresar o salir para cancelar: " confirm

    case "${confirm,,}" in
        salir|exit|q)
            echo -e "${RED}Escaneo cancelado.${RESET}"
            pause_menu
            return 1
            ;;
        volver|back)
            return 1
            ;;
    esac

    echo
    echo -e "${CYAN}─────────────── SALIDA EN TIEMPO REAL ───────────────${RESET}"
    echo

    start_time=$(date +%s)

    # shellcheck disable=SC2086
    nmap $NMAP_ARGS "$TARGET" -oA "$OUTPUT_BASE"

    end_time=$(date +%s)
    duration=$((end_time - start_time))

    if [[ -f "$OUTPUT_BASE.nmap" ]]; then
        cp "$OUTPUT_BASE.nmap" "$OUTPUT_BASE.txt"
    fi

    show_final_summary "$duration"
    post_scan_menu
}

main() {
    check_tools

    while true; do
        banner

        echo -e "${RED}Úsalo solo en tus equipos, tu red o laboratorios autorizados.${RESET}"
        echo
        echo "Puedes escribir salir, exit o q para cerrar el programa."
        echo

        read -rp "Ingrese IP o dominio a analizar: " TARGET

        if [[ "${TARGET,,}" == "salir" || "${TARGET,,}" == "exit" || "${TARGET,,}" == "q" ]]; then
            exit_script
        fi

        if [[ -z "$TARGET" ]]; then
            echo -e "${RED}No ingresaste ningún target.${RESET}"
            pause_menu
            continue
        fi

        if ! valid_ip_or_host "$TARGET"; then
            echo -e "${RED}Target inválido.${RESET}"
            pause_menu
            continue
        fi

        detect_os_by_ttl "$TARGET"

        if ! confirm_target; then
            continue
        fi

        run_scan || continue
    done
}

main
