#!/usr/bin/env python3
"""
Siembra la cache con inteligencia SIMULADA para las muestras del taller.

Para que sirve: los dominios de las muestras son inventados, asi que ni
VirusTotal ni RDAP tienen datos reales sobre ellos. Con esto el pipeline
completo corre en clase aunque nadie tenga API keys, y ademas los alumnos
ven la cache funcionando: la segunda corrida no llama a nadie.

IMPORTANTE: estos datos son ficticios y solo aplican a los dominios de las
muestras. Contra correos reales, borra cache.db y usa tus propias keys.

    python sembrar_cache.py
    python sembrar_cache.py --borrar
"""

import argparse
import os
import sys

from phishguard import Cache

# dominio -> (maliciosos, total_motores, dias_de_antiguedad)
DOMINIOS = {
    "bbva-mx-seguridad.info":     (14, 71, 3),
    "mail-secure-support.info":   (9, 71, 3),
    "facturacion-electronica-mx.info": (7, 71, 11),
    "microsoft-365-account.info": (4, 71, 6),
    "github.com":                 (0, 71, 6870),
    "gmail.com":                  (0, 71, 9800),
}

# ip -> (confianza_de_abuso, reportes, pais, isp)
IPS = {
    "185.220.101.47": (100, 412, "DE", "Hosting anonimo"),
    "91.219.236.18":  (86, 97, "RU", "Bulk mail provider"),
    "194.87.216.133": (64, 38, "RU", "VPS provider"),
    "140.82.112.25":  (0, 0, "US", "GitHub Inc."),
    "209.85.220.41":  (0, 0, "US", "Google LLC"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--borrar", action="store_true",
                    help="elimina cache.db en vez de sembrarla")
    ap.add_argument("--cache", default="cache.db")
    args = ap.parse_args()

    if args.borrar:
        if os.path.exists(args.cache):
            os.remove(args.cache)
            print(f"Eliminado {args.cache}")
        else:
            print(f"No existe {args.cache}")
        return 0

    c = Cache(args.cache)
    n = 0

    for dominio, (mal, total, dias) in DOMINIOS.items():
        c.guardar(f"vt:domains:{dominio}",
                  {"maliciosos": mal, "sospechosos": 0, "total": total})
        c.guardar(f"rdap:{dominio}", {"dias": dias, "registro": "simulado"})
        n += 2

    for ip, (conf, rep, pais, isp) in IPS.items():
        c.guardar(f"abuse:{ip}",
                  {"confianza": conf, "pais": pais, "isp": isp, "reportes": rep})
        n += 1

    print(f"Sembradas {n} entradas simuladas en {args.cache}")
    print("Ahora corre:  python phishguard.py muestras/*.eml --sin-llm")
    return 0


if __name__ == "__main__":
    sys.exit(main())
