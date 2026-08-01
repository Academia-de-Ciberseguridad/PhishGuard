# PhishGuard

Analizador de correos de phishing del taller **Detección de Phishing Mediante IA**
de la Academia de Ciberseguridad LATAM.

Un solo componente que parsea un `.eml`, extrae los IOCs, los enriquece contra
varias APIs de threat intelligence, manda el contenido a GPT y fusiona todo en
un score de 0 a 100 con su desglose.

---

## Instalación

```bash
pip install requests
python generar_muestras.py     # crea las 5 muestras del laboratorio
python sembrar_cache.py        # datos simulados para poder correrlo sin keys
```

Requiere Python 3.9 o superior. La única dependencia es `requests`; todo lo
demás es librería estándar.

## Uso

```bash
python phishguard.py muestras/muestra-01-phishing-clasico.eml
python phishguard.py muestras/*.eml --sin-llm      # solo threat intel
python phishguard.py correo.eml --offline          # sin llamar a nadie
python phishguard.py correo.eml --json             # salida para pipelines
```

| Opción | Para qué sirve |
|---|---|
| `--offline` | No llama a ninguna API. Solo parseo, estructura y autenticación |
| `--sin-llm` | Omite GPT, conserva el enriquecimiento con las APIs |
| `--json` | Salida estructurada, sin colores |
| `--max-iocs N` | Tope de indicadores a consultar por correo (default 5) |
| `--cache RUTA` | Ubicación de la caché SQLite |

## Configuración

Ninguna key es obligatoria: lo que no esté configurado simplemente no aporta
señal, y el score se calcula con el peso restante.

```bash
export VT_API_KEY="..."          # virustotal.com/gui/my-apikey
export ABUSEIPDB_KEY="..."       # abuseipdb.com/account/api
export URLSCAN_KEY="..."         # urlscan.io/user/profile
export OPENAI_API_KEY="sk-..."   # platform.openai.com/api-keys
```

Para usar otro proveedor compatible con la API de OpenAI:

```bash
export LLM_BASE_URL="https://api.groq.com/openai/v1"
export LLM_MODEL="llama-3.3-70b-versatile"
```

## Cómo se arma el score

| Señal | Peso | De dónde sale |
|---|---:|---|
| Detecciones en VirusTotal | 30 | Reputación de dominios y hashes |
| Edad del dominio | 20 | RDAP, umbral de 45 días |
| Reputación de IP | 15 | AbuseIPDB sobre la cadena `Received` |
| Autenticación | 15 | SPF, DKIM y DMARC del header |
| Análisis de GPT | 15 | Ingeniería social y pretexto |
| Estructura | 5 | Mismatches, acortadores, adjuntos |

Dos detalles que evitan falsos positivos:

- **Una sola detección en VirusTotal no cuenta.** Con más de 70 motores, siempre
  hay uno nervioso. La señal empieza a pesar a partir de dos.
- **Si una fuente no responde, su peso se reparte** entre las que sí. Una API
  caída no arrastra el score a cero; el reporte te dice con cuánto peso se
  calculó.

Bandas: `0-29` legítimo · `30-59` sospechoso · `60-100` phishing.

## Muestras del laboratorio

Son correos sintéticos. No traen malware ni URLs activas.

| Muestra | Qué enseña |
|---|---|
| `muestra-01-phishing-clasico` | Falla todo: SPF, DKIM, DMARC, Reply-To, dominio nuevo |
| `muestra-02-prompt-injection` | Trae instrucciones ocultas dirigidas al LLM |
| `muestra-03-legitima` | Correo real, todo alineado. No debe disparar |
| `muestra-04-pasa-dmarc` | **Phishing con DMARC en verde.** La trampa del taller |
| `muestra-05-bec` | BEC desde Gmail, sin enlaces ni adjuntos |

Las muestras 04 y 05 son las importantes. La 04 demuestra que la autenticación
no basta: se cacha por la edad del dominio y la reputación de la IP. La 05
demuestra lo contrario: sin IOCs, la parte técnica del pipeline no ve nada y
solo GPT puede detectarla por el pretexto.

## Pruebas

```bash
python test_phishguard.py
```

47 pruebas, sin red ni API keys.

## Reglas de laboratorio

1. **Nunca abras una URL de una muestra en vivo.**
2. Todo indicador se reporta *defanged* (`hxxp://dominio[.]com`). La herramienta
   lo hace sola.
3. Los adjuntos se consultan **por hash**, nunca subiendo el archivo.
4. **No subas un `.eml` real a VirusTotal.** Todo lo que subes queda público y
   visible para cualquier suscriptor Premium. Un correo corporativo lleva datos
   personales de terceros.

## Sobre la caché

Sin caché, treinta alumnos queman la cuota gratuita de VirusTotal (4 peticiones
por minuto, 500 al día) en unos minutos. `cache.db` guarda cada consulta y la
segunda corrida es instantánea.

`sembrar_cache.py` la precarga con datos **simulados** para los dominios de las
muestras, que son inventados y no existen en ninguna fuente real. Contra correos
de verdad, borra la caché y usa tus propias keys:

```bash
python sembrar_cache.py --borrar
```

## Límites conocidos

- **No detecta ClickFix.** Un correo de texto plano sin enlaces ni adjuntos no
  deja IOCs que enriquecer.
- **No sustituye a un gateway.** Es una herramienta de triage y de aprendizaje.
- **GPT se equivoca**, a veces con explicaciones convincentes. Por eso su
  veredicto pesa 15 y no 100.
- Los pesos son un punto de partida razonable, no una fórmula publicada.
  Calíbralos contra tus propios falsos positivos.

---

Academia de Ciberseguridad LATAM
