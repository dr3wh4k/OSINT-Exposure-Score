[README (4).md](https://github.com/user-attachments/files/28386690/README.4.md)
# OSINT-Exposure-Score
Aggregate OSINT sources (HIBP, Shodan, GitHub, Hunter.io) in<div align="center">

  ██████╗ ███████╗██╗███╗   ██╗████████╗
 ██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝<div align="center">

```
  ██████╗ ███████╗██╗███╗   ██╗████████╗
 ██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝
 ██║   ██║███████╗██║██╔██╗ ██║   ██║
 ██║   ██║╚════██║██║██║╚██╗██║   ██║
 ╚██████╔╝███████║██║██║ ╚████║   ██║
  ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝
 ███████╗██╗  ██╗██████╗  ██████╗ ███████╗██╗   ██╗██████╗ ███████╗
 ██╔════╝╚██╗██╔╝██╔══██╗██╔═══██╗██╔════╝██║   ██║██╔══██╗██╔════╝
 █████╗   ╚███╔╝ ██████╔╝██║   ██║███████╗██║   ██║██████╔╝█████╗
 ██╔══╝   ██╔██╗ ██╔═══╝ ██║   ██║╚════██║██║   ██║██╔══██╗██╔══╝
 ███████╗██╔╝ ██╗██║     ╚██████╔╝███████║╚██████╔╝██║  ██║███████╗
 ╚══════╝╚═╝  ╚═╝╚═╝      ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝
```

### **Find your attack surface before attackers do**
*Aggregate public OSINT sources into a single weighted exposure score*

---

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-22C55E?style=flat-square)
![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-F97316?style=flat-square)
![Async](https://img.shields.io/badge/Async-aiohttp-818CF8?style=flat-square)

</div>

---

## ¿Qué es esto?

La mayoría de herramientas OSINT solo **recolectan datos**. Esta los **puntúa**.

`osint-exposure-score` agrega resultados de brechas, infraestructura expuesta, código en GitHub e identidad pública en un único score de 0 a 100, con un informe HTML visual y pasos de remediación accionables.

```
  Target  : demo@example.com
  Domain  : example.com

  Running collectors...
  [+] breach       → 3 finding(s)
  [+] network      → 4 finding(s)
  [+] social       → 3 finding(s)
  [+] identity     → 2 finding(s)

  Exposure Score: 74/100  [HIGH]
  [████████████████░░░░] HIGH

  HTML report → osint_demo_example_com_20240115.html
```

---

## Por qué es diferente

| Herramienta típica | osint-exposure-score |
|---|---|
| Lista de resultados crudos | Score ponderado 0–100 |
| Una sola fuente | 5 APIs en paralelo (async) |
| Sin priorización | Findings ordenados por severidad |
| Sin acciones concretas | Remediaciones accionables incluidas |
| Requiere API keys | `--demo` mode sin keys |
| Output en texto | Reporte HTML interactivo |

---

## Instalación

```bash
git clone https://github.com/youruser/osint-exposure-score
cd osint-exposure-score
pip install -e .
```

**Requisitos:** Python 3.10+ · Las API keys son todas opcionales.

---

## Uso rápido

### Sin API keys (demo)

```bash
osint-score --demo
```

Genera un reporte HTML completo con datos realistas. Cero configuración.

### Escanear tu propio email

```bash
osint-score --email tu@dominio.com
```

### Escaneo completo con dominio

```bash
osint-score --email tu@dominio.com --domain dominio.com --format html
```

### Output JSON para automatización / SIEM

```bash
osint-score --email tu@dominio.com --format json --output result.json
```

### Elegir qué collectors correr

```bash
osint-score --email tu@dominio.com --collectors breach social
```

### Pesos personalizados

```bash
osint-score --email tu@dominio.com --weights mi_pesos.yaml
```

---

## Cómo funciona el scoring

Cada finding recibe puntos según su severidad y tipo:

```
puntos = severidad_base[severidad] × multiplicador_tipo[tipo]
```

Las categorías se combinan con pesos configurables:

```
score = (breach × 0.40) + (network × 0.25) + (social × 0.20) + (identity × 0.15)
```

| Score | Nivel | Descripción |
|-------|-------|-------------|
| 75 – 100 | 🔴 **CRITICAL** | Credenciales expuestas, CVEs activos, infraestructura abierta |
| 50 – 74  | 🟠 **HIGH**     | Múltiples brechas, servicios sensibles expuestos |
| 25 – 49  | 🟡 **MEDIUM**   | Datos indexados, subdominios, presencia pública elevada |
| 0  – 24  | 🟢 **LOW**      | Exposición mínima detectada |

Los pesos son totalmente configurables en `osint_score/scoring/weights.yaml`.

---

## Fuentes integradas

| Collector | Fuente | Qué detecta | Key requerida |
|-----------|--------|-------------|---------------|
| `breach` | [Have I Been Pwned](https://haveibeenpwned.com) | Brechas de credenciales | `HIBP_API_KEY` |
| `breach` | [DeHashed](https://dehashed.com) | Credential dumps, contraseñas en claro | `DEHASHED_API_KEY` |
| `network` | [Shodan](https://shodan.io) | Puertos abiertos, CVEs, servicios expuestos | `SHODAN_API_KEY` |
| `network` | [crt.sh](https://crt.sh) | Subdominios vía Certificate Transparency logs | — |
| `social` | [GitHub Search API](https://docs.github.com/en/rest/search) | Secrets en repos públicos, configs expuestas | `GITHUB_TOKEN` |
| `social` | Google Dorks | Archivos `.env`, SQL, paneles de admin indexados | — |
| `identity` | [Hunter.io](https://hunter.io) | Emails indexados, patrón corporativo, empleados | `HUNTER_API_KEY` |

---

## API Keys

Todas las keys son opcionales. Los collectors omiten las fuentes sin key automáticamente.

```bash
# Copia .env.example y rellena lo que tengas
cp .env.example .env
```

```env
HIBP_API_KEY=          # haveibeenpwned.com — ~$3.50/mes
SHODAN_API_KEY=        # shodan.io — free tier disponible
HUNTER_API_KEY=        # hunter.io — 25 req/mes gratis
DEHASHED_API_KEY=      # dehashed.com — de pago
GITHUB_TOKEN=          # github.com/settings/tokens — gratis
```

---

## Reporte HTML

El reporte generado es un fichero `.html` autocontenido (sin dependencias externas):

- **Score gauge** con nivel de riesgo
- **Gráfica de severidades** (critical / high / medium / low / info)
- **Barras por categoría** (breach / network / social / identity)
- **Lista de findings** filtrables por severidad, desplegables con datos raw
- **Pestaña de remediación** con pasos priorizados por severidad

---

## Arquitectura

```
osint-exposure-score/
├── osint_score/
│   ├── collectors/
│   │   ├── breach.py       # HIBP + DeHashed
│   │   ├── network.py      # Shodan + crt.sh
│   │   ├── social.py       # GitHub Search + dorks
│   │   └── identity.py     # Hunter.io
│   ├── scoring/
│   │   ├── engine.py       # Motor de scoring ponderado
│   │   └── weights.yaml    # Pesos configurables
│   ├── reporters/
│   │   ├── html_report.py  # Reporte HTML interactivo
│   │   └── json_report.py  # Output para pipelines
│   ├── aggregator.py       # Deduplicación y normalización
│   ├── demo.py             # Datos mock para --demo
│   └── cli.py              # Punto de entrada
└── tests/
    └── test_scoring.py
```

### Añadir un collector nuevo

1. Crea `osint_score/collectors/miservicio.py`
2. Hereda de `BaseCollector` e implementa `async def collect() -> dict`
3. Devuelve un dict con lista `findings` siguiendo el schema estándar
4. Regístralo en `cli.py`

---

## Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

---

## Roadmap

- [ ] Output PDF (`--format pdf`)
- [ ] Google Custom Search API para dorks automáticos
- [ ] Webhook Telegram / Slack
- [ ] Modo monitorización continua (re-scan programado)
- [ ] Imagen Docker
- [ ] Nuevos collectors: IntelX, FullHunt, URLScan.io, Censys

---

## Contribuir

Los PRs son bienvenidos, especialmente nuevos collectors.

1. Lee [`LEGAL.md`](LEGAL.md) antes de contribuir
2. Consulta `osint_score/collectors/__init__.py` para el interface `BaseCollector`
3. Añade tests para cualquier lógica nueva en `scoring/`

---

## Legal

Esta herramienta está diseñada para **auditorías de seguridad autorizadas y revisión de la propia huella digital**.

Úsala únicamente sobre objetivos de tu propiedad o con permiso explícito por escrito.  
Ver [`LEGAL.md`](LEGAL.md) para los términos completos.

---

## Licencia

MIT © 2024 Your Name

---

<div align="center">

*Si este proyecto te resulta útil, dale una ⭐ — ayuda a que más gente lo encuentre.*

</div>

 ██║   ██║███████╗██║██╔██╗ ██║   ██║
 ██║   ██║╚════██║██║██║╚██╗██║   ██║
 ╚██████╔╝███████║██║██║ ╚████║   ██║
  ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝
 ███████╗██╗  ██╗██████╗  ██████╗ ███████╗██╗   ██╗██████╗ ███████╗
 ██╔════╝╚██╗██╔╝██╔══██╗██╔═══██╗██╔════╝██║   ██║██╔══██╗██╔════╝
 █████╗   ╚███╔╝ ██████╔╝██║   ██║███████╗██║   ██║██████╔╝█████╗
 ██╔══╝   ██╔██╗ ██╔═══╝ ██║   ██║╚════██║██║   ██║██╔══██╗██╔══╝
 ███████╗██╔╝ ██╗██║     ╚██████╔╝███████║╚██████╔╝██║  ██║███████╗
 ╚══════╝╚═╝  ╚═╝╚═╝      ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝


### **Find your attack surface before attackers do**
*Aggregate public OSINT sources into a single weighted exposure score*

---

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-22C55E?style=flat-square)
![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-F97316?style=flat-square)
![Async](https://img.shields.io/badge/Async-aiohttp-818CF8?style=flat-square)

</div>

---

## ¿Qué es esto?

La mayoría de herramientas OSINT solo **recolectan datos**. Esta los **puntúa**.

`osint-exposure-score` agrega resultados de brechas, infraestructura expuesta, código en GitHub e identidad pública en un único score de 0 a 100, con un informe HTML visual y pasos de remediación accionables.

```
  Target  : demo@example.com
  Domain  : example.com

  Running collectors...
  [+] breach       → 3 finding(s)
  [+] network      → 4 finding(s)
  [+] social       → 3 finding(s)
  [+] identity     → 2 finding(s)

  Exposure Score: 74/100  [HIGH]
  [████████████████░░░░] HIGH

  HTML report → osint_demo_example_com_20240115.html
```

---

## Por qué es diferente

| Herramienta típica | osint-exposure-score |
|---|---|
| Lista de resultados crudos | Score ponderado 0–100 |
| Una sola fuente | 5 APIs en paralelo (async) |
| Sin priorización | Findings ordenados por severidad |
| Sin acciones concretas | Remediaciones accionables incluidas |
| Requiere API keys | `--demo` mode sin keys |
| Output en texto | Reporte HTML interactivo |

---

## Instalación

```bash
git clone https://github.com/youruser/osint-exposure-score
cd osint-exposure-score
pip install -e .
```

**Requisitos:** Python 3.10+ · Las API keys son todas opcionales.

---

## Uso rápido

### Sin API keys (demo)

```bash
osint-score --demo
```

Genera un reporte HTML completo con datos realistas. Cero configuración.

### Escanear tu propio email

```bash
osint-score --email tu@dominio.com
```

### Escaneo completo con dominio

```bash
osint-score --email tu@dominio.com --domain dominio.com --format html
```

### Output JSON para automatización / SIEM

```bash
osint-score --email tu@dominio.com --format json --output result.json
```

### Elegir qué collectors correr

```bash
osint-score --email tu@dominio.com --collectors breach social
```

### Pesos personalizados

```bash
osint-score --email tu@dominio.com --weights mi_pesos.yaml
```

---

## Cómo funciona el scoring

Cada finding recibe puntos según su severidad y tipo:

```
puntos = severidad_base[severidad] × multiplicador_tipo[tipo]
```

Las categorías se combinan con pesos configurables:

```
score = (breach × 0.40) + (network × 0.25) + (social × 0.20) + (identity × 0.15)
```

| Score | Nivel | Descripción |
|-------|-------|-------------|
| 75 – 100 | 🔴 **CRITICAL** | Credenciales expuestas, CVEs activos, infraestructura abierta |
| 50 – 74  | 🟠 **HIGH**     | Múltiples brechas, servicios sensibles expuestos |
| 25 – 49  | 🟡 **MEDIUM**   | Datos indexados, subdominios, presencia pública elevada |
| 0  – 24  | 🟢 **LOW**      | Exposición mínima detectada |

Los pesos son totalmente configurables en `osint_score/scoring/weights.yaml`.

---

## Fuentes integradas

| Collector | Fuente | Qué detecta | Key requerida |
|-----------|--------|-------------|---------------|
| `breach` | [Have I Been Pwned](https://haveibeenpwned.com) | Brechas de credenciales | `HIBP_API_KEY` |
| `breach` | [DeHashed](https://dehashed.com) | Credential dumps, contraseñas en claro | `DEHASHED_API_KEY` |
| `network` | [Shodan](https://shodan.io) | Puertos abiertos, CVEs, servicios expuestos | `SHODAN_API_KEY` |
| `network` | [crt.sh](https://crt.sh) | Subdominios vía Certificate Transparency logs | — |
| `social` | [GitHub Search API](https://docs.github.com/en/rest/search) | Secrets en repos públicos, configs expuestas | `GITHUB_TOKEN` |
| `social` | Google Dorks | Archivos `.env`, SQL, paneles de admin indexados | — |
| `identity` | [Hunter.io](https://hunter.io) | Emails indexados, patrón corporativo, empleados | `HUNTER_API_KEY` |

---

## API Keys

Todas las keys son opcionales. Los collectors omiten las fuentes sin key automáticamente.

```bash
# Copia .env.example y rellena lo que tengas
cp .env.example .env
```

```env
HIBP_API_KEY=          # haveibeenpwned.com — ~$3.50/mes
SHODAN_API_KEY=        # shodan.io — free tier disponible
HUNTER_API_KEY=        # hunter.io — 25 req/mes gratis
DEHASHED_API_KEY=      # dehashed.com — de pago
GITHUB_TOKEN=          # github.com/settings/tokens — gratis
```

---

## Reporte HTML

El reporte generado es un fichero `.html` autocontenido (sin dependencias externas):

- **Score gauge** con nivel de riesgo
- **Gráfica de severidades** (critical / high / medium / low / info)
- **Barras por categoría** (breach / network / social / identity)
- **Lista de findings** filtrables por severidad, desplegables con datos raw
- **Pestaña de remediación** con pasos priorizados por severidad

---

## Arquitectura

```
osint-exposure-score/
├── osint_score/
│   ├── collectors/
│   │   ├── breach.py       # HIBP + DeHashed
│   │   ├── network.py      # Shodan + crt.sh
│   │   ├── social.py       # GitHub Search + dorks
│   │   └── identity.py     # Hunter.io
│   ├── scoring/
│   │   ├── engine.py       # Motor de scoring ponderado
│   │   └── weights.yaml    # Pesos configurables
│   ├── reporters/
│   │   ├── html_report.py  # Reporte HTML interactivo
│   │   └── json_report.py  # Output para pipelines
│   ├── aggregator.py       # Deduplicación y normalización
│   ├── demo.py             # Datos mock para --demo
│   └── cli.py              # Punto de entrada
└── tests/
    └── test_scoring.py
```

### Añadir un collector nuevo

1. Crea `osint_score/collectors/miservicio.py`
2. Hereda de `BaseCollector` e implementa `async def collect() -> dict`
3. Devuelve un dict con lista `findings` siguiendo el schema estándar
4. Regístralo en `cli.py`

---

## Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

---

## Roadmap

- [ ] Output PDF (`--format pdf`)
- [ ] Google Custom Search API para dorks automáticos
- [ ] Webhook Telegram / Slack
- [ ] Modo monitorización continua (re-scan programado)
- [ ] Imagen Docker
- [ ] Nuevos collectors: IntelX, FullHunt, URLScan.io, Censys

---

## Contribuir

Los PRs son bienvenidos, especialmente nuevos collectors.

1. Lee [`LEGAL.md`](LEGAL.md) antes de contribuir
2. Consulta `osint_score/collectors/__init__.py` para el interface `BaseCollector`
3. Añade tests para cualquier lógica nueva en `scoring/`

---

## Legal

Esta herramienta está diseñada para **auditorías de seguridad autorizadas y revisión de la propia huella digital**.

Úsala únicamente sobre objetivos de tu propiedad o con permiso explícito por escrito.  
Ver [`LEGAL.md`](LEGAL.md) para los términos completos.

---

## Licencia

MIT © 2024 Your Name

---

<div align="center">

*Si este proyecto te resulta útil, dale una ⭐ — ayuda a que más gente lo encuentre.*

</div>
to a single weighted exposure score. Find your attack surface before attackers do.
