
<div align="center">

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

  Observed Exposure: 73/100  [HIGH]
  Source coverage: complete (6/6 completed, 0 partial) [simulated]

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
git clone https://github.com/dr3wh4k/OSINT-Exposure-Score.git
cd OSINT-Exposure-Score
python -m pip install -e .
```

**Requisitos:** Python 3.10+ · Las API keys son todas opcionales.

---

## Uso rápido

### Sin API keys (demo)

```bash
osint-score --demo --format both --output demo-cobertura
```

Genera un informe HTML y un JSON con datos simulados, sin claves de API. [Ver ejemplo HTML](osint_demo_report.html) · [Ver ejemplo JSON](osint_demo_report.json).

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

## Cobertura de fuentes

El score mide la exposición observada. La sección **Source coverage** del HTML y el objeto `coverage` del JSON indican qué fuentes se consultaron y qué partes del análisis faltan.

| Estado | Significado |
|--------|-------------|
| `checked` | Consulta completada. Cero hallazgos es un resultado válido. |
| `partial` | Parte de la consulta aportó datos y otra quedó incompleta. |
| `skipped` | Faltaron credenciales, datos de entrada o una condición previa. |
| `failed` | Falló la consulta o el colector. |
| `not_selected` | El colector quedó fuera del alcance seleccionado. |
| `manual` | Se generaron sugerencias sin consultar una fuente externa. |

La cobertura se calcula sobre las fuentes automatizadas de los colectores seleccionados. Si es parcial, el score refleja las observaciones disponibles. Si es insuficiente, el HTML muestra la puntuación como no disponible y el JSON devuelve `null` en `total_score` y `risk_level`.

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

## Deduplicación y evidencia

Las observaciones de un mismo hallazgo se agrupan antes de calcular el score. Las claves usan el activo y el evento. Por ejemplo, GitHub combina resultados del mismo repositorio y ruta, un CVE se identifica por IP, puerto, protocolo e identificador, y una brecha puede combinarse entre proveedores cuando coinciden la cuenta y el nombre del incidente. Si faltan identificadores, solo se agrupan observaciones idénticas de la misma fuente.

Cada grupo puntúa una vez. Se toma la observación de mayor severidad y, si hay empate, la de mayor confianza. El HTML muestra la evidencia en el detalle del hallazgo. El JSON conserva un `finding_id`, las `sources`, la `confidence` del grupo y un registro de `evidence` por observación.

- `observed_at` registra cuándo se observó el hallazgo en la ejecución, en UTC. `source_date` conserva la fecha del proveedor cuando está disponible y es `null` cuando se desconoce.
- La confianza expresa el respaldo de la evidencia al hallazgo. Usa señales de verificación del proveedor cuando existen y se mantiene separada de la severidad. La confianza global es la mayor de las observaciones y cada fuente conserva su nivel y motivo.
- La demo incluye una brecha simulada con dos fuentes y una sola contribución al score.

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
│   ├── aggregator.py       # Normalización y resumen
│   ├── evidence.py         # Identidad del hallazgo y evidencia por fuente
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
