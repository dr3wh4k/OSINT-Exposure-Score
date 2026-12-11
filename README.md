<div align="center">
  <img src="assets/osint-icon.png" alt="Radar y barras de exposición" width="112" height="112">
  <h1>OSINT Exposure Score</h1>
  <p>Evalúa la exposición externa de una cuenta o un dominio autorizado a partir de fuentes abiertas.</p>
  <p><a href="#prueba-la-demo">Probar la demo</a> · <a href="osint_demo_report.html">Informe HTML</a> · <a href="osint_demo_report.json">Salida JSON</a> · <a href="docs/caso-de-estudio.md">Caso de estudio</a></p>
</div>

**OSINT Exposure Score** es una herramienta de línea de comandos en Python para revisiones de exposición e inteligencia defensiva. Agrupa hallazgos duplicados, conserva la evidencia de cada fuente y genera un informe con acciones de remediación. El resultado combina un **score de exposición observada**, la **cobertura del análisis** y la **confianza de la evidencia**.

## Prueba la demo

Requiere **Python 3.10 o posterior**. La demo usa datos simulados y funciona sin claves de API.

```bash
git clone https://github.com/dr3wh4k/OSINT-Exposure-Score.git
cd OSINT-Exposure-Score
python -m pip install -e .
osint-score --demo --format both --output demo
```

Abre `demo.html` en el navegador o consulta `demo.json`. La demo devuelve **73/100** con **12 hallazgos únicos** y **6 de 6 fuentes automatizadas simuladas**. En el hallazgo de LinkedIn aparecen observaciones de Have I Been Pwned y DeHashed, con una sola contribución al score.

## Caso de estudio para el portfolio

Una revisión de exposición simulada muestra cómo priorizar una cuenta de servicio, descartar una coincidencia de GitHub y comunicar la falta de cobertura de Hunter.io. Incluye una reproducción local con informes antes y después de la validación. [Leer el caso de estudio](docs/caso-de-estudio.md).

## Analiza un objetivo autorizado

```bash
osint-score --email tu@tu-dominio.example --format both --output exposicion
```

Por defecto, el dominio se obtiene del correo. Usa `--domain` para indicarlo explícitamente, `--collectors breach network` para limitar el alcance o `--weights mi-pesos.yaml` para aplicar otra configuración de pesos. Ejecuta `osint-score --help` para ver las opciones.

### Fuentes y credenciales

Configura las credenciales como **variables de entorno**. Si prefieres usar [`.env.example`](.env.example) como plantilla, guarda una copia como `.env` y carga sus variables en tu sesión. La CLI las lee del entorno del proceso. Cuando falta una credencial, la fuente aparece como omitida en el informe.

| Colector | Fuente | Evidencia disponible | Variable |
| --- | --- | --- | --- |
| `breach` | Have I Been Pwned | Incidentes de brecha asociados a la cuenta | `HIBP_API_KEY` |
| `breach` | DeHashed | Registros indexados asociados a brechas | `DEHASHED_API_KEY` |
| `network` | Shodan | Servicios expuestos e indicios de CVE | `SHODAN_API_KEY` |
| `network` | crt.sh | Nombres de subdominio en registros de transparencia de certificados | Sin clave |
| `social` | GitHub | Coincidencias en archivos indexados | `GITHUB_TOKEN` |
| `social` | Google | Sugerencias de búsqueda para revisión manual | Sin consulta automática |
| `identity` | Hunter.io | Correos públicos y patrones de direcciones | `HUNTER_API_KEY` |

## Interpreta el informe

### Exposición observada

Cada hallazgo único aporta puntos según su severidad y tipo. El motor aplica un tope por categoría, pondera las cuatro categorías y redondea el resultado a un valor entre 0 y 100. Los pesos iniciales son **40 % brechas**, **25 % red**, **20 % código y presencia pública** y **15 % identidad**. Los umbrales de `MEDIUM`, `HIGH` y `CRITICAL` empiezan en 25, 50 y 75. Consulta [`weights.yaml`](osint_score/scoring/weights.yaml) para ver la configuración.

### Cobertura de fuentes

| Estado global | Qué indica |
| --- | --- |
| Completa | Todas las fuentes automatizadas seleccionadas completaron sus consultas. |
| Parcial | Hay observaciones utilizables y quedan consultas incompletas, omitidas o fallidas. |
| Insuficiente | Ninguna fuente automatizada seleccionada aportó una respuesta utilizable. En JSON, `total_score` y `risk_level` son `null`. |

El detalle por fuente distingue una consulta completada con cero hallazgos de una fuente fallida, omitida, manual o fuera del alcance seleccionado. Con cobertura parcial, interpreta el score junto con las fuentes que faltan.

### Deduplicación y confianza

Las observaciones se agrupan por activo y evento. Por ejemplo, dos consultas de GitHub sobre la misma ruta pueden corresponder a un solo hallazgo, mientras que el mismo CVE en dos servicios distintos conserva dos entradas. Una brecha puede agruparse entre proveedores cuando coinciden la cuenta y el nombre del incidente. Si la identidad es ambigua, solo se agrupan observaciones idénticas de la misma fuente.

Cada grupo puntúa una vez. Se toma la observación de mayor severidad y, en caso de empate, la de mayor confianza. El HTML muestra la evidencia en el detalle del hallazgo. En JSON, `evidence` conserva la fuente, la fecha de consulta en UTC, la fecha del proveedor cuando consta y el motivo de la confianza. La confianza resume el respaldo de la evidencia a la existencia del hallazgo. La severidad indica su impacto potencial.

## Código y pruebas

| Componente | Ruta |
| --- | --- |
| CLI y colectores | [`cli.py`](osint_score/cli.py) · [`collectors/`](osint_score/collectors/) |
| Agregación, cobertura y evidencia | [`aggregator.py`](osint_score/aggregator.py) · [`coverage.py`](osint_score/coverage.py) · [`evidence.py`](osint_score/evidence.py) |
| Motor e informes | [`scoring/`](osint_score/scoring/) · [`reporters/`](osint_score/reporters/) |
| Pruebas | [`tests/`](tests/) |

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

Para añadir una fuente, consulta el contrato de [`BaseCollector`](osint_score/collectors/__init__.py) y usa respuestas simuladas al probar hallazgos, errores y consultas sin resultados.

## Próximos pasos

El proyecto contempla exportación a PDF, avisos por webhook, monitorización de activos autorizados, una imagen Docker y la evaluación de nuevas fuentes.

## Uso autorizado y licencia

Usa la herramienta en activos propios o con autorización explícita. Los informes pueden contener datos del objetivo y evidencia aportada por terceros. Revisa su contenido antes de compartirlos. Consulta [`LEGAL.md`](LEGAL.md). El paquete declara la licencia MIT en [`pyproject.toml`](pyproject.toml).
