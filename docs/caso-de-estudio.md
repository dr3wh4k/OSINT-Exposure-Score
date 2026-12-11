# Caso de estudio sintético · Priorización de una exposición externa

**Pregunta de análisis.** ¿Qué debería atender primero el equipo de seguridad de Observatorio Nébula tras revisar la cuenta de servicio `svc-reportes@observatorio.example`?

Observatorio Nébula, la cuenta, los registros y las respuestas de los proveedores son ficticios. El ejercicio simula una revisión autorizada el **10 de diciembre de 2026**. Combina observaciones de fuentes abiertas con un inventario interno igualmente simulado.

## Decisión

| Decisión | Evidencia y motivo |
| --- | --- |
| **Priorizar la exposición de la cuenta de servicio** | Have I Been Pwned marca la brecha ficticia «Nebula Sync» como verificada, fecha el incidente el **8 de diciembre de 2026** e indica que el conjunto incluía contraseñas. DeHashed aporta un registro secundario con la misma cuenta y el mismo incidente. El inventario simulado confirma que la cuenta sigue activa, escribe en el repositorio de informes y que su última rotación registrada fue anterior al incidente. |
| **Descartar la alerta de GitHub** | Una coincidencia por nombre de archivo señaló `examples/config.example.yml`. La revisión del archivo ficticio confirmó que era una plantilla y que el único valor de conexión era el marcador `https://example.invalid`. La coincidencia queda documentada como falso positivo y se excluye del cálculo revisado. |
| **Dejar abierta la revisión de correos indexados** | **Hunter.io quedó sin consultar porque faltaba la variable `HUNTER_API_KEY`.** La revisión mantiene cobertura parcial. El estado de la exposición de correos y patrones corporativos en esa fuente queda pendiente. |

La cuenta de servicio es la primera intervención por la combinación de **evidencia de exposición, acceso vigente y posibilidad de alterar informes**. La confianza es alta para la asociación entre la cuenta y la brecha. La validez actual de la credencial y un posible uso indebido quedan por verificar. La observación de DeHashed corrobora la asociación, aunque el ejercicio no acredita que ambos proveedores sean independientes.

## Lectura del resultado

| | Antes de revisar la coincidencia de GitHub | Después de la revisión |
| --- | --- | --- |
| Score agregado | **21/100 · LOW** | **17/100 · LOW** |
| Hallazgos únicos | 3 | 2 |
| Cobertura automatizada | 5 de 6 · parcial | 5 de 6 · parcial |

Have I Been Pwned y DeHashed se agrupan en **un solo hallazgo**. La señal informativa de crt.sh se conserva y GitHub sigue figurando como consultado porque la revisión de la coincidencia ocurrió después de la recogida. El nivel agregado `LOW` resume la exposición observada. La **severidad crítica del hallazgo individual** determina aquí el orden de actuación.

## Acción y verificación

El **responsable de identidad**, con el propietario de la integración de informes, debe rotar la credencial, revocar la anterior y revisar los registros de acceso desde la fecha del incidente. La acción se cierra cuando el gestor de identidades registra la revocación, una ejecución de prueba confirma que el servicio funciona con la nueva credencial y el equipo deja documentada la revisión de accesos.

Para cerrar la brecha de cobertura, el analista debe volver a evaluar Hunter.io con acceso autorizado. El resultado se incorpora como evidencia adicional del alcance de identidad pública.

## Reproduce el ejercicio

Desde la raíz del repositorio, con el [paquete instalado](../README.md#prueba-la-demo), ejecuta el [ejemplo reproducible](../examples/portfolio_case.py).

```bash
python examples/portfolio_case.py --output-dir /tmp/osint-caso
```

Genera informes HTML y JSON antes y después de la revisión. El script utiliza respuestas preparadas localmente, procesa ambas versiones con el agregador y el motor de puntuación del proyecto, e identifica la cobertura como simulada. La fecha de la fuente pertenece al escenario y la fecha de observación del informe corresponde a la ejecución.
