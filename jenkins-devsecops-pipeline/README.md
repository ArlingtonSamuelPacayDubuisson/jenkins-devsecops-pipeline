# jenkins-devsecops-pipeline

![Jenkins](https://img.shields.io/badge/Jenkins-D24939?style=flat&logo=jenkins&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat&logo=docker&logoColor=white)
![OWASP ZAP](https://img.shields.io/badge/OWASP%20ZAP-000000?style=flat&logo=owasp&logoColor=white)
![Trivy](https://img.shields.io/badge/Trivy-1904DA?style=flat&logo=aqua&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-1B2B34?style=flat&logo=semgrep&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

Pipeline **DevSecOps** en Jenkins que integra seguridad en cada etapa del ciclo de build: análisis estático (SAST), análisis de dependencias (SCA), escaneo de imagen Docker, análisis dinámico (DAST) y un **Security Gate** que marca el build como `UNSTABLE` cuando detecta vulnerabilidades — sin romper el flujo.

La aplicación bajo prueba es [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), la app web deliberadamente vulnerable de referencia de OWASP.

## Pipeline

```mermaid
flowchart LR
    A[Source] --> B[Build]
    B --> C[SAST<br/>Semgrep]
    C --> D[SCA<br/>npm audit]
    D --> E[Docker Build]
    E --> F[Image Scan<br/>Trivy]
    F --> G[Deploy]
    G --> H[DAST<br/>OWASP ZAP]
    H --> I{Security Gate}
    I -->|sin hallazgos| J[PASSED]
    I -->|vulnerabilidades| K[UNSTABLE]
```

## Etapas y herramientas

| # | Etapa | Herramienta | Qué hace |
|---|---|---|---|
| 1 | Source | Git | Clona el código de la app |
| 2 | Build | npm | Instala dependencias |
| 3 | SAST | **Semgrep** | Analiza el código fuente TS/JS en busca de patrones inseguros |
| 4 | SCA | **npm audit** | Detecta CVEs en las dependencias |
| 5 | Docker Build | Docker | Construye la imagen de la app |
| 6 | Image Scan | **Trivy** | Escanea la imagen por vulnerabilidades de SO y librerías |
| 7 | Deploy | Docker | Levanta la app en `localhost:3000` |
| 8 | DAST | **OWASP ZAP** | Ataca la app en ejecución (baseline scan) |
| 9 | Security Gate | Jenkins | Consolida hallazgos y decide `PASSED` / `UNSTABLE` |

## Security Gate

El gate **no rompe** el pipeline ante hallazgos: lo marca `UNSTABLE` (amarillo). Esto refleja una práctica DevSecOps real — el despliegue continúa pero queda señalizado para revisión del equipo de seguridad. Las políticas por severidad:

- `CRITICAL` en dependencias o imagen → `UNSTABLE`
- Hallazgos `ERROR` en SAST → `UNSTABLE`
- Alertas `HIGH` en DAST → `UNSTABLE`

## Requisitos

- Jenkins con el plugin Pipeline.
- Docker disponible en el agente (el pipeline corre Semgrep, Trivy y ZAP como contenedores).
- Acceso de Jenkins al socket de Docker:
  ```bash
  docker exec -u root jenkins chmod 666 /var/run/docker.sock
  ```

## Uso

1. Crea un job tipo **Pipeline** en Jenkins.
2. En *Pipeline → Definition* elige **Pipeline script** y pega el contenido del [`Jenkinsfile`](Jenkinsfile) (o usa *Pipeline script from SCM* apuntando a este repo).
3. **Build Now**.

Los reportes (`semgrep-report.json`, `npm-audit.json`, `trivy-report.json`, `zap-report.html`) quedan como **artefactos** del build. El `zap-report.html` se ve mejor abierto en el navegador.

## Reportes generados

```
security-reports/
├── semgrep-report.json   # SAST
├── npm-audit.json        # SCA
├── trivy-report.json     # Image scan
└── zap-report.html       # DAST (informe navegable)
```

## Licencia

MIT © Arlington Samuel Pacay Dubuisson
