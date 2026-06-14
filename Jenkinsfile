// ============================================================
//  Jenkinsfile — DevSecOps Pipeline (OWASP Juice Shop)
//
//  Source -> Build -> SAST -> SCA -> Docker Build -> Image Scan
//        -> Deploy -> DAST -> Security Gate
//
//  Herramientas:
//    - SAST  : Semgrep      (analisis estatico del codigo)
//    - SCA   : npm audit     (vulnerabilidades en dependencias)
//    - Image : Trivy         (escaneo de la imagen Docker)
//    - DAST  : OWASP ZAP     (analisis dinamico de la app)
//    - Gate  : Security Gate (marca UNSTABLE si hay hallazgos)
// ============================================================
pipeline {
    agent any
    options {
        buildDiscarder(logRotator(numToKeepStr: '5'))
        timeout(time: 40, unit: 'MINUTES')
        timestamps()
    }
    environment {
        APP_NAME   = 'juice-shop'
        APP_REPO   = 'https://github.com/juice-shop/juice-shop.git'
        APP_BRANCH = 'master'
        IMAGE_TAG  = "${BUILD_NUMBER}"
        REPORT_DIR = 'security-reports'
    }
    stages {
        stage('Prerequisites') {
            steps {
                sh '''
                    echo "-- Git:    $(git --version)"
                    echo "-- Node:   $(node --version)"
                    echo "-- npm:    $(npm --version)"
                    echo "-- Docker: $(docker --version)"
                '''
            }
        }
        stage('Source') {
            steps {
                echo '=== Clonando Juice Shop ==='
                sh """
                    CURRENT_REMOTE=\$(git remote get-url origin 2>/dev/null || echo '')
                    if [ "\$CURRENT_REMOTE" = "${APP_REPO}" ]; then
                        git fetch origin ${APP_BRANCH}
                        git checkout ${APP_BRANCH}
                        git reset --hard origin/${APP_BRANCH}
                    else
                        rm -rf .* * 2>/dev/null || true
                        git clone --branch ${APP_BRANCH} --single-branch ${APP_REPO} .
                    fi
                """
                sh 'git log -1 --oneline'
            }
        }
        stage('Build') {
            steps {
                echo '=== Instalando dependencias ==='
                sh '''
                    npm config set fetch-timeout 600000
                    npm config set fetch-retries 5
                    npm install --ignore-scripts --no-audit --no-fund \
                      || npm install --ignore-scripts --no-audit --no-fund
                '''
                sh "mkdir -p ${REPORT_DIR}"
            }
        }
        // ---- SAST: Semgrep analiza el codigo fuente TS/JS ----
        stage('SAST (Semgrep)') {
            steps {
                echo '=== Analisis estatico del codigo con Semgrep ==='
                sh """
                    docker run --rm --user root \
                      -v "${WORKSPACE}:/src" \
                      semgrep/semgrep:latest \
                      semgrep scan \
                        --config=p/javascript \
                        --config=p/typescript \
                        --no-git-ignore \
                        --exclude node_modules --exclude dist --exclude '*.min.js' \
                        --json --output /src/${REPORT_DIR}/semgrep-report.json \
                        --metrics=off /src || true
                """
                script {
                    def f = "${REPORT_DIR}/semgrep-report.json"
                    if (fileExists(f)) {
                        def j = new groovy.json.JsonSlurper().parseText(readFile(f))
                        int error = 0, warning = 0
                        j.results?.each { r ->
                            if (r.extra?.severity == 'ERROR')   error++
                            if (r.extra?.severity == 'WARNING') warning++
                        }
                        echo "SEMGREP -> ERROR: ${error} | WARNING: ${warning}"
                        if (error > 0) { unstable("Semgrep: ${error} hallazgos ERROR") }
                    } else {
                        echo 'WARN: no se genero reporte Semgrep'
                    }
                }
            }
        }
        // ---- SCA: npm audit sobre las dependencias ----
        stage('Security Audit (SCA)') {
            steps {
                echo '=== Analizando vulnerabilidades en dependencias ==='
                sh 'npm install --package-lock-only --ignore-scripts 2>/dev/null || true'
                sh "npm audit --json 2>/dev/null > ${REPORT_DIR}/npm-audit.json || true"
                script {
                    def a = new groovy.json.JsonSlurper().parseText(readFile("${REPORT_DIR}/npm-audit.json"))
                    def v = a.metadata?.vulnerabilities ?: [:]
                    echo "NPM AUDIT -> CRITICAL: ${v.critical ?: 0} | HIGH: ${v.high ?: 0} | MODERATE: ${v.moderate ?: 0}"
                    if ((v.critical ?: 0) > 0) { unstable("SCA: ${v.critical} vulnerabilidades CRITICAL") }
                }
            }
        }
        stage('Docker Build') {
            steps {
                echo '=== Construyendo imagen Docker ==='
                sh "docker build --tag ${APP_NAME}:${IMAGE_TAG} --tag ${APP_NAME}:latest ."
            }
        }
        // ---- Image Scan: Trivy sobre la imagen ----
        stage('Image Scan (Trivy)') {
            steps {
                echo '=== Escaneando imagen Docker con Trivy ==='
                sh """
                    docker run --rm \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      -v ${WORKSPACE}/${REPORT_DIR}:/output \
                      aquasec/trivy:latest image \
                        --format json --output /output/trivy-report.json \
                        --severity MEDIUM,HIGH,CRITICAL --no-progress \
                        ${APP_NAME}:${IMAGE_TAG} || true
                """
                script {
                    def f = "${REPORT_DIR}/trivy-report.json"
                    if (fileExists(f)) {
                        def t = new groovy.json.JsonSlurper().parseText(readFile(f))
                        int crit = 0, high = 0
                        t.Results?.each { res -> res.Vulnerabilities?.each { vu ->
                            if (vu.Severity == 'CRITICAL') crit++
                            if (vu.Severity == 'HIGH')     high++
                        } }
                        echo "TRIVY -> CRITICAL: ${crit} | HIGH: ${high}"
                        if (crit > 0) { unstable("Imagen: ${crit} vulnerabilidades CRITICAL") }
                    }
                }
            }
        }
        stage('Deploy') {
            steps {
                echo '=== Desplegando Juice Shop ==='
                sh """
                    docker rm -f ${APP_NAME} || true
                    docker run -d --name ${APP_NAME} -p 3000:3000 ${APP_NAME}:${IMAGE_TAG}
                """
                sh '''
                    for i in $(seq 1 60); do
                        curl -sf http://localhost:3000/ > /dev/null 2>&1 && break
                        sleep 3
                    done
                    curl -sf http://localhost:3000/ > /dev/null && echo 'App lista' || echo 'WARN: app no responde'
                '''
            }
        }
        // ---- DAST: OWASP ZAP sobre la app desplegada ----
        stage('DAST (OWASP ZAP)') {
            steps {
                echo '=== Escaneo dinamico con OWASP ZAP ==='
                sh """
                    docker run --rm \
                      -v ${WORKSPACE}/${REPORT_DIR}:/zap/wrk:rw \
                      ghcr.io/zaproxy/zaproxy:stable \
                      zap-baseline.py \
                        -t http://host.docker.internal:3000 \
                        -r zap-report.html -J zap-report.json -I || true
                """
                script {
                    def f = "${REPORT_DIR}/zap-report.json"
                    if (fileExists(f)) {
                        def z = new groovy.json.JsonSlurper().parseText(readFile(f))
                        int high = 0, med = 0
                        z.site?.each { s -> s.alerts?.each { al ->
                            if (al.riskcode?.toString() == '3') high++
                            if (al.riskcode?.toString() == '2') med++
                        } }
                        echo "ZAP -> HIGH: ${high} | MEDIUM: ${med}"
                        if (high > 0) { unstable("ZAP: ${high} alertas HIGH") }
                    } else {
                        echo 'WARN: no se genero reporte ZAP'
                    }
                }
            }
        }
        // ---- Security Gate ----
        stage('Security Gate') {
            steps {
                echo '=== Evaluando Security Gate ==='
                script {
                    if ((currentBuild.result ?: 'SUCCESS') == 'UNSTABLE') {
                        echo 'SECURITY GATE: UNSTABLE -> se encontraron vulnerabilidades, requiere revision.'
                    } else {
                        echo 'SECURITY GATE: PASSED -> sin issues criticos.'
                    }
                }
            }
        }
    }
    post {
        always  { archiveArtifacts artifacts: "${REPORT_DIR}/**/*", allowEmptyArchive: true }
        success { echo "Pipeline OK - Build #${BUILD_NUMBER}" }
        failure { echo "Pipeline FALLIDO - Build #${BUILD_NUMBER}" }
    }
}
