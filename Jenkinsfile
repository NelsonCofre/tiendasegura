pipeline {
    agent {
        node {
            label 'built-in'
            customWorkspace 'C:\\Users\\mipc\\Downloads\\evaluacion3-ciber-desarollo\\app'
        }
    }

    stages {
        stage('Construcción') {
            steps {
                bat 'docker build -f DockerFile -t tiendasegura:1.0 .'
            }
        }

        stage('Pruebas') {
            steps {
                bat '''
                    docker rm -f tiendasegura-test || ver > nul
                    docker run -d --name tiendasegura-test -p 5001:5000 -e DEBUG_METRICS=1 tiendasegura:1.0
                    set N=0
                    :esperar
                    ping -n 4 127.0.0.1 > nul
                    curl.exe -fsS http://localhost:5001/health && goto listo
                    set /a N+=1
                    if %N% LSS 10 goto esperar
                    echo ERROR: /health no respondio
                    docker logs tiendasegura-test
                    exit /b 1
                    :listo
                    echo Prueba /health correcta
                '''
            }
        }

        stage('Despliegue') {
            steps {
                bat '''
                    docker rm -f tiendasegura-test || ver > nul
                    docker rm -f tiendasegura || ver > nul
                    docker run -d --name tiendasegura -p 5000:5000 -e DEBUG_METRICS=1 tiendasegura:1.0
                    ping -n 6 127.0.0.1 > nul
                    curl.exe -fsS http://localhost:5000/health
                '''
            }
        }

        stage('Seguridad') {
            steps {
                bat '''
                    if not exist zap-report mkdir zap-report
                    docker run --rm -u root -v "%CD%\\zap-report:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5000 -r reporte-zap.html
                    echo ZAP termino con codigo %ERRORLEVEL%. El HTML queda en zap-report\\reporte-zap.html
                    exit /b 0
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'zap-report/reporte-zap.html', allowEmptyArchive: true
        }
    }
}
