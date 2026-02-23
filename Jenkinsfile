pipeline {
    agent any

    environment {
        TARGET_URL = "https://dolly.valentine.ind.in/"
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Run OWASP ZAP Baseline Scan') {
            steps {
                sh '''
                docker run --rm \
                  -u 0 \
                  -v "$WORKSPACE:/zap/wrk/:rw" \
                  ghcr.io/zaproxy/zaproxy:stable \
                   zap-full-scan.py \
                  -t $TARGET_URL \
                  -J zap-report.json \
                  -r zap-report.html \
                  -I
                '''
            }
        }

        stage('Archive ZAP Report') {
            steps {
                archiveArtifacts artifacts: 'zap-report.html', allowEmptyArchive: false
            }
        }
    }
}
