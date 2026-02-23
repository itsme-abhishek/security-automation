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
                  -v "$WORKSPACE:/zap/wrk/:rw" \
                  ghcr.io/zaproxy/zaproxy:stable \
                  zap-baseline.py \
                  -t $TARGET_URL \
                  -J zap-report.json \
                  -r zap-report.html \
                  -I
                '''
            }
        }

        stage('Archive ZAP Report') {
            steps {
                archiveArtifacts artifacts: '/home/mcg/reports/zap-report.html', allowEmptyArchive: false
            }
        }
    }
}
