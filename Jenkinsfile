pipeline {
    agent any

    parameters {
        string(name: 'TARGET_URL', defaultValue: 'http://testasp.vulnweb.com',
               description: 'Base URL of the target (must have permission to test)')
        string(name: 'LOGIN_PATH', defaultValue: '/login.asp')
        string(name: 'REGISTER_PATH', defaultValue: '/Register.asp')
        string(name: 'DASHBOARD_PATH', defaultValue: '/default.asp')
        string(name: 'FORGOT_PATH', defaultValue: '/forgot-password')
        string(name: 'RESET_PATH', defaultValue: '/reset-password')
        string(name: 'CHANGE_PATH', defaultValue: '/change-password')
        string(name: 'USER_FIELD', defaultValue: 'tfUName')
        string(name: 'PASS_FIELD', defaultValue: 'tfUPass')
        string(name: 'TEST_USER', defaultValue: 'admin')
        string(name: 'LOCKOUT_ATTEMPTS', defaultValue: '10')
        string(name: 'DELAY', defaultValue: '0.3')
        string(name: 'RUN_TESTS', defaultValue: 'all')
        string(name: 'NOTIFY_EMAIL', defaultValue: '')
    }

    environment {
        REPORT_DIR = "${WORKSPACE}/reports"
        SCRIPTS_DIR = "${WORKSPACE}"
    }

    options {
        timeout(time: 60, unit: 'MINUTES')
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    stages {

        stage('Prepare') {
            steps {
                sh "mkdir -p ${env.REPORT_DIR}"
                sh """
                    echo "=== Environment ==="
                    python3 --version
                    ls -lh ${env.SCRIPTS_DIR}/wstg_auth_tester.py || true
                    docker info > /dev/null 2>&1 \
                        && echo "Docker available" \
                        || echo "WARNING: Docker not available"
                """
            }
        }

        stage('Security Scans') {
            parallel {

                stage('testssl · ATHN-01') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh """
                                docker run -u 0 --rm \
                                -v ${env.REPORT_DIR}:/output \
                                drwetter/testssl.sh \
                                --severity HIGH \
                                --html --logfile /output/testssl_report.html \
                                --jsonfile /output/testssl_report.json \
                                "${params.TARGET_URL}" || true
                            """
                        }
                    }
                }

                stage('Hydra · ATHN-02,03') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh """
                                TARGET_HOST=\$(echo "${params.TARGET_URL}" | sed 's|https\\?://||g' | cut -d/ -f1)
                                PROTO=\$(echo "${params.TARGET_URL}" | grep -o '^[a-z]*')

                                docker run --rm \
                                -v ${env.REPORT_DIR}:/output \
                                vanhauser/hydra \
                                -L /usr/share/wordlists/hydra/user.txt \
                                -P /usr/share/wordlists/hydra/password.txt \
                                -o /output/hydra_default_creds.txt \
                                -t 4 -f \
                                "\${PROTO}-post-form" \
                                "\${TARGET_HOST}${params.LOGIN_PATH}:${params.USER_FIELD}=^USER^&${params.PASS_FIELD}=^PASS^:F=invalid" || true
                            """
                        }
                    }
                }

                stage('sqlmap · ATHN-04') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh """
                                docker run --rm \
                                -v ${env.REPORT_DIR}:/output \
                                paoloo/sqlmap \
                                -u "${params.TARGET_URL}${params.LOGIN_PATH}" \
                                --data "${params.USER_FIELD}=admin&${params.PASS_FIELD}=test" \
                                --level=3 --risk=2 --technique=BEU \
                                --forms --batch \
                                --output-dir=/output/sqlmap \
                                --answers="follow=N" || true
                            """
                        }
                    }
                }

                stage('nikto · ATHN-01,03,06,08') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh """
                                docker run --rm \
                                -v ${env.REPORT_DIR}:/output \
                                frapsoft/nikto \
                                -h "${params.TARGET_URL}${params.LOGIN_PATH}" \
                                -o /output/nikto_report.xml \
                                -Format xml -nointeractive -Tuning 3458 || true
                            """
                        }
                    }
                }

                stage('Custom Script · ATHN-01 to -10') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh """
                                python3 ${env.SCRIPTS_DIR}/wstg_auth_tester.py \
                                --target "${params.TARGET_URL}" \
                                --login "${params.LOGIN_PATH}" \
                                --register "${params.REGISTER_PATH}" \
                                --dashboard "${params.DASHBOARD_PATH}" \
                                --forgot "${params.FORGOT_PATH}" \
                                --reset "${params.RESET_PATH}" \
                                --change "${params.CHANGE_PATH}" \
                                --user-field "${params.USER_FIELD}" \
                                --pass-field "${params.PASS_FIELD}" \
                                --test-user "${params.TEST_USER}" \
                                --attempts "${params.LOCKOUT_ATTEMPTS}" \
                                --delay "${params.DELAY}" \
                                --tests "${params.RUN_TESTS}" \
                                --report "${env.REPORT_DIR}/custom_auth_report.html"
                            """
                        }
                    }
                }

            }
        }

        stage('Aggregate Reports') {
            steps {
                sh """
                    python3 ${env.SCRIPTS_DIR}/aggregate_reports.py \
                    --report-dir "${env.REPORT_DIR}" \
                    --target "${params.TARGET_URL}" \
                    --output "${env.REPORT_DIR}/final_report.html"
                """

                publishHTML(target: [
                    allowMissing: true,
                    alwaysLinkToLastBuild: true,
                    keepAll: true,
                    reportDir: "${env.REPORT_DIR}",
                    reportFiles: 'final_report.html',
                    reportName: 'WSTG 4.4 Auth Report'
                ])

                archiveArtifacts artifacts: 'reports/**/*', allowEmptyArchive: true, fingerprint: true
            }
        }

        stage('Quality Gate') {
            steps {
                script {
                    def jsonFile = "${env.REPORT_DIR}/final_report.json"

                    if (fileExists(jsonFile)) {
                        def data = readJSON file: jsonFile
                        def fails = data.count { it.status == 'FAIL' }
                        def warns = data.count { it.status == 'WARN' }

                        echo "Gate: ${fails} FAIL, ${warns} WARN"

                        if (fails > 0) {
                            currentBuild.result = 'UNSTABLE'
                        }
                    }
                }
            }
        }
    }

    post {
        always {
            echo "Pipeline complete: ${currentBuild.result ?: 'SUCCESS'}"
        }

        unstable {
            script {
                if (params.NOTIFY_EMAIL?.trim()) {
                    emailext(
                        subject: "[SECURITY] WSTG-AUTHN findings on ${params.TARGET_URL}",
                        body: "Auth scan found issues.\nTarget: ${params.TARGET_URL}\nBuild: ${BUILD_URL}",
                        to: params.NOTIFY_EMAIL,
                        attachmentsPattern: 'reports/final_report.html'
                    )
                }
            }
        }

        cleanup {
            sh 'docker system prune -f || true'
        }
    }
}
