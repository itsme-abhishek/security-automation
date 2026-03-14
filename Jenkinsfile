// ============================================================
// WSTG 4.4 Authentication Testing Pipeline
// Tools: nikto, sqlmap, hydra, testssl.sh, wstg_auth_tester.py
// Covers: WSTG-ATHN-01 through WSTG-ATHN-10
// ============================================================
pipeline {
    agent any

    parameters {
        string(name: 'TARGET_URL',      defaultValue: 'https://example.com',
               description: 'Base URL of the target (must have permission to test)')
        string(name: 'LOGIN_PATH',      defaultValue: '/login')
        string(name: 'REGISTER_PATH',   defaultValue: '/register')
        string(name: 'DASHBOARD_PATH',  defaultValue: '/dashboard')
        string(name: 'FORGOT_PATH',     defaultValue: '/forgot-password')
        string(name: 'RESET_PATH',      defaultValue: '/reset-password')
        string(name: 'CHANGE_PATH',     defaultValue: '/change-password')
        string(name: 'USER_FIELD',      defaultValue: 'username')
        string(name: 'PASS_FIELD',      defaultValue: 'password')
        string(name: 'TEST_USER',       defaultValue: 'admin',
               description: 'Username for lockout / default-creds tests')
        string(name: 'LOCKOUT_ATTEMPTS',defaultValue: '10',
               description: 'Number of attempts before expecting lockout')
        string(name: 'NOTIFY_EMAIL',    defaultValue: '',
               description: 'Email to notify on completion (leave blank to skip)')
    }

    environment {
        REPORT_DIR   = "${WORKSPACE}/reports"
        TOOLS_DIR    = "${WORKSPACE}/tools"
        SCRIPTS_DIR  = "${WORKSPACE}/scripts"
        TARGET_HOST  = """${sh(script: "echo '${params.TARGET_URL}' | sed 's|https\\?://||' | cut -d/ -f1", returnStdout: true).trim()}"""
        TARGET_PROTO = """${sh(script: "echo '${params.TARGET_URL}' | grep -o '^[a-z]*'", returnStdout: true).trim()}"""
    }

    options {
        timeout(time: 60, unit: 'MINUTES')
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    stages {

        // ── 1. Preparation ────────────────────────────────────────
        stage('Prepare') {
            steps {
                echo "Target: ${params.TARGET_URL}"
                sh '''
                    mkdir -p ${REPORT_DIR} ${TOOLS_DIR} ${SCRIPTS_DIR}

                    # Install Python (should already be present)
                    python3 --version || (apt-get install -y python3 && python3 --version)

                    # Verify Docker is available for containerised tools
                    docker version --format "Docker {{.Server.Version}}" || echo "WARNING: Docker not available – tool stages may fail"
                '''
                // Copy our custom tester script into the workspace
                writeFile file: "${SCRIPTS_DIR}/wstg_auth_tester.py",
                          text: libraryResource('scripts/wstg_auth_tester.py')
            }
        }

        // ── 2. Parallel security scans ────────────────────────────
        stage('Security Scans') {
            parallel {

                // ATHN-01 (TLS depth) ─────────────────────────────
                stage('testssl.sh · ATHN-01') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh '''
                                echo "=== testssl.sh – TLS/HTTPS check (ATHN-01) ==="
                                docker run --rm \
                                    -v ${REPORT_DIR}:/output \
                                    drwetter/testssl.sh \
                                    --severity HIGH \
                                    --html \
                                    --logfile /output/testssl_report.html \
                                    --jsonfile /output/testssl_report.json \
                                    ${TARGET_PROTO}://${TARGET_HOST} \
                                || true   # non-zero exit = findings, not crash

                                echo "testssl.sh complete"
                            '''
                        }
                    }
                }

                // ATHN-02 + ATHN-03 ───────────────────────────────
                stage('Hydra · ATHN-02,03') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh '''
                                echo "=== Hydra – Default credentials & lockout (ATHN-02, ATHN-03) ==="
                                LOGIN_URL="${TARGET_HOST}${LOGIN_PATH}"

                                # Default creds wordlist (shipped inside the container)
                                docker run --rm \
                                    -v ${REPORT_DIR}:/output \
                                    vanhauser/hydra \
                                    -L /usr/share/wordlists/hydra/user.txt \
                                    -P /usr/share/wordlists/hydra/password.txt \
                                    -o /output/hydra_default_creds.txt \
                                    -t 4 \
                                    -f \
                                    https-post-form \
                                    "${TARGET_HOST}${LOGIN_PATH}:${USER_FIELD}=^USER^&${PASS_FIELD}=^PASS^:F=invalid" \
                                || true

                                # Lockout probe – same user, many wrong passwords
                                docker run --rm \
                                    -v ${REPORT_DIR}:/output \
                                    vanhauser/hydra \
                                    -l ${TEST_USER} \
                                    -P /usr/share/wordlists/hydra/password.txt \
                                    -o /output/hydra_lockout_probe.txt \
                                    -t 1 \
                                    -c 1 \
                                    -w 2 \
                                    -F \
                                    https-post-form \
                                    "${TARGET_HOST}${LOGIN_PATH}:${USER_FIELD}=^USER^&${PASS_FIELD}=^PASS^:F=invalid" \
                                || true

                                echo "Hydra complete"
                            '''
                        }
                    }
                }

                // ATHN-04 ─────────────────────────────────────────
                stage('sqlmap · ATHN-04') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh '''
                                echo "=== sqlmap – Auth bypass via SQL injection (ATHN-04) ==="
                                docker run --rm \
                                    -v ${REPORT_DIR}:/output \
                                    paoloo/sqlmap \
                                    -u "${params.TARGET_URL}${params.LOGIN_PATH}" \
                                    --data "${params.USER_FIELD}=admin&${params.PASS_FIELD}=test" \
                                    --level=3 \
                                    --risk=2 \
                                    --technique=BEU \
                                    --forms \
                                    --batch \
                                    --output-dir=/output/sqlmap \
                                    --answers="follow=N" \
                                || true

                                echo "sqlmap complete"
                            '''
                        }
                    }
                }

                // ATHN-01,03,06,08 + HTTP headers ─────────────────
                stage('nikto · ATHN-01,03,06,08') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh '''
                                echo "=== nikto – Web server / header misconfigs (ATHN-01,03,06,08) ==="
                                docker run --rm \
                                    -v ${REPORT_DIR}:/output \
                                    frapsoft/nikto \
                                    -h ${params.TARGET_URL}${params.LOGIN_PATH} \
                                    -o /output/nikto_report.xml \
                                    -Format xml \
                                    -nointeractive \
                                    -Tuning 3458 \
                                || true

                                echo "nikto complete"
                            '''
                        }
                    }
                }

                // ATHN-05,07,09,10 + all 10 custom checks ─────────
                stage('Custom Script · ATHN-01 to -10') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                            sh '''
                                echo "=== wstg_auth_tester.py – Full custom sweep ==="
                                python3 ${SCRIPTS_DIR}/wstg_auth_tester.py \
                                    --target   "${params.TARGET_URL}" \
                                    --login    "${params.LOGIN_PATH}" \
                                    --register "${params.REGISTER_PATH}" \
                                    --dashboard "${params.DASHBOARD_PATH}" \
                                    --forgot   "${params.FORGOT_PATH}" \
                                    --reset    "${params.RESET_PATH}" \
                                    --change   "${params.CHANGE_PATH}" \
                                    --user-field "${params.USER_FIELD}" \
                                    --pass-field "${params.PASS_FIELD}" \
                                    --test-user "${params.TEST_USER}" \
                                    --attempts "${params.LOCKOUT_ATTEMPTS}" \
                                    --report   "${REPORT_DIR}/custom_auth_report.html"

                                echo "Custom script complete"
                            '''
                        }
                    }
                }

            } // end parallel
        } // end Security Scans

        // ── 3. Aggregate & produce final report ───────────────────
        stage('Aggregate Reports') {
            steps {
                sh '''
                    echo "=== Aggregating all tool outputs ==="
                    python3 ${SCRIPTS_DIR}/aggregate_reports.py \
                        --report-dir "${REPORT_DIR}" \
                        --target     "${params.TARGET_URL}" \
                        --output     "${REPORT_DIR}/final_report.html"
                    echo "Aggregation complete"
                '''
                // Publish HTML report in Jenkins
                publishHTML(target: [
                    allowMissing:          false,
                    alwaysLinkToLastBuild: true,
                    keepAll:               true,
                    reportDir:             "${REPORT_DIR}",
                    reportFiles:           'final_report.html',
                    reportName:            'WSTG 4.4 Auth Report',
                    reportTitles:          'Authentication Security Test Report'
                ])
                // Archive all raw artifacts
                archiveArtifacts artifacts: 'reports/**/*', fingerprint: true
            }
        }

        // ── 4. Quality gate ───────────────────────────────────────
        stage('Quality Gate') {
            steps {
                script {
                    def jsonFile = "${env.REPORT_DIR}/custom_auth_report.json"
                    if (fileExists(jsonFile)) {
                        def data  = readJSON file: jsonFile
                        def fails = data.count { it.status == 'FAIL' }
                        def warns = data.count { it.status == 'WARN' }
                        echo "Results: ${fails} FAIL, ${warns} WARN"
                        if (fails > 0) {
                            currentBuild.result = 'UNSTABLE'
                            echo "Build marked UNSTABLE – ${fails} authentication failure(s) found."
                        }
                    } else {
                        echo "No JSON report found; skipping quality gate."
                    }
                }
            }
        }

    } // end stages

    // ── Post-build actions ────────────────────────────────────────
    post {
        always {
            echo "Pipeline finished: ${currentBuild.result}"
        }
        unstable {
            script {
                if (params.NOTIFY_EMAIL?.trim()) {
                    emailext(
                        subject: "[SECURITY] WSTG-AUTHN findings on ${params.TARGET_URL} – Build #${BUILD_NUMBER}",
                        body: """
Authentication security scan found issues.

Target : ${params.TARGET_URL}
Build  : ${BUILD_URL}
Status : ${currentBuild.result}

Review the HTML report attached to this build.
                        """,
                        to: params.NOTIFY_EMAIL,
                        attachmentsPattern: 'reports/final_report.html'
                    )
                }
            }
        }
        failure {
            echo "Pipeline failed – check stage logs for errors."
        }
        cleanup {
            // Remove temporary docker volumes; keep reports
            sh 'docker system prune -f --filter label=wstg-scan || true'
        }
    }
}
