pipeline {
    agent any

    parameters {
        // ── WSTG 4.4 params ────────────────────────────────────────────────
        string(name: 'TARGET_URL',
               defaultValue: 'http://bugbountylab.com',
               description: 'Full base URL — used by WSTG tools and hunt.py')
        string(name: 'LOGIN_PATH',      defaultValue: '/login')
        string(name: 'REGISTER_PATH',   defaultValue: '/Register')
        string(name: 'DASHBOARD_PATH',  defaultValue: '/default')
        string(name: 'FORGOT_PATH',     defaultValue: '/forgot-password')
        string(name: 'RESET_PATH',      defaultValue: '/reset-password')
        string(name: 'CHANGE_PATH',     defaultValue: '/change-password')
        string(name: 'USER_FIELD',      defaultValue: 'tfUName')
        string(name: 'PASS_FIELD',      defaultValue: 'tfUPass')
        string(name: 'TEST_USER',       defaultValue: 'admin')
        string(name: 'TEST_PASS',       defaultValue: 'testpass',
               description: 'Password for remember-me/cookie probe (ATHN-05)')
        string(name: 'TEST_EMAIL',      defaultValue: 'test@example.com',
               description: 'Email for password-reset probe (ATHN-09)')
        string(name: 'LOCKOUT_ATTEMPTS', defaultValue: '10')
        string(name: 'DELAY',           defaultValue: '0.3')
        string(name: 'RUN_TESTS',       defaultValue: 'all')
        string(name: 'NOTIFY_EMAIL',    defaultValue: '')

        // ── claude-bug-bounty params ────────────────────────────────────────
        // TARGET_DOMAIN: bare domain, no scheme — fed to recon_engine.sh
        // Must match the host in TARGET_URL above.
        string(name: 'TARGET_DOMAIN',
               defaultValue: 'bugbountylab.com',
               description: 'Bare domain for recon — no http:// prefix (e.g. target.com)')
        string(name: 'TECH_STACK',
               defaultValue: 'asp,mssql',
               description: 'Comma-separated stack for learn.py (e.g. nextjs,graphql,jwt)')
        booleanParam(name: 'RUN_RECON',
               defaultValue: true,
               description: 'Phase 1+2: recon_engine.sh + learn.py')
        booleanParam(name: 'RUN_HUNT',
               defaultValue: true,
               description: 'Phase 3: hunt.py --scan-only (IDOR, OAuth, XSS, SSRF, race, GraphQL, LLM, secrets)')
        booleanParam(name: 'RUN_VALIDATE',
               defaultValue: true,
               description: 'Phase 4: validate.py — 4-gate finding validator')
        booleanParam(name: 'RUN_REPORT',
               defaultValue: true,
               description: 'Phase 5: report_generator.py — HackerOne/Bugcrowd format')
    }

    environment {
        REPORT_DIR      = "${WORKSPACE}/reports"
        SCRIPTS_DIR     = "${WORKSPACE}"

        // claude-bug-bounty is cloned into the workspace at build time.
        // It must be inside WORKSPACE so Jenkins can archive its output.
        BOUNTY_DIR      = "${WORKSPACE}/claude-bug-bounty"

        // hunt.py writes findings to findings/ relative to its cwd.
        // We cd into BOUNTY_DIR before running it, so findings land here:
        BOUNTY_FINDINGS = "${WORKSPACE}/claude-bug-bounty/findings"

        // report_generator.py reads from findings/ and writes its report there too.
        // We copy both into REPORT_DIR at archive time.

        // ── API Keys ───────────────────────────────────────────────────────
        // Store in Jenkins: Manage Jenkins → Credentials → Global
        // → Add Credentials → Kind: Secret text
        // ID must match exactly:
        //   CHAOS_API_KEY  → https://chaos.projectdiscovery.io  (free signup)
        //   PDCP_API_KEY   → https://cloud.projectdiscovery.io  (same account)
        //
        // If not yet configured, comment these two lines out — hunt.py will
        // still run active scans; only the Chaos subdomain dataset is skipped.
        CHAOS_API_KEY   = credentials('CHAOS_API_KEY')
        PDCP_API_KEY    = credentials('PDCP_API_KEY')
    }

    options {
        timeout(time: 90, unit: 'MINUTES')
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    stages {

        // ══════════════════════════════════════════════════════════════════
        // PREPARE — clone repo, install deps, preflight checks
        // ══════════════════════════════════════════════════════════════════
        stage('Prepare') {
            steps {
                sh "mkdir -p ${env.REPORT_DIR}"

                // ── Environment info ───────────────────────────────────────
                sh """
                    echo "=== Environment ==="
                    python3 --version
                    git  --version
                    ls -lh ${env.SCRIPTS_DIR}/wstg_auth_tester.py || true

                    docker info > /dev/null 2>&1 \
                        && echo "Docker: available" \
                        || echo "WARNING: Docker not available — Docker-based stages will be skipped"

                    PROTO=\$(echo "${params.TARGET_URL}" | grep -o '^[a-z]*')
                    echo "\${PROTO}" > ${env.REPORT_DIR}/.proto
                    [ "\${PROTO}" = "https" ] \
                        && echo "INFO: HTTPS target — testssl will run" \
                        || echo "INFO: HTTP target  — testssl will be skipped"
                """

                // ── Clone / update claude-bug-bounty ──────────────────────
                sh """
                    if [ ! -d "${env.BOUNTY_DIR}/.git" ]; then
                        echo "INFO: Cloning shuvonsec/claude-bug-bounty..."
                        git clone --depth 1 \
                            https://github.com/shuvonsec/claude-bug-bounty.git \
                            "${env.BOUNTY_DIR}"
                    else
                        echo "INFO: Repo already cloned — pulling latest changes."
                        git -C "${env.BOUNTY_DIR}" pull --ff-only || true
                    fi
                    ls "${env.BOUNTY_DIR}"
                """

                // ── Install Python deps ────────────────────────────────────
                sh """
                    REQFILE="${env.BOUNTY_DIR}/requirements.txt"
                    if [ -f "\${REQFILE}" ]; then
                        echo "INFO: Installing requirements.txt..."
                        pip3 install -r "\${REQFILE}" --break-system-packages -q || true
                    else
                        echo "INFO: No requirements.txt found — installing baseline deps."
                        pip3 install requests httpx urllib3 --break-system-packages -q || true
                    fi
                """

                // ── Install external tools via install.sh (if present) ─────
                // install.sh installs: subfinder, httpx, dnsx, katana,
                // waybackurls, gau, nuclei, dalfox, ffuf, gf, naabu
                sh """
                    INSTALL="${env.BOUNTY_DIR}/install.sh"
                    INSTALL_TOOLS="${env.BOUNTY_DIR}/install_tools.sh"

                    if [ -f "\${INSTALL}" ]; then
                        chmod +x "\${INSTALL}"
                        echo "INFO: Running install.sh..."
                        bash "\${INSTALL}" || true
                    elif [ -f "\${INSTALL_TOOLS}" ]; then
                        chmod +x "\${INSTALL_TOOLS}"
                        echo "INFO: Running install_tools.sh..."
                        bash "\${INSTALL_TOOLS}" || true
                    else
                        echo "INFO: No installer found — tools must be pre-installed on agent."
                    fi

                    echo "=== Tool availability ==="
                    for TOOL in subfinder httpx dnsx katana waybackurls gau nuclei dalfox ffuf gf naabu; do
                        command -v "\${TOOL}" \
                            && echo "  [OK]      \${TOOL}" \
                            || echo "  [MISSING] \${TOOL}"
                    done
                """
            }
        }

        // ══════════════════════════════════════════════════════════════════
        // PHASE 1 — RECON  (recon_engine.sh <domain>)
        //
        // Exact CLI from README:
        //   ./recon_engine.sh target.com
        //
        // Output goes to: claude-bug-bounty/<domain>/
        //   subdomains.txt, live_hosts.txt, urls.txt, tech.txt, nuclei_output/
        // ══════════════════════════════════════════════════════════════════
        stage('Phase 1 · Recon') {
            when { expression { return params.RUN_RECON } }
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    sh """
                        echo "=== Phase 1: Recon — recon_engine.sh ==="
                        cd "${env.BOUNTY_DIR}"
                        chmod +x recon_engine.sh

                        bash recon_engine.sh "${params.TARGET_DOMAIN}" \
                            2>&1 | tee "${env.REPORT_DIR}/recon_engine.log"

                        # Summarise what was found
                        RECON_OUT="${env.BOUNTY_DIR}/${params.TARGET_DOMAIN}"
                        if [ -d "\${RECON_OUT}" ]; then
                            echo "--- Recon output summary ---"
                            for F in subdomains.txt live_hosts.txt urls.txt tech.txt; do
                                [ -f "\${RECON_OUT}/\${F}" ] \
                                    && echo "  \${F}: \$(wc -l < \${RECON_OUT}/\${F}) lines" \
                                    || echo "  \${F}: not produced"
                            done
                        else
                            echo "INFO: No output dir found at \${RECON_OUT} — recon may have partially run."
                        fi
                    """
                }
            }
        }

        // ══════════════════════════════════════════════════════════════════
        // PHASE 2 — INTEL  (learn.py --tech "<stack>")
        //
        // Exact CLI from README:
        //   python3 learn.py --tech "nextjs,graphql,jwt"
        //
        // Fetches CVE intel + H1 Hacktivity disclosures for the tech stack.
        // ══════════════════════════════════════════════════════════════════
        stage('Phase 2 · Intel') {
            when { expression { return params.RUN_RECON } }
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    sh """
                        echo "=== Phase 2: Intel — learn.py ==="
                        cd "${env.BOUNTY_DIR}"

                        python3 learn.py --tech "${params.TECH_STACK}" \
                            2>&1 | tee "${env.REPORT_DIR}/learn_intel.log"
                    """
                }
            }
        }

        // ══════════════════════════════════════════════════════════════════
        // PHASE 3 — PARALLEL SCANS
        //   Branch A: WSTG 4.4 tools (testssl, hydra, sqlmap, nikto,
        //             wstg_auth_tester.py)
        //   Branch B: hunt.py --scan-only (covers IDOR, OAuth, XSS, SSRF,
        //             race conditions, GraphQL IDOR, LLM injection, secrets)
        //
        // hunt.py exact CLI:
        //   python3 hunt.py --target target.com --scan-only
        //
        // hunt.py writes output to findings/ relative to its cwd.
        // We cd into BOUNTY_DIR so findings land in BOUNTY_FINDINGS.
        // ══════════════════════════════════════════════════════════════════
        stage('Phase 3 · Scans') {
            parallel {

                // ── testssl · ATHN-01 ──────────────────────────────────────
                stage('testssl · ATHN-01') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                            sh """
                                PROTO=\$(cat ${env.REPORT_DIR}/.proto 2>/dev/null || echo "http")

                                if [ "\${PROTO}" != "https" ]; then
                                    echo "SKIP: Target is HTTP — testssl not applicable."
                                    echo '{"skipped":true,"reason":"Target is HTTP not HTTPS"}' \
                                        > ${env.REPORT_DIR}/testssl_report.json
                                    exit 0
                                fi

                                HTTP_PROBE=\$(curl --silent --max-time 10 --connect-timeout 8 \
                                    --output /dev/null --write-out "%{http_code}" \
                                    "${params.TARGET_URL}/" 2>/dev/null || echo "000")

                                if [ "\${HTTP_PROBE}" = "000" ]; then
                                    echo "WARN: HTTPS unreachable (probe=000) — skipping testssl."
                                    echo '{"skipped":true,"reason":"HTTPS unreachable"}' \
                                        > ${env.REPORT_DIR}/testssl_report.json
                                    exit 0
                                fi

                                echo "INFO: HTTPS reachable (HTTP \${HTTP_PROBE}) — running testssl..."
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

                // ── Hydra · ATHN-02,03 ────────────────────────────────────
                stage('Hydra · ATHN-02,03') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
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

                // ── sqlmap · ATHN-04 ──────────────────────────────────────
                stage('sqlmap · ATHN-04') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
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

                // ── nikto · ATHN-01,03,06,08 ──────────────────────────────
                stage('nikto · ATHN-01,03,06,08') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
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

                // ── WSTG custom script · ATHN-01 to -10 ───────────────────
                stage('WSTG Script · ATHN-01 to -10') {
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                            sh """
                                python3 ${env.SCRIPTS_DIR}/wstg_auth_tester.py \
                                    --target     "${params.TARGET_URL}" \
                                    --login      "${params.LOGIN_PATH}" \
                                    --register   "${params.REGISTER_PATH}" \
                                    --dashboard  "${params.DASHBOARD_PATH}" \
                                    --forgot     "${params.FORGOT_PATH}" \
                                    --reset      "${params.RESET_PATH}" \
                                    --change     "${params.CHANGE_PATH}" \
                                    --user-field "${params.USER_FIELD}" \
                                    --pass-field "${params.PASS_FIELD}" \
                                    --test-user  "${params.TEST_USER}" \
                                    --test-pass  "${params.TEST_PASS}" \
                                    --test-email "${params.TEST_EMAIL}" \
                                    --attempts   "${params.LOCKOUT_ATTEMPTS}" \
                                    --delay      "${params.DELAY}" \
                                    --tests      "${params.RUN_TESTS}" \
                                    --report     "${env.REPORT_DIR}/custom_auth_report.html"
                            """
                        }
                    }
                }

                // ── hunt.py --scan-only · all bug classes ──────────────────
                //
                // This runs in parallel with WSTG tools.
                // hunt.py covers: IDOR, auth bypass, XSS, SSRF, SQLi,
                // business logic, race conditions, OAuth, GraphQL IDOR,
                // LLM injection, file upload, subdomain takeover, secrets.
                // It writes to findings/ inside BOUNTY_DIR.
                //
                // NOTE: hunt.py needs CHAOS_API_KEY env var for full recon.
                // Without it, only active scan modules run (--scan-only still works).
                stage('hunt.py --scan-only') {
                    when { expression { return params.RUN_HUNT } }
                    steps {
                        catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                            sh """
                                echo "=== hunt.py --scan-only ==="
                                cd "${env.BOUNTY_DIR}"

                                # hunt.py writes findings/ relative to its cwd
                                python3 hunt.py \
                                    --target "${params.TARGET_DOMAIN}" \
                                    --scan-only \
                                    2>&1 | tee "${env.REPORT_DIR}/hunt.log"

                                # Show what was found
                                if [ -d findings ]; then
                                    echo "--- findings/ summary ---"
                                    ls -lh findings/ || true
                                fi
                            """
                        }
                    }
                }

            }
        }

        // ══════════════════════════════════════════════════════════════════
        // PHASE 4 — VALIDATE  (validate.py)
        //
        // Exact CLI from README:
        //   python3 validate.py
        //
        // Reads findings/ in cwd (= BOUNTY_DIR).
        // Runs 4-gate check: reproducible, impactful, in-scope, not a dupe.
        // ══════════════════════════════════════════════════════════════════
        stage('Phase 4 · Validate') {
            when { expression { return params.RUN_VALIDATE } }
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    sh """
                        echo "=== Phase 4: Validate — validate.py ==="
                        cd "${env.BOUNTY_DIR}"

                        python3 validate.py \
                            2>&1 | tee "${env.REPORT_DIR}/validate.log"
                    """
                }
            }
        }

        // ══════════════════════════════════════════════════════════════════
        // PHASE 5 — REPORT  (report_generator.py findings/)
        //
        // Exact CLI from README:
        //   python3 report_generator.py findings/
        //
        // Reads validated findings and generates HackerOne/Bugcrowd markdown.
        // Output is written alongside the findings dir.
        // ══════════════════════════════════════════════════════════════════
        stage('Phase 5 · Bounty Report') {
            when { expression { return params.RUN_REPORT } }
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    sh """
                        echo "=== Phase 5: Report — report_generator.py ==="
                        cd "${env.BOUNTY_DIR}"

                        if [ -d findings ] && [ "\$(ls -A findings 2>/dev/null)" ]; then
                            python3 report_generator.py findings/ \
                                2>&1 | tee "${env.REPORT_DIR}/report_generator.log"

                            # Copy any generated reports into REPORT_DIR for archiving
                            find findings/ -name "*.md" -o -name "*.html" -o -name "*.txt" \
                                | xargs -I{} cp {} ${env.REPORT_DIR}/ 2>/dev/null || true

                            echo "INFO: Bounty reports copied to ${env.REPORT_DIR}"
                        else
                            echo "INFO: findings/ is empty or missing — no bounty report generated."
                            echo "      This is normal if hunt.py found nothing or was skipped."
                        fi
                    """
                }
            }
        }

        // ══════════════════════════════════════════════════════════════════
        // PHASE 6 — AGGREGATE WSTG REPORTS
        // aggregate_reports.py merges nikto, sqlmap, testssl, hydra,
        // and wstg_auth_tester JSON into final_report.html
        // ══════════════════════════════════════════════════════════════════
        stage('Phase 6 · Aggregate WSTG Reports') {
            steps {
                sh """
                    echo "=== Phase 6: Aggregate WSTG reports ==="
                    python3 ${env.SCRIPTS_DIR}/aggregate_reports.py \
                        --report-dir "${env.REPORT_DIR}" \
                        --target     "${params.TARGET_URL}" \
                        --output     "${env.REPORT_DIR}/final_report.html" || true
                """

                archiveArtifacts artifacts: 'reports/**/*,claude-bug-bounty/findings/**/*',
                                  allowEmptyArchive: true,
                                  fingerprint: true

                // publishHTML requires "HTML Publisher" plugin.
                // Install: Manage Jenkins → Plugins → Available → "HTML Publisher"
                // Then uncomment:
                //
                // publishHTML(target: [
                //     allowMissing         : true,
                //     alwaysLinkToLastBuild: true,
                //     keepAll              : true,
                //     reportDir            : "${env.REPORT_DIR}",
                //     reportFiles          : 'final_report.html',
                //     reportName           : 'WSTG 4.4 Auth Report'
                // ])

                echo "All reports archived — download from the Artifacts tab."
            }
        }

        // ══════════════════════════════════════════════════════════════════
        // QUALITY GATE
        // Counts FAIL in WSTG JSON + any validated findings from hunt.py.
        // Uses grep — no readJSON / Pipeline Utility Steps plugin needed.
        // ══════════════════════════════════════════════════════════════════
        stage('Quality Gate') {
            steps {
                script {
                    def wstgJson = "${env.REPORT_DIR}/final_report.json"

                    def wstgFails = 0
                    def wstgWarns = 0
                    if (fileExists(wstgJson)) {
                        wstgFails = sh(
                            script: "grep -o '\"status\"[[:space:]]*:[[:space:]]*\"FAIL\"' '${wstgJson}' | wc -l || echo 0",
                            returnStdout: true
                        ).trim().toInteger()
                        wstgWarns = sh(
                            script: "grep -o '\"status\"[[:space:]]*:[[:space:]]*\"WARN\"' '${wstgJson}' | wc -l || echo 0",
                            returnStdout: true
                        ).trim().toInteger()
                    }

                    // Count non-empty finding files from hunt.py
                    def bountyCount = sh(
                        script: """
                            find ${env.BOUNTY_DIR}/findings -type f -name '*.json' 2>/dev/null \
                                | xargs grep -l '"severity"' 2>/dev/null \
                                | wc -l || echo 0
                        """,
                        returnStdout: true
                    ).trim().toInteger()

                    echo "=== Quality Gate ==="
                    echo "WSTG FAIL: ${wstgFails} | WSTG WARN: ${wstgWarns} | Bounty findings files: ${bountyCount}"

                    if (wstgFails > 0 || bountyCount > 0) {
                        currentBuild.result = 'UNSTABLE'
                        echo "Build marked UNSTABLE — findings require review."
                    } else {
                        echo "Gate passed — no critical failures detected."
                    }
                }
            }
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // POST
    // ══════════════════════════════════════════════════════════════════════
    post {
        always {
            echo "Pipeline complete: ${currentBuild.result ?: 'SUCCESS'}"
        }

        unstable {
            script {
                if (params.NOTIFY_EMAIL?.trim()) {
                    emailext(
                        subject: "[SECURITY] WSTG-AUTHN + Bounty findings on ${params.TARGET_URL}",
                        body: """Security scan found issues requiring review.

Target  : ${params.TARGET_URL}
Domain  : ${params.TARGET_DOMAIN}
Build   : ${BUILD_URL}

Artifacts:
  final_report.html        — WSTG 4.4 aggregated results
  custom_auth_report.html  — wstg_auth_tester.py detail
  hunt.log                 — hunt.py scan output
  validate.log             — 4-gate validation results
  report_generator.log     — bounty report output
  claude-bug-bounty/findings/ — raw finding files
""",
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