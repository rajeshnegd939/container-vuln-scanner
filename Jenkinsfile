// Build images and scan them. The build fails if any image has active vulnerabilities
// of the severities in FAIL_ON (approved exceptions in config/exceptions.yaml are skipped).
pipeline {
    agent any

    parameters {
        choice(name: 'FAIL_ON', choices: ['CRITICAL,HIGH', 'CRITICAL', 'CRITICAL,HIGH,MEDIUM'], description: 'Severities that fail the build')
        booleanParam(name: 'IGNORE_UNFIXED', defaultValue: false, description: 'Ignore vulnerabilities without a fixed version')
        string(name: 'TARGET_REPO', defaultValue: 'https://github.com/rajeshnegd939/StreamingApp.git', description: 'StreamingApp repository to build')
    }

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30'))
        timeout(time: 60, unit: 'MINUTES')
    }

    environment {
        // params are empty on the very first build (before Jenkins has read the parameters), so use defaults
        FAIL_ON         = "${params.FAIL_ON ?: 'CRITICAL,HIGH'}"
        IGNORE_UNFIXED  = "${params.IGNORE_UNFIXED ?: false}"
        TARGET_REPO     = "${params.TARGET_REPO ?: 'https://github.com/rajeshnegd939/StreamingApp.git'}"
        HISTORY_DB      = '/var/jenkins_home/scanner/history.db'   // keeps history between builds
        PUSHGATEWAY_URL = 'http://pushgateway:9091'
        TAG             = "b${env.BUILD_NUMBER}"
    }

    stages {
        stage('Unit tests') {
            steps {
                sh 'python3 -m pytest -q --junitxml=test-results.xml'
            }
            post { always { junit 'test-results.xml' } }
        }

        stage('Build images') {
            steps {
                sh '''
                  rm -rf target && git clone --depth 1 "$TARGET_REPO" target
                  docker build -t "sample-app:$TAG"         -f sample-app/Dockerfile sample-app
                  docker build -t "streamingapp-frontend:$TAG"  target/frontend
                  docker build -t "streamingapp-auth:$TAG"      target/backend/authService
                  docker build -t "streamingapp-streaming:$TAG" target/backend/streamingService
                  docker build -t "streamingapp-admin:$TAG"     target/backend/adminService
                  docker build -t "streamingapp-chat:$TAG"      target/backend/chatService
                '''
            }
        }

        stage('Scan images') {
            steps {
                script {
                    def images = ['sample-app', 'streamingapp-frontend', 'streamingapp-auth',
                                  'streamingapp-streaming', 'streamingapp-admin', 'streamingapp-chat']
                    def blocked = []
                    for (img in images) {
                        // exit 0 = passed, 1 = blocked by policy, 2 = scan error (after retries)
                        def rc = sh(script: "python3 -m scanner scan ${img}:${env.TAG} --link ${env.BUILD_URL}", returnStatus: true)
                        if (rc == 1) { blocked << img }
                        if (rc == 2) { error("Scan of ${img} failed after retries") }
                    }
                    env.BLOCKED = blocked.join(', ')
                    if (blocked) {
                        unstable("Blocked by policy (${params.FAIL_ON}): ${env.BLOCKED}")
                    }
                }
            }
        }

        stage('Quality gate') {
            steps {
                script {
                    if (env.BLOCKED) {
                        error("Images with ${params.FAIL_ON} vulnerabilities: ${env.BLOCKED}. Fix them or add an approved exception.")
                    }
                    echo 'All images passed the vulnerability policy - safe to push.'
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/*', allowEmptyArchive: true
            publishHTML(target: [reportName: 'Vulnerability reports', reportDir: 'reports', reportFiles: '*.html',
                                 keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true])
            sh 'docker image prune -f >/dev/null || true'
        }
    }
}
