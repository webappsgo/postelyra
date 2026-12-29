pipeline {
    agent { label 'amd64' }

    triggers {
        cron('0 3 * * *\n0 4 * * *')
    }

    environment {
        PROJECT_NAME = 'postelyra'
        PROJECT_ORG = 'webappsgo'
        INTERNAL_NAME = 'postelyra'
        REGISTRY = 'ghcr.io/webappsgo/postelyra'
        CGO_ENABLED = '0'
    }

    options {
        timestamps()
        disableConcurrentBuilds(abortPrevious: true)
        buildDiscarder(logRotator(numToKeepStr: '30'))
    }

    stages {
        stage('Setup') {
            steps {
                script {
                    env.COMMIT_ID = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: 'date -u -d @' + env.BUILD_EPOCH + ' +"%Y-%m-%dT%H:%M:%SZ"', returnStdout: true).trim()
                    if (env.TAG_NAME) {
                        if (env.TAG_NAME ==~ /^\d{14}-beta$/) {
                            env.BUILD_TYPE = 'beta'
                            env.VERSION = env.TAG_NAME
                        } else if (env.TAG_NAME ==~ /^v\d+\.\d+\.\d+$/) {
                            env.BUILD_TYPE = 'release'
                            env.VERSION = env.TAG_NAME.replaceFirst(/^v/, '')
                        } else {
                            error("Unsupported release tag '${env.TAG_NAME}'")
                        }
                    } else {
                        env.BUILD_TYPE = env.BRANCH_NAME == 'main' ? 'devel' : 'dev'
                        env.VERSION = env.COMMIT_ID
                    }
                    env.OFFICIAL_SITE = sh(script: 'bash scripts/official_site.sh', returnStdout: true).trim()
                    env.PROJECT_TMP_DIR = sh(script: 'printf "%s" "${TMPDIR:-$HOME/.local/tmp}/webappsgo/postelyra"', returnStdout: true).trim()
                    env.GO_CACHE = "${env.PROJECT_TMP_DIR}/go/mod"
                    env.GO_BUILD = "${env.PROJECT_TMP_DIR}/go/build"
                    env.RUN_ID = env.BUILD_TAG.replaceAll(/[^A-Za-z0-9_.-]/, '-')
                    env.RUN_DIR = "${env.PROJECT_TMP_DIR}/runs/${env.RUN_ID}"
                    sh 'mkdir -p "$GO_CACHE" "$GO_BUILD" "$RUN_DIR/build" "$PROJECT_TMP_DIR/runs"'
                }
            }
        }

        stage('Lint') {
            when { not { triggeredBy 'TimerTrigger' } }
            steps {
                sh '''
                    timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                      --memory=4g --cpus=2 --cpu-shares=256 \
                      -v "$WORKSPACE:/app" -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                      -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
                      -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
                      -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
                      -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" casjaysdev/go:latest \
                      sh -c 'go vet ./... && staticcheck ./... && golangci-lint run ./... && shellcheck scripts/*.sh tests/*.sh && shfmt -d -i 2 -ci scripts/*.sh tests/*.sh'
                '''
            }
        }

        stage('Test') {
            when { not { triggeredBy 'TimerTrigger' } }
            steps {
                sh '''
                    COVDIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/${INTERNAL_NAME}-XXXXXX")
                    trap 'rm -r -- "$COVDIR"' EXIT
                    timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                      --memory=4g --cpus=2 --cpu-shares=256 \
                      -v "$WORKSPACE:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
                      -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                      -v "$GO_BUILD:/usr/local/share/go/cache" -v "$COVDIR:/coverage" -w /app \
                      -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
                      -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
                      -e TMPDIR=/coverage casjaysdev/go:latest \
                      sh -c 'set -e; mkdir -p /coverage/data; bash tests/check_api_specs.sh; TMPDIR=/coverage go test -p=1 -v -cover ./... -args -test.gocoverdir=/coverage/data; go tool covdata textfmt -i=/coverage/data -o=/coverage/coverage.out; pct=$(go tool cover -func=/coverage/coverage.out | awk "/^total:/ {gsub(\"%\",\"\",\$3); print \$3}"); if [ "$(echo "$pct < 60" | bc -l)" -eq 1 ]; then echo "coverage $pct% is below 60%"; exit 1; fi'
                '''
            }
        }

        stage('Database compatibility') {
            when { triggeredBy 'TimerTrigger' }
            steps {
                sh 'bash tests/database_compatibility.sh'
            }
        }

        stage('Security') {
            parallel {
                stage('Secret scan') {
                    agent { label 'amd64' }
                    steps {
                        script {
                            env.SCAN_FULL = (
                                currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause') ||
                                currentBuild.getBuildCauses('hudson.model.Cause$UserIdCause') ||
                                sh(script: 'git rev-parse -q --verify HEAD~1 >/dev/null 2>&1', returnStatus: true) != 0
                            ) ? 'true' : 'false'
                        }
                        sh '''
                            scan_args="--since-commit HEAD~1 --results=verified,unknown"
                            if [ "$SCAN_FULL" = true ]; then
                              scan_args="--results=verified"
                            fi
                            timeout -k 30 3600 docker run --rm --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                              --memory=4g --cpus=2 --cpu-shares=256 \
                              -v "$WORKSPACE:/repo" -w /repo trufflesecurity/trufflehog:latest@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452 \
                              git file://. $scan_args --exclude-paths=.github/trufflehog-exclude.txt --fail
                        '''
                    }
                }
                stage('Vulnerability scan') {
                    steps {
                        sh '''
                            timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                              --memory=4g --cpus=2 --cpu-shares=256 \
                      -v "$WORKSPACE:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
                      -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                              -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
                              -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
                              casjaysdev/go:latest govulncheck ./...
                        '''
                    }
                }
                stage('License scan') {
                    steps {
                        sh '''
                            set -e
                            IGNORE=$(awk 'NF && $1 !~ /^#/ { printf " --ignore %s", $1 }' .github/license-overrides.txt 2>/dev/null || true)
                            licenses=$(timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                              --memory=4g --cpus=2 --cpu-shares=256 \
                              -v "$WORKSPACE:/app" -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                              -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
                              -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
                              casjaysdev/go:latest sh -c "go-licenses csv ./src/... $IGNORE")
                            licenses="$licenses""$(awk 'NF && $1 !~ /^#/ { print "\n" $1 "," $2 }' .github/license-overrides.txt 2>/dev/null || true)"
                            if printf '%s\n' "$licenses" | grep -iE 'GPL|AGPL|LGPL'; then
                              echo "ERROR: copyleft dependency license detected in shipped source packages"
                              exit 1
                            fi
                        '''
                    }
                }
                stage('Image scan') {
                    steps {
                        sh '''
                            docker build -t postelyra:ci -f docker/Dockerfile .
                            docker build -t postelyra:devel -f docker/Dockerfile.dev .
                            docker build -t postelyra:aio -f docker/Dockerfile.aio .
                            bash tests/image.sh postelyra:ci
                            bash tests/image.sh postelyra:devel
                            bash tests/image.sh postelyra:aio
                            bash tests/docker.sh
                            timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                              --memory=4g --cpus=2 --cpu-shares=256 \
                              -v /var/run/docker.sock:/var/run/docker.sock \
                              aquasec/trivy:0.70.0@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e \
                              image --exit-code 1 --severity CRITICAL,HIGH postelyra:ci
                        '''
                    }
                }
                stage('Workflow policy') {
                    steps {
                        sh '''
                            if grep -RnE '^[[:space:]]*pull_request_target[[:space:]]*:|^[[:space:]]*on:[[:space:]]*\\[[^]]*pull_request_target' .github/workflows/ .gitea/workflows/ .forgejo/workflows/; then
                              echo "ERROR: pull_request_target is forbidden for untrusted code paths"
                              exit 1
                            fi
                            bad=$(grep -RnE '^[[:space:]]*-[[:space:]]*uses:[[:space:]]*' .github/ .gitea/ .forgejo/ 2>/dev/null | grep -vE '@[0-9a-f]{40}([[:space:]]|$)' || true)
                            if [ -n "$bad" ]; then echo "$bad"; exit 1; fi
                            bad_images=$(grep -oE '(trufflesecurity/trufflehog|aquasec/trivy):[^[:space:]]+' Jenkinsfile | grep -vE '@sha256:[0-9a-f]{64}$' || true)
                            if [ -n "$bad_images" ]; then echo "ERROR: Jenkins container images must use immutable SHA-256 digests:"; echo "$bad_images"; exit 1; fi
                        '''
                    }
                }
            }
        }

        stage('Build') {
            when {
                anyOf {
                    not { triggeredBy 'TimerTrigger' }
                    expression { env.BUILD_TYPE == 'devel' }
                }
            }
            matrix {
                agent {
                    label "${GOOS == 'linux' && GOARCH == 'arm64' ? 'arm64' : 'amd64'}"
                }
                axes {
                    axis {
                        name 'GOOS'
                        values 'linux', 'freebsd', 'darwin', 'windows'
                    }
                    axis {
                        name 'GOARCH'
                        values 'amd64', 'arm64'
                    }
                }
                stages {
                    stage('Compile') {
                        steps {
                            sh '''
                                timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                  --memory=4g --cpus=2 --cpu-shares=256 \
                                  -v "$WORKSPACE:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
                                  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                                  -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
                                  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
                                  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
                                  -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" -e RUN_DIR="$RUN_DIR" \
                                  -e GOOS="$GOOS" -e GOARCH="$GOARCH" \
                                  -e VERSION="$VERSION" -e COMMIT_ID="$COMMIT_ID" -e BUILD_EPOCH="$BUILD_EPOCH" \
                                  -e OFFICIAL_SITE="$OFFICIAL_SITE" casjaysdev/go:latest sh -c \
                                  'set -e; flags="-s -w -X main.Version=$VERSION -X main.CommitID=$COMMIT_ID -X main.BuildEpoch=$BUILD_EPOCH -X main.OfficialSite=$OFFICIAL_SITE"; suffix=; [ "$GOOS" != windows ] || suffix=.exe; go build -buildvcs=false -trimpath -ldflags "$flags" -o "$RUN_DIR/build/$INTERNAL_NAME-$GOOS-$GOARCH$suffix" ./src; go build -buildvcs=false -trimpath -ldflags "$flags" -o "$RUN_DIR/build/$INTERNAL_NAME-cli-$GOOS-$GOARCH$suffix" ./src/client; go build -buildvcs=false -trimpath -ldflags "$flags" -o "$RUN_DIR/build/$INTERNAL_NAME-agent-$GOOS-$GOARCH$suffix" ./src/agent'
                                if [ "$GOOS/$GOARCH" = "linux/amd64" ]; then
                                  timeout -k 30 3600 docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                    --memory=4g --cpus=2 --cpu-shares=256 \
                                    -v "$WORKSPACE:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
                                    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                                    -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
                                    -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
                                    casjaysdev/go:latest cyclonedx-gomod mod -json -output "$RUN_DIR/build/${PROJECT_NAME}-sbom.cdx.json"
                                fi
                            '''
                        }
                    }
                }
            }
        }

        stage('Release artifacts') {
            when { expression { env.TAG_NAME ==~ /^v\d+\.\d+\.\d+$/ || env.TAG_NAME ==~ /^\d{14}-beta$/ } }
            steps {
                sh '''
                    printf '%s\n' "$TAG_NAME" | grep -Eq '^(v[0-9]+\\.[0-9]+\\.[0-9]+|.+-beta)$' || { echo "ERROR: unsupported release tag '$TAG_NAME'"; exit 1; }
                    git show-ref --verify --quiet "refs/tags/$TAG_NAME" || { echo "ERROR: release tag '$TAG_NAME' is missing"; exit 1; }
                    [ "$(git rev-parse "$TAG_NAME^{commit}")" = "$(git rev-parse HEAD)" ] || { echo "ERROR: release tag '$TAG_NAME' does not point at this commit"; exit 1; }
                    RELEASE_DIR="$WORKSPACE/.ci-tmp/$RUN_ID/release"
                    mkdir -p "$RELEASE_DIR"
                    printf '%s\n' "$VERSION" > "$RELEASE_DIR/version.txt"
                    cp "$RUN_DIR"/build/"$INTERNAL_NAME"-* "$RELEASE_DIR/"
                    PREVIOUS_TAG="$(git describe --tags --abbrev=0 "$TAG_NAME^" 2>/dev/null || true)"
                    CHANGE_RANGE="$TAG_NAME"
                    if [ -n "$PREVIOUS_TAG" ]; then CHANGE_RANGE="$PREVIOUS_TAG..$TAG_NAME"; fi
                    {
                      printf '# Release %s\n\nCommit: %s\n\n' "$TAG_NAME" "$COMMIT_ID"
                      printf '## Changes\n'
                      git log --no-merges --format='- %h %s' "$CHANGE_RANGE"
                      printf '\n## Breaking changes\n'
                      BREAKING_CHANGES="$(git log --no-merges --format='%h %s%n%b' "$CHANGE_RANGE" | grep -E 'BREAKING([- ]CHANGE)!?:' || true)"
                      if [ -n "$BREAKING_CHANGES" ]; then
                        printf '%s\n' "$BREAKING_CHANGES"
                      else
                        printf 'No BREAKING CHANGE markers were found in this release commit range.\n'
                      fi
                    } > "$RELEASE_DIR/RELEASE_NOTES.md"
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='.ci-tmp' --exclude='*.tar.gz' -czf "$RELEASE_DIR/${PROJECT_NAME}-${VERSION}-source.tar.gz" .
                    cd "$RELEASE_DIR"
                    ASSET_LIST="$WORKSPACE/.ci-tmp/$RUN_ID/release-assets.list"
                    find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 > "$ASSET_LIST"
                    xargs -0 sha256sum < "$ASSET_LIST" > sha256.txt
                    xargs -0 sha512sum < "$ASSET_LIST" > sha512.txt
                    rm -- "$ASSET_LIST"
                '''
                archiveArtifacts artifacts: ".ci-tmp/${RUN_ID}/release/*", fingerprint: true
            }
        }

        stage('Release: Devel') {
            agent { label 'amd64' }
            when { expression { env.BUILD_TYPE == 'devel' } }
            steps {
                sh '''
                    RELEASE_DIR="$WORKSPACE/.ci-tmp/$RUN_ID/release"
                    mkdir -p "$RELEASE_DIR"
                    printf '%s\n' "$VERSION" > "$RELEASE_DIR/version.txt"
                    cp -a "$RUN_DIR"/build/. "$RELEASE_DIR/"
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='.ci-tmp' --exclude='*.tar.gz' -czf "$RELEASE_DIR/${PROJECT_NAME}-${VERSION}-source.tar.gz" .
                    cd "$RELEASE_DIR"
                    ASSET_LIST="$WORKSPACE/.ci-tmp/$RUN_ID/release-assets.list"
                    find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 > "$ASSET_LIST"
                    xargs -0 sha256sum < "$ASSET_LIST" > sha256.txt
                    xargs -0 sha512sum < "$ASSET_LIST" > sha512.txt
                    rm -- "$ASSET_LIST"
                '''
                archiveArtifacts artifacts: ".ci-tmp/${RUN_ID}/release/*", fingerprint: true
            }
        }

        stage('Container image') {
            when { allOf { not { triggeredBy 'TimerTrigger' }; expression { env.BRANCH_NAME == 'main' || env.TAG_NAME ==~ /^v\d+\.\d+\.\d+$/ || env.TAG_NAME ==~ /^\d{14}-beta$/ } } }
            steps {
                withCredentials([string(credentialsId: 'github-token', variable: 'GIT_TOKEN')]) {
                    sh '''
                        echo "$GIT_TOKEN" | docker login ghcr.io -u webappsgo --password-stdin
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        TAGS="-t $REGISTRY:$COMMIT_ID"
                        if [ -n "$TAG_NAME" ]; then
                          case "$TAG_NAME" in
                            *-beta) TAGS="$TAGS -t $REGISTRY:beta" ;;
                            *) TAGS="$TAGS -t $REGISTRY:$VERSION -t $REGISTRY:latest -t $REGISTRY:$(date +%y%m)" ;;
                          esac
                        fi
                        docker buildx build -f docker/Dockerfile --platform linux/amd64,linux/arm64 --provenance=false \
                          --build-arg VERSION="$VERSION" --build-arg COMMIT_ID="$COMMIT_ID" \
                          --build-arg BUILD_DATE="$BUILD_DATE" --build-arg BUILD_EPOCH="$BUILD_EPOCH" \
                          --build-arg OFFICIAL_SITE="$OFFICIAL_SITE" \
                          --label "maintainer=$PROJECT_ORG" \
                          --label "org.opencontainers.image.vendor=$PROJECT_ORG" \
                          --label "org.opencontainers.image.authors=$PROJECT_ORG" \
                          --label "org.opencontainers.image.title=$PROJECT_NAME" \
                          --label "org.opencontainers.image.base.name=$PROJECT_NAME" \
                          --label "org.opencontainers.image.description=$PROJECT_NAME - standard image (alpine)" \
                          --label "org.opencontainers.image.licenses=GPL-3.0-or-later" \
                          --label "org.opencontainers.image.created=$BUILD_DATE" \
                          --label "org.opencontainers.image.version=$VERSION" \
                          --label "org.opencontainers.image.schema-version=$VERSION" \
                          --label "org.opencontainers.image.revision=$COMMIT_ID" \
                          --label "org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --label "org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --label "org.opencontainers.image.documentation=$DOCS_URL" \
                          --label "org.opencontainers.image.vcs-type=Git" \
                          --label "com.github.containers.toolbox=false" \
                          --annotation "manifest:maintainer=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.vendor=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.authors=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.title=$PROJECT_NAME" \
                          --annotation "manifest:org.opencontainers.image.base.name=$PROJECT_NAME" \
                          --annotation "manifest:org.opencontainers.image.description=$PROJECT_NAME - standard image (alpine)" \
                          --annotation "manifest:org.opencontainers.image.licenses=GPL-3.0-or-later" \
                          --annotation "manifest:org.opencontainers.image.created=$BUILD_DATE" \
                          --annotation "manifest:org.opencontainers.image.version=$VERSION" \
                          --annotation "manifest:org.opencontainers.image.schema-version=$VERSION" \
                          --annotation "manifest:org.opencontainers.image.revision=$COMMIT_ID" \
                          --annotation "manifest:org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --annotation "manifest:org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --annotation "manifest:org.opencontainers.image.documentation=$DOCS_URL" \
                          --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                          --annotation "manifest:com.github.containers.toolbox=false" \
                          --push $TAGS .
                    '''
                }
            }
        }

        stage('Container AIO image') {
            when { allOf { not { triggeredBy 'TimerTrigger' }; expression { env.BRANCH_NAME == 'main' || env.TAG_NAME ==~ /^v\d+\.\d+\.\d+$/ || env.TAG_NAME ==~ /^\d{14}-beta$/ } } }
            steps {
                withCredentials([string(credentialsId: 'github-token', variable: 'GIT_TOKEN')]) {
                    sh '''
                        echo "$GIT_TOKEN" | docker login ghcr.io -u webappsgo --password-stdin
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        TAGS="-t $REGISTRY:$COMMIT_ID-aio"
                        if [ -n "$TAG_NAME" ]; then
                          case "$TAG_NAME" in
                            *-beta) TAGS="$TAGS -t $REGISTRY:beta-aio" ;;
                            *) TAGS="$TAGS -t $REGISTRY:$VERSION-aio -t $REGISTRY:latest-aio -t $REGISTRY:$(date +%y%m)-aio" ;;
                          esac
                        fi
                        docker buildx build -f docker/Dockerfile.aio --platform linux/amd64,linux/arm64 --provenance=false \
                          --build-arg VERSION="$VERSION" --build-arg COMMIT_ID="$COMMIT_ID" \
                          --build-arg BUILD_DATE="$BUILD_DATE" --build-arg BUILD_EPOCH="$BUILD_EPOCH" \
                          --build-arg OFFICIAL_SITE="$OFFICIAL_SITE" \
                          --label "org.opencontainers.image.vendor=$PROJECT_ORG" \
                          --label "org.opencontainers.image.authors=$PROJECT_ORG" \
                          --label "org.opencontainers.image.title=$PROJECT_NAME" \
                          --label "org.opencontainers.image.base.name=$PROJECT_NAME" \
                          --label "org.opencontainers.image.description=$PROJECT_NAME - all-in-one (debian + postgresql + valkey + tor)" \
                          --label "org.opencontainers.image.licenses=GPL-3.0-or-later" \
                          --label "org.opencontainers.image.version=$VERSION" \
                          --label "org.opencontainers.image.created=$BUILD_DATE" \
                          --label "org.opencontainers.image.revision=$COMMIT_ID" \
                          --label "org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --label "org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --label "org.opencontainers.image.documentation=$DOCS_URL" \
                          --label "maintainer=$PROJECT_ORG" \
                          --label "org.opencontainers.image.schema-version=$VERSION" \
                          --label "org.opencontainers.image.vcs-type=Git" \
                          --label "com.github.containers.toolbox=false" \
                          --annotation "manifest:maintainer=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.vendor=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.authors=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.title=$PROJECT_NAME" \
                          --annotation "manifest:org.opencontainers.image.base.name=$PROJECT_NAME" \
                          --annotation "manifest:org.opencontainers.image.description=$PROJECT_NAME - all-in-one (debian + postgresql + valkey + tor)" \
                          --annotation "manifest:org.opencontainers.image.licenses=GPL-3.0-or-later" \
                          --annotation "manifest:org.opencontainers.image.created=$BUILD_DATE" \
                          --annotation "manifest:org.opencontainers.image.version=$VERSION" \
                          --annotation "manifest:org.opencontainers.image.schema-version=$VERSION" \
                          --annotation "manifest:org.opencontainers.image.revision=$COMMIT_ID" \
                          --annotation "manifest:org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --annotation "manifest:org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --annotation "manifest:org.opencontainers.image.documentation=$DOCS_URL" \
                          --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                          --annotation "manifest:com.github.containers.toolbox=false" \
                          $TAGS --push .
                    '''
                }
            }
        }

        stage('Container devel image') {
            when { anyOf { triggeredBy 'TimerTrigger'; branch 'main' } }
            steps {
                withCredentials([string(credentialsId: 'github-token', variable: 'GIT_TOKEN')]) {
                    sh '''
                        echo "$GIT_TOKEN" | docker login ghcr.io -u webappsgo --password-stdin
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build -f docker/Dockerfile.dev --platform linux/amd64,linux/arm64 --provenance=false \
                          --build-arg VERSION="$COMMIT_ID" --build-arg COMMIT_ID="$COMMIT_ID" \
                          --build-arg BUILD_DATE="$BUILD_DATE" --build-arg BUILD_EPOCH="$BUILD_EPOCH" \
                          --build-arg OFFICIAL_SITE="$OFFICIAL_SITE" \
                          --label "maintainer=$PROJECT_ORG" \
                          --label "org.opencontainers.image.vendor=$PROJECT_ORG" \
                          --label "org.opencontainers.image.authors=$PROJECT_ORG" \
                          --label "org.opencontainers.image.title=$PROJECT_NAME" \
                          --label "org.opencontainers.image.base.name=$PROJECT_NAME" \
                          --label "org.opencontainers.image.description=$PROJECT_NAME - development image (alpine, debug mode)" \
                          --label "org.opencontainers.image.licenses=GPL-3.0-or-later" \
                          --label "org.opencontainers.image.created=$BUILD_DATE" \
                          --label "org.opencontainers.image.version=$COMMIT_ID" \
                          --label "org.opencontainers.image.schema-version=$COMMIT_ID" \
                          --label "org.opencontainers.image.revision=$COMMIT_ID" \
                          --label "org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --label "org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --label "org.opencontainers.image.documentation=$DOCS_URL" \
                          --label "org.opencontainers.image.vcs-type=Git" \
                          --label "com.github.containers.toolbox=false" \
                          --annotation "manifest:maintainer=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.vendor=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.authors=$PROJECT_ORG" \
                          --annotation "manifest:org.opencontainers.image.title=$PROJECT_NAME" \
                          --annotation "manifest:org.opencontainers.image.base.name=$PROJECT_NAME" \
                          --annotation "manifest:org.opencontainers.image.description=$PROJECT_NAME - development image (alpine, debug mode)" \
                          --annotation "manifest:org.opencontainers.image.licenses=GPL-3.0-or-later" \
                          --annotation "manifest:org.opencontainers.image.created=$BUILD_DATE" \
                          --annotation "manifest:org.opencontainers.image.version=$COMMIT_ID" \
                          --annotation "manifest:org.opencontainers.image.schema-version=$COMMIT_ID" \
                          --annotation "manifest:org.opencontainers.image.revision=$COMMIT_ID" \
                          --annotation "manifest:org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --annotation "manifest:org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \
                          --annotation "manifest:org.opencontainers.image.documentation=$DOCS_URL" \
                          --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                          --annotation "manifest:com.github.containers.toolbox=false" \
                          --push -t "$REGISTRY:devel" .
                    '''
                }
            }
        }
    }

    post {
        always {
            sh 'if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ]; then rm -r -- "$RUN_DIR"; fi'
            cleanWs()
        }
    }
}
