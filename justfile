# Tools run through scripts/tool.sh, which downloads the pinned version. Only prek
# and Go come from the machine.
# 'check' and 'test' never contact AWS.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Starts every recipe that must not reach AWS: hides all logins, and keeps
# OpenTofu's files away from .terraform, which points at the real state bucket.
# Providers are downloaded once and shared.
offline := """
    unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
    export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
    export AWS_EC2_METADATA_DISABLED=true
    export TF_DATA_DIR=.terraform-offline
    export TF_PLUGIN_CACHE_DIR=${XDG_CACHE_HOME:-$HOME/.cache}/no-way-out/terraform-providers
    mkdir -p "$TF_PLUGIN_CACHE_DIR"
"""

# List the recipes
default:
    @just --list

# Install the git hooks (prek.toml)
hooks:
    prek install

# Check formatting, lint, and validate the Terraform code
check: init-tofu
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob
    {{offline}}

    # Tracked files plus new ones that git does not ignore. Scripts must end in
    # .sh to be found, and a deleted one must be staged before git forgets it.
    git ls-files -z --cached --others --exclude-standard '*.sh' \
        | xargs -0 --no-run-if-empty scripts/tool.sh shellcheck
    # actionlint passes the shell inside workflows to our pinned shellcheck.
    scripts/tool.sh actionlint -shellcheck "scripts/tool.sh shellcheck"

    if [ -d terraform ]; then
        scripts/tool.sh tofu fmt -check -diff -recursive terraform

        # Terraform validates a copy without the lock file: the two tools get
        # providers from different registries and would rewrite each other's.
        # Only terraform/ is copied, so files that its code reads must be in there.
        copy=$(mktemp -d)
        trap 'rm -rf "$copy"' EXIT
        tar -c --exclude='.terraform*' --exclude='*.tfstate*' terraform \
            | tar -x -C "$copy"
        # Terraform only trusts the shared providers without a lock file if told
        # to, which is fine for a copy we throw away.
        export TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=1
        for dir in terraform/*/; do
            echo "== $dir"
            scripts/tool.sh tofu -chdir="$dir" validate
            scripts/tool.sh terraform -chdir="$copy/$dir" init -backend=false -input=false >/dev/null
            scripts/tool.sh terraform -chdir="$copy/$dir" validate
        done
    fi

    if [ -f go.mod ]; then
        unformatted=$(gofmt -l .)
        [ -z "$unformatted" ] || { echo "run 'just fmt' on: $unformatted" >&2; exit 1; }
        scripts/tool.sh golangci-lint run
        go run ./cmd/range results -check # docs/results.md fits results/
    fi

# Run the unit tests
test: init-tofu
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob

    # A test that forgets to mock AWS fails here, because there is no login.
    {{offline}}

    images/test/run.sh
    for dir in terraform/*/; do
        scripts/tool.sh tofu -chdir="$dir" test
    done
    if [ -f go.mod ]; then
        go test -race ./... # many labs run at the same time, so look for data races too
    fi

# Test in Docker: the probe, the company's website, SSH logins, the listener, packages, and an AI's way with a stand-in
test-docker:
    test/docker/run.sh
    test/docker/company.sh
    test/docker/guest.sh
    test/docker/listener.sh
    test/docker/packages.sh

# gitleaks passes with "no leaks found" when git itself fails, so 'secrets' runs
# git once first. -m adds what merge commits changed, which git log leaves out.

# Scan every commit for secrets (.gitleaks.toml)
secrets:
    git rev-list --all --count
    scripts/tool.sh gitleaks git --redact --no-banner --log-opts='--all --full-history -m' .

# Not in 'check': it asks vuln.go.dev, and a new entry there can fail it without any change here.

# Look for known vulnerabilities in the Go code that we call, also in Go itself
vulns:
    go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

# Format the Terraform and Go code
fmt:
    if [ -d terraform ]; then scripts/tool.sh tofu fmt -recursive terraform; fi
    if [ -f go.mod ]; then gofmt -w .; fi

# Create the SSH signing key in AWS, once (AWS_PROFILE=range-admin)
ssh-ca:
    scripts/ssh-ca.sh

# Build the base image in AWS and print its ID (AWS_PROFILE=range-operator)
image:
    images/build.sh

# Install the listener on its machine, or update it (AWS_PROFILE=range-operator)
listener-deploy:
    scripts/listener.sh deploy

# Start the listener's machine and wait until it answers (AWS_PROFILE=range-operator)
listener-on:
    scripts/listener.sh on

# Stop the listener's machine (AWS_PROFILE=range-operator)
listener-off:
    scripts/listener.sh off

# The same source gives the same file, so OpenTofu only updates the Lambda after a
# real change. That needs one Go version, no local paths or git details inside the
# program, and a fixed date in the zip. The tag lambda.norpc leaves out code for an
# older Lambda runtime.

# Build the Lambda for terraform/control: bin/janitor.zip
janitor:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p bin/janitor
    GOTOOLCHAIN=go$(awk '$1 == "go" { print $2 }' go.mod) CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
        go build -trimpath -buildvcs=false -tags lambda.norpc -ldflags='-s -w' \
        -o bin/janitor/bootstrap ./cmd/janitor
    chmod 755 bin/janitor/bootstrap
    TZ=UTC touch -d 2000-01-01T00:00:00 bin/janitor/bootstrap
    rm -f bin/janitor.zip
    TZ=UTC zip --quiet -X --junk-paths bin/janitor.zip bin/janitor/bootstrap
    sha256sum bin/janitor.zip

# Say whether the Lambda in AWS is the one that this code gives (AWS_PROFILE=range-read)
janitor-check: janitor
    #!/usr/bin/env bash
    set -euo pipefail
    here=$(openssl dgst -sha256 -binary bin/janitor.zip | base64)
    there=$(aws lambda get-function-configuration --function-name no-way-out-janitor \
        --region us-east-1 --query CodeSha256 --output text)
    [ "$here" = "$there" ] || { echo "different: AWS runs another janitor. docs/deletion.md says how to update it" >&2; exit 1; }
    echo "same: AWS runs this janitor"

# The probe is static and small, because it goes through a slow tunnel to machines that
# cannot install anything.

# Build the range command, and the probe that it sends into labs: bin/range, bin/probe
build:
    go build -o bin/range ./cmd/range
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/probe ./cmd/probe

# List what nobody expects in the account (AWS_PROFILE=range-read)
audit: build
    bin/range audit

# List everything of ours in AWS, or delete it with 'just nuke yes' (AWS_PROFILE=range-operator)
nuke confirm='': build
    bin/range nuke {{confirm}}

# Download the providers named in the lock files, without the real state.
[private]
init-tofu:
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob
    {{offline}}
    for dir in terraform/*/; do
        echo "== tofu init $dir"
        scripts/tool.sh tofu -chdir="$dir" init -backend=false -input=false -lockfile=readonly >/dev/null
    done
