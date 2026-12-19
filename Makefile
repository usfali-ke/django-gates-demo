# The pipeline's scans, locally: same pinned images (read from the
# workflow, so they can't drift), same arguments, same verdict.py
# thresholds and accepted-risk register. Reports land in reports/<control>/
# (findings.json has everything). The verdict prints first, then the
# tool's own report where it has one (as in the job summary).
#
#   make scan          static controls (no image build)
#   make scan-image    builds the image, then image-scan · image-compliance · django-deploy-check
#   make sca-trivy     any single control, by its pipeline name
#   make smoke         a release-pipeline test suite (smoke · integration ·
#                      e2e · regression · security-tests) against a running
#                      app: BASE_URL, HTTP_URL, USER_A/PASSWORD_A,
#                      USER_B/PASSWORD_B, REQUESTS_CA_BUNDLE
#
# Differences from CI: the image is a local `docker build` (not the
# reproducible OCI artifact), and trufflehog verifies candidates against
# their providers from your machine, as it does from the runner.

SHELL   := /bin/bash
WF      := .github/workflows/devsecops-pipeline.yml
pin      = $(shell sed -n 's/^  $(1): //p' $(WF))
SEMGREP    := $(call pin,SEMGREP)
GITLEAKS   := $(call pin,GITLEAKS)
TRUFFLEHOG := $(call pin,TRUFFLEHOG)
TRIVY      := $(call pin,TRIVY)
CHECKOV    := $(call pin,CHECKOV)
DOCKLE     := $(call pin,DOCKLE)
IMAGE_TAG  := django-gates-demo:local
SRC_DIRS   := $(call pin,SRC_DIRS)

# As you, so reports aren't root-owned; tools that want a home get /tmp.
RUN     := docker run --rm --user $(shell id -u):$(shell id -g) -e HOME=/tmp
VERDICT  = CONTROL=$@ VERDICT_FILE=reports/$@/verdict.json TOOL="$(1) (make)" python3 .github/scripts/verdict.py
# verdict, then the tool's report ($(1)), exiting with the verdict's status
SHOW     = ; rc=$$?; python3 .github/scripts/findings.py native reports/$@/$(1); exit $$rc

STATIC := code-quality sast-semgrep secrets-gitleaks secrets-trufflehog sca-trivy iac-checkov
IMAGE  := image-scan image-compliance django-deploy-check
LIVE   := smoke integration e2e regression security-tests

.PHONY: scan scan-image image pre-commit-secrets $(STATIC) $(IMAGE) $(LIVE)

# Every control runs; the exit code says whether any failed.
scan:
	@rc=0; for t in $(STATIC); do $(MAKE) --no-print-directory $$t || rc=1; done; exit $$rc

scan-image: image
	@rc=0; for t in $(IMAGE); do $(MAKE) --no-print-directory $$t || rc=1; done; exit $$rc

code-quality:
	@mkdir -p reports/$@
	@uv run --frozen ruff check --output-format json $(SRC_DIRS) tests > reports/$@/ruff.json || true
	@uv run --frozen ruff check --output-format concise $(SRC_DIRS) tests > reports/$@/ruff.txt || true
	@NATIVE=ruff.txt $(call VERDICT,ruff) ruff reports/$@/ruff.json $(call SHOW,ruff.txt)

sast-semgrep:
	@mkdir -p reports/$@
	@$(RUN) -v "$(CURDIR):/src:ro" -v "$(CURDIR)/reports/$@:/out" -w /src $(SEMGREP) semgrep scan \
	  --config p/default --config p/python --config p/django --config p/dockerfile --config p/github-actions \
	  --metrics=off --json-output=/out/semgrep.json --text-output=/out/semgrep.txt -q || true
	@NATIVE=semgrep.txt $(call VERDICT,semgrep) semgrep reports/$@/semgrep.json $(call SHOW,semgrep.txt)

secrets-gitleaks:
	@mkdir -p reports/$@
	@$(RUN) -v "$(CURDIR):/repo" -w /repo $(GITLEAKS) git /repo --redact --no-banner --log-level warn \
	  --report-format json --report-path /repo/reports/$@/gitleaks.json --exit-code 0 || true
	@SCOPE="every commit reachable from HEAD" $(call VERDICT,gitleaks) gitleaks reports/$@/gitleaks.json

secrets-trufflehog:
	@mkdir -p reports/$@
	@$(RUN) -v "$(CURDIR):/repo:ro" $(TRUFFLEHOG) git file:///repo --json --no-update \
	  --results=verified,unknown,unverified 2>/dev/null \
	  | jq -c 'select(.DetectorName) | del(.Raw, .RawV2) | .ExtraData = null' > reports/$@/trufflehog.jsonl; \
	  RC=$${PIPESTATUS[0]} $(call VERDICT,trufflehog) trufflehog reports/$@/trufflehog.jsonl

sca-trivy:
	@mkdir -p reports/$@
	@$(RUN) -v "$(CURDIR):/src:ro" -v "$(CURDIR)/reports/$@:/out" -v trivy-cache:/tmp/trivy $(TRIVY) \
	  fs --cache-dir /tmp/trivy --scanners vuln --list-all-pkgs --include-dev-deps --format json \
	  --output /out/trivy-fs.json --exit-code 0 -q /src || true
	@NATIVE=trivy-fs.txt $(call VERDICT,trivy) trivy-fs reports/$@/trivy-fs.json; rc=$$?; \
	  $(RUN) -v "$(CURDIR)/reports/$@:/out" $(TRIVY) convert --format table --severity CRITICAL,HIGH,UNKNOWN \
	  --ignorefile /out/accepted-ids.txt --output /out/trivy-fs.txt /out/trivy-fs.json -q; \
	  python3 .github/scripts/findings.py native reports/$@/trivy-fs.txt; exit $$rc

iac-checkov:
	@mkdir -p reports/$@/input
	@cp Dockerfile reports/$@/input/Dockerfile
	@kubectl kustomize deploy/prod | uv run -q --no-project --with pyyaml==6.0.3 python .github/scripts/scan_view.py > reports/$@/input/prod.yaml
	@$(RUN) -v "$(CURDIR)/reports/$@:/work" $(CHECKOV) -f /work/input/prod.yaml -f /work/input/Dockerfile \
	  --framework kubernetes dockerfile -o cli -o github_failed_only -o json --output-file-path /work --soft-fail --quiet > /dev/null || true
	@mv reports/$@/results_json.json reports/$@/checkov.json 2>/dev/null || true
	@NATIVE=results_cli.txt $(call VERDICT,checkov) checkov reports/$@/checkov.json $(call SHOW,results_cli.txt)

image:
	docker build -t $(IMAGE_TAG) .

image-scan:
	@mkdir -p reports/$@
	@docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$(CURDIR)/reports/$@:/out" -v trivy-cache:/root/.cache/trivy $(TRIVY) \
	  image --scanners vuln,secret --severity CRITICAL,HIGH --format json --output /out/trivy.json --exit-code 0 -q $(IMAGE_TAG) || true
	@NATIVE=trivy.txt BASE_IMAGE="$(call pin,BASE_IMAGE)" $(call VERDICT,trivy) trivy reports/$@/trivy.json; rc=$$?; \
	  $(RUN) -v "$(CURDIR)/reports/$@:/out" $(TRIVY) convert --format table \
	  --ignorefile /out/accepted-ids.txt --output /out/trivy.txt /out/trivy.json -q; \
	  python3 .github/scripts/findings.py native reports/$@/trivy.txt; exit $$rc

image-compliance:
	@mkdir -p reports/$@
	@docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$(CURDIR)/reports/$@:/out" $(DOCKLE) \
	  -f json -o /out/dockle.json --exit-code 0 $(IMAGE_TAG) || true
	@NATIVE=dockle.txt $(call VERDICT,dockle) dockle reports/$@/dockle.json; rc=$$?; \
	  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock $(DOCKLE) --no-color --exit-code 0 \
	  $$(sed 's/^/-i=/' reports/$@/accepted-ids.txt) $(IMAGE_TAG) > reports/$@/dockle.txt; \
	  python3 .github/scripts/findings.py native reports/$@/dockle.txt; exit $$rc

django-deploy-check:
	@mkdir -p reports/$@
	@DJANGO_SECRET_KEY=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))') \
	  docker run --rm --read-only --tmpfs /tmp -e DJANGO_SECRET_KEY -e DJANGO_ALLOWED_HOSTS=app.example.invalid \
	  -e DJANGO_DB_HOST=db.invalid -e DJANGO_DB_NAME=check -e DJANGO_DB_USER=check -e DJANGO_DB_PASSWORD=check \
	  $(IMAGE_TAG) python manage.py check --deploy --fail-level WARNING > reports/$@/check-deploy.txt 2>&1; \
	  RC=$$? NATIVE=check-deploy.txt $(call VERDICT,django check --deploy) django-check reports/$@/check-deploy.txt $(call SHOW,check-deploy.txt)

# pre-commit: only what's staged, so it's fast (.pre-commit-config.yaml).
pre-commit-secrets:
	@mkdir -p reports/secrets-gitleaks
	@$(RUN) -v "$(CURDIR):/repo" -w /repo $(GITLEAKS) git /repo --pre-commit --staged --redact --no-banner --log-level warn \
	  --report-format json --report-path /repo/reports/secrets-gitleaks/gitleaks-staged.json --exit-code 0 || true
	@SCOPE="the staged changes" CONTROL=secrets-gitleaks TOOL="gitleaks (pre-commit)" \
	  python3 .github/scripts/verdict.py gitleaks reports/secrets-gitleaks/gitleaks-staged.json

# The release pipeline's tests/live suites, as its environment test job
# runs them (tests/env/live-suite.sh), against BASE_URL.
smoke:          SUITE = tests/live -m smoke
integration:    SUITE = tests/live/test_integration.py
e2e:            SUITE = tests/live/test_e2e.py
regression:     SUITE = tests/live/test_regression.py
security-tests: SUITE = tests/live/test_security.py
$(LIVE):
	@test -n "$$BASE_URL" || { echo "BASE_URL (and the users, for all but smoke) must point at a running app"; exit 2; }
	@OUT=reports bash tests/env/live-suite.sh $@ $(SUITE); \
	  RC=$$(cat reports/$@/rc) LABEL="$(SUITE) against $$BASE_URL" $(call VERDICT,pytest + requests) tests reports/$@/junit.xml

# Unit tests against a throwaway PostgreSQL (the deployed engine), not SQLite.
.PHONY: test-postgres
test-postgres:
	@docker rm -f dgd-test-pg >/dev/null 2>&1; \
	docker run -d --rm --name dgd-test-pg -e POSTGRES_PASSWORD=t -e POSTGRES_DB=app -p 127.0.0.1:55432:5432 postgres:16-alpine >/dev/null; \
	until docker exec dgd-test-pg pg_isready -U postgres -d app >/dev/null 2>&1; do sleep 1; done; sleep 2; \
	DJANGO_DB_HOST=127.0.0.1 DJANGO_DB_PORT=55432 DJANGO_DB_NAME=app DJANGO_DB_USER=postgres DJANGO_DB_PASSWORD=t \
	  uv run pytest tests/unit -q; rc=$$?; docker rm -f dgd-test-pg >/dev/null; exit $$rc
