# KubeAudit - common tasks. `make help` lists them.
SHELL := /bin/bash
COMPOSE := docker compose -f deploy/compose/compose.yaml --env-file deploy/compose/.env

.DEFAULT_GOAL := help

help: ## Show this help
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

# ---- development -------------------------------------------------------------
test: ## Unit tests with coverage
	cd app && pytest --cov=kubeaudit --cov-report=term-missing

lint: ## Lint Python, YAML, shell and Ansible
	cd app && ruff check . && ruff format --check .
	yamllint -c .yamllint.yml .
	shellcheck -x scripts/*.sh elk/setup/*.sh
	cd ansible && ansible-lint

run: ## Run the app locally on :8080 (dev mode, random keys)
	cd app && KUBEAUDIT_DEMO_ROUTES=true flask --app 'kubeaudit.app:create_app()' run --port 8080

# ---- local demo: full ELK pipeline in Docker Compose -------------------------
demo-env: ## Create deploy/compose/.env with random secrets
	@scripts/gen-env.sh

demo: demo-env ## Start the demo stack (app, Filebeat, Logstash, Elasticsearch, Kibana)
	$(COMPOSE) up -d --build
	@echo
	@echo "  App     http://localhost:8080   admin / $$(grep ^DEMO_ADMIN_PASSWORD deploy/compose/.env | cut -d= -f2)"
	@echo "                                  bob   / $$(grep ^DEMO_VIEWER_PASSWORD deploy/compose/.env | cut -d= -f2)"
	@echo "  Kibana  http://localhost:5601   auditor / $$(grep ^AUDITOR_PASSWORD deploy/compose/.env | cut -d= -f2)  (read-only)"
	@echo
	@echo "  Kibana needs a minute. Then: make traffic, make verify, make tamper"

traffic: ## Generate logins, a brute-force burst, a privilege probe and a crash
	$(COMPOSE) --profile tools run --rm traffic

verify: ## Pull events back from Elasticsearch and check every HMAC chain
	$(COMPOSE) --profile tools run --rm verify

tamper: ## Edit and delete events as a superuser, then show the verifier catching it
	scripts/tamper-demo.sh

demo-down: ## Stop the demo and delete its data
	$(COMPOSE) down -v

# ---- Kubernetes ----------------------------------------------------------------
kind: ## Deploy to a local kind cluster and run the end-to-end checks
	scripts/e2e-kind.sh

e2e: ## Both end-to-end suites (kind + Compose), as CI runs them
	scripts/e2e-kind.sh
	scripts/e2e-compose.sh

# ---- two-VM lab (RHEL 9) -------------------------------------------------------
lab: ## Build the lab with Ansible (needs ansible/inventory/hosts.yml and vault.yml)
	cd ansible && ansible-galaxy collection install -r requirements.yml && ansible-playbook site.yml --ask-vault-pass

lab-verify: ## Verify the lab's audit trail from the ELK node
	cd ansible && ansible-playbook playbooks/verify-audit-trail.yml --ask-vault-pass

.PHONY: help test lint run demo-env demo traffic verify tamper demo-down kind e2e lab lab-verify
