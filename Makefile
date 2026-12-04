SHELL := /bin/bash
.DEFAULT_GOAL := help
STATE := .state
S := scripts

# venv python (Unix / Windows Git-Bash); override: make chat PY=python3
PY := $(firstword $(wildcard .venv/bin/python .venv/Scripts/python.exe) python3)

# Run a phase script, then stamp its marker on success.
define RUN
@mkdir -p $(STATE)
@bash $< && touch $@
endef

# --- phase markers (each depends on its script + its real prerequisite) ----
# Note: phase2 (legacy flat Alpaca Q/A JSONL) is opt-in only — Phases 3–10
# consume Phase 1.5's enriched CVE store and trajectories directly.
# phase7 (verify) and phase8 (feedback retrain) are post-engagement targets.
$(STATE)/phase0.done:  $(S)/phase0_env.sh      $(S)/lib.sh ; $(RUN)
$(STATE)/phase1.done:  $(S)/phase1_data.sh      $(STATE)/phase0.done ; $(RUN)
$(STATE)/phase1_5.done: $(S)/phase1_5_enrich.sh $(STATE)/phase1.done ; $(RUN)
$(STATE)/phase2.done:  $(S)/phase2_process.sh   $(STATE)/phase1_5.done ; $(RUN)
$(STATE)/phase3.done:  $(S)/phase3_train.sh     $(STATE)/phase1_5.done ; $(RUN)
$(STATE)/phase4.done:  $(S)/phase4_rag.sh       $(STATE)/phase1_5.done ; $(RUN)
$(STATE)/phase5.done:  $(S)/phase5_agent.sh     $(STATE)/phase4.done ; $(RUN)
$(STATE)/phase6.done:  $(S)/phase6_pipeline.sh  $(STATE)/phase5.done ; $(RUN)
$(STATE)/phase7.done:  $(S)/phase7_verify.sh    $(STATE)/phase6.done ; $(RUN)
$(STATE)/phase8.done:  $(S)/phase8_feedback.sh  $(STATE)/phase6.done ; $(RUN)
$(STATE)/phase9.done:  $(S)/phase9_eval.sh      $(STATE)/phase6.done ; $(RUN)
$(STATE)/phase10.done: $(S)/phase10_serve.sh    $(STATE)/phase9.done ; $(RUN)

# --- friendly phony aliases: `make phase3` ---------------------------------
phase0:  $(STATE)/phase0.done
phase1:  $(STATE)/phase1.done
phase1.5 enrich: $(STATE)/phase1_5.done
phase2:  $(STATE)/phase2.done
phase3:  $(STATE)/phase3.done
phase4:  $(STATE)/phase4.done
phase5:  $(STATE)/phase5.done
phase6:  $(STATE)/phase6.done
phase7:  $(STATE)/phase7.done
phase8:  $(STATE)/phase8.done
phase9:  $(STATE)/phase9.done
phase10: $(STATE)/phase10.done

all: $(STATE)/phase9.done ## Full build (phase0 -> 1 -> 1.5 -> 3 -> 4 -> 5 -> 6 -> 9 + API check; skips legacy phase2)
	@SERVE_CHECK_ONLY=1 bash $(S)/phase10_serve.sh

env: phase0 ## Alias for phase0 (environment setup)

mac-setup: phase0 ## macOS lightweight run-only setup (llama-server + runtime venv + Docker check)
	@$(MAKE) --no-print-directory doctor

doctor: ## Check runtime readiness (backend, llama-server/Ollama, GGUF model, RAG snapshot, Docker)
	@$(PY) -I scripts/setup_env.py --check-only

serve-gguf: ## Serve a pre-built GGUF via llama-server on :8081 (override: make serve-gguf GGUF=/path/to/model.gguf)
	@GGUF_FILE="$(or $(GGUF),$(AGENT_GGUF_PATH))"; \
	if [ -z "$$GGUF_FILE" ]; then \
	  GGUF_FILE=$$(find training/checkpoints -maxdepth 3 -name 'model-*.gguf' 2>/dev/null | sort -r | head -1); \
	fi; \
	if [ -z "$$GGUF_FILE" ] || [ ! -f "$$GGUF_FILE" ]; then \
	  echo "No GGUF model found. Pass GGUF=/path/to/model.gguf or copy model-*.gguf into training/checkpoints/."; \
	  exit 1; \
	fi; \
	command -v llama-server >/dev/null 2>&1 || { echo "llama-server not found (install: brew install llama.cpp)"; exit 1; }; \
	echo "Serving $$GGUF_FILE on http://127.0.0.1:8081/v1 (GBNF grammar enabled automatically by agent)..."; \
	exec llama-server -m "$$GGUF_FILE" -ngl 99 --host 127.0.0.1 --port 8081 -c "$${LLAMA_CTX:-8192}"

chat: ## Interactive agent TUI (ask questions in the terminal). Args: make chat ARGS="--target 10.10.14.7"
	@$(PY) -I agent/chat.py $(ARGS)

pipeline: ## Verified staged pentest pipeline. Args: make pipeline ARGS="--target 10.10.14.7 --url http://10.10.14.7:8080"
	@$(PY) -I agent/pipeline.py $(ARGS)

clean-state: ## Forget progress markers so phases re-run (keeps venv/data)
	@rm -rf $(STATE) && echo "state cleared"

redo-%: ## Force one phase to re-run: make redo-phase3
	@rm -f $(STATE)/$*.done
	@$(MAKE) --no-print-directory $*

list: ## List phase scripts and which are done
	@for s in $(S)/phase*.sh; do \
	  n=$$(basename $$s .sh | cut -d_ -f1); \
	  if [ -f $(STATE)/$$n.done ]; then st="[done]"; else st="[    ]"; fi; \
	  printf "  %s %-22s %s\n" "$$st" "$$n" "$$s"; \
	done

help: ## Show this help
	@echo "Security-LLM build — phased setup"
	@echo ""
	@echo "Usage: make <target>    (e.g. 'make phase0', 'make all')"
	@echo ""
	@grep -hE '^[a-z0-9%-]+:.*##' $(MAKEFILE_LIST) | sort | \
	  awk 'BEGIN{FS=":.*##"}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "Phases: phase0 .. phase10 (run individually or chained via dependencies)."
	@$(MAKE) --no-print-directory list

.PHONY: all env mac-setup doctor serve-gguf help list clean-state chat pipeline enrich phase1.5 phase0 phase1 phase2 phase3 phase4 phase5 \
        phase6 phase7 phase8 phase9 phase10
