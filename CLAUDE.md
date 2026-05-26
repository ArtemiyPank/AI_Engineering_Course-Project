# Project Context
We are developing the **Vulnerability Analyzer Platform** — an AI-augmented, microservice-based system for continuous discovery, enrichment, prioritization, and project-exposure analysis of software vulnerabilities.
Primary Tech Stack: Python 3.12, FastAPI, Streamlit, PostgreSQL 16, Redis 7, SQLAlchemy 2 (async), Arq (background queue + cron), Trivy CLI, Anthropic Claude (`claude-opus-4-7`).

# Knowledge Base

The directory `./knowledge_base/` is an Obsidian vault and the single source of truth for project-specific context (decisions, hyperparameters, session history, design notes).
All project-specific details (file map, commands, @-linked docs) live in INDEX.md:

@knowledge_base/INDEX.md

**Never edit CLAUDE.md** — it is the stable root config. All dynamic content goes in `knowledge_base/`.

# Autonomous Workflow Rules
1. **READ FIRST:** Before writing code, debugging, or proposing solutions, read the knowledge base files linked from INDEX.md. Never guess architectural constraints, schema fields, API contracts, or prioritization-rule weights — look them up.
2. **CODE SECOND:** Implement or modify code strictly based on the specs in the knowledge base and `docs/`.
3. **WRITE BACK:** After significant changes (architecture decisions, new enrichment sources, schema migrations, priority-engine changes, AI-provider integrations, critical bugfixes), update the relevant `.md` file in `./knowledge_base/` or create a new one. When creating a new file, also add it to `./knowledge_base/INDEX.md`.
4. **WIKI-LINKS:** Use Obsidian wiki-link syntax (`[[Note Name]]`) when referencing other concepts in knowledge base markdown.
5. **AI THINKING:** Use `./knowledge_base/AI_Thinking_Scratchpad.md` as a scratchpad for complex reasoning (priority-formula tuning, schema migrations, prompt-engineering for the Claude prioritization provider) before coding.
6. **SESSION LOGGING:** After each significant task, append a summary to `./knowledge_base/Session_Log.md`.
