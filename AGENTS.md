# Blazar Recon Beta — agent handoff

**Product:** Blazar Recon Beta (authorized Stage-1 recon).  
**Remit:** [`PRODUCT_REMIT.md`](PRODUCT_REMIT.md) · **Beta notes:** [`BETA.md`](BETA.md).

## Stages

| Stage | Behavior |
|-------|----------|
| **1** | Recon fire — allowlisted dig/whois/nmap/whatweb/… → `reports/` |
| **2+** | **Removed** in this edition |

## Models

- Primary: `huihui_ai/qwen3.5-abliterated:9b` (`BLAZAR_MODEL` / `OLLAMA_MODEL`)
- Action loop: `llm_backend.OllamaBackend` by default

## Hard nos

- Out-of-SCOPE targets  
- Weaken `ALWAYS_BLOCK`  
- Claim Access / run exploit paths from this edition  
- Publish this tree or its git history without operator approval  

## Verify

```bash
./.venv/bin/python -m unittest test_recon_beta_edition -v
./.venv/bin/python local_agent.py --target 127.0.0.1 --mode recon_only
```
