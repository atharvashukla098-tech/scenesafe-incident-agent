cd ~/scenesafe-incident-agent
. .venv/bin/activate
set -a; . ./.env; set +a
export LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
export LLM_MODEL=gemini-3.5-flash-lite
export LLM_API_KEY="$GEMINI_API_KEY"
python scripts/seed.py >/dev/null 2>&1
python scripts/update_manifest.py >/dev/null 2>&1
python scripts/run_all.py S1 > /tmp/stack.log 2>&1 &
SP=$!
sleep 8
INC=$(python -c "import json;d=json.load(open('data/scenario_index.json'));print(d.get('S1') or list(d.values())[0])")
echo "incident: $INC"
timeout 300 python -m scenesafe.agent commander "$INC" --brain llm 2>&1 | tail -40
kill $SP 2>/dev/null
tail -5 /tmp/stack.log
