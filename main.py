from __future__ import annotations
import argparse, json, re
from pathlib import Path
DEFAULT=[{"id":"email","pattern":r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}","action":"redact"},
{"id":"card_like","pattern":r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)","action":"block"},
{"id":"credential","pattern":r"(?i)\b(password|api_key|token)\s*[:=]\s*\S+","action":"redact"}]
def inspect(text: str, rules=None) -> dict:
 rules=rules if rules is not None else DEFAULT; findings=[]; output=text; blocked=False
 for rule in rules:
  matches=list(re.finditer(rule["pattern"], output))
  if matches:
   findings.append({"rule_id":rule["id"],"count":len(matches),"action":rule["action"]})
   if rule["action"]=="block": blocked=True
   elif rule["action"]=="redact": output=re.sub(rule["pattern"],"[REDACTED]",output)
 return {"decision":"block" if blocked else ("redact" if findings else "allow"),"text":None if blocked else output,"findings":findings}
def main():
 p=argparse.ArgumentParser(); sp=p.add_subparsers(dest="cmd",required=True); q=sp.add_parser("inspect"); q.add_argument("file"); q.add_argument("--policy"); a=p.parse_args()
 rules=json.loads(Path(a.policy).read_text()) if a.policy else None
 print(json.dumps(inspect(Path(a.file).read_text(),rules),indent=2))
if __name__=="__main__":main()
