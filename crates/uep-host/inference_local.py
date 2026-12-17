#!/usr/bin/env python3
"""Local Open-Weight Inference Worker for UEP Native AI Host (`uep-host`).

Runs offline CPU HuggingFace inference (`local_files_only=True`) over standard stdio pipes
without MCP, OpenAI SDKs, LangChain, or proprietary tool-calling APIs.
"""

import argparse
import json
import sys


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="Qwen/Qwen2.5-0.5B-Instruct")
    args = ap.parse_args()

    from transformers import AutoModelForCausalLM, AutoTokenizer
    import torch

    tok = AutoTokenizer.from_pretrained(args.model, local_files_only=True)
    model = AutoModelForCausalLM.from_pretrained(args.model, local_files_only=True)
    model.eval()
    print(f"READY {args.model}", flush=True)

    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except Exception as exc:
            print(json.dumps({"error": f"bad_json:{exc}"}), flush=True)
            continue
        if req.get("cmd") == "quit":
            break
        if req.get("cmd") != "generate":
            print(json.dumps({"error": f"unsupported_cmd:{req.get('cmd')}"}), flush=True)
            continue

        sys_msg = req.get("system", "")
        user_msg = req.get("user", "")
        max_tokens = int(req.get("max_tokens", 80))

        if getattr(tok, "chat_template", None):
            prompt_str = tok.apply_chat_template(
                [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}],
                tokenize=False,
                add_generation_prompt=True,
            )
        else:
            prompt_str = f"{sys_msg}\n{user_msg}\n"

        inputs = tok(prompt_str, return_tensors="pt")
        in_toks = int(inputs["input_ids"].shape[-1])
        # Optional lightweight JSON start constraint for CognitiveVNext / PatternCall dialects
        lps = None
        if req.get("dialect") in ("CognitiveVNext", "PatternCall"):
            from transformers import LogitsProcessor, LogitsProcessorList

            brace_ids = [tid for tid in (tok.encode("{", add_special_tokens=False) + tok.encode(" {", add_special_tokens=False)) if tid is not None]

            class _StartBrace(LogitsProcessor):
                def __init__(self, plen: int, allowed: list[int]):
                    self.plen = plen
                    self.allowed = allowed
                def __call__(self, input_ids, scores):
                    if input_ids.shape[-1] - self.plen == 0 and self.allowed:
                        mask = torch.full_like(scores, float("-inf"))
                        mask[:, self.allowed] = scores[:, self.allowed]
                        return mask
                    return scores

            lps = LogitsProcessorList([_StartBrace(in_toks, brace_ids)])

        with torch.no_grad():
            out_ids = model.generate(
                **inputs,
                max_new_tokens=max_tokens,
                do_sample=False,
                logits_processor=lps,
                pad_token_id=tok.eos_token_id,
            )
        gen_ids = out_ids[0][in_toks:]
        out_text = tok.decode(gen_ids, skip_special_tokens=True).strip()
        print(
            json.dumps(
                {
                    "text": out_text,
                    "in_tokens": in_toks,
                    "out_tokens": int(gen_ids.shape[-1]),
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
