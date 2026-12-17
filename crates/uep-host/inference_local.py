#!/usr/bin/env python3
"""Local Open-Weight Inference Worker for UEP Native AI Host (`uep-host`).

Runs offline CPU HuggingFace inference (`local_files_only=True`) over standard stdio pipes
without MCP, OpenAI SDKs, LangChain, or proprietary tool-calling APIs.
"""

import argparse
import json
import sys


class IncrementalJsonAutomaton:
    """Deterministic incremental JSON + contract schema state machine (mirrors uep-host::grammar)."""

    def __init__(self, allowed_ops=None, allowed_top_keys=None, required_top_keys=None):
        self.allowed_ops = set(allowed_ops or [])
        self.allowed_keys = set(allowed_top_keys or [])
        self.req_keys = set(required_top_keys or [])
        self.stack = []
        self.started = False
        self.finished = False
        self.in_str = False
        self.str_is_key = False
        self.esc = False
        self.cur_str = ""
        self.prim = ""
        self.seen_keys = set()
        self.last_key = None

    def is_complete(self) -> bool:
        return (
            self.started
            and self.finished
            and not self.in_str
            and not self.prim
            and not self.stack
            and self.req_keys.issubset(self.seen_keys)
        )

    def feed(self, s: str) -> bool:
        for ch in s:
            if not self._step(ch):
                return False
        return True

    def _begin_val(self, ch: str) -> bool:
        if ch == '"':
            self.in_str = True
            self.str_is_key = False
            self.cur_str = ""
            return True
        if ch == "{":
            self.stack.append(["obj", "key_or_end"])
            return True
        if ch == "[":
            self.stack.append(["arr", "val_or_end"])
            return True
        if ch in "-0123456789tfn":
            self.prim = ch
            return True
        return False

    def _close_top(self) -> bool:
        if not self.stack:
            self.finished = True
            return True
        top = self.stack[-1]
        top[1] = "comma_or_end"
        return True

    def _step(self, ch: str) -> bool:
        if self.finished:
            return ch.isspace()
        if not self.started:
            if ch.isspace():
                return True
            if ch == "{":
                self.started = True
                self.stack.append(["obj", "key_or_end"])
                return True
            return False
        if self.in_str:
            if self.esc:
                self.esc = False
                if ch in '"\\/bfnrtu':
                    self.cur_str += ch
                    return True
                return False
            if ch == "\\":
                self.esc = True
                return True
            if ch == '"':
                self.in_str = False
                val = self.cur_str
                self.cur_str = ""
                at_top = len(self.stack) == 1
                if self.str_is_key:
                    if at_top and self.allowed_keys and val not in self.allowed_keys:
                        return False
                    if at_top:
                        self.seen_keys.add(val)
                        self.last_key = val
                    self.stack[-1][1] = "colon"
                else:
                    if at_top and self.last_key in ("op", "intent") and self.allowed_ops and val not in self.allowed_ops:
                        return False
                    self.stack[-1][1] = "comma_or_end"
                return True
            if ord(ch) < 0x20:
                return False
            at_top = len(self.stack) == 1
            cand = self.cur_str + ch
            if self.str_is_key and at_top and self.allowed_keys:
                if not any(k.startswith(cand) for k in self.allowed_keys):
                    return False
            elif not self.str_is_key and at_top and self.last_key in ("op", "intent") and self.allowed_ops:
                if not any(o.startswith(cand) for o in self.allowed_ops):
                    return False
            self.cur_str = cand
            return True

        if self.prim:
            if ch.isalnum() or ch in ".+-":
                cand = self.prim + ch
                if any(lit.startswith(cand) for lit in ("true", "false", "null")) or (
                    cand.lstrip("-").replace(".", "", 1).isdigit() or cand == "-"
                ):
                    self.prim = cand
                    return True
                return False
            # flush primitive
            lit = self.prim
            self.prim = ""
            if lit not in ("true", "false", "null"):
                s = lit.lstrip("-")
                if not s or s.endswith(".") or s.count(".") > 1 or not s.replace(".", "").isdigit():
                    return False
            self.stack[-1][1] = "comma_or_end"

        if ch.isspace():
            return True
        kind, phase = self.stack[-1]
        if kind == "obj":
            if phase == "key_or_end":
                if ch == "}":
                    if len(self.stack) == 1 and not self.req_keys.issubset(self.seen_keys):
                        return False
                    self.stack.pop()
                    return self._close_top()
                if ch == '"':
                    self.in_str = True
                    self.str_is_key = True
                    self.cur_str = ""
                    return True
                return False
            if phase == "colon":
                if ch == ":":
                    self.stack[-1][1] = "val"
                    return True
                return False
            if phase == "val":
                return self._begin_val(ch)
            if phase == "comma_or_end":
                if ch == ",":
                    self.stack[-1][1] = "key_or_end"
                    return True
                if ch == "}":
                    if len(self.stack) == 1 and not self.req_keys.issubset(self.seen_keys):
                        return False
                    self.stack.pop()
                    return self._close_top()
                return False
        else:
            if phase == "val_or_end":
                if ch == "]":
                    self.stack.pop()
                    return self._close_top()
                return self._begin_val(ch)
            if phase == "comma_or_end":
                if ch == ",":
                    self.stack[-1][1] = "val_or_end"
                    return True
                if ch == "]":
                    self.stack.pop()
                    return self._close_top()
                return False
        return False


    def clone(self):
        c = IncrementalJsonAutomaton()
        c.allowed_ops = self.allowed_ops
        c.allowed_keys = self.allowed_keys
        c.req_keys = self.req_keys
        c.stack = [list(x) for x in self.stack]
        c.started = self.started
        c.finished = self.finished
        c.in_str = self.in_str
        c.str_is_key = self.str_is_key
        c.esc = self.esc
        c.cur_str = self.cur_str
        c.prim = self.prim
        c.seen_keys = set(self.seen_keys)
        c.last_key = self.last_key
        return c


def build_incremental_json_logits_processor(tok, prompt_len: int, schema: dict, piece_cache=None):
    """Token-by-token incremental parser-state LogitsProcessor (masks invalid syntax & disallowed ops)."""
    from transformers import LogitsProcessor
    import torch

    allowed_ops = schema.get("allowed_ops", [])
    allowed_keys = schema.get("allowed_top_keys", [])
    req_keys = schema.get("required_top_keys", [])
    if piece_cache is None:
        vsize = len(tok)
        piece_cache = {i: tok.decode([i], skip_special_tokens=False) for i in range(vsize)}
    struct_ids = []
    for s in ("{", "}", '"', ":", ",", "[", "]", "true", "false", "null", " "):
        ids = tok.encode(s, add_special_tokens=False)
        if ids:
            struct_ids.append(ids[0])
    eos_id = tok.eos_token_id

    class _IncrementalJsonProcessor(LogitsProcessor):
        def __call__(self, input_ids, scores):
            gen_ids = input_ids[0][prompt_len:].tolist()
            prefix = "".join(piece_cache.get(gid, "") for gid in gen_ids)
            top_vals, top_idxs = torch.topk(scores[0], k=min(48, scores.shape[-1]))
            valid = []
            base_auto = IncrementalJsonAutomaton(allowed_ops, allowed_keys, req_keys)
            prefix_ok = base_auto.feed(prefix) if prefix else True
            if prefix and prefix_ok and base_auto.is_complete() and eos_id is not None:
                valid.append(eos_id)
            if prefix_ok:
                for tid in top_idxs.tolist():
                    if tid == eos_id:
                        continue
                    piece = piece_cache.get(tid, "")
                    if not piece or "\ufffd" in piece:
                        continue
                    a = base_auto.clone()
                    if a.feed(piece):
                        valid.append(tid)
                if not valid:
                    for tid in struct_ids:
                        piece = piece_cache.get(tid, "")
                        a = base_auto.clone()
                        if a.feed(piece):
                            valid.append(tid)
            if valid:
                mask = torch.full_like(scores, float("-inf"))
                mask[:, valid] = scores[:, valid]
                return mask
            return scores

    return _IncrementalJsonProcessor()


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
        lps = None
        if req.get("constrained_grammar") or req.get("dialect") in ("CognitiveVNext", "PatternCall", "DirectContract"):
            from transformers import LogitsProcessor, LogitsProcessorList

            schema = req.get("grammar_schema") if isinstance(req.get("grammar_schema"), dict) else {}
            if req.get("constrained_grammar"):
                lps = LogitsProcessorList([build_incremental_json_logits_processor(tok, in_toks, schema)])
            else:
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
