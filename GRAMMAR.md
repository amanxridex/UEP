# UEP Language v0.1 — Formal Grammar & Semantics

## 1. Design Goals

UEP Language v0.1 is a compact, strongly typed, declarative **capability-dataflow language** engineered specifically for AI-to-software execution:
- **Explicit Side Effects:** Every provider call must begin with `read` or `write`.
- **Pipeline Transforms:** Deterministic filtering, projection, sorting, grouping, aggregation, and reference persistence execute inside the UEP runtime.
- **Native Parallelism & Dependencies:** Independent bindings form parallel DAG waves; `par { ... }` expresses explicit fan-out; `after` declares explicit ordering between side-effecting operations.
- **Zero Arbitrary Code:** No loops, `eval`, or unbounded recursion. Termination is guaranteed under `budget` bounds.

---

## 2. Formal Grammar (EBNF)

```ebnf
program         = [ version_stmt ] , [ budget_stmt ] , { input_stmt } ,
                  { statement } , [ return_stmt ] ;

version_stmt    = "uep" , float_lit , [ ";" ] ;

budget_stmt     = "budget" , budget_arg , { [ "," ] , budget_arg } , [ ";" ] ;
budget_arg      = ( "tokens" | "ops" | "ms" | "bytes" | "rows" ) , "=" , int_lit ;

input_stmt      = "in" , ident , ":" , type_expr , [ "=" , literal ] , [ ";" ] ;

statement       = binding_stmt
                | par_stmt
                | if_stmt
                | try_stmt
                | drop_stmt
                | expr_stmt ;

binding_stmt    = [ "let" ] , ident , [ ":" , type_expr ] , [ after_clause ] ,
                  "=" , expr , [ after_clause ] , [ ";" ] ;
after_clause    = "after" , ident , { "," , ident } ;

par_stmt        = "par" , "{" , { statement } , "}" ;

if_stmt         = "if" , expr , "{" , { statement } , "}" ,
                  [ "else" , "{" , { statement } , "}" ] ;

try_stmt        = "try" , "{" , { statement } , "}" ,
                  "catch" , ident , "{" , { statement } , "}" ;

drop_stmt       = "drop" , expr , [ ";" ] ;

expr_stmt       = expr , [ ";" ] ;

return_stmt     = "return" , expr , [ "as_ref" , [ "ttl" , "=" , int_lit ] ] , [ ";" ] ;

(* Expressions & Pipelines *)
expr            = fallback_expr ;
fallback_expr   = pipe_expr , [ "?" , fallback_expr ] ;
pipe_expr       = logic_or , { "|" , pipe_op } ;

pipe_op         = "filter" , "(" , expr , ")"
                | "select" , "(" , ident , { "," , ident } , ")"
                | "sort"   , "(" , sort_item , { "," , sort_item } , ")"
                | "group"  , "(" , [ "by" , "=" ] , ( ident_list | "[" , ident_list , "]" ) , ")"
                | "agg"    , "(" , agg_item , { "," , agg_item } , ")"
                | "limit"  , "(" , int_lit , ")"
                | "offset" , "(" , int_lit , ")"
                | "count"  , "(" , ")"
                | "keep"   , "(" , [ "ttl" , "=" , int_lit ] , ")" ;

sort_item       = ident , [ "asc" | "desc" ] ;
agg_item        = ident , "=" , agg_fn ;
agg_fn          = "count" , "(" , ")"
                | ( "sum" | "avg" | "min" | "max" ) , "(" , ident , ")" ;

(* Boolean / Arithmetic Precedence *)
logic_or        = logic_and , { "||" , logic_and } ;
logic_and       = equality , { "&&" , equality } ;
equality        = comparison , { ( "==" | "!=" ) , comparison } ;
comparison      = additive , { ( "<" | "<=" | ">" | ">=" | "contains" ) , additive } ;
additive        = multiplicative , { ( "+" | "-" ) , multiplicative } ;
multiplicative  = unary , { ( "*" | "/" | "%" ) , unary } ;
unary           = ( "!" | "-" ) , unary | postfix ;
postfix         = primary , { "." , ident } ;

primary         = literal
                | provider_call
                | join_expr
                | compare_expr
                | ref_expr
                | ident
                | "(" , expr , ")" ;

provider_call   = ( "read" | "write" ) , cap_id , "(" , [ named_arg_list ] , ")" ;
cap_id          = ident , { "." , ident } ;
named_arg_list  = named_arg , { "," , named_arg } ;
named_arg       = ident , "=" , expr ;

join_expr       = "join" , "(" , expr , "," , expr , "," ,
                  "on" , "=" , "(" , ident , "." , ident , "==" , ident , "." , ident , ")" ,
                  [ "," , "kind" , "=" , ( "\"inner\"" | "\"left\"" ) ] , ")" ;

compare_expr    = "compare" , "(" , expr , "," , expr ,
                  [ "," , "by" , "=" , ident ] , ")" ;

ref_expr        = "ref" , "(" , string_lit , ")" ;

(* Types *)
type_expr       = "Null" | "Bool" | "Int" | "Float" | "Text" | "Bytes"
                | "Record" | "Table" | "Any"
                | ( "List" | "Map" | "Ref" ) , "<" , type_expr , ">" ;

(* Literals *)
literal         = "null" | "true" | "false"
                | int_lit | float_lit | string_lit
                | list_lit | record_lit ;

list_lit        = "[" , [ expr , { "," , expr } ] , "]" ;
record_lit      = "{" , [ record_entry , { "," , record_entry } ] , "}" ;
record_entry    = ( ident | string_lit ) , ":" , expr ;
ident_list      = ident , { "," , ident } ;

(* Lexical Tokens *)
ident           = ( letter | "_" ) , { letter | digit | "_" } ;
int_lit         = [ "-" ] , digit , { digit } ;
float_lit       = [ "-" ] , digit , { digit } , "." , digit , { digit } ;
string_lit      = '"' , { char_except_quote_or_escape | escape_seq } , '"' ;
comment         = "#" , { any_char_except_newline } ;
```

---

## 3. Examples

### 3.1 Filtered Read + Aggregation + Budget
```text
uep 0.1
budget tokens=200 ops=8 ms=500 rows=20

users = read memdb.query(table="users")
summary = users
  | filter(country == "India" && active == true)
  | group(by=[plan])
  | agg(members=count(), revenue=sum(spend))
  | sort(revenue desc)
  | limit(10)

return summary
```

### 3.2 Parallel Cross-Source Join + Persistent Reference
```text
uep 0.1
budget tokens=150 ops=10 ms=1000

par {
  customers = read memdb.query(table="customers") | filter(status == "unpaid")
  invoices  = read ds.load(name="invoices_2026")
}

joined = join(customers, invoices, on=(customers.invoice_id == invoices.id), kind="left")
saved  = joined | keep(ttl=600)
stats  = joined | agg(total_due=sum(amount), unpaid_count=count())

return { ref_handle: saved, summary: stats }
```

### 3.3 Explicit Ordering (`after`), Conditional Write, and Fallback
```text
uep 0.1
budget ops=12 ms=800

cfg = read fs.read_text(path="policy.txt") ? "default_policy"
rows = read memdb.query(table="audit_queue") | filter(processed == false)

if rows | count() > 0 {
  logged = write fs.write_text(path="last_run.log", content=cfg)
  done   = write memdb.update(table="audit_queue", set={ processed: true }) after logged
  return { updated: done, policy: cfg }
} else {
  return { updated: 0, policy: cfg }
}
```

---

## 4. Syntax Evaluation Against Design Criteria

| Criterion | Assessment | Rationale |
| :--- | :--- | :--- |
| **Readability** | High | Concise `=` bindings, `read`/`write` effect prefixes, and `|` pipelines mirror familiar dataflow notation without boilerplate braces or JSON quoting. |
| **Parsing Efficiency** | $O(N)$ LL(1)/LL(2) | Unambiguous keywords (`read`, `write`, `par`, `if`, `try`, `drop`, `return`, `budget`, `in`) allow single-pass recursive-descent parsing with zero backtracking. |
| **LLM Generation Accuracy** | Hypothesis to test | Flat key=value named arguments and familiar `|` pipelines reduce nesting errors compared to JSON-RPC; empirical error rates must be measured against JSON/JS. |
| **Token Consumption** | Compact vs. JSON-RPC | Eliminates `"jsonrpc"`, `"method"`, `"params"`, escaped braces, and repeated schema boilerplate. Exact token counts across BPE/byte tokenizers are tracked in [BENCHMARKS.md](BENCHMARKS.md). |
