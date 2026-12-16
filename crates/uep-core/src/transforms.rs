//! Deterministic relational/math transforms, joins, and dataset comparisons.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ast::{AggFn, BinOp, Expr, ExprKind, JoinKind, PipeOp, SortItem, UnOp};
use crate::budget::BudgetController;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::refs::ReferenceManager;
use crate::security::Principal;
use crate::value::{TableData, Value};

pub const MAX_JOIN_RESULT_ROWS: usize = 1_000_000;

/// Carries a runtime value together with inherited security scopes (scope taint).
#[derive(Debug, Clone)]
pub struct TrackedValue {
    pub value: Value,
    pub scopes: BTreeSet<String>,
}

impl TrackedValue {
    pub fn pure(value: Value) -> Self {
        Self {
            value,
            scopes: BTreeSet::new(),
        }
    }

    pub fn with_scopes(value: Value, scopes: BTreeSet<String>) -> Self {
        Self { value, scopes }
    }
}

/// Resolves a `Value::Ref` through `ReferenceManager` (enforcing ownership and scope taint).
pub fn deref_if_needed(
    tv: TrackedValue,
    refs: &ReferenceManager,
    principal: &Principal,
) -> UepResult<TrackedValue> {
    match tv.value {
        Value::Ref(handle) => {
            let (resolved, ref_scopes, _) = refs.resolve(principal, &handle.id)?;
            let mut merged = tv.scopes;
            merged.extend(ref_scopes);
            Ok(TrackedValue::with_scopes(resolved, merged))
        }
        _ => Ok(tv),
    }
}

pub fn into_table(value: Value) -> UepResult<TableData> {
    match value {
        Value::Table(t) => Ok(t),
        Value::List(items) => {
            let mut col_set = BTreeSet::new();
            for item in &items {
                if let Value::Record(map) = item {
                    for k in map.keys() {
                        col_set.insert(k.clone());
                    }
                } else {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        "List must contain Record values for tabular pipeline operations",
                    ));
                }
            }
            let columns: Vec<String> = col_set.into_iter().collect();
            let mut rows = Vec::with_capacity(items.len());
            for item in items {
                if let Value::Record(map) = item {
                    let row = columns
                        .iter()
                        .map(|c| map.get(c).cloned().unwrap_or(Value::Null))
                        .collect();
                    rows.push(row);
                }
            }
            Ok(TableData::new(columns, rows))
        }
        other => Err(UepError::new(
            ErrorCode::TypeError,
            format!("Expected Table or List<Record>, found {}", other.uep_type()),
        )),
    }
}

pub fn apply_pipe(
    input: TrackedValue,
    op: &PipeOp,
    refs: &ReferenceManager,
    principal: &Principal,
    session_id: &str,
    budget: &BudgetController,
) -> UepResult<TrackedValue> {
    budget.check_time_and_cancel()?;
    if let PipeOp::Keep { ttl_secs } = op {
        let resolved = deref_if_needed(input, refs, principal)?;
        let handle = refs.store(
            principal,
            session_id,
            resolved.value,
            resolved.scopes.clone(),
            *ttl_secs,
        )?;
        return Ok(TrackedValue::with_scopes(
            Value::Ref(handle),
            resolved.scopes,
        ));
    }

    let resolved = deref_if_needed(input, refs, principal)?;
    let scopes = resolved.scopes;
    let table = into_table(resolved.value)?;

    let out_val = match op {
        PipeOp::Filter(pred) => {
            let mut kept = Vec::new();
            for (idx, row) in table.rows.iter().enumerate() {
                if idx & 1023 == 0 {
                    budget.check_time_and_cancel()?;
                }
                let row_map = table.row_as_record(row);
                let result = eval_row_expr(pred, &row_map)?;
                if result.as_bool() == Some(true) {
                    kept.push(row.clone());
                }
            }
            Value::Table(TableData::new(table.columns, kept))
        }
        PipeOp::Select(cols) => {
            let mut indices = Vec::with_capacity(cols.len());
            for c in cols {
                let idx = table.col_index(c).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown column '{}' in select()", c),
                    )
                })?;
                indices.push(idx);
            }
            let rows = table
                .rows
                .iter()
                .map(|r| {
                    indices
                        .iter()
                        .map(|&i| r.get(i).cloned().unwrap_or(Value::Null))
                        .collect()
                })
                .collect();
            Value::Table(TableData::new(cols.clone(), rows))
        }
        PipeOp::Sort(items) => {
            let mut col_dirs = Vec::with_capacity(items.len());
            for SortItem { column, descending } in items {
                let idx = table.col_index(column).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown column '{}' in sort()", column),
                    )
                })?;
                col_dirs.push((idx, *descending));
            }
            let mut rows = table.rows;
            rows.sort_by(|a, b| {
                for &(idx, desc) in &col_dirs {
                    let av = a.get(idx).unwrap_or(&Value::Null);
                    let bv = b.get(idx).unwrap_or(&Value::Null);
                    let ord = compare_values(av, bv);
                    if ord != Ordering::Equal {
                        return if desc { ord.reverse() } else { ord };
                    }
                }
                Ordering::Equal
            });
            Value::Table(TableData::new(table.columns, rows))
        }
        PipeOp::Group(group_cols) => {
            let mut indices = Vec::with_capacity(group_cols.len());
            for c in group_cols {
                let idx = table.col_index(c).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown column '{}' in group()", c),
                    )
                })?;
                indices.push(idx);
            }
            let mut rows = table.rows;
            rows.sort_by(|a, b| {
                for &idx in &indices {
                    let av = a.get(idx).unwrap_or(&Value::Null);
                    let bv = b.get(idx).unwrap_or(&Value::Null);
                    let ord = compare_values(av, bv);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            });
            let mut groups: BTreeMap<Vec<String>, Vec<Vec<Value>>> = BTreeMap::new();
            for (r_idx, row) in rows.into_iter().enumerate() {
                if r_idx & 1023 == 0 {
                    budget.check_time_and_cancel()?;
                }
                let key: Vec<String> = indices
                    .iter()
                    .map(|&i| {
                        canonical_key(row.get(i).unwrap_or(&Value::Null))
                            .unwrap_or_else(|| "null".to_string())
                    })
                    .collect();
                groups.entry(key).or_default().push(row);
            }

            let mut out_cols = group_cols.clone();
            let other_cols: Vec<(usize, String)> = table
                .columns
                .iter()
                .enumerate()
                .filter(|(idx, _)| !indices.contains(idx))
                .map(|(idx, name)| (idx, name.clone()))
                .collect();
            for (_, name) in &other_cols {
                out_cols.push(name.clone());
            }

            let mut out_rows = Vec::with_capacity(groups.len());
            for (_, grp_rows) in groups {
                let mut out_row = Vec::with_capacity(out_cols.len());
                for &idx in &indices {
                    out_row.push(grp_rows[0].get(idx).cloned().unwrap_or(Value::Null));
                }
                for (idx, _) in &other_cols {
                    let bucket: Vec<Value> = grp_rows
                        .iter()
                        .map(|r| r.get(*idx).cloned().unwrap_or(Value::Null))
                        .collect();
                    out_row.push(Value::List(bucket));
                }
                out_rows.push(out_row);
            }
            Value::Table(TableData::new(out_cols, out_rows))
        }
        PipeOp::Agg(items) => {
            // Detect whether table came from `group()` (columns contain List buckets) or is flat.
            let is_grouped = !table.rows.is_empty()
                && table.rows[0].iter().any(|v| matches!(v, Value::List(_)));

            if is_grouped {
                let key_cols: Vec<(usize, String)> = table
                    .columns
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !matches!(table.rows[0][*i], Value::List(_)))
                    .map(|(i, n)| (i, n.clone()))
                    .collect();

                let mut out_cols: Vec<String> = key_cols.iter().map(|(_, n)| n.clone()).collect();
                for item in items {
                    out_cols.push(item.alias.clone());
                }

                let mut out_rows = Vec::with_capacity(table.rows.len());
                for row in &table.rows {
                    let mut out_row: Vec<Value> =
                        key_cols.iter().map(|(i, _)| row[*i].clone()).collect();
                    // Determine group size from first List column (or 1).
                    let grp_len = row
                        .iter()
                        .find_map(|v| match v {
                            Value::List(xs) => Some(xs.len()),
                            _ => None,
                        })
                        .unwrap_or(1);

                    for item in items {
                        let agg_val = eval_agg_on_grouped_row(&table, row, grp_len, &item.func)?;
                        out_row.push(agg_val);
                    }
                    out_rows.push(out_row);
                }
                Value::Table(TableData::new(out_cols, out_rows))
            } else {
                let out_cols: Vec<String> = items.iter().map(|i| i.alias.clone()).collect();
                let mut out_row = Vec::with_capacity(items.len());
                for item in items {
                    out_row.push(eval_agg_on_flat_table(&table, &item.func)?);
                }
                Value::Table(TableData::new(out_cols, vec![out_row]))
            }
        }
        PipeOp::Limit(n) => {
            let rows = table.rows.into_iter().take(*n).collect();
            Value::Table(TableData::new(table.columns, rows))
        }
        PipeOp::Offset(n) => {
            let rows = table.rows.into_iter().skip(*n).collect();
            Value::Table(TableData::new(table.columns, rows))
        }
        PipeOp::Count => Value::Int(table.rows.len() as i64),
        PipeOp::Keep { .. } => unreachable!(),
    };

    Ok(TrackedValue::with_scopes(out_val, scopes))
}

fn eval_agg_on_flat_table(table: &TableData, func: &AggFn) -> UepResult<Value> {
    match func {
        AggFn::Count => Ok(Value::Int(table.rows.len() as i64)),
        AggFn::Sum(col) | AggFn::Avg(col) | AggFn::Min(col) | AggFn::Max(col) => {
            let idx = table.col_index(col).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Unknown column '{}' in agg()", col),
                )
            })?;
            let vals: Vec<Value> = table.rows.iter().map(|r| r[idx].clone()).collect();
            compute_agg(&vals, func)
        }
    }
}

fn eval_agg_on_grouped_row(
    table: &TableData,
    row: &[Value],
    grp_len: usize,
    func: &AggFn,
) -> UepResult<Value> {
    match func {
        AggFn::Count => Ok(Value::Int(grp_len as i64)),
        AggFn::Sum(col) | AggFn::Avg(col) | AggFn::Min(col) | AggFn::Max(col) => {
            let idx = table.col_index(col).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Unknown column '{}' in agg()", col),
                )
            })?;
            match &row[idx] {
                Value::List(vals) => compute_agg(vals, func),
                scalar => compute_agg(&vec![scalar.clone(); grp_len], func),
            }
        }
    }
}

fn compute_agg(vals: &[Value], func: &AggFn) -> UepResult<Value> {
    match func {
        AggFn::Count => Ok(Value::Int(vals.len() as i64)),
        AggFn::Sum(_) => {
            let mut any_float = false;
            let mut sum_i: i64 = 0;
            let mut sum_f: f64 = 0.0;
            for v in vals {
                match v {
                    Value::Int(i) => {
                        if !any_float {
                            if let Some(next) = sum_i.checked_add(*i) {
                                sum_i = next;
                            } else {
                                any_float = true;
                            }
                        }
                        sum_f += *i as f64;
                    }
                    Value::Float(f) => {
                        any_float = true;
                        sum_f += *f;
                    }
                    Value::Null => {}
                    _ => {
                        return Err(UepError::new(
                            ErrorCode::TypeError,
                            "sum() requires numeric values",
                        ))
                    }
                }
            }
            if any_float {
                Ok(Value::Float(sum_f))
            } else {
                Ok(Value::Int(sum_i))
            }
        }
        AggFn::Avg(_) => {
            let mut count = 0usize;
            let mut sum = 0.0;
            for v in vals {
                if let Some(f) = v.as_f64() {
                    sum += f;
                    count += 1;
                } else if !matches!(v, Value::Null) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        "avg() requires numeric values",
                    ));
                }
            }
            if count == 0 {
                Ok(Value::Null)
            } else {
                Ok(Value::Float(sum / (count as f64)))
            }
        }
        AggFn::Min(_) => Ok(vals
            .iter()
            .filter(|v| !matches!(v, Value::Null))
            .min_by(|a, b| compare_values(a, b))
            .cloned()
            .unwrap_or(Value::Null)),
        AggFn::Max(_) => Ok(vals
            .iter()
            .filter(|v| !matches!(v, Value::Null))
            .max_by(|a, b| compare_values(a, b))
            .cloned()
            .unwrap_or(Value::Null)),
    }
}

pub fn execute_join(
    left: TrackedValue,
    right: TrackedValue,
    left_alias: &str,
    left_col: &str,
    right_alias: &str,
    right_col: &str,
    kind: JoinKind,
    refs: &ReferenceManager,
    principal: &Principal,
    budget: &BudgetController,
) -> UepResult<TrackedValue> {
    budget.check_time_and_cancel()?;
    let l = deref_if_needed(left, refs, principal)?;
    let r = deref_if_needed(right, refs, principal)?;
    let mut scopes = l.scopes;
    scopes.extend(r.scopes);

    let lt = into_table(l.value)?;
    let rt = into_table(r.value)?;

    let l_idx = lt.col_index(left_col).ok_or_else(|| {
        UepError::new(
            ErrorCode::ValidationError,
            format!("Left join column '{}' not found", left_col),
        )
    })?;
    let r_idx = rt.col_index(right_col).ok_or_else(|| {
        UepError::new(
            ErrorCode::ValidationError,
            format!("Right join column '{}' not found", right_col),
        )
    })?;

    // Index right table by canonical join key (NULLs never match in relational joins).
    let mut right_index: HashMap<String, Vec<usize>> = HashMap::new();
    for (ri, rrow) in rt.rows.iter().enumerate() {
        if ri & 1023 == 0 {
            budget.check_time_and_cancel()?;
        }
        if let Some(key) = canonical_key(rrow.get(r_idx).unwrap_or(&Value::Null)) {
            right_index.entry(key).or_default().push(ri);
        }
    }

    // Disambiguate colliding column names using right_alias prefix when needed.
    let mut out_cols = lt.columns.clone();
    for rcol in &rt.columns {
        if out_cols.contains(rcol) {
            out_cols.push(format!("{}_{}", right_alias, rcol));
        } else {
            out_cols.push(rcol.clone());
        }
    }
    let _ = left_alias;

    let mut out_rows = Vec::new();
    for (li, lrow) in lt.rows.iter().enumerate() {
        if li & 1023 == 0 {
            budget.check_time_and_cancel()?;
        }
        let key_opt = canonical_key(lrow.get(l_idx).unwrap_or(&Value::Null));
        if let Some(matches) = key_opt.as_deref().and_then(|k| right_index.get(k)) {
            for &ri in matches {
                if out_rows.len() >= MAX_JOIN_RESULT_ROWS {
                    return Err(UepError::new(
                        ErrorCode::BudgetExceeded,
                        format!(
                            "Join output exceeded safety limit {} rows",
                            MAX_JOIN_RESULT_ROWS
                        ),
                    ));
                }
                let mut combined = lrow.clone();
                combined.extend(rt.rows[ri].clone());
                out_rows.push(combined);
            }
        } else if kind == JoinKind::Left {
            if out_rows.len() >= MAX_JOIN_RESULT_ROWS {
                return Err(UepError::new(
                    ErrorCode::BudgetExceeded,
                    format!(
                        "Join output exceeded safety limit {} rows",
                        MAX_JOIN_RESULT_ROWS
                    ),
                ));
            }
            let mut combined = lrow.clone();
            combined.extend(vec![Value::Null; rt.columns.len()]);
            out_rows.push(combined);
        }
    }

    Ok(TrackedValue::with_scopes(
        Value::Table(TableData::new(out_cols, out_rows)),
        scopes,
    ))
}

pub fn execute_compare(
    left: TrackedValue,
    right: TrackedValue,
    by_col: Option<&str>,
    refs: &ReferenceManager,
    principal: &Principal,
    budget: &BudgetController,
) -> UepResult<TrackedValue> {
    budget.check_time_and_cancel()?;
    let l = deref_if_needed(left, refs, principal)?;
    let r = deref_if_needed(right, refs, principal)?;
    let mut scopes = l.scopes;
    scopes.extend(r.scopes);

    let lt = into_table(l.value)?;
    let rt = into_table(r.value)?;

    let key_col = by_col
        .map(String::from)
        .or_else(|| lt.columns.first().cloned())
        .ok_or_else(|| UepError::new(ErrorCode::ValidationError, "Cannot compare empty schema"))?;

    let l_idx = lt.col_index(&key_col).ok_or_else(|| {
        UepError::new(
            ErrorCode::ValidationError,
            format!("Compare key '{}' missing from left dataset", key_col),
        )
    })?;
    let r_idx = rt.col_index(&key_col).ok_or_else(|| {
        UepError::new(
            ErrorCode::ValidationError,
            format!("Compare key '{}' missing from right dataset", key_col),
        )
    })?;

    let mut l_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut duplicate_left_keys = 0i64;
    for (i, row) in lt.rows.iter().enumerate() {
        if i & 1023 == 0 {
            budget.check_time_and_cancel()?;
        }
        let k = canonical_key(row.get(l_idx).unwrap_or(&Value::Null))
            .unwrap_or_else(|| "null".to_string());
        if l_map.insert(k, row.clone()).is_some() {
            duplicate_left_keys += 1;
        }
    }

    let mut r_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut duplicate_right_keys = 0i64;
    for (i, row) in rt.rows.iter().enumerate() {
        if i & 1023 == 0 {
            budget.check_time_and_cancel()?;
        }
        let k = canonical_key(row.get(r_idx).unwrap_or(&Value::Null))
            .unwrap_or_else(|| "null".to_string());
        if r_map.insert(k, row.clone()).is_some() {
            duplicate_right_keys += 1;
        }
    }

    let mut only_left = 0i64;
    let mut only_right = 0i64;
    let mut unchanged = 0i64;
    let mut changed = 0i64;

    for (k, lv) in &l_map {
        match r_map.get(k) {
            None => only_left += 1,
            Some(rv) => {
                if rows_equal(lv, rv) {
                    unchanged += 1;
                } else {
                    changed += 1;
                }
            }
        }
    }
    for k in r_map.keys() {
        if !l_map.contains_key(k) {
            only_right += 1;
        }
    }

    let mut summary = BTreeMap::new();
    summary.insert("key_column".to_string(), Value::Text(key_col));
    summary.insert("left_rows".to_string(), Value::Int(lt.rows.len() as i64));
    summary.insert("right_rows".to_string(), Value::Int(rt.rows.len() as i64));
    summary.insert("unchanged".to_string(), Value::Int(unchanged));
    summary.insert("changed".to_string(), Value::Int(changed));
    summary.insert("only_left".to_string(), Value::Int(only_left));
    summary.insert("only_right".to_string(), Value::Int(only_right));
    if duplicate_left_keys > 0 || duplicate_right_keys > 0 {
        summary.insert(
            "duplicate_left_keys".to_string(),
            Value::Int(duplicate_left_keys),
        );
        summary.insert(
            "duplicate_right_keys".to_string(),
            Value::Int(duplicate_right_keys),
        );
    }

    Ok(TrackedValue::with_scopes(Value::Record(summary), scopes))
}

pub fn canonical_key(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Int(i) => Some(format!("n:{}", i)),
        Value::Float(f) => {
            if f.is_nan() {
                None
            } else if f.fract() == 0.0 && *f >= (i64::MIN as f64) && *f <= (i64::MAX as f64) {
                Some(format!("n:{}", *f as i64))
            } else {
                Some(format!("f:{}", f))
            }
        }
        Value::Bool(b) => Some(format!("b:{}", b)),
        Value::Text(s) => Some(format!("s:{}", s)),
        other => Some(format!("o:{}", other.to_compact_text())),
    }
}

fn rows_equal(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| values_equal(x, y))
}

pub fn eval_row_expr(expr: &Expr, row: &BTreeMap<String, Value>) -> UepResult<Value> {
    match &expr.kind {
        ExprKind::Null => Ok(Value::Null),
        ExprKind::Bool(b) => Ok(Value::Bool(*b)),
        ExprKind::Int(i) => Ok(Value::Int(*i)),
        ExprKind::Float(f) => Ok(Value::Float(*f)),
        ExprKind::Str(s) => Ok(Value::Text(s.clone())),
        ExprKind::Ident(col) => Ok(row.get(col).cloned().unwrap_or(Value::Null)),
        ExprKind::Unary { op, expr } => {
            let v = eval_row_expr(expr, row)?;
            eval_unary(*op, v)
        }
        ExprKind::Binary { op, left, right } => {
            if *op == BinOp::And {
                let lv = eval_row_expr(left, row)?;
                if lv.as_bool() == Some(false) {
                    return Ok(Value::Bool(false));
                }
                let rv = eval_row_expr(right, row)?;
                return Ok(Value::Bool(rv.as_bool() == Some(true)));
            }
            if *op == BinOp::Or {
                let lv = eval_row_expr(left, row)?;
                if lv.as_bool() == Some(true) {
                    return Ok(Value::Bool(true));
                }
                let rv = eval_row_expr(right, row)?;
                return Ok(Value::Bool(rv.as_bool() == Some(true)));
            }
            let lv = eval_row_expr(left, row)?;
            let rv = eval_row_expr(right, row)?;
            eval_binary(*op, lv, rv)
        }
        _ => Err(UepError::new(
            ErrorCode::ValidationError,
            "Unsupported expression inside row filter predicate",
        )
        .with_span(expr.span)),
    }
}

pub fn eval_unary(op: UnOp, val: Value) -> UepResult<Value> {
    match (op, val) {
        (UnOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
        (UnOp::Neg, Value::Int(i)) => i.checked_neg().map(Value::Int).ok_or_else(|| {
            UepError::new(ErrorCode::ValidationError, "Signed integer negation overflow")
        }),
        (UnOp::Neg, Value::Float(f)) => Ok(Value::Float(-f)),
        _ => Err(UepError::new(
            ErrorCode::TypeError,
            "Invalid operand type for unary operator",
        )),
    }
}

pub fn eval_binary(op: BinOp, left: Value, right: Value) -> UepResult<Value> {
    match op {
        BinOp::Eq => Ok(Value::Bool(values_equal(&left, &right))),
        BinOp::Ne => Ok(Value::Bool(!values_equal(&left, &right))),
        BinOp::Lt => Ok(Value::Bool(compare_values(&left, &right) == Ordering::Less)),
        BinOp::Le => Ok(Value::Bool(compare_values(&left, &right) != Ordering::Greater)),
        BinOp::Gt => Ok(Value::Bool(compare_values(&left, &right) == Ordering::Greater)),
        BinOp::Ge => Ok(Value::Bool(compare_values(&left, &right) != Ordering::Less)),
        BinOp::Contains => match (&left, &right) {
            (Value::Text(hay), Value::Text(needle)) => Ok(Value::Bool(hay.contains(needle.as_str()))),
            (Value::List(items), target) => {
                Ok(Value::Bool(items.iter().any(|x| values_equal(x, target))))
            }
            _ => Ok(Value::Bool(false)),
        },
        BinOp::And => Ok(Value::Bool(
            left.as_bool() == Some(true) && right.as_bool() == Some(true),
        )),
        BinOp::Or => Ok(Value::Bool(
            left.as_bool() == Some(true) || right.as_bool() == Some(true),
        )),
        BinOp::Add => match (&left, &right) {
            (Value::Int(a), Value::Int(b)) => a
                .checked_add(*b)
                .map(Value::Int)
                .ok_or_else(|| UepError::new(ErrorCode::ValidationError, "Integer addition overflow")),
            (Value::Float(a), Value::Float(b)) => Ok(Value::Float(a + b)),
            (Value::Int(a), Value::Float(b)) => Ok(Value::Float(*a as f64 + b)),
            (Value::Float(a), Value::Int(b)) => Ok(Value::Float(a + *b as f64)),
            (Value::Text(a), Value::Text(b)) => Ok(Value::Text(format!("{}{}", a, b))),
            _ => Err(UepError::new(ErrorCode::TypeError, "Incompatible operands for '+'")),
        },
        BinOp::Sub => numeric_checked_binop(left, right, i64::checked_sub, |a, b| a - b, "subtraction"),
        BinOp::Mul => numeric_checked_binop(left, right, i64::checked_mul, |a, b| a * b, "multiplication"),
        BinOp::Div => {
            if right.as_f64() == Some(0.0) {
                return Err(UepError::new(ErrorCode::ProviderError, "Division by zero"));
            }
            numeric_checked_binop(left, right, i64::checked_div, |a, b| a / b, "division")
        }
        BinOp::Mod => match (left, right) {
            (Value::Int(a), Value::Int(b)) if b != 0 => a
                .checked_rem(b)
                .map(Value::Int)
                .ok_or_else(|| UepError::new(ErrorCode::ValidationError, "Integer remainder overflow")),
            _ => Err(UepError::new(ErrorCode::TypeError, "Invalid operands for '%'")),
        },
    }
}

fn numeric_checked_binop(
    left: Value,
    right: Value,
    int_fn: fn(i64, i64) -> Option<i64>,
    float_fn: fn(f64, f64) -> f64,
    op_name: &str,
) -> UepResult<Value> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => int_fn(a, b)
            .map(Value::Int)
            .ok_or_else(|| UepError::new(ErrorCode::ValidationError, format!("Integer {} overflow", op_name))),
        (Value::Float(a), Value::Float(b)) => Ok(Value::Float(float_fn(a, b))),
        (Value::Int(a), Value::Float(b)) => Ok(Value::Float(float_fn(a as f64, b))),
        (Value::Float(a), Value::Int(b)) => Ok(Value::Float(float_fn(a, b as f64))),
        _ => Err(UepError::new(ErrorCode::TypeError, "Numeric operands expected")),
    }
}

pub fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Float(y)) => (*x as f64) == *y,
        (Value::Float(x), Value::Int(y)) => *x == (*y as f64),
        _ => a == b,
    }
}

pub fn compare_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Float(x), Value::Float(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (Value::Int(x), Value::Float(y)) => (*x as f64).partial_cmp(y).unwrap_or(Ordering::Equal),
        (Value::Float(x), Value::Int(y)) => x.partial_cmp(&(*y as f64)).unwrap_or(Ordering::Equal),
        (Value::Text(x), Value::Text(y)) => x.cmp(y),
        _ => a.to_compact_text().cmp(&b.to_compact_text()),
    }
}
