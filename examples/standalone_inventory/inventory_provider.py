"""Minimal (<35 lines) UEP Native Python Provider using ONLY public SDK imports."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))
from uep_provider_sdk import InvocationContext, ParamSpec, UepProviderSdk, UepTable


def build_inventory_provider() -> UepProviderSdk:
    def list_stock(ctx: InvocationContext, args: dict) -> UepTable:
        ctx.check_cancelled()
        ctx.record_provenance("standalone://warehouse/stock", "read_only", args)
        rows = [
            ["SKU-10", "EU", 42],
            ["SKU-20", "APAC", 15],
            ["SKU-30", "EU", 8],
        ]
        if args.get("region", "*") != "*":
            rows = [r for r in rows if r[1] == args["region"]]
        return UepTable(columns=["sku", "region", "qty"], rows=rows)

    return UepProviderSdk("stock", version="1.0.0", locality="eu-central").capability(
        "stock.list",
        effect="read",
        required_scope="stock:read",
        params=[ParamSpec("region", "Text", required=False, default="*")],
        return_type="Table",
        handler=list_stock,
        summary="List SKU stock counts optionally filtered by region",
        tags=["inventory"],
    )
