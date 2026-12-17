#!/usr/bin/env python3
"""Minimal (<30 lines) Standalone UEP Provider in Python using packaged SDK only."""

import uep_provider_sdk as sdk


def get_rate(ctx: sdk.InvocationContext, args: dict) -> sdk.UepTable:
    ctx.check_cancelled()
    ctx.record_provenance("external://fx/rates", "read_only", args)
    pair = args.get("pair", "EUR/USD")
    rates = {"EUR/USD": 1.09, "GBP/USD": 1.27, "JPY/USD": 0.0067}
    return sdk.UepTable(["pair", "rate"], [[pair, rates.get(pair, 1.0)]])


def main() -> None:
    prov = sdk.UepProviderSdk("fx", version="1.0.0", locality="local").capability(
        "fx.rate",
        effect="read",
        required_scope="fx:read",
        params=[sdk.ParamSpec("pair", "Text", required=True)],
        return_type="Table",
        handler=get_rate,
        summary="Return reference FX rate for a currency pair",
    )
    checks = sdk.verify_python_provider_conformance(prov)
    out = prov.invoke("fx.rate", {"pair": "EUR/USD"}, granted_scopes=["fx:read"])
    print(f"@python-provider checks={checks} rows={out.rows}")


if __name__ == "__main__":
    main()
