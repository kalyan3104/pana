# PANA Monetary Policy

## 1. Fixed Supply & Base Units

- **Decimal precision:** 8 decimal places (`1 PANA = 100,000,000` integer base units).
- **Arithmetic rule:** All consensus, balance, fee, and reward math uses exact unsigned 64-bit integer base units. Floating-point arithmetic is prohibited.
- **Maximum supply cap:** `21,000,000 * 100,000,000 = 2,100,000,000,000,000` base units (`MAX_MONEY`).

## 2. Issuance & Halving Rounding Rule

- Initial subsidy at height 0: `5,000,000,000` base units (`50.00000000 PANA`).
- Halving interval: every `210,000` blocks (~4 years at 10-minute target spacing).
- Subsidy formula: `subsidy(height) = initial_subsidy >> (height / 210_000)` (returns `0` once `era >= 64` or value reaches `0`).
- **Rounding behavior:** Integer right-shift (`>> 1`) truncates remainders downward toward zero at each halving. As a result, after 33 halvings (`era = 33`), `5_000_000_000 >> 33 == 0` and new block subsidy issuance permanently stops.
- **Exact total issued across all eras:** `2,099,999,997,690,000` base units (`20,999,999.97690000 PANA`), strictly below `21,000,000 PANA`.

## 3. Genesis Allocation & Anti-Premine Guarantee

- Height 0 coinbase pays `50 PANA` to `sha256("PANA_PROVABLY_UNSPENDABLE_GENESIS_BURN_NO_PREMINE_V1")[..20]`, for which no private key exists.
- There is **no premine**, **no founder allocation**, and **no privileged minting key**.

## 4. Long-Term Miner Incentives & Disclaimers

- As block subsidies halve toward zero, miners' economic incentives transition to **transaction fees** (`sum(inputs) - sum(outputs)`) paid by users competing for block space.
- Project PANA makes **no guarantees** regarding market price, exchange listings, or financial returns.

