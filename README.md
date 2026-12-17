# beacons-game-center
Full-stack game store with Stripe, PayPal, and Bitcoin payments. All payments convert to BTC and settle to your wallet via BTCPay Server.

## Bitcoin CPU Stratum miner

The repository includes a minimal Python Stratum-v1 CPU miner. Use a pool only with a username format accepted by that pool.

```bash
python3 scripts/stratum_miner.py \
  --host pool.example.com \
  --port 3333 \
  --username "your-wallet-address.worker" \
  --password x \
  --threads 2
```

Environment variables: `STRATUM_HOST`, `STRATUM_PORT`, `STRATUM_USERNAME`, `STRATUM_PASSWORD`, and `CPU_THREADS`.

Test:

```bash
python3 -m unittest discover -s tests -v
```
