# arthurp-hub (Rust)

Réécriture Rust du hub arthurp.fr : **un seul binaire**, zéro JavaScript côté client,
templates HTML compilés et vérifiés à la compilation.

## Stack
- Axum (HTTP) + Tokio
- Askama (templates compilés, échappement automatique)
- tower-http (compression gzip/brotli, logs de requêtes)
- Données statiques embarquées (aucune base de données)

## Lancer
```bash
cargo run --release   # http://127.0.0.1:3000


